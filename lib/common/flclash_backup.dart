import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:archive/archive_io.dart';
import 'package:crypto/crypto.dart';
import 'package:path/path.dart' as p;
import 'package:sqlite3/sqlite3.dart';
import 'package:yaml/yaml.dart';

const _databaseName = 'database.sqlite';

/// The exact MG writer emits a version-1 config and a VACUUM INTO snapshot.
/// Older FlClash put profiles in config.json, identified by its own keys.
/// Unknown markerless backups still go through Bettbox's old recovery path.
FlClashBackup? readFlClashBackup(Archive archive) {
  if (archive.findFile('.bettbox_marker') != null) return null;
  try {
    final db = archive.findFile(_databaseName);
    final configEntry = archive.findFile('config.json');
    if (configEntry == null && db == null) return null;
    if (configEntry == null) _invalid();
    final config = _map(jsonDecode(utf8.decode(configEntry.content)));
    final version = config['version'] ?? 0;
    if (db != null || config.containsKey('appSettingProps') || version == 1) {
      if (version != 1 || db == null) {
        _invalid('Missing or unsupported FlClash backup database version.');
      }
      return _readDatabase(db, config, archive);
    }
    if (version == 0 &&
        config.containsKey('profiles') &&
        (config.containsKey('proxiesStyle') ||
            config.containsKey('rules') ||
            config.containsKey('scripts'))) {
      return _readLegacy(config, archive);
    }
    return null;
  } on FormatException catch (error) {
    // Only our constant diagnostics may leave the reader. JSON/YAML parsers
    // can put input excerpts (subscription URLs or secrets) in exceptions.
    if (error is FlClashBackupException) rethrow;
    _invalid();
  } on Object {
    _invalid();
  }
}

class FlClashBackupException extends FormatException {
  const FlClashBackupException(super.message);
}

Never _invalid([
  String message = 'Invalid FlClash backup metadata or profile.',
]) => throw FlClashBackupException(message);

Map<String, Object?> _map(Object? value) =>
    (value as Map).cast<String, Object?>();
Map<String, Object?> _object(String? value) =>
    value == null ? {} : _map(jsonDecode(value));
List<String> _strings(Object? value) => (value as List?)?.cast<String>() ?? [];
final _idPattern = RegExp(r'^[A-Za-z0-9_-]{1,100}$');

String _id(Object? value) {
  if (value is! String && value is! int) _invalid();
  final id = value.toString();
  if (!_idPattern.hasMatch(id)) _invalid();
  return id;
}

class FlClashBackup {
  final List<FlClashProfile> profiles;
  final String? activeId;
  final Set<String> notices;

  FlClashBackup(this.profiles, this.activeId, this.notices) {
    final ids = profiles.map((profile) => profile.id.toLowerCase()).toSet();
    // A source can have a stale selection after removing a profile.
    if (ids.length != profiles.length || profiles.isEmpty) _invalid();
  }
}

class FlClashProfile {
  final Map<String, Object?> metadata;
  final Uint8List? rawYaml;
  final Map<String, Object?>? customConfig;
  // MG names subscription profiles as providers; never use their old paths.
  final Map<String, String> providerProfiles;

  FlClashProfile(
    this.metadata,
    this.rawYaml, {
    this.customConfig,
    this.providerProfiles = const {},
  });

  String get id => metadata['id'] as String;

  Uint8List? yamlFor(Map<String, String> ids) {
    final custom = customConfig;
    if (custom == null) return rawYaml;
    final providers = _map(custom['proxy-providers'] ?? <String, Object?>{});
    final yaml = {
      ...custom,
      if (providers.isNotEmpty)
        'proxy-providers': {
          for (final entry in providers.entries)
            entry.key: {
              ..._map(entry.value),
              'path': 'profiles/${ids[providerProfiles[entry.key]]!}.yaml',
            },
        },
    };
    // JSON is a YAML 1.2 subset; quoting avoids changing names such as ON,
    // embedded commas, colons, or filter regexes. Only DB-only profiles use it.
    return Uint8List.fromList(
      utf8.encode('${const JsonEncoder.withIndent('  ').convert(yaml)}\n'),
    );
  }
}

Uint8List? _rawYaml(Archive archive, String id, {required bool legacy}) {
  final entry = archive.findFile('profiles/$id.yaml');
  final alternate = legacy ? archive.findFile('profiles/$id.yml') : null;
  if (entry != null && alternate != null) _invalid();
  final bytes = (entry ?? alternate)?.content;
  if (bytes != null) {
    // Backup import stores the original profile, it does not activate it.
    // Use Mihomo's YAML parser on activation; a second YAML implementation
    // here can reject documents that the native core accepts.
    if (utf8.decode(bytes).trim().isEmpty) _invalid('Empty FlClash profile.');
  }
  return bytes;
}

FlClashBackup _readDatabase(
  ArchiveFile snapshot,
  Map<String, Object?> config,
  Archive archive,
) {
  final bytes = snapshot.content;
  const sqliteHeader = 'SQLite format 3\u0000';
  if (bytes.length < 100 ||
      !List.generate(
        sqliteHeader.length,
        (i) => bytes[i] == sqliteHeader.codeUnitAt(i),
      ).every((ok) => ok)) {
    _invalid('Invalid FlClash backup database.');
  }
  // Only versions with the known columns are accepted. Never run Drift
  // migrations on untrusted input or open SQLite from the app data directory.
  if (ByteData.sublistView(bytes).getUint32(60) != 26) {
    _invalid('Unsupported FlClash database schema (expected 26).');
  }
  final dir = Directory.systemTemp.createTempSync('bett-flclash-');
  try {
    final file = File(p.join(dir.path, _databaseName))..writeAsBytesSync(bytes);
    final db = sqlite3.open(file.path, mode: OpenMode.readOnly);
    try {
      db.execute('PRAGMA trusted_schema = OFF; PRAGMA query_only = ON;');
      final names = {
        for (final row in db.select('PRAGMA table_list'))
          if (row['schema'] == 'main' && row['type'] == 'table') row['name'],
      };
      if (!names.containsAll([
        'profiles',
        'proxy_groups',
        'custom_proxies',
        'proxy_dialers',
        'rules',
        'disabled_rules',
        'clash_providers',
      ])) {
        _invalid('Incomplete FlClash backup database.');
      }
      return _readRows(db, config, archive);
    } finally {
      db.close();
    }
  } finally {
    dir.deleteSync(recursive: true);
  }
}

FlClashBackup _readRows(
  Database db,
  Map<String, Object?> config,
  Archive archive,
) {
  final profiles = db.select(
    'SELECT * FROM profiles ORDER BY "order" NULLS LAST, id',
  );
  final ids = {for (final row in profiles) _id(row['id'])};
  final providerIds = {
    // As in MG, a duplicate label points to the last eligible profile.
    for (final row in profiles)
      if (row['type'] != 'custom')
        _displayLabel(row['label'], row['url'], _id(row['id'])): _id(row['id']),
  };
  final groups = <String, List<Map<String, Object?>>>{};
  for (final row in db.select(
    'SELECT * FROM proxy_groups ORDER BY "order" NULLS LAST, id',
  )) {
    final owner = _id(row['profile_id']);
    if (!ids.contains(owner)) _invalid();
    final proxies = _strings(_decode(row['proxies']));
    final use = _strings(_decode(row['use']));
    final options = _object(row['definition'] as String);
    // memberLayout is MG editor state, not a Mihomo option.
    options.remove('memberLayout');
    groups.putIfAbsent(owner, () => []).add({
      ...options,
      'name': row['name'] as String,
      'type': row['type'] as String,
      if (row['proxies'] != null) 'proxies': proxies,
      if (row['use'] != null) 'use': use,
    });
  }
  final proxies = db.select(
    'SELECT * FROM custom_proxies ORDER BY "order" NULLS LAST, id',
  );
  final dialers = <String, Map<int, String>>{};
  for (final row in db.select('SELECT * FROM proxy_dialers')) {
    dialers.putIfAbsent(
      _id(row['profile_id']),
      () => {},
    )[row['proxy_id'] as int] = row['target'] as String;
  }
  final rules = db.select(
    'SELECT * FROM rules ORDER BY "order" NULLS LAST, id',
  );
  final disabled = <String, Set<int>>{};
  for (final row in db.select('SELECT * FROM disabled_rules')) {
    disabled
        .putIfAbsent(_id(row['profile_id']), () => {})
        .add(row['rule_id'] as int);
  }
  final providers = {
    for (final row in db.select(
      "SELECT * FROM clash_providers WHERE kind = 'rule' ORDER BY \"order\" NULLS LAST, id",
    ))
      row['label'] as String: row,
  };
  final notices = <String>{};
  final incoming = <FlClashProfile>[];
  for (final row in profiles) {
    final id = _id(row['id']);
    final custom = row['type'] == 'custom';
    if (!custom && !const {'file', 'url', 'managed'}.contains(row['type']))
      _invalid();
    final rawYaml = _rawYaml(archive, id, legacy: false);
    final url = row['url'] as String;
    final overrides = _object(row['overrides'] as String?);
    final exitTargets = _object(row['exit_targets'] as String?);
    final owned = rules.where((rule) => rule['profile_id'] == row['id']);
    final selectedRules = [
      ...owned,
      if (!custom)
        ...rules.where(
          (rule) =>
              rule['profile_id'] == null &&
              !(disabled[id]?.contains(rule['id']) ?? false),
        ),
    ];
    final ruleValues = [
      for (final rule in selectedRules) _ruleValue(rule, exitTargets),
    ];
    final metadata = <String, Object?>{
      'id': id,
      'label': _displayLabel(row['label'], url, id),
      'url': url,
      'userAgent': _userAgent(config),
      'ageSecretKey': row['age_secret_key'],
      'currentGroupName': row['current_group_name'],
      'lastUpdateDate': switch (row['last_update_date']) {
        final int seconds => DateTime.fromMillisecondsSinceEpoch(
          seconds * 1000,
          isUtc: true,
        ).toIso8601String(),
        null => null,
        _ => _invalid(),
      },
      'autoUpdateDuration': (row['auto_update_duration_millis'] as int) * 1000,
      'autoUpdate': _bool(row['auto_update']),
      'subscriptionInfo': _decode(row['subscription_info']),
      'selectedMap': _object(row['selected_map'] as String),
      'unfoldSet': _strings(_decode(row['unfold_set'])),
      if (!custom && ruleValues.isNotEmpty)
        'overrideData': _ruleOverrides(ruleValues),
    };
    if (row['script_id'] != null || row['type'] == 'managed') {
      notices.add('FlClash scripts and managed workflows were not activated.');
    }
    if (overrides.keys.any(
      (key) =>
          key.endsWith('-override-keys') &&
          (overrides[key] as List?)?.isNotEmpty == true,
    )) {
      notices.add(
        'Bettbox cannot apply FlClash’s per-profile DNS, NTP, sniffer or TUN overrides.',
      );
    }
    if (!custom || rawYaml != null) {
      if (rawYaml == null && url.isEmpty)
        _invalid('A local FlClash profile is missing its YAML.');
      if (rawYaml == null)
        notices.add(
          'A subscription has no cached YAML and must be fetched before use.',
        );
      // Custom profiles take their live configuration from DB rows, even if a
      // stale raw file is present. Reject the ambiguity instead of dropping one.
      if (custom && rawYaml != null)
        _invalid(
          'A custom FlClash profile has both database and YAML configurations.',
        );
      if (!custom && groups.containsKey(id))
        _invalid('Unexpected database groups for a YAML profile.');
      incoming.add(FlClashProfile(metadata, rawYaml));
      continue;
    }
    final ownGroups = groups[id] ?? [];
    final members = {
      for (final group in ownGroups) ..._strings(group['proxies']),
    };
    final sources = {for (final group in ownGroups) ..._strings(group['use'])};
    final customProxies = <Map<String, Object?>>[];
    for (final row in proxies) {
      final definition = _object(row['definition'] as String);
      if (members.contains(definition['name'])) {
        customProxies.add({
          ...definition..remove('dialer-proxy'),
          if (dialers[id]?[row['id']] case final target?)
            'dialer-proxy': target,
        });
      }
    }
    final options = _map(overrides['proxy-providers'] ?? <String, Object?>{});
    final proxyProviders = <String, Object?>{};
    final links = <String, String>{};
    for (final name in sources) {
      final sourceId = providerIds[name];
      if (sourceId == null ||
          archive.findFile('profiles/$sourceId.yaml') == null) {
        _invalid(
          'A custom FlClash profile references a missing subscription provider.',
        );
      }
      links[name] = sourceId;
      proxyProviders[name] = {
        ..._map(options[name] ?? <String, Object?>{})..remove('memberLayout'),
        'type': 'file',
      };
    }
    final ruleProviders = <String, Object?>{};
    for (final rule in selectedRules) {
      if (rule['rule_action'] != 'RULE_SET') continue;
      final name = rule['rule_provider'] as String;
      ruleProviders[name] = _ruleProvider(providers[name], archive);
    }
    incoming.add(
      FlClashProfile(
        metadata,
        null,
        customConfig: {
          'proxies': customProxies,
          'proxy-groups': ownGroups,
          'rules': ruleValues,
          if (proxyProviders.isNotEmpty) 'proxy-providers': proxyProviders,
          if (ruleProviders.isNotEmpty) 'rule-providers': ruleProviders,
        },
        providerProfiles: links,
      ),
    );
  }
  return FlClashBackup(incoming, _active(config), notices);
}

Object? _decode(Object? value) =>
    value == null ? null : jsonDecode(value as String);
String? _active(Map<String, Object?> config) =>
    config['currentProfileId'] == null ? null : _id(config['currentProfileId']);

// The pinned MG schema has no per-profile UA or homepage columns. MG's
// subscription HTTP client uses the explicitly configured global UA, if set.
String? _userAgent(Map<String, Object?> config) {
  final patch = _map(config['patchClashConfig'] ?? <String, Object?>{});
  final ua = patch['global-ua'] as String?;
  return ua?.trim().isNotEmpty == true ? ua : null;
}

String _displayLabel(Object? label, Object? url, String id) {
  if (label is String && label.trim().isNotEmpty) return label;
  final host = Uri.tryParse(url as String? ?? '')?.host;
  return host == null || host.isEmpty ? id : host;
}

bool _bool(Object? value) => switch (value) {
  0 => false,
  1 => true,
  _ => _invalid(),
};

Map<String, Object?> _ruleOverrides(List<String> values) => {
  'enable': true,
  'rule': {
    'addedRules': [
      for (final (index, value) in values.indexed)
        {'id': 'flclash-$index', 'value': value},
    ],
  },
};

String _ruleValue(Map<String, Object?> row, Map<String, Object?> exits) {
  final action = row['rule_action'] as String;
  final content = switch (action) {
    'MATCH' => null,
    'RULE_SET' => row['rule_provider'] as String?,
    _ => row['content'] as String?,
  };
  final target =
      (action == 'SUB_RULE' ? row['sub_rule'] : row['rule_target']) as String?;
  final hasParams = const {
    'GEOIP',
    'IP_ASN',
    'IP_CIDR',
    'IP_CIDR6',
    'IP_SUFFIX',
    'RULE_SET',
  }.contains(action);
  return [
    action.replaceAll('_', '-'),
    if (content != null && content.isNotEmpty) content,
    if (target != null && target.isNotEmpty)
      if (row['custom_exit'] == 1)
        (exits[target] as String? ?? target)
      else
        target,
    if (hasParams && row['src'] == 1) 'src',
    if (hasParams && row['no_resolve'] == 1) 'no-resolve',
  ].join(',');
}

Map<String, Object?> _ruleProvider(Map<String, Object?>? row, Archive archive) {
  if (row == null)
    _invalid('A custom FlClash profile references a missing rule provider.');
  final url = row['url'] as String;
  final behavior = row['behavior'] as String? ?? 'classical';
  final format = row['format'] as String? ?? 'yaml';
  if (url.isNotEmpty) {
    final uri = Uri.tryParse(url);
    if (uri == null ||
        !const {'http', 'https'}.contains(uri.scheme) ||
        uri.host.isEmpty)
      _invalid();
    return {'type': 'http', 'url': url, 'behavior': behavior, 'format': format};
  }
  final fileName = md5.convert(utf8.encode('${_id(row['id'])}@'));
  final entry = archive.findFile('providers/rules/$fileName');
  if (entry == null || format == 'mrs') {
    _invalid(
      'A custom FlClash profile requires a missing or unsupported binary rule provider.',
    );
  }
  final source = utf8.decode(entry.content);
  final payload = format == 'text'
      ? const LineSplitter()
            .convert(source)
            .map((line) => line.trim())
            .where((line) => line.isNotEmpty && !line.startsWith('#'))
            .toList()
      : _strings(_map(loadYaml(source))['payload']);
  return {'type': 'inline', 'behavior': behavior, 'payload': payload};
}

FlClashBackup _readLegacy(Map<String, Object?> config, Archive archive) {
  final notices = <String>{};
  final globalRules = (config['rules'] as List? ?? []).map(_map).toList();
  final profiles = <FlClashProfile>[];
  for (final raw in config['profiles'] as List) {
    final row = _map(raw);
    final id = _id(row['id']);
    final url = row['url'] as String? ?? '';
    final yaml = _rawYaml(archive, id, legacy: true);
    if (yaml == null && url.isEmpty)
      _invalid('A local FlClash profile is missing its YAML.');
    if (yaml == null)
      notices.add(
        'A subscription has no cached YAML and must be fetched before use.',
      );
    final overwrite = _map(row['overwrite'] ?? <String, Object?>{});
    final standard = _map(
      overwrite['standardOverwrite'] ?? <String, Object?>{},
    );
    final disabled = _strings(standard['disabledRuleIds']).toSet();
    final hasScript = overwrite['type'] == 'script' || row['scriptId'] != null;
    if (hasScript)
      notices.add('FlClash scripts and managed workflows were not activated.');
    if (row['homepage'] != null)
      notices.add('Bettbox has no per-profile external homepage field.');
    final values = [
      for (final rule in standard['addedRules'] as List? ?? [])
        _map(rule)['value'] as String,
      if (overwrite['type'] != 'script')
        for (final rule in globalRules)
          if (!disabled.contains(rule['id'])) rule['value'] as String,
    ];
    final metadata = <String, Object?>{
      for (final key in const [
        'ageSecretKey',
        'currentGroupName',
        'lastUpdateDate',
        'subscriptionInfo',
        'autoUpdate',
        'selectedMap',
        'unfoldSet',
        'userAgent',
        'skipCertVerify',
        'sendDeviceHeaders',
        'group-switches',
        'overrideData',
      ])
        if (row.containsKey(key)) key: row[key],
      'id': id,
      'label': _displayLabel(row['label'], url, id),
      'url': url,
      'userAgent': row['userAgent'] ?? _userAgent(config),
      'autoUpdateDuration':
          row['autoUpdateDuration'] ?? const Duration(hours: 24).inMicroseconds,
      if (values.isNotEmpty) 'overrideData': _ruleOverrides(values),
    };
    profiles.add(FlClashProfile(metadata, yaml));
  }
  return FlClashBackup(profiles, _active(config), notices);
}

/// Installs only new profile files. No source entry names are used as
/// filesystem paths. The exclusive create also protects untracked local files.
class FlClashInstall {
  final Map<String, String> ids;
  final List<File> _created;

  FlClashInstall._(this.ids, this._created);

  static FlClashInstall stage(
    FlClashBackup backup,
    Directory directory,
    Iterable<String> existingIds,
    String Function() newId,
  ) {
    final type = FileSystemEntity.typeSync(directory.path, followLinks: false);
    if (type != FileSystemEntityType.notFound &&
        type != FileSystemEntityType.directory) {
      _invalid('The Bettbox profiles directory is not a regular directory.');
    }
    directory.createSync(recursive: true);
    final used = {
      ...existingIds.map((id) => id.toLowerCase()),
      for (final entry in directory.listSync(followLinks: false))
        p.basenameWithoutExtension(entry.path).toLowerCase(),
    };
    final reserved = backup.profiles
        .map((profile) => profile.id.toLowerCase())
        .toSet();
    final ids = <String, String>{};
    for (final profile in backup.profiles) {
      var id = profile.id;
      if (_isWindowsDevice(id) || !used.add(id.toLowerCase())) {
        do {
          id = _id(newId());
        } while (_isWindowsDevice(id) ||
            reserved.contains(id.toLowerCase()) ||
            !used.add(id.toLowerCase()));
      }
      ids[profile.id] = id;
    }
    final files = <String, Uint8List>{};
    for (final profile in backup.profiles) {
      if (profile.yamlFor(ids) case final bytes?)
        files[ids[profile.id]!] = bytes;
    }
    final created = <File>[];
    final install = FlClashInstall._(ids, created);
    try {
      for (final entry in files.entries) {
        final file = File(p.join(directory.path, '${entry.key}.yaml'));
        file.createSync(exclusive: true);
        created.add(file);
        file.writeAsBytesSync(entry.value, flush: true);
      }
    } catch (_) {
      install.rollback();
      rethrow;
    }
    return install;
  }

  void rollback() {
    for (final file in _created.reversed) {
      file.deleteSync();
    }
    _created.clear();
  }
}

bool _isWindowsDevice(String id) => RegExp(
  r'^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$',
  caseSensitive: false,
).hasMatch(id);
