import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:archive/archive_io.dart';
import 'package:bett_box/common/archive.dart';
import 'package:bett_box/common/flclash_backup.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:sqlite3/sqlite3.dart';

// Snapshot columns and entry names from v0.9.5-rs.mg.6. Use VACUUM INTO
// and ZipFileEncoder.addFile, like BackupAction and writeBackupArchive.
const rawYaml =
    '# retain this comment\r\nproxies: []\r\n'
    'proxy-groups: [{name: ORIGINAL, type: select, proxies: [DIRECT]}]\r\n';
final fixtureUrl = Uri.https('fixture.invalid', '/subscription').toString();
const fixtureUsage = {
  'upload': 2,
  'download': 3,
  'total': 10,
  'expire': 1960000000,
};

Future<Uint8List> mgArchive(
  Directory dir, {
  int schema = 26,
  bool missingLocalYaml = false,
}) async {
  final source = sqlite3.openInMemory();
  final snapshot = File(p.join(dir.path, 'snapshot.sqlite'));
  try {
    source.execute('''
      PRAGMA user_version = $schema;
      CREATE TABLE profiles (id INTEGER PRIMARY KEY, type TEXT, label TEXT,
        current_group_name TEXT, url TEXT, age_secret_key TEXT, last_update_date INTEGER,
        extend_type TEXT, script_id INTEGER, match_target TEXT, exit_targets TEXT,
        auto_update_duration_millis INTEGER, subscription_info TEXT, auto_update INTEGER,
        selected_map TEXT, unfold_set TEXT, "order" INTEGER, overrides TEXT);
      CREATE TABLE proxy_groups (id INTEGER PRIMARY KEY, profile_id INTEGER, name TEXT,
        type TEXT, proxies TEXT, use TEXT, definition TEXT, "order" TEXT);
      CREATE TABLE custom_proxies (id INTEGER PRIMARY KEY, definition TEXT,
        "order" TEXT, empty_options TEXT);
      CREATE TABLE proxy_dialers (profile_id INTEGER, proxy_id INTEGER, target TEXT);
      CREATE TABLE rules (id INTEGER PRIMARY KEY, profile_id INTEGER, rule_action TEXT,
        content TEXT, rule_target TEXT, rule_provider TEXT, sub_rule TEXT,
        no_resolve INTEGER, src INTEGER, "order" TEXT, custom_exit INTEGER);
      CREATE TABLE disabled_rules (profile_id INTEGER, rule_id INTEGER);
      CREATE TABLE clash_providers (id INTEGER PRIMARY KEY, kind TEXT, label TEXT,
        url TEXT, behavior TEXT, format TEXT, "order" INTEGER);
      INSERT INTO profiles VALUES (9, 'custom', 'First', 'choose', '', NULL, NULL,
        'standard', NULL, NULL, NULL, 3600000, NULL, 0, '{"choose":"balanced"}',
        '["choose"]', 1, NULL);
      INSERT INTO profiles VALUES (3, 'file', 'Last', NULL, '', NULL, NULL,
        'standard', NULL, NULL, NULL, 3600000, NULL, 0, '{}', '[]', NULL, NULL);
      INSERT INTO proxy_groups VALUES (100, 9, 'choose', 'select',
        '["balanced","DIRECT"]', NULL, '{"default-selected":"balanced"}', 'a1');
      INSERT INTO proxy_groups VALUES (200, 9, 'balanced', 'load-balance',
        '["second","first"]', '["原始标签"]',
        '{"strategy":"consistent-hashing","hash-key":"src-ip","lazy":false,"interval":60,"use-position":{"原始标签":1},"memberLayout":["filter"]}', 'a0');
      INSERT INTO custom_proxies VALUES
        (17,'{"name":"first","type":"direct"}','a1',NULL),
        (18,'{"name":"second","type":"direct"}','a0',NULL),
        (19,'{"name":"unrelated","type":"direct"}',NULL,NULL);
      INSERT INTO proxy_dialers VALUES (9, 17, 'DIRECT');
      INSERT INTO rules VALUES (211, 9, 'MATCH', NULL, 'choose', NULL, NULL, 0, 0, 'a0', 0);
      INSERT INTO rules VALUES (212, NULL, 'DOMAIN', 'skip.invalid', 'REJECT', NULL, NULL, 0, 0, 'a0', 0);
      INSERT INTO rules VALUES (213, 7, 'IP_CIDR', '192.0.2.0/24', 'Policy', NULL, NULL, 1, 0, 'a1', 1);
      INSERT INTO disabled_rules VALUES (7, 212);
    ''');
    source.execute(
      '''INSERT INTO profiles VALUES (7, 'url', '原始标签', 'ORIGINAL', ?, NULL,
      1730000000, 'standard', NULL, NULL, '{"Policy":"ORIGINAL"}', 7200000, ?,
      1, '{"ORIGINAL":"DIRECT"}', '["ORIGINAL"]', 2, '{"dns-override-keys":["enable"]}')''',
      [fixtureUrl, jsonEncode(fixtureUsage)],
    );
    source.execute('VACUUM INTO ?', [snapshot.path]);
  } finally {
    source.close();
  }
  final yaml = File(p.join(dir.path, 'source.yaml'))
    ..writeAsStringSync(rawYaml);
  final zip = p.join(dir.path, 'backup.zip');
  final encoder = ZipFileEncoder()..create(zip);
  try {
    encoder.addArchiveFile(
      ArchiveFile.string(
        'config.json',
        jsonEncode({
          'version': 1,
          'currentProfileId': 9,
          'patchClashConfig': {'global-ua': 'FixtureAgent'},
        }),
      ),
    );
    await encoder.addFile(snapshot, 'database.sqlite');
    if (!missingLocalYaml) await encoder.addFile(yaml, 'profiles/3.yaml');
    await encoder.addFile(yaml, 'profiles/7.yaml');
  } finally {
    await encoder.close();
  }
  return File(zip).readAsBytesSync();
}

Archive decoded(Uint8List bytes, [String? password]) =>
    decodeBackupArchive(InputMemoryStream(bytes), password).archive;

Uint8List zipEntries(Map<String, String> files) {
  final archive = Archive();
  for (final entry in files.entries) {
    archive.addFile(ArchiveFile.string(entry.key, entry.value));
  }
  return ZipEncoder().encodeBytes(archive);
}

void main() {
  late Directory dir;
  setUp(() => dir = Directory.systemTemp.createTempSync('flclash-fixture-'));
  tearDown(() => dir.deleteSync(recursive: true));

  test('reads writer layout and preserves ordered strategy groups and subscription state', () async {
    final backup = readFlClashBackup(decoded(await mgArchive(dir)))!;
    expect(backup.profiles.map((profile) => profile.id), ['9', '7', '3']);
    expect(backup.activeId, '9');
    final profile = backup.profiles[1];
    final data = profile.metadata;
    expect(data['label'], '原始标签');
    // Compare silently so a failure doesn't emit a subscription value.
    expect(data['url'] == fixtureUrl, isTrue);
    expect(data['userAgent'], 'FixtureAgent');
    expect(
      data['lastUpdateDate'],
      DateTime.fromMillisecondsSinceEpoch(
        1730000000000,
        isUtc: true,
      ).toIso8601String(),
    );
    expect(data['autoUpdateDuration'], const Duration(hours: 2).inMicroseconds);
    expect(data['autoUpdate'], true);
    expect(data['subscriptionInfo'], fixtureUsage);
    expect(data['currentGroupName'], 'ORIGINAL');
    expect(data['selectedMap'], {'ORIGINAL': 'DIRECT'});
    expect(data['unfoldSet'], ['ORIGINAL']);
    expect(utf8.decode(profile.rawYaml!) == rawYaml, isTrue);
    expect(data['overrideData'], {
      'enable': true,
      'rule': {
        'addedRules': [
          {
            'id': 'flclash-0',
            'value': 'IP-CIDR,192.0.2.0/24,ORIGINAL,no-resolve',
          },
        ],
      },
    });
    expect(backup.notices.any((text) => text.contains('DNS')), isTrue);
    final custom = jsonDecode(
      utf8.decode(backup.profiles.first.yamlFor({'7': 'new-id'})!),
    ) as Map;
    final groups = custom['proxy-groups'] as List;
    expect(groups.map((group) => group['name']), ['balanced', 'choose']);
    expect(groups.first, {
      'name': 'balanced',
      'type': 'load-balance',
      'proxies': ['second', 'first'],
      'use': ['原始标签'],
      'strategy': 'consistent-hashing',
      'hash-key': 'src-ip',
      'lazy': false,
      'interval': 60,
      'use-position': {'原始标签': 1},
    });
    expect(groups.last['proxies'], ['balanced', 'DIRECT']);
    expect(groups.last['default-selected'], 'balanced');
    expect(custom['proxies'].map((proxy) => proxy['name']).toList(), [
      'second',
      'first',
    ]);
    expect(custom['proxies'][1]['dialer-proxy'], 'DIRECT');
    expect(custom['rules'], ['MATCH,choose']);
    expect(custom['proxy-providers']['原始标签']['path'], 'profiles/new-id.yaml');
  });

  test(
    'remaps both kinds of collisions and rolls back only new files',
    () async {
      final backup = readFlClashBackup(decoded(await mgArchive(dir)))!;
      final profiles = Directory(p.join(dir.path, 'target'))..createSync();
      final orphan = File(p.join(profiles.path, '7.yaml'))
        ..writeAsStringSync('keep');
      final candidates = ['imported-active', 'imported-provider'].iterator;
      final install = FlClashInstall.stage(backup, profiles, ['9'], () {
        expect(candidates.moveNext(), isTrue);
        return candidates.current;
      });
      expect(install.ids[backup.activeId], 'imported-active');
      expect(orphan.readAsStringSync(), 'keep');
      final body = File(p.join(profiles.path, 'imported-active.yaml'))
          .readAsStringSync();
      expect(body.contains('profiles/imported-provider.yaml'), isTrue);
      expect(
        File(p.join(profiles.path, 'imported-provider.yaml'))
                .readAsStringSync() ==
            rawYaml,
        isTrue,
      );
      install.rollback();
      expect(profiles.listSync().map((entry) => p.basename(entry.path)), [
        '7.yaml',
      ]);
    },
  );

  test('rejects new schema and absent local profile YAML', () async {
    final unsupported = await mgArchive(dir, schema: 27);
    expect(
      () => readFlClashBackup(decoded(unsupported)),
      throwsFormatException,
    );
    File(p.join(dir.path, 'snapshot.sqlite')).deleteSync();
    final absent = await mgArchive(dir, missingLocalYaml: true);
    expect(() => readFlClashBackup(decoded(absent)), throwsFormatException);
  });

  test('restores tagged YAML byte for byte without activating it', () {
    const yaml = 'proxies: []\r\ncustom-note: !example tagged\r\n';
    final backup = readFlClashBackup(
      decoded(
        zipEntries({
          'config.json': jsonEncode({
            'proxiesStyle': {},
            'profiles': [
              {'id': 'profile', 'label': 'Fixture'},
            ],
          }),
          'profiles/profile.yaml': yaml,
        }),
      ),
    )!;
    final installation = FlClashInstall.stage(backup, dir, [], () => 'new');
    try {
      expect(
        File(p.join(dir.path, 'profile.yaml')).readAsBytesSync(),
        utf8.encode(yaml),
      );
    } finally {
      installation.rollback();
    }
  });

  test('legacy JSON mapping keeps labels, UA, usage and selection', () {
    final backup = readFlClashBackup(
      decoded(
        zipEntries({
          'config.json': jsonEncode({
            'proxiesStyle': {},
            'currentProfileId': 'profile',
            'profiles': [
              {
                'id': 'profile',
                'label': 'Legacy label',
                'url': fixtureUrl,
                'userAgent': 'LegacyAgent',
                'homepage': Uri.https('fixture.invalid').toString(),
                'subscriptionInfo': fixtureUsage,
                'autoUpdateDuration': 123000000,
                'selectedMap': {'ORIGINAL': 'DIRECT'},
                'overrideData': {
                  'enable': true,
                  'rule': {'addedRules': []},
                },
              },
            ],
          }),
          'profiles/profile.yaml': rawYaml,
        }),
      ),
    )!;
    expect(backup.activeId, 'profile');
    final meta = backup.profiles.single.metadata;
    expect(meta['label'], 'Legacy label');
    expect(meta['url'] == fixtureUrl, isTrue);
    expect(meta['userAgent'], 'LegacyAgent');
    expect(meta['autoUpdateDuration'], 123000000);
    expect(meta['subscriptionInfo'], fixtureUsage);
    expect(meta['selectedMap'], {'ORIGINAL': 'DIRECT'});
    expect((meta['overrideData'] as Map)['enable'], true);
    expect(backup.notices.any((notice) => notice.contains('homepage')), isTrue);
  });

  test(
    'native marker wins; unrecognized markerless configs are not imported',
    () {
      final native = decoded(
        zipEntries({'.bettbox_marker': '{}', 'profiles_backup.json': '{}'}),
      );
      expect(readFlClashBackup(native), isNull);
      expect(
        readFlClashBackup(
          decoded(zipEntries({'config.json': '{"profiles":[]}'})),
        ),
        isNull,
      );
      expect(
        () => readFlClashBackup(
          decoded(zipEntries({'config.json': '{"version":1}'})),
        ),
        throwsFormatException,
      );
    },
  );

  test('native encrypted ZIP still prompts for missing or wrong password', () {
    final zip = ZipEncoder(password: 'fixture-only').encodeBytes(
      Archive()..addFile(ArchiveFile.string('.bettbox_marker', '{}')),
    );
    expect(
      () => decoded(zip),
      throwsA(
        isA<BackupPasswordException>().having((e) => e.wrong, 'wrong', false),
      ),
    );
    expect(
      () => decoded(zip, 'incorrect'),
      throwsA(
        isA<BackupPasswordException>().having((e) => e.wrong, 'wrong', true),
      ),
    );
    expect(readFlClashBackup(decoded(zip, 'fixture-only')), isNull);
  });

  test('unsafe paths, canonical duplicates and truncated ZIP fail before extraction', () {
    for (final name in [
      '../target.yaml',
      '/root.yaml',
      r'C:\profile.yaml',
      'profiles/a/../b.yaml',
      'profiles/nul.txt',
    ]) {
      expect(() => decoded(zipEntries({name: 'x'})), throwsFormatException);
    }
    expect(
      () =>
          decoded(zipEntries({'profiles/A.yaml': 'x', 'profiles/a.yaml': 'y'})),
      throwsFormatException,
    );
    final bytes = zipEntries({'config.json': '{}'});
    expect(
      () => decoded(Uint8List.sublistView(bytes, 0, bytes.length - 10)),
      throwsFormatException,
    );
  });
}
