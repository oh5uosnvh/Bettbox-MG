import 'dart:convert';
import 'dart:io';

import 'package:archive/archive_io.dart';
import 'package:path/path.dart';

extension ArchiveExt on Archive {
  Future<void> addDirectoryToArchive(String dirPath, String parentPath) async {
    final dir = Directory(dirPath);
    final entities = await dir.list(recursive: false).toList();
    for (final entity in entities) {
      final relativePath = relative(
        entity.path,
        from: parentPath,
      ).replaceAll('\\', '/');
      if (entity is File) {
        final data = await entity.readAsBytes();
        final archiveFile = ArchiveFile(relativePath, data.length, data);
        addFile(archiveFile);
      } else if (entity is Directory) {
        await addDirectoryToArchive(entity.path, parentPath);
      }
    }
  }

  void add<T>(String name, T raw) {
    final data = json.encode(raw);
    addFile(ArchiveFile(name, data.length, utf8.encode(data)));
  }
}

Future<void> restoreBackupFiles(
  Iterable<ArchiveFile> profiles,
  String homeDirPath,
) async {
  final canonicalHome = canonicalize(homeDirPath);
  for (final profile in profiles) {
    final normalizedName = profile.name.replaceAll('\\', '/');
    if (!profile.isFile || normalizedName.endsWith('/')) continue;
    final targetPath = canonicalize(join(homeDirPath, normalizedName));
    if (!isWithin(canonicalHome, targetPath)) continue;
    // Do not write through links already present in the local data tree.
    var current = homeDirPath;
    for (final part in normalizedName.split('/')) {
      current = join(current, part);
      if (await FileSystemEntity.type(current, followLinks: false) ==
          FileSystemEntityType.link) {
        throw const FormatException('Unsafe backup destination.');
      }
    }
    final file = File(targetPath);
    await file.create(recursive: true);
    await file.writeAsBytes(profile.content);
  }
}

class BackupPasswordException implements Exception {
  final bool wrong;

  const BackupPasswordException({required this.wrong});
}

bool isValidBackupPassword(String password) {
  return password.codeUnits.every((unit) => unit >= 0x20 && unit <= 0x7e);
}

({Archive archive, bool encrypted}) decodeBackupArchive(
  InputStream input,
  String? password,
) {
  const maxBytes = 256 * 1024 * 1024;
  if (input.length > maxBytes) {
    throw const FormatException('Backup ZIP is too large.');
  }
  final names = <String>{};
  var expandedSize = 0;
  var encrypted = false;
  try {
    // Check before ZipDecoder deduplicates entries or reads symlink bodies.
    for (final header in ZipDirectory().headers(
      input,
      verify: true,
      files: false,
    )) {
      final mode = header.externalFileAttributes >> 16 & 0xf000;
      if (!names.add(_safeEntryName(header.filename).toLowerCase()) ||
          (header.versionMadeBy >> 8 == 3 &&
              !const {0, 0x4000, 0x8000}.contains(mode))) {
        throw const FormatException('Duplicate or unsafe backup ZIP entry.');
      }
      expandedSize += header.uncompressedSize;
      if (header.uncompressedSize < 0 ||
          expandedSize > maxBytes ||
          names.length > 20000) {
        throw const FormatException('Backup ZIP exceeds extraction limits.');
      }
      encrypted |= header.generalPurposeBitFlag & 1 != 0;
    }
    if (encrypted && (password == null || password.isEmpty)) {
      throw const BackupPasswordException(wrong: false);
    }
    final archive = ZipDecoder().decodeStream(
      input,
      password: password,
      verify: true,
    );
    final result = Archive();
    for (final file in archive.files) {
      final name = _safeEntryName(file.name);
      if (!names.remove(name.toLowerCase()) || file.symbolicLink != null) {
        throw const FormatException('Ambiguous or unsafe backup ZIP entry.');
      }
      if (file.isFile) result.addFile(ArchiveFile.bytes(name, file.content));
    }
    if (names.isNotEmpty)
      throw const FormatException('Invalid backup ZIP entries.');
    return (archive: result, encrypted: encrypted);
  } on BackupPasswordException {
    rethrow;
  } on ArchivePasswordException {
    throw const BackupPasswordException(wrong: true);
  } on Object {
    throw const FormatException('Invalid or unsafe backup ZIP.');
  }
}

String _safeEntryName(String name) {
  final normalized = name.replaceAll('\\', '/');
  final relative = normalized.endsWith('/')
      ? normalized.substring(0, normalized.length - 1)
      : normalized;
  final components = relative.split('/');
  if (components.any(
    (part) =>
        part.isEmpty ||
        part == '.' ||
        part == '..' ||
        part.endsWith('.') ||
        part.endsWith(' ') ||
        RegExp(r'[\x00-\x1f<>:"|?*]').hasMatch(part) ||
        RegExp(
          r'^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)',
          caseSensitive: false,
        ).hasMatch(part),
  )) {
    throw const FormatException('Unsafe backup ZIP path.');
  }
  return relative;
}
