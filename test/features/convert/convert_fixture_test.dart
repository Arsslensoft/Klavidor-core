@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:klavidor_core/features/convert/convert.dart';
import 'package:test/test.dart';

import 'samples.dart';

/// The cases the TypeScript of the web vault reads too: the same draft for the same item.
void main() {
  final cases = (jsonDecode(File('test/fixtures/convert/convert.json').readAsStringSync()) as List<Object?>).cast<Map<String, Object?>>();

  for (final entry in cases) {
    test(entry['name']! as String, () async {
      final from = entry['from']! as Map<String, Object?>;
      final expected = entry['expect']! as Map<String, Object?>;
      final source = entryFrom(from['kind']! as String, from['body']! as Map<String, Object?>);
      final asked = entry['to']! as String;
      final to = switch (asked) {
        'otp' => ConvertKind.code,
        'backup-codes' => ConvertKind.backupCodes,
        'ssh-key' || 'pgp-key' || 'certificate' => ConvertKind.key,
        _ => ConvertKind.values.byName(asked),
      };
      final converted = await convert(source, to);
      expect(kindOf(converted.entry), expected['kind']);
      expect(jsonDecode(jsonEncode(converted.entry.toJson())), expected['body']);
      expect([for (final notice in converted.notices) notice.name], entry['notices']);
    });
  }
}
