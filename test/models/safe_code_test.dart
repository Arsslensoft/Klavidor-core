@Tags(['wasm'])
library;

import 'package:klavidor_core/models/custom_field.dart';
import 'package:klavidor_core/models/item_link.dart';
import 'package:klavidor_core/models/safe_code.dart';
import 'package:klavidor_core/models/trash.dart';
import 'package:test/test.dart';

void main() {
  group('SafeCode model', () {
    const sampleId = '11111111-1111-4111-8111-111111111111';
    const contactId = '22222222-2222-4222-8222-222222222222';
    const secret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

    test('round-trips JSON and preserves unknown extra keys', () {
      final raw = <String, Object?>{
        'id': sampleId,
        'name': 'Family Circle',
        'secret': secret,
        'period': 300,
        'wordlist': 'eff_en',
        'note': 'Mom, Dad, Sarah',
        'tags': ['family'],
        'pinned': true,
        'spaceId': 'space-family',
        'addedAt': 1700000000000,
        'updatedAt': 1700000100000,
        'rotatedAt': 1700000050000,
        'links': [
          {'id': contactId},
        ],
        'fields': [
          {'name': 'Hint', 'value': 'Ask in French', 'kind': 'text'},
        ],
        'futureFlag': 'keep-me',
      };

      final code = SafeCode.fromJson(raw);
      expect(code.id, sampleId);
      expect(code.name, 'Family Circle');
      expect(code.secret, secret);
      expect(code.period, 300);
      expect(code.wordlist, 'eff_en');
      expect(code.isCompatibilityMode, isFalse);
      expect(code.isPinned, isTrue);
      expect(code.isComplete, isTrue);
      expect(code.spaceId, 'space-family');
      expect(code.rotatedAt, 1700000050000);
      expect(code.links.ids, {contactId});
      expect(code.fields, hasLength(1));
      expect(code.extra['futureFlag'], 'keep-me');

      final roundTripped = SafeCode.fromJson(code.toJson());
      expect(roundTripped, code);
      expect(roundTripped.toJson()['futureFlag'], 'keep-me');
    });

    test('defaults invalid period and empty wordlist safely', () {
      final code = SafeCode.fromJson({'id': sampleId, 'name': 'Mom', 'secret': secret, 'period': 0, 'wordlist': '   ', 'addedAt': 1000});
      expect(code.period, safeCodeDefaultPeriod);
      expect(code.wordlist, safeCodeDefaultWordlist);
      expect(code.isCompatibilityMode, isFalse);
    });

    test('recognizes 30-second compatibility mode', () {
      const code = SafeCode(id: sampleId, name: 'Grandma', secret: secret, period: safeCodeCompatibilityPeriod, addedAt: 1000);
      expect(code.isCompatibilityMode, isTrue);
    });

    test('toString never leaks the secret', () {
      const code = SafeCode(id: sampleId, name: 'Family', secret: secret, addedAt: 1000);
      expect(code.toString(), isNot(contains(secret)));
      expect(code.toString(), contains('Family'));
    });

    test('supports Trashable, ItemLink normalization, and inSpace', () {
      final base = SafeCode(
        id: sampleId,
        name: 'Family',
        secret: secret,
        addedAt: 1000,
        fields: const [CustomField(name: 'Note', value: 'v', kind: CustomFieldKind.text)],
      );

      final linked = base.withLinks([const ItemLink(sampleId), const ItemLink(contactId), const ItemLink(contactId)]);
      expect(linked.links.ids, {contactId});

      final inSpace = linked.inSpace('space-1');
      expect(inSpace.spaceId, 'space-1');
      expect(inSpace.inSpace('').spaceId, isNull);

      final trashed = inSpace.movedToTrash(5000);
      expect(trashed.isTrashed, isTrue);
      expect(trashed.trashedAt, 5000);
      expect(trashed.changedAt, 5000);

      final restored = trashed.restoredFromTrash(6000);
      expect(restored.isTrashed, isFalse);
      expect(restored.changedAt, 6000);
    });
  });
}
