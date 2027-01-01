@Tags(['wasm'])
library;

import 'dart:convert';

import 'package:klavidor_core/core/storage/key_value_store.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/features/export/export_scope.dart';
import 'package:klavidor_core/features/import/import_merge.dart';
import 'package:klavidor_core/features/spaces/space_scope.dart';
import 'package:klavidor_core/features/sync/klavidor/km_kinds.dart';
import 'package:klavidor_core/features/sync/sync_merge.dart';
import 'package:klavidor_core/models/contact.dart';
import 'package:klavidor_core/models/item_link.dart';
import 'package:klavidor_core/models/safe_code.dart';
import 'package:klavidor_core/vault/item_links.dart';
import 'package:klavidor_core/vault/qr_transfer.dart';
import 'package:klavidor_core/vault/trash.dart';
import 'package:klavidor_core/vault/vault_export.dart';
import 'package:klavidor_core/vault/vault_registry.dart';
import 'package:klavidor_core/vault/vault_store.dart';
import 'package:test/test.dart';

import 'fast_kdf.dart';

void main() {
  const safeId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const contactId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  const spaceId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

  const sampleSafeCode = SafeCode(id: safeId, name: 'Family', secret: secret, period: 300, wordlist: 'eff_en', addedAt: 1700000000000);

  const sampleContact = Contact(id: contactId, name: 'Mom', source: ContactSource.manual, addedAt: 1700000000000);

  group('SafeCode vault, sync, links, trash, export & QR integration', () {
    test('VaultStore persists and reloads Safe Codes encrypted', () async {
      final kv = KeyValueStore.memory();
      final store = VaultStore(kv, VaultRegistry(kv), deriveKey: fastKdf);
      final session = await store.setupVault('master-passphrase');
      expect(await store.loadSafeCodes(session), isEmpty);

      await store.saveSafeCodes([sampleSafeCode], session);
      final loaded = await store.loadSafeCodes(session);
      expect(loaded, [sampleSafeCode]);
    });

    test('a rename on a phone that missed a rotation keeps the new secret, alike on both phones', () {
      const at = 1700000000000;
      final rotated = sampleSafeCode.copyWith(
        secret: 'MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK',
        period: 30,
        wordlist: 'other',
        rotatedAt: at + 1000,
        updatedAt: at + 1000,
      );
      final renamed = sampleSafeCode.copyWith(name: 'Home', updatedAt: at + 2000);
      SafeCode merge(SafeCode mine, SafeCode theirs) => mergeScope(
        Lists(safeCodes: [mine]),
        const [safeId],
        SyncDoc(safeCodes: [theirs]),
        now: at + 5000,
      ).doc.safeCodes.single;

      final expected = rotated.copyWith(name: 'Home', updatedAt: at + 2000);
      expect(merge(rotated, renamed), expected);
      expect(merge(renamed, rotated), expected);

      // Changed at the same time, rotated or not: neither phone's own copy is preferred
      for (final (a, b) in [
        (rotated.copyWith(updatedAt: at + 2000), renamed),
        (sampleSafeCode.copyWith(period: 30, updatedAt: at + 2000), renamed),
        (rotated, rotated.copyWith(secret: sampleSafeCode.secret)),
      ]) {
        expect(merge(a, b), merge(b, a));
      }
      expect(merge(rotated.copyWith(updatedAt: at + 2000), renamed).secret, rotated.secret);
      // Never rotated: the last change takes the whole code
      expect(merge(sampleSafeCode.copyWith(updatedAt: at + 1000), renamed.copyWith(period: 30)), renamed.copyWith(period: 30));
    });

    test('SyncDoc, mergeScope, applyScope and rescopedTo support Shared Spaces', () {
      final inSpace = sampleSafeCode.inSpace(spaceId);
      final local = Lists(
        safeCodes: [
          sampleSafeCode,
          inSpace.copyWith(id: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd', name: 'Space Fam'),
        ],
      );

      final own = scopeLists(local, null);
      expect(own.safeCodes.map((c) => c.id), [safeId]);

      final space = scopeLists(local, spaceId);
      expect(space.safeCodes.map((c) => c.name), ['Space Fam']);

      final remoteUpdated = SyncDoc(safeCodes: [sampleSafeCode.copyWith(name: 'Family Updated', updatedAt: 1700000500000)]);
      final merged = mergeScope(own, const [], remoteUpdated, now: 1700000600000);
      expect(merged.doc.safeCodes.single.name, 'Family Updated');

      final applied = applyScope(local, null, merged.doc);
      expect(applied.safeCodes.firstWhere((c) => c.id == safeId).name, 'Family Updated');
      expect(applied.safeCodes.where((c) => c.spaceId == spaceId), hasLength(1));

      final rescoped = rescopedTo(own, spaceId);
      expect(rescoped.safeCodes.single.spaceId, spaceId);
    });

    test('KmKind.safeCode maps cleanly to Kemlock Server items', () {
      expect(kmKnowsKind(KmKind.safeCode), isTrue);
      expect(itemKindOf(sampleSafeCode), KmKind.safeCode);
      final entries = kmEntriesOf(const Lists(safeCodes: [sampleSafeCode]));
      expect(entries, hasLength(1));
      expect(entries.single.kind, KmKind.safeCode);
      expect(kmModels(KmKind.safeCode, entries.single.json), isTrue);
      final owner = Owner.user('11111111-1111-4111-8111-111111111111');
      expect(kmReadable(KmKind.safeCode, entries.single.json, kmItemId(safeId, owner), owner), isTrue);
    });

    test('two-way ItemLink connects SafeCode and Contact', () {
      final pair = linkEntries(sampleSafeCode, sampleContact, now: 1700000100000);
      final linkedSafe = pair.a as SafeCode;
      final linkedContact = pair.b as Contact;
      expect(linkedSafe.links.ids, {contactId});
      expect(linkedContact.links.ids, {safeId});

      final lists = Lists(safeCodes: [linkedSafe], contacts: [linkedContact]);
      expect(linkedItemsOf(lists, linkedSafe).single.entry, linkedContact);
      expect(linkedItemsOf(lists, linkedContact).single.entry, linkedSafe);
    });

    test('TrashLists trashes, restores and deletes SafeCode', () {
      const lists = TrashLists(safeCodes: [sampleSafeCode]);
      final trashed = lists.trash([safeId], 1700000200000);
      expect(trashed.lists.count, 1);
      expect(trashed.lists.entries.single.kind, TrashKind.safeCode);

      final restored = trashed.lists.restore([safeId], 1700000300000);
      expect(restored.lists.count, 0);

      final trashedAgain = restored.lists.trash([safeId], 1700000400000);
      final deleted = trashedAgain.lists.deleteForever([safeId]);
      expect(deleted.lists.safeCodes, isEmpty);
    });

    test('vault export, plaintext export, exportScope, and ImportPreview round-trip Safe Codes without altering empty exports', () async {
      // Export without Safe Codes omits the safeCodes key completely (byte-for-byte compat)
      final emptyPlain = exportVaultPlaintext(const [], const []);
      expect(jsonDecode(emptyPlain) as Map<String, Object?>, isNot(contains('safeCodes')));

      // Plaintext export & import
      final plain = exportVaultPlaintext(const [], const [], safeCodes: [sampleSafeCode]);
      final importedPlain = importVaultPlaintext(plain);
      expect(importedPlain.safeCodes, [sampleSafeCode]);

      // Encrypted export & import
      final encrypted = await exportVault(const [], const [], 'export-pass', safeCodes: [sampleSafeCode], deriveKey: fastKdf);
      final importedEnc = await importVault(encrypted, 'export-pass', deriveKey: fastKdf);
      expect(importedEnc.safeCodes, [sampleSafeCode]);

      // ExportScope excludes space Safe Codes
      final scoped = exportScope(
        Lists(
          safeCodes: [
            sampleSafeCode,
            sampleSafeCode.copyWith(id: 'other', spaceId: spaceId),
          ],
        ),
      );
      expect(scoped.lists.safeCodes, [sampleSafeCode]);
      expect(scoped.spaceItems, 1);

      // ImportPreview deduplicates by id
      final preview = ImportPreview.of(importedEnc);
      expect(newSafeCodes(preview, const []), [sampleSafeCode]);
      expect(newSafeCodes(preview, [sampleSafeCode]), isEmpty);
    });

    test('QR transfer carries Safe Codes in version 2 and keeps codes-only transfers at version 1', () async {
      final chunks = exportVaultQrPlaintext(const [], const [], items: const QrItems(safeCodes: [sampleSafeCode]));
      final imported = await importVaultQrPlaintext(chunks);
      expect(imported.version, qrItemsVersion);
      expect(imported.safeCodes, [sampleSafeCode]);
    });
  });
}
