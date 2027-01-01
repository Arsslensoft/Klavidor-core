@TestOn('vm')
library;

// An item no signed manifest lists: taken in when the account's own key signed the write, else held until the
// person keeps or deletes it.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/kem1.dart';
import 'package:klavidor_core/crypto/account/manifest.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_cache.dart';
import 'package:klavidor_core/features/sync/klavidor/km_signed_writes.dart';
import 'package:klavidor_core/features/sync/klavidor/km_sync.dart';
import 'package:klavidor_core/features/sync/sync_merge.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';
import 'km_sync_kit.dart';
import 'real_km_crypto.dart';

const _a = '3f2c9a71-e4b0-4856-8a00-0000000000a1';
const _b = '3f2c9a71-e4b0-4856-8a00-0000000000b2';
const _c = '3f2c9a71-e4b0-4856-8a00-0000000000c3';

late KmTestAccount _account;

({FakeKlavidorServer server, KmClock clock, KmPhone phone}) _world(List<String> ids) {
  final server = FakeKlavidorServer()..checkTokens = false;
  final clock = KmClock();
  final phone = KmPhone(
    server,
    clock: clock,
    crypto: SigningKmCrypto(_account),
    lists: Lists(accounts: [for (final id in ids) acct(id)]),
  );
  return (server: server, clock: clock, phone: phone);
}

/// The write of [id] at [revision] as a phone of the account would send it, with its signature when [signed].
Future<({Uint8List ciphertext, Uint8List itemKey, Map<String, Object?> signature})> _write(
  SigningKmCrypto crypto,
  String id, {
  int revision = 1,
  bool signed = true,
}) async {
  final sealed = await crypto.sealItem(
    itemId: id,
    revision: revision,
    kind: 'otp',
    plaintext: Uint8List.fromList(utf8.encode(jsonEncode(acct(id).toJson()))),
  );
  final item = KmWireItem.of(
    Kem1Item(
      id: id,
      owner: crypto.owner,
      kind: 'otp',
      revision: revision,
      keyVersion: crypto.keyVersion,
      ciphertext: sealed.ciphertext,
      itemKey: sealed.itemKey,
    ),
  );
  final write = signed ? (await crypto.signWrites([item])).single : null;
  return (
    ciphertext: sealed.ciphertext,
    itemKey: sealed.itemKey,
    signature: write == null
        ? const <String, Object?>{}
        : {'writer': write.writer, 'writerKeyVersion': write.writerKeyVersion, 'writeSignature': b64urlEncode(write.writeSignature!)},
  );
}

Manifest _published(FakeKlavidorServer server) => Manifest.parse(b64urlDecode(server.manifest!['manifest']!));

/// A phone after the account's key was replaced: its writes and checks are of the next key version, so that what was
/// signed before is of the former one.
class _ReplacedKmCrypto extends SigningKmCrypto {
  _ReplacedKmCrypto(super.account);

  @override
  int get keyVersion => account.keyVersion + 1;

  @override
  _ReplacedKmCrypto alike() => _ReplacedKmCrypto(account);
}

void main() {
  setUpAll(() async => _account = await KmTestAccount.create('00000000-0000-4000-8000-000000000001'));

  test('what a phone writes carries its signature', () async {
    final w = _world([_a]);

    await w.phone.run();

    expect(w.server.items[_a]!.signature.keys, unorderedEquals(['writer', 'writerKeyVersion', 'writeSignature']));
  });

  test('a signed write no manifest lists is taken in, and listed by the next manifest', () async {
    final w = _world([_a]);
    await w.phone.run();
    final write = await _write(w.phone.crypto as SigningKmCrypto, _c);
    w.server.write(id: _c, kind: 'otp', revision: 1, ciphertext: write.ciphertext, itemKey: write.itemKey, signature: write.signature);

    final run = await w.phone.run();

    expect(run.skipped, 0);
    expect(w.phone.ids, [_a, _c]);
    expect(_published(w.server).entryFor(uuidBytes(_c)), isNotNull);
  });

  test('a signature of another write holds the item', () async {
    final w = _world([_a]);
    await w.phone.run();
    final crypto = w.phone.crypto as SigningKmCrypto;
    final other = await _write(crypto, _c);
    final write = await _write(crypto, _c, signed: false);
    w.server.write(id: _c, kind: 'otp', revision: 1, ciphertext: write.ciphertext, itemKey: write.itemKey, signature: other.signature);

    final run = await w.phone.run();

    expect(run.skipped, 1);
    expect(w.phone.ids, [_a]);
  });

  test('a held item the person keeps is written again, signed and listed', () async {
    final w = _world([_a]);
    await w.phone.run();
    final write = await _write(w.phone.crypto as SigningKmCrypto, _c, signed: false);
    w.server.write(id: _c, kind: 'otp', revision: 1, ciphertext: write.ciphertext, itemKey: write.itemKey);
    await w.phone.run();
    final held = KmScopeSync.heldIn(w.phone.cache).single;
    expect((held.id, held.canKeep, held.deleted, held.why), (_c, false, false, KmHeldWhy.noSignature));
    // Nothing accepted before it: only what was read is written
    await expectLater(
      w.phone.scope.releaseHeld(_c, keep: true, now: w.clock.tick()),
      throwsA(isA<KmHeldError>().having((e) => e.problem, 'problem', KmHeldProblem.unread)),
    );
    final content = KmScopeSync.heldContentIn(w.phone.cache, _c)!;
    expect((content.entry['id'], content.accepted), (_c, null));

    await w.phone.scope.releaseHeld(_c, keep: true, now: w.clock.tick(), seen: content.seen);
    await w.phone.run();

    expect(w.server.items[_c]!.revision, 2);
    expect(w.server.items[_c]!.signature, isNotEmpty);
    expect(_published(w.server).entryFor(uuidBytes(_c))!.revision, 2);
    expect(w.phone.ids, [_a, _c]);
    expect(KmScopeSync.heldIn(w.phone.cache), isEmpty);
  });

  test('a held item the person deletes gets a signed tombstone', () async {
    final w = _world([_a]);
    await w.phone.run();
    final write = await _write(w.phone.crypto as SigningKmCrypto, _c, signed: false);
    w.server.write(id: _c, kind: 'otp', revision: 1, ciphertext: write.ciphertext, itemKey: write.itemKey);
    await w.phone.run();

    await w.phone.scope.releaseHeld(_c, keep: false, now: w.clock.tick());
    await w.phone.run();

    expect(w.server.items[_c]!.deleted, isTrue);
    expect(w.server.items[_c]!.signature, isNotEmpty);
    expect(w.phone.ids, [_a]);
  });

  test('a deletion nothing vouches for is held, and keeping the item writes the copy accepted before', () async {
    final w = _world([_a, _b]);
    await w.phone.run();
    w.server.write(id: _b, kind: 'otp', revision: 2);

    await w.phone.run();

    expect(w.phone.ids, [_a, _b]);
    final held = KmScopeSync.heldIn(w.phone.cache).single;
    expect((held.id, held.canKeep, held.deleted), (_b, true, true));
    expect(_published(w.server).entryFor(uuidBytes(_b))!.revision, 1, reason: 'what was vouched for stays listed');

    await w.phone.scope.releaseHeld(_b, keep: true, now: w.clock.tick());
    await w.phone.run();

    expect(w.server.items[_b]!.deleted, isFalse);
    expect(w.phone.ids, [_a, _b]);
  });

  test('a signed copy of an item deleted longer ago than tombstones are kept is held, not taken back', () async {
    final w = _world([_a, _b]);
    await w.phone.run();
    final old = w.server.items[_b]!;
    final (ciphertext, itemKey, signature) = (old.ciphertext, old.itemKey, old.signature);
    w.phone.lists = Lists(accounts: [acct(_a)]);
    await w.phone.run();
    w.clock.ms += const Duration(days: 200).inMilliseconds;
    w.server.items.remove(_b);
    w.phone.lists = Lists(accounts: [acct(_a), acct(_c)]);
    await w.phone.run();

    w.server.write(id: _b, kind: 'otp', revision: 1, ciphertext: ciphertext, itemKey: itemKey, signature: signature);
    await w.phone.run();

    expect(w.phone.ids, [_a, _c]);
    expect(KmScopeSync.heldIn(w.phone.cache).single.id, _b);
  });

  test('an old copy of a deleted item that a new device listed is held by name, and kept is taken everywhere', () async {
    final w = _world([_a, _b]);
    await w.phone.run();
    final other = w.phone.another();
    await other.run();
    final old = w.server.items[_b]!;
    final (ciphertext, itemKey, signature) = (old.ciphertext, old.itemKey, old.signature);
    w.phone.lists = Lists(accounts: [acct(_a)]);
    await w.phone.run();
    await other.run();
    w.clock.ms += const Duration(days: 200).inMilliseconds;
    w.server.items.remove(_b);
    w.phone.lists = Lists(accounts: [acct(_a), acct(_c)]);
    await w.phone.run();
    await other.run();
    // A server hands the old copy to a new device, which never saw the deletion: it takes it and lists it
    w.server.write(id: _b, kind: 'otp', revision: 1, ciphertext: ciphertext, itemKey: itemKey, signature: signature);
    final fresh = w.phone.another();
    await fresh.run();
    expect(_published(w.server).entryFor(uuidBytes(_b))!.deleted, isFalse);

    await w.phone.run();

    expect(w.phone.ids, [_a, _c]);
    final held = KmScopeSync.heldIn(w.phone.cache).single;
    expect((held.id, held.name, held.canKeep, held.why), (_b, _b, false, KmHeldWhy.olderRevision));

    final seen = KmScopeSync.heldContentIn(w.phone.cache, _b)!.seen;
    await w.phone.scope.releaseHeld(_b, keep: true, now: w.clock.tick(), seen: seen);
    await w.phone.run();
    await other.run();

    expect(w.phone.ids, [_a, _b, _c]);
    expect(other.ids, [_a, _b, _c]);
  });

  test('a held item is released though another device’s manifest was stored first', () async {
    final w = _world([_a]);
    await w.phone.run();
    final write = await _write(w.phone.crypto as SigningKmCrypto, _c, signed: false);
    w.server.write(id: _c, kind: 'otp', revision: 1, ciphertext: write.ciphertext, itemKey: write.itemKey);
    await w.phone.run();
    var refused = false;
    w.server.respond = (request) async {
      if (!refused && request.method == 'PUT' && request.url.path.contains('/manifests/')) {
        refused = true;
        return w.server.problem(409, 'stale-manifest');
      }
      return w.server.handle(request);
    };

    final seen = KmScopeSync.heldContentIn(w.phone.cache, _c)!.seen;
    await w.phone.scope.releaseHeld(_c, keep: true, now: w.clock.tick(), seen: seen);

    expect(_published(w.server).entryFor(uuidBytes(_c))!.revision, 2);
    expect(KmScopeSync.heldIn(w.phone.cache), isEmpty);
  });

  test('an item held by a version that checked no signature is judged by it', () async {
    final w = _world([_a]);
    await w.phone.run();
    final signed = await _write(w.phone.crypto as SigningKmCrypto, _c);
    w.server.write(id: _c, kind: 'otp', revision: 1, ciphertext: signed.ciphertext, itemKey: signed.itemKey);
    await w.phone.run();
    expect(w.phone.ids, [_a]);
    // The cache as that version left it, and the item as the server has it: the run would not be sent it again
    w.server.items[_c]!.signature = signed.signature;
    (w.phone.stored! as Map<String, Object?>).remove('judged');

    await w.phone.run();

    expect(w.phone.ids, [_a, _c]);
  });

  /// Answers the signed-writes route of [server]: [required] says what it holds, and a PUT sets it.
  List<String> signedWrites(FakeKlavidorServer server, {bool required = false}) {
    final asked = <String>[];
    var on = required;
    server.respond = (request) async {
      if (!request.url.path.endsWith('/signed-writes')) return server.handle(request);
      asked.add(request.method);
      if (request.method == 'PUT') on = true;
      return http.Response(jsonEncode({'required': on}), 200, headers: {'content-type': 'application/json'});
    };
    return asked;
  }

  test('turning signed writes on first signs what is accepted unsigned', () async {
    final w = _world([_a, _b]);
    await w.phone.run();
    w.server.items[_b]!.signature = {};
    final asked = signedWrites(w.server);

    await w.phone.scope.requireSignedWrites(now: w.clock.tick());

    expect((w.server.items[_a]!.revision, w.server.items[_b]!.revision), (1, 2));
    expect(w.server.items[_b]!.signature, isNotEmpty);
    expect(asked.last, 'PUT');
  });

  test('and is refused, naming them, while a held item is unsigned', () async {
    final w = _world([_a]);
    await w.phone.run();
    final write = await _write(w.phone.crypto as SigningKmCrypto, _c, signed: false);
    w.server.write(id: _c, kind: 'otp', revision: 1, ciphertext: write.ciphertext, itemKey: write.itemKey);
    final asked = signedWrites(w.server);

    await expectLater(
      w.phone.scope.requireSignedWrites(now: w.clock.tick()),
      throwsA(isA<KmUnsignedLeft>().having((e) => [for (final item in e.items) (item.id, item.name)], 'items', [(_c, _c)])),
    );

    expect(asked, isNot(contains('PUT')));
  });

  test('a signed-only vault takes nothing new on the list alone', () async {
    final w = _world([_a, _b]);
    await w.phone.run();
    w.server.items[_b]!.signature = {};
    signedWrites(w.server, required: true);

    final fresh = w.phone.another();
    await fresh.run();
    await fresh.run();

    expect(fresh.ids, [_a]);
    final held = KmScopeSync.heldIn(fresh.cache).single;
    expect((held.id, held.why), (_b, KmHeldWhy.noSignature));
    // The device that had accepted it keeps it
    await w.phone.run();
    expect(w.phone.ids, [_a, _b]);
  });

  test('after a key replacement a deletion signed before it is taken as the list names it', () async {
    final w = _world([_a, _b]);
    await w.phone.run();
    signedWrites(w.server, required: true);
    final tablet = w.phone.another();
    await tablet.run();
    w.phone.lists = Lists(accounts: [acct(_a)]);
    await w.phone.run();
    expect(w.server.items[_b]!.deleted, isTrue);

    final fresh = KmPhone(w.server, clock: w.clock, crypto: _ReplacedKmCrypto(_account));
    await fresh.run();
    // A device that was off, and still holds the item
    final woken = KmPhone(w.server, clock: w.clock, crypto: _ReplacedKmCrypto(_account), lists: tablet.lists)
      ..stored = tablet.stored
      ..state = tablet.state;
    await woken.run();

    expect([for (final held in KmScopeSync.heldIn(fresh.cache)) held.id], isNot(contains(_b)));
    expect(KmScopeSync.heldIn(woken.cache), isEmpty);
    expect(woken.ids, [_a]);
  });

  test('a deletion of what a device never had is held out of sight', () async {
    final w = _world([_a]);
    await w.phone.run();
    w.server.write(id: _c, kind: 'otp', revision: 2);

    final run = await w.phone.run();

    expect(run.skipped, 0);
    expect(KmScopeSync.heldIn(w.phone.cache), isEmpty);
  });

  test('many held items are kept in one run and one list, and only as they were shown', () async {
    final w = _world([_a]);
    await w.phone.run();
    for (final id in [_b, _c]) {
      final write = await _write(w.phone.crypto as SigningKmCrypto, id, signed: false);
      w.server.write(id: id, kind: 'otp', revision: 1, ciphertext: write.ciphertext, itemKey: write.itemKey);
    }
    await w.phone.run();
    expect(KmScopeSync.unsignedUnexpectedIn(w.phone.cache), isTrue, reason: 'this vault had a list');
    final shown = {for (final held in KmScopeSync.heldIn(w.phone.cache)) held.id: KmScopeSync.heldContentIn(w.phone.cache, held.id)!.seen};
    final counter = _published(w.server).counter;

    final left = await w.phone.scope.releaseAllHeld({...shown, _a: null}, now: w.clock.tick());

    expect(left, [_a]);
    expect(_published(w.server).counter, counter + 1);
    await w.phone.run();
    expect(w.phone.ids, [_a, _b, _c]);
    expect(KmScopeSync.heldIn(w.phone.cache), isEmpty);
    expect(KmScopeSync.unsignedUnexpectedIn(w.phone.cache), isFalse);
  });

  test('a signed-only vault merges no unsigned version held beside an item', () async {
    final w = _world([_a]);
    await w.phone.run();
    signedWrites(w.server, required: true);
    final other = await _write(w.phone.crypto as SigningKmCrypto, _a, signed: false);
    w.server.addSibling(id: _a, kind: 'otp', revision: 1, ciphertext: other.ciphertext, itemKey: other.itemKey);

    // A new phone, which is sent the item and what is held beside it
    await w.phone.another().run();

    expect(w.server.items[_a]!.revision, 1);
    expect(w.server.siblings[_a], hasLength(1));
  });
}
