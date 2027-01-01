@TestOn('vm')
library;

// What a replacement of the root key asks of the spaces: the `rekey` record, which memberships need nothing, and the
// move and the new space keys over a real chain with real seals.
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/kx1.dart';
import 'package:klavidor_core/crypto/account/manifest.dart';
import 'package:klavidor_core/crypto/account/sig1.dart';
import 'package:klavidor_core/features/spaces/server_spaces.dart';
import 'package:klavidor_core/features/spaces/space_chain.dart';
import 'package:klavidor_core/features/spaces/space_manifest.dart';
import 'package:klavidor_core/features/spaces/space_state.dart';
import 'package:klavidor_core/features/sync/klavidor/km_account.dart';
import 'package:klavidor_core/features/sync/klavidor/km_cache.dart';
import 'package:klavidor_core/features/sync/klavidor/km_rotation_spaces.dart';
import 'package:klavidor_core/features/sync/klavidor/km_rotation_types.dart';
import 'package:klavidor_core/features/sync/sync.dart';
import 'package:klavidor_core/features/sync/sync_merge.dart';
import 'package:klavidor_core/models/login.dart';
import 'package:test/test.dart';

import '../../spaces/chain_kit.dart';
import 'km_account_kit.dart';
import 'km_rotation_space_kit.dart';

/// The spaces' part of a rotation over [home].
KmRotationSpaces _engine(SpaceHome home) {
  final connection = testConnection(home.handle, []);
  return KmRotationSpaces((space, account) => home.sync(account, connection));
}

void main() {
  test('a space is moved to the new keys on its chain, and a second run does nothing more', () async {
    final home = await SpaceHome.create();
    final spaces = _engine(home);

    expect(await spaces.blockers(home.listed, home.old), isEmpty);
    expect((await spaces.move(home.listed, oldAccount: home.old, newAccount: home.next)).pending, isEmpty);

    final state = home.chain.state;
    expect(state.member(home.alice.id)!.bundle!.bytes, home.next.publicBundle.bytes);
    expect(state.covered(const KeyRef.space(), home.alice.id), isTrue);
    expect(state.covered(KeyRef.collection(kitCollection), home.alice.id), isTrue);
    expect([for (final entry in home.chain.entries) entry.entry.kind], [ChainKind.create, ChainKind.rekey, ChainKind.seal]);

    expect((await spaces.move(home.listed, oldAccount: home.old, newAccount: home.next)).pending, isEmpty);
    expect(home.chain.entries, hasLength(3));
  });

  Future<KmAccount> realAccount(int n) async {
    final kx = await Kx1.generate();
    final sig = await Sig1.generate();
    return KmAccount(
      accountId: uuid(n),
      keyVersion: 1,
      rootKey: Uint8List(64),
      kx1PrivateKey: kx.privateKey,
      sig1PrivateKey: sig.privateKey,
      kx1PublicKey: kx.publicKey,
      sig1PublicKey: sig.publicKey,
    );
  }

  final both = [uuid(0x301), uuid(0x302)];

  /// A space of an account with real keys and two logins it wrote, listed by it, or by [second], an Admin of the space.
  Future<SpaceHome> listed({KmAccount? second}) async {
    final home = await SpaceHome.create(
      account: await realAccount(1),
      second: second,
      shape: second == null ? KitShape.alone : KitShape.secondAdmin,
    );
    await home.setList(second ?? home.old, [
      for (final id in both)
        await home.serveLogin(Login(id: id, name: id, username: 'user', password: 'p', addedAt: 1000, updatedAt: 1000), home.old),
    ]);
    return home;
  }

  /// A run of [account], the new keys unless given, and the ids of the logins it took.
  Future<List<String>> read(SpaceHome home, {required bool newDevice, KmAccount? account}) async {
    final sync = home.sync(account ?? home.next, testConnection(home.handle, []), newDevice: newDevice);
    final result = await sync.sync(const Lists(), const ScopeState(known: []), now: sync.clock().millisecondsSinceEpoch);
    expect(result.skipped, 0);
    return [for (final login in result.doc.logins) login.id]..sort();
  }

  Future<void> expectListUnder(SpaceHome home, KmAccount account) async {
    final held = home.list!;
    final manifest = await verifyManifest(held.manifest, held.signature, account.sig1PublicKey);
    expect(manifest.entries, hasLength(2));
  }

  Future<void> move(SpaceHome home) async =>
      expect((await _engine(home).move(home.listed, oldAccount: home.old, newAccount: home.next)).pending, isEmpty);

  test('a moved space has its list signed under the new key, and a new device takes every item', () async {
    final home = await listed();

    await move(home);

    await expectListUnder(home, home.next);
    expect(await read(home, newDevice: true), both);
  });

  for (final status in [500, 409]) {
    test('a list answered $status fails no move, and the next sync of a device that holds the old one signs it', () async {
      final home = await listed();
      home.refuseLists = status;

      await move(home);

      await expectListUnder(home, home.old);
      await expectLater(
        read(home, newDevice: true),
        throwsA(isA<SpaceSyncError>().having((e) => e.manifest, 'manifest', SpaceManifestProblem.badSignature)),
      );

      home.refuseLists = null;
      expect(await read(home, newDevice: false), both);
      await expectListUnder(home, home.next);
      expect(await read(home, newDevice: true), both);
    });
  }

  test('a list another member signed is not signed over, and a new device takes every item from it', () async {
    final second = await realAccount(2);
    final home = await listed(second: second);

    await move(home);

    await expectListUnder(home, second);
    expect(await read(home, newDevice: true), both);
  });

  test('the held list under a signature of the replaced key, which it did not have, is not signed on', () async {
    final second = await realAccount(2);
    final home = await listed(second: second);
    expect(await read(home, newDevice: false, account: home.old), both);
    await move(home);

    // The same bytes, now said to be signed by this account with the key it replaced
    await home.keepSigned(Manifest.parse(home.list!.manifest), home.old);
    final sync = home.sync(home.next, testConnection(home.handle, []));
    await sync.signListAgain(now: sync.clock().millisecondsSinceEpoch);
    expect(await read(home, newDevice: false), both);

    await expectListUnder(home, home.old);
  });

  for (final failures in [1, 2]) {
    test('a read of the list that fails $failures time(s), on a device left behind, fails no move', () async {
      final home = await listed();
      expect(await read(home, newDevice: false, account: home.old), both);
      final entries = Manifest.parse(home.list!.manifest).entries;
      await home.keepSigned(Manifest(owner: Owner.space(kitSpace), counter: 2, entries: entries), home.old);
      home.failListReads = failures;

      await move(home);

      // Tried twice: with the newer list kept, it is signed under the new key
      await expectListUnder(home, failures == 1 ? home.next : home.old);
    });
  }

  test('a marked key that only a viewer holds too blocks the replacement', () async {
    final home = await SpaceHome.create(shape: KitShape.viewerLeft);

    expect(await _engine(home).blockers(home.listed, home.old), [(issue: KmRotationIssue.spaceKeysPending, space: kitSpace)]);
  });

  test("a space's recovery key is taken from its verified history, for the record that set it only", () async {
    final home = await SpaceHome.create();
    final record = home.chain.recoveryKey(home.alice);
    final spaces = _engine(home);
    expect(await spaces.blockers(home.listed, home.old), isEmpty);

    expect(await spaces.recoveryKey(kitSpace, record.entry.seq, home.old), home.chain.state.recoveryKey);
    expect(await spaces.recoveryKey(kitSpace, record.entry.seq + 1, home.old), isNull);
  });

  test('a space whose keys may have been copied gets new ones, once', () async {
    final home = await SpaceHome.create();
    final spaces = _engine(home);
    await spaces.move(home.listed, oldAccount: home.old, newAccount: home.next);
    final had = <String, Map<String, int>>{};

    final replaced = await spaces.replace(home.listed, home.next, had: had, keep: () async {});

    expect(replaced.done, [kitSpace]);
    expect(replaced.pending, isEmpty);
    expect(replaced.ask, isEmpty);
    expect(home.chain.state.spaceKeyVersion, 2);
    expect(home.chain.state.collections[kitCollection]!.keyVersion, 2);

    // Run again with what was noted the first time: nothing is replaced twice
    await spaces.replace(home.listed, home.next, had: had, keep: () async {});

    expect(home.chain.state.spaceKeyVersion, 2);
  });

  test('the rekey is the record the chain takes next, with the account\'s new bundle', () {
    final alice = Person(1);
    final chain = ChainBuilder(uuid(0xaa))..create(alice);
    final next = alice.withNewKeys();

    final entry = buildRekey(state: chain.state, account: alice.id, bundle: next.bundle, bundleSignature: next.bundleSignature, at: 5000);

    expect(entry.seq, chain.seq);
    expect(entry.prev, chain.prev);
    expect(entry.epoch, chain.epoch);
    expect(entry.by, alice.id);
    expect(entry.body, chain.rekey(alice, next).entry.body);
  });

  test('a marked key the account may replace is replaced before the vault key', () async {
    final home = await SpaceHome.create(shape: KitShape.markedCollection);

    expect(await _engine(home).blockers(home.listed, home.old), [(issue: KmRotationIssue.spaceKeysPending, space: kitSpace)]);
  });

  test('a marked key the account only reads is named as one it will lose, and moved past', () async {
    final home = await SpaceHome.create(shape: KitShape.member);
    final spaces = _engine(home);
    final losing = <String>[];

    expect(await spaces.blockers(home.listed, home.old, losing: losing), isEmpty);
    expect(losing, [kitSpace]);

    final moved = await spaces.move(home.listed, oldAccount: home.old, newAccount: home.next);

    expect(moved.pending, isEmpty);
    expect(moved.losing, [kitSpace]);
    expect(home.chain.state.covered(const KeyRef.space(), home.alice.id), isTrue);
    expect(home.chain.state.covered(KeyRef.collection(kitCollection), home.alice.id), isFalse);
  });

  test('a space the server refuses to show counts as one still to move, and one it says is not there does not', () async {
    final home = await SpaceHome.create();
    for (final (status, member) in [(403, true), (500, true), (404, false)]) {
      final connection = testConnection((request, body) async => http.Response('{}', status), []);
      final spaces = KmRotationSpaces(
        (space, account) => KmSpaceSync(
          connection: connection,
          server: connection.server,
          account: account,
          space: space,
          loadCache: () async => KmCache(),
          saveCache: (_) async {},
          loadAnchor: (_) async => null,
          loadCompared: (_) async => true,
          saveAnchor: (_, next, {bool afterFence = false, bool compared = false}) async {},
          loadRestores: (_) async => const [],
          saveRestore: (_, restore) async {},
          chainCrypto: const KitChainCrypto(),
        ),
      );

      expect(await spaces.isMember(kitSpace, home.old), member, reason: '$status');
    }
  });

  test('an invitation that was not accepted holds no key to move', () async {
    final spaces = KmRotationSpaces((space, KmAccount account) => throw StateError('nothing of it is read'));
    const invited = [(id: '55555555-5555-4555-8555-555555555555', state: 'invited', chained: true)];
    final account = testAccount();

    expect(await spaces.blockers(invited, account), isEmpty);
    expect((await spaces.move(invited, oldAccount: account, newAccount: account)).pending, isEmpty);
  });
}
