// One space over a real chain with real seals, as a server keeps it, for the tests of what a replacement of the root
// key does to spaces.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:klavidor_core/crypto/account/bundle.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/kx1.dart';
import 'package:klavidor_core/crypto/account/manifest.dart';
import 'package:klavidor_core/crypto/account/manifest_compare.dart';
import 'package:klavidor_core/crypto/account/sig1.dart';
import 'package:klavidor_core/crypto/account/sig2.dart';
import 'package:klavidor_core/features/spaces/server_spaces.dart';
import 'package:klavidor_core/features/spaces/space_chain.dart';
import 'package:klavidor_core/features/spaces/space_keys.dart';
import 'package:klavidor_core/features/spaces/space_manifest.dart';
import 'package:klavidor_core/features/spaces/space_seals.dart';
import 'package:klavidor_core/features/spaces/space_state.dart';
import 'package:klavidor_core/features/spaces/space_verify.dart';
import 'package:klavidor_core/features/sync/klavidor/km_account.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_cache.dart';
import 'package:klavidor_core/features/sync/klavidor/km_item_signer.dart';
import 'package:klavidor_core/features/sync/klavidor/km_kinds.dart';
import 'package:klavidor_core/features/sync/klavidor/km_rotation_api.dart';
import 'package:klavidor_core/models/login.dart';

import '../../spaces/chain_kit.dart';
import 'km_account_kit.dart';

final kitSpace = uuid(0xaa);
final kitCollection = uuid(0xc1);

Uint8List _keyOf(KeyRef key, int version) => Uint8List.fromList(List.generate(32, (i) => (key.isSpace ? 1 : 60) + version + i));

/// The chain's signatures are the chain kit's; a bundle an account registers with its own key is checked for real.
class KitChainCrypto implements ChainCrypto {
  const KitChainCrypto();

  static const _fake = FakeChainCrypto();

  @override
  Future<bool> checkEntry(Uint8List signerPublicKey, Uint8List entryBytes, Uint8List signature) =>
      _fake.checkEntry(signerPublicKey, entryBytes, signature);

  @override
  Future<bool> checkBundle(KeyBundle bundle, Uint8List signature) async =>
      await _fake.checkBundle(bundle, signature) || await verifyBundle(bundle, signature);

  @override
  Future<bool> checkConfirmation(Uint8List statement, Uint8List signature, Uint8List confirmerPublicKey) =>
      _fake.checkConfirmation(statement, signature, confirmerPublicKey);

  @override
  Future<bool> checkRecoveryKey(Uint8List key) => _fake.checkRecoveryKey(key);
}

/// Who is in the space beside the account.
enum KitShape {
  /// Nobody: the account is its one Owner.
  alone,

  /// A viewer is in it too, and another member was removed, which marked both keys.
  viewerLeft,

  /// A second Admin holds every key.
  secondAdmin,

  /// A second Admin holds every key, and a viewer lost the collection, which marked its key.
  markedCollection,

  /// Another Owns the space, the account only reads it, and a second viewer lost the collection, which marked its key.
  member,
}

/// The space: its chain, the boxes sealed to the account and the sealed names.
class SpaceHome {
  SpaceHome._(this.chain, this.registry, this.alice, this.old, this.next, this.names);

  final ChainBuilder chain;
  final SealRegistry registry;

  /// The account, as the chain knows it before the replacement.
  final Person alice;
  final KmAccount old;

  /// Keys the account may move to.
  final KmAccount next;
  final Map<String, Object?> names;

  /// The boxes appended records sealed to the account, by the key's wire name.
  final boxes = <String, String>{};
  final _publicOf = <String, Uint8List>{};
  ChainAnchor? anchor;
  var _cache = KmCache();

  /// The space's items as `/sync` serves them.
  final items = <Map<String, Object?>>[];

  /// The next `keys` record is taken and its answer is lost.
  var loseKeysAnswer = false;

  /// The space's signed list, as the server keeps it.
  ({Uint8List manifest, Uint8List signature, String signer})? list;

  /// The status the server answers every list sent to it with, or null while it takes them.
  int? refuseLists;

  /// How many reads of the list the server fails from now on.
  var failListReads = 0;

  /// The space of [account], or of one made for the test. [second] is the first of the others, with real keys.
  static Future<SpaceHome> create({KmAccount? account, KmAccount? second, KitShape shape = KitShape.alone}) async {
    final KmAccount old;
    final Person alice;
    final Uint8List? madeUp;
    if (account == null) {
      final kx = await Kx1.generate();
      alice = Person(1, kx1PublicKey: kx.publicKey);
      madeUp = Uint8List.fromList(List.filled(Sig1.privateKeyLength, 3));
      old = KmAccount(
        accountId: alice.id,
        keyVersion: 1,
        rootKey: Uint8List(64),
        kx1PrivateKey: kx.privateKey,
        sig1PrivateKey: madeUp,
        kx1PublicKey: kx.publicKey,
        sig1PublicKey: alice.bundle.sig1PublicKey,
      );
    } else {
      old = account;
      madeUp = null;
      alice = Person(1, id: account.accountId, kx1PublicKey: account.kx1PublicKey, sig1PublicKey: account.sig1PublicKey);
    }
    final nextKx = await Kx1.generate();
    final nextSig = await Sig1.generate();
    final next = KmAccount(
      accountId: alice.id,
      keyVersion: old.keyVersion + 1,
      rootKey: Uint8List(64),
      kx1PrivateKey: nextKx.privateKey,
      sig1PrivateKey: nextSig.privateKey,
      kx1PublicKey: nextKx.publicKey,
      sig1PublicKey: nextSig.publicKey,
    );
    final count = switch (shape) {
      KitShape.alone => 0,
      KitShape.secondAdmin => 1,
      KitShape.viewerLeft || KitShape.markedCollection || KitShape.member => 2,
    };
    final others = [
      for (var n = 0; n < count; n++)
        n == 0 && second != null
            ? Person(2, id: second.accountId, kx1PublicKey: second.kx1PublicKey, sig1PublicKey: second.sig1PublicKey)
            : Person(2 + n, kx1PublicKey: (await Kx1.generate()).publicKey),
    ];
    final registry = SealRegistry(kitSpace, keyOf: _keyOf);
    final keys = [const KeyRef.space(), KeyRef.collection(kitCollection)];
    await registry.prepare(keys: keys, versions: [1], people: [alice, ...others]);
    Future<Uint8List> named(NameKind kind, String id, String name) =>
        sealName(spaceKey: _keyOf(const KeyRef.space(), 1), space: kitSpace, keyVersion: 1, kind: kind, id: id, name: name);
    final spaceName = await named(NameKind.space, kitSpace, 'Home');
    final collectionName = await named(NameKind.collection, kitCollection, 'Bills');

    final owner = shape == KitShape.member ? others.first : alice;
    final chain = ChainBuilder(kitSpace, seals: registry)
      ..create(owner, collection: kitCollection, spaceNameHash: nameHash(spaceName), collectionNameHash: nameHash(collectionName));
    void join(Person person, {SpaceRole role = SpaceRole.member, CollectionPermission grant = CollectionPermission.view}) => chain
      ..invite(owner, person, role: role, grants: {kitCollection: grant})
      ..confirm(owner, person);
    switch (shape) {
      case KitShape.alone:
        break;
      case KitShape.secondAdmin:
        join(others[0], role: SpaceRole.admin, grant: CollectionPermission.edit);
        chain.seal(owner, keys);
      case KitShape.viewerLeft:
        join(others[0]);
        join(others[1]);
        chain
          ..seal(owner, keys)
          ..remove(owner, others[1], replace: keys);
      case KitShape.markedCollection:
        join(others[0], role: SpaceRole.admin, grant: CollectionPermission.edit);
        join(others[1]);
        chain
          ..seal(owner, keys)
          ..ungrant(owner, kitCollection, 'user:${others[1].id}', replace: [keys[1]]);
      case KitShape.member:
        join(alice);
        join(others[1]);
        chain
          ..seal(owner, keys)
          ..ungrant(owner, kitCollection, 'user:${others[1].id}', replace: [keys[1]]);
    }

    final home = SpaceHome._(chain, registry, alice, old, next, {
      'space': {'name': b64urlEncode(spaceName)},
      'collections': [
        {'id': kitCollection, 'name': b64urlEncode(collectionName)},
      ],
    });
    if (madeUp != null) home._publicOf[b64urlEncode(madeUp)] = alice.bundle.sig1PublicKey;
    home._publicOf[b64urlEncode(next.sig1PrivateKey)] = nextSig.publicKey;
    // A member's own key vouches for nothing: the space was compared before
    if (shape == KitShape.member) {
      home.anchor = ChainAnchor(epoch: chain.epoch, links: [for (final entry in chain.entries) entry.entry.hashed]);
    }
    return home;
  }

  /// Serves the login [entry] of the collection, sealed with its key and signed by [writer]; returns what a list says of it.
  Future<ServerItemState> serveLogin(Login entry, KmAccount writer) async {
    final owner = Owner.space(kitSpace);
    final collectionKey = KeyRef.collection(kitCollection);
    final crypto = SpaceItemCrypto(
      space: kitSpace,
      keyring: SpaceKeyring.fromKeys(
        space: kitSpace,
        member: writer.accountId,
        spaceKeyVersion: 1,
        spaceKey: _keyOf(const KeyRef.space(), 1),
        collectionKeys: {
          kitCollection: {1: _keyOf(collectionKey, 1)},
        },
      ),
    );
    final id = kmItemId(entry.id, owner);
    final sealed = await crypto.sealItem(
      itemId: id,
      revision: 1,
      kind: KmKind.login,
      collection: kitCollection,
      plaintext: Uint8List.fromList(utf8.encode(jsonEncode(entry.toJson()))),
    );
    crypto.keyring.dispose();
    final signed = await KmItemSigner(accountId: writer.accountId, keyVersion: writer.keyVersion, privateKey: writer.sig1PrivateKey).signed(
      KmWireItem(
        id: id,
        owner: owner.toWire(),
        kind: KmKind.login,
        format: 'kem1',
        revision: 1,
        keyVersion: sealed.keyVersion,
        deleted: false,
        ciphertext: sealed.ciphertext,
        itemKey: sealed.itemKey,
      ),
      owner: owner.toWire(),
      collectionId: kitCollection,
    );
    items.add({
      'id': id,
      'owner': owner.toWire(),
      'kind': KmKind.login,
      'format': 'kem1',
      'collectionId': kitCollection,
      'revision': 1,
      'keyVersion': sealed.keyVersion,
      'deleted': false,
      'ciphertext': b64urlEncode(sealed.ciphertext),
      'itemKey': b64urlEncode(sealed.itemKey),
      'writer': signed.writer,
      'writerKeyVersion': signed.writerKeyVersion,
      'writeSignature': b64urlEncode(signed.writeSignature!),
    });
    return ServerItemState.live(itemId: uuidBytes(id), revision: 1, ciphertext: sealed.ciphertext);
  }

  /// Keeps a list of [entries] signed by [signer], counting 1.
  Future<void> setList(KmAccount signer, List<ServerItemState> entries) =>
      keepSigned(buildSpaceManifest(owner: Owner.space(kitSpace), counter: 1, items: entries), signer);

  /// Keeps [manifest] as the space's list, signed by [signer].
  Future<void> keepSigned(Manifest manifest, KmAccount signer) async =>
      list = (manifest: manifest.bytes, signature: await signManifest(manifest, signer.sig1PrivateKey), signer: signer.accountId);

  /// Serves an item of the collection that nothing opens.
  void serveUnreadableItem(String id) => items.add({
    'id': id,
    'owner': Owner.space(kitSpace).toWire(),
    'kind': 'login',
    'format': 'kem1',
    'collectionId': kitCollection,
    'revision': 1,
    'keyVersion': 1,
    'deleted': false,
    'ciphertext': b64urlEncode(Uint8List(64)),
    'itemKey': b64urlEncode(Uint8List(60)),
  });

  /// Whether [request] is one of this space's.
  bool serves(http.Request request) {
    final path = request.url.path.replaceFirst('/kem/v1', '');
    return path.startsWith('/spaces/$kitSpace') && !path.endsWith('/members') || path == '/manifests/${Owner.space(kitSpace).toWire()}';
  }

  Future<http.Response> handle(http.Request request, Object? body) async {
    final path = request.url.path.replaceFirst('/kem/v1', '');
    final route = '${request.method} $path';
    if (route == 'GET /spaces/$kitSpace/chain') {
      final from = int.parse(request.url.queryParameters['from'] ?? '0');
      return jsonResponse([
        for (final entry in chain.entries)
          if (entry.entry.seq >= from) entry.toJson(),
      ]);
    }
    if (route == 'POST /spaces/$kitSpace/chain') return _append(body! as Map<String, Object?>);
    if (request.method == 'GET' && path.startsWith('/spaces/$kitSpace/chain/') && path.endsWith('/seals')) {
      final parts = path.split('/');
      return jsonResponse([
        for (final item in chain.sealLog[int.parse(parts[parts.length - 2])] ?? const <ChainSealHash>[])
          {
            'bundleVersion': item.bundleVersion,
            'key': item.key.wire,
            'member': item.member,
            'sealHash': b64urlEncode(item.sealHash),
            'version': item.version,
          },
      ]);
    }
    if (route == 'GET /spaces/$kitSpace') {
      final state = chain.state;
      String box(KeyRef key, int version) => boxes[key.wire] ?? b64urlEncode(registry.box(key, version, alice.id));
      return jsonResponse({
        ...names,
        'me': {'sealedSpaceKey': box(const KeyRef.space(), state.spaceKeyVersion)},
        'collectionKeys': [
          for (final collection in state.collections.values)
            {
              'collection': collection.id,
              'keyVersion': collection.keyVersion,
              'sealed': box(KeyRef.collection(collection.id), collection.keyVersion),
            },
        ],
      });
    }
    if (route == 'GET /sync') return jsonResponse({'items': items, 'cursor': '1', 'more': false});
    if (path == '/manifests/${Owner.space(kitSpace).toWire()}') {
      if (request.method == 'GET') {
        if (failListReads > 0) {
          failListReads--;
          return http.Response('', 500);
        }
        final held = list;
        if (held == null) return http.Response('', 404);
        return jsonResponse({'manifest': b64urlEncode(held.manifest), 'signature': b64urlEncode(held.signature), 'signer': held.signer});
      }
      if (refuseLists case final status?) return http.Response('', status);
      final sent = body! as Map<String, Object?>;
      list = (manifest: b64urlDecode(sent['manifest']! as String), signature: b64urlDecode(sent['signature']! as String), signer: alice.id);
      return jsonResponse({});
    }
    return http.Response('unexpected $route', 404);
  }

  http.Response _append(Map<String, Object?> body) {
    final signed = SignedChainEntry.fromJson((body['records']! as List<Object?>).single);
    chain.append(signed);
    final after = chain.state;
    for (final seal in (body['seals'] as List<Object?>? ?? const []).cast<Map<String, Object?>>()) {
      final wire = seal['key']! as String;
      final key = wire == 'space' ? const KeyRef.space() : KeyRef.collection(kitCollection);
      final member = seal['member']! as String;
      if (member == alice.id) boxes[wire] = seal['box']! as String;
      (chain.sealLog[signed.entry.seq] ??= []).add(
        ChainSealHash(
          bundleVersion: after.member(member)!.bundle!.keyVersion,
          key: key,
          member: member,
          sealHash: sealHashOf(b64urlDecode(seal['box']! as String)),
          version: after.keyVersionOf(key)!,
        ),
      );
    }
    if (loseKeysAnswer && signed.entry.kind == ChainKind.keys) {
      loseKeysAnswer = false;
      throw http.ClientException('the answer was lost');
    }
    return jsonResponse({'link': b64urlEncode(signed.entry.hashed), 'seq': signed.entry.seq});
  }

  /// The space's engine for [account] over [connection]; with [newDevice], one that holds nothing of the space yet.
  KmSpaceSync sync(KmAccount account, KmConnection connection, {bool newDevice = false}) {
    var own = KmCache();
    return _sync(
      account,
      connection,
      loadCache: () async => newDevice ? own.copy() : _cache.copy(),
      saveCache: (next) async => newDevice ? own = next : _cache = next,
    );
  }

  KmSpaceSync _sync(
    KmAccount account,
    KmConnection connection, {
    required Future<KmCache> Function() loadCache,
    required Future<void> Function(KmCache cache) saveCache,
  }) => KmSpaceSync(
    connection: connection,
    server: connection.server,
    account: account,
    space: kitSpace,
    loadCache: loadCache,
    saveCache: saveCache,
    loadAnchor: (_) async => anchor,
    loadCompared: (_) async => true,
    saveAnchor: (_, next, {bool afterFence = false, bool compared = false}) async => anchor = next,
    loadRestores: (_) async => const [],
    saveRestore: (_, restore) async {},
    chainCrypto: const KitChainCrypto(),
    signRecord: (entry, key) async => SignedChainEntry(
      entry,
      fakeSignature(_publicOf[b64urlEncode(key)] ??= await DualSig.publicKeyOf(key, SigSuite.sig1), 'space-chain', entry.bytes),
    ),
  );

  List<KmRotationSpace> get listed => [(id: kitSpace, state: 'confirmed', chained: true)];
}
