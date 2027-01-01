@TestOn('vm')
library;

// Replacing the vault key (`docs/crypto.md` "Rotating the root key"): what the install carries, and that an interruption at
// any point leaves an account that opens, with the old keys before the install and the new ones after it.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:klavidor_core/crypto/account/argon2id.dart';
import 'package:klavidor_core/crypto/account/bundle.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/kx1.dart';
import 'package:klavidor_core/crypto/account/manifest.dart';
import 'package:klavidor_core/crypto/account/password_wrap.dart';
import 'package:klavidor_core/crypto/account/prf_wrap.dart';
import 'package:klavidor_core/crypto/account/private_keys.dart';
import 'package:klavidor_core/crypto/account/rotation.dart';
import 'package:klavidor_core/crypto/account/sealed_box.dart';
import 'package:klavidor_core/crypto/account/secret_key.dart';
import 'package:klavidor_core/crypto/account/send.dart';
import 'package:klavidor_core/crypto/account/sig1.dart';
import 'package:klavidor_core/crypto/account/sig2.dart';
import 'package:klavidor_core/features/spaces/server_spaces.dart';
import 'package:klavidor_core/features/spaces/space_verify.dart';
import 'package:klavidor_core/features/sync/klavidor/km_account.dart';
import 'package:klavidor_core/features/sync/klavidor/km_account_changes.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_cache.dart';
import 'package:klavidor_core/features/sync/klavidor/km_crypto.dart';
import 'package:klavidor_core/features/sync/klavidor/km_fresh_proof.dart';
import 'package:klavidor_core/features/sync/klavidor/km_host.dart' show kmAccountKeys, kmCacheStore, kmSignOutKeys;
import 'package:klavidor_core/features/sync/klavidor/km_kinds.dart';
import 'package:klavidor_core/features/sync/klavidor/km_rotation.dart';
import 'package:klavidor_core/features/sync/klavidor/km_secret_key_store.dart';
import 'package:klavidor_core/features/sync/klavidor/km_session.dart';
import 'package:klavidor_core/features/sync/klavidor/km_sync.dart';
import 'package:klavidor_core/features/sync/klavidor/km_unreadable.dart';
import 'package:klavidor_core/models/secure_note.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'km_account_kit.dart';
import 'km_host_kit.dart' show MemoryValues;
import 'km_rotation_space_kit.dart';

const _password = 'old password 12';
const _device = '22222222-2222-4222-8222-222222222222';
const _itemA = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const _itemB = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const _itemGone = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const _sendId = '33333333-3333-4333-8333-333333333333';
const _passkey = '44444444-4444-4444-8444-444444444444';
const _itemNew = '66666666-6666-4666-8666-666666666666';
const _space = '55555555-5555-4555-8555-555555555555';
final _credentialId = Uint8List.fromList(List.generate(20, (i) => i));
final _linkKey = Uint8List.fromList(List.generate(32, (i) => 100 + i));
final _prfOutput = Uint8List.fromList(List.generate(32, (i) => 7 + i));

const _tokens = {
  'accessToken': 'new-access',
  'refreshToken': 'new-refresh',
  'expiresIn': 600,
  'refreshExpiresIn': 86400,
  'userId': kmTestUser,
  'deviceId': _device,
};

/// How the install goes wrong, once.
enum _Fault {
  /// The request never arrives.
  lostRequest,

  /// The server installs, and its answer is lost.
  lostAnswer,

  /// The server installs, the answer is lost and the server stays unreachable.
  lostAnswerThenDown,

  /// The server installs and ends the session, and its answer is lost.
  lostAnswerSessionEnded,

  /// 409 `rotation-incomplete`, nothing installed.
  incomplete,

  /// 400, nothing installed.
  refused,

  /// The server installs, and the request as the browser sent it again is answered that its proof was used.
  resent,

  /// The request is answered [_Server.early] while its first sending is still being written: [_Server.land] writes it.
  answeredEarly,

  /// The server installs and ends the session: the answer is a refused token, and so is the one to the refresh.
  sessionGone,
}

const _code = '123456';

http.Response _problem(int status, String slug) => jsonResponse({'type': 'urn:kemlock:problem:$slug', 'title': slug}, status);

/// The server's side of a rotation, over the account it is made for.
class _Server {
  _Server(KmAccount start, this.record) : bundle = start.publicBundle.bytes;

  Uint8List record;
  Uint8List bundle;
  var keyVersion = 1;

  /// Signed lists a device sent on its own, outside an install.
  var listsSent = 0;
  final items = <String, Map<String, Object?>>{};
  Map<String, Object?>? manifest;
  Map<String, Object?>? send;
  var spaces = 0;
  var spaceList = <Map<String, Object?>>[];
  var members = <Map<String, Object?>>[];
  var emergency = <Map<String, Object?>>[];
  var notKept = <Map<String, Object?>>[];
  var conflicts = 0;
  var hasPassword = true;
  var replicas = <Map<String, Object?>>[];
  Uint8List? previousKeys;

  _Fault? fault;

  /// The account has a second step: the install and the previous keys want [_code].
  var twoStep = false;

  var features = <String>['rotation-2'];

  /// The Secret Key version the account's profile names, and the sealed copy the server keeps.
  var secretKeyVersion = 0;

  /// Whether a passkey opens the vault.
  var hasPasskey = true;
  Uint8List? sealedSecretKey;

  /// How a wrong proof is answered.
  var wrongProof = (status: 403, slug: 'proof-refused');
  var down = false;
  var signedOut = false;

  /// Every token is refused, the refresh token too.
  var tokensRefused = false;

  /// What [_Fault.answeredEarly] answers, and the install it has yet to write.
  var early = (status: 401, slug: 'invalid-dpop-proof');
  Map<String, Object?>? late;

  /// What [_Fault.resent] answers the second sending.
  var again = (status: 401, slug: 'invalid-dpop-proof');

  /// The keys are not said while a write of the account runs on.
  var keysBusy = false;

  /// The server can't say what a replacement holds while such a write runs on.
  var planBusy = false;
  var stageFails = false;

  /// What happens as a device sends its own list, and whether the server takes it.
  void Function()? onListPut;
  var listRefused = false;

  /// The route at which the session is found to have ended.
  String? sessionEndsAt;

  /// A space over a real chain, which answers its own routes.
  SpaceHome? home;

  /// The protocol the account's password record is of.
  var protocol = 1;

  final staged = <String, Map<String, Object?>>{};
  final installs = <Map<String, Object?>>[];
  final seen = <String>[];
  var abandoned = 0;
  Map<String, Object?>? deletedPrevious;

  Future<http.Response> handle(http.Request request, Object? body) async {
    final path = request.url.path.replaceFirst('/kem/v1', '');
    final route = '${request.method} $path';
    seen.add(route);
    final map = body is Map<String, Object?> ? body : const <String, Object?>{};
    if (route == 'GET /config') {
      return jsonResponse({
        'server': 'kemlock-server',
        'apiVersions': ['v1'],
        'serverId': 's',
        'domain': 'km.example',
        'version': '0.6.0',
        'features': features,
        'vaults': <Object?>[],
      });
    }
    if (down) throw http.ClientException('unreachable');
    if (route == sessionEndsAt) signedOut = true;
    if (signedOut) return _problem(401, 'session-ended');
    if (tokensRefused) return _refusedToken();
    if (home case final space? when space.serves(request)) return space.handle(request, body);
    switch (route) {
      case 'GET /account/rotation':
        if (planBusy) return _problem(503, 'account-busy');
        return jsonResponse({
          'keyVersion': keyVersion,
          'hasPassword': hasPassword,
          'publicBundle': b64urlEncode(bundle),
          'kit': {'kitId': 'OLD'},
          'passkeys': [
            if (hasPasskey) {'id': _passkey, 'credentialId': b64urlEncode(_credentialId)},
          ],
          'deviceCopies': <Object?>[],
          'emergency': emergency,
          'asContact': <Object?>[],
          'recovery': <Object?>[],
          'sends': [
            if (send != null) {'id': _sendId},
          ],
          'items': {'count': items.length},
          'spaces': spaces,
          'conflicts': conflicts,
          'replicas': replicas,
          if (previousKeys != null) 'previousKeys': {'keyVersion': keyVersion - 1, 'sealed': b64urlEncode(previousKeys!)},
        });
      case 'GET /account/keys':
        if (keysBusy) return _problem(503, 'account-busy');
        return jsonResponse({
          'keyVersion': keyVersion,
          'publicBundle': b64urlEncode(bundle),
          if (sealedSecretKey != null) 'sealedSecretKey': b64urlEncode(sealedSecretKey!),
        });
      case 'GET /account/profile':
        return jsonResponse({
          'userId': kmTestUser,
          'email': 'me@example.com',
          'authProtocolVersion': protocol,
          'twoStep': twoStep,
          'secretKeyVersion': secretKeyVersion,
          'hasPassword': hasPassword,
        });
      case 'GET /sync':
        return jsonResponse({
          'items': [...items.values, ...?home?.items],
          // The cursor of an answer with a notice ends in a number, which is the server's own to read
          'cursor': notKept.isEmpty ? 'c1' : 'c1.1766707200',
          'more': false,
          if (notKept.isNotEmpty) 'notKept': notKept,
        });
      case 'GET /sends':
        return jsonResponse([?send]);
      case 'GET /spaces':
        return jsonResponse(spaceList);
      case 'POST /auth/prelogin':
        return jsonResponse({
          'kdf': {'memoryKib': 65536, 'iterations': 3, 'parallelism': 4, 'salt': b64urlEncode(fakeSalt)},
          'secretKeyVersion': 0,
          'authProtocolVersion': protocol,
          if (protocol == 2) 'serverKx1Public': b64urlEncode(Uint8List(Kx1.publicKeyLength)),
          if (protocol == 2) 'serverKx1Sig': b64urlEncode(Uint8List(Sig2.signatureLength)),
        });
      case 'POST /account/credentials/start':
        return jsonResponse({'response': b64urlEncode(Uint8List(32)), 'ticket': 'T'});
      case 'POST /auth/opaque/start':
        return jsonResponse({'response': b64urlEncode(FakeKmOpaque.response(record)), 'loginState': 'LS'});
      case 'POST /items:batch':
        final written = [
          for (final write in map['writes']! as List<Object?>) (write! as Map<String, Object?>)['item']! as Map<String, Object?>,
        ];
        for (final item in written) {
          items[item['id']! as String] = item;
        }
        return jsonResponse({'items': written});
      case 'PUT /account/rotation/items':
        if (stageFails) throw http.ClientException('no network');
        for (final item in map['items']! as List<Object?>) {
          final entry = item! as Map<String, Object?>;
          staged[entry['id']! as String] = entry;
        }
        return jsonResponse({});
      case 'DELETE /account/rotation':
        abandoned++;
        staged.clear();
        return http.Response('', 204);
      case 'DELETE /account/rotation/previous-keys':
        if (twoStep && map['proof'] != _code) return _problem(wrongProof.status, wrongProof.slug);
        deletedPrevious = map;
        previousKeys = null;
        return http.Response('', 204);
      case 'POST /account/rotation':
        return _install(map);
      default:
        if (request.method == 'GET' && path == '/spaces/$_space/members') return jsonResponse(members);
        if (request.method == 'PUT' && path.startsWith('/manifests/')) {
          onListPut?.call();
          if (listRefused) return _problem(500, 'internal');
          listsSent++;
          manifest = map;
          return jsonResponse({});
        }
        if (request.method == 'GET' && path.startsWith('/manifests/')) {
          final held = manifest;
          return held == null ? _problem(404, 'not-found') : jsonResponse(held);
        }
        return _problem(404, 'not-found');
    }
  }

  http.Response _refusedToken() => http.Response(
    jsonEncode({'type': 'urn:kemlock:problem:unauthorized', 'title': 'unauthorized'}),
    401,
    headers: {'content-type': 'application/problem+json', 'www-authenticate': 'DPoP error="invalid_token"'},
  );

  /// The write of the install that was answered early.
  Future<http.Response> land() => _install(late!);

  /// Run as an install arrives.
  void Function()? onInstall;

  Future<http.Response> _install(Map<String, Object?> body) async {
    onInstall?.call();
    installs.add(body);
    final now = fault;
    fault = null;
    if (now == _Fault.lostRequest) throw http.ClientException('the request was lost');
    if (now == _Fault.incomplete) return _problem(409, 'rotation-incomplete');
    if (now == _Fault.refused) return _problem(400, 'bad-request');
    if (now == _Fault.answeredEarly) {
      late = body;
      return _problem(early.status, early.slug);
    }
    if (twoStep && body['proof'] != _code) return _problem(wrongProof.status, wrongProof.slug);
    if (body['fromVersion'] != keyVersion) return _problem(409, 'account-changed');
    // As the server does within its transaction: what was not staged would stay under the old keys
    if (!{for (final entry in staged.values) entry['id']}.containsAll([
      for (final id in items.keys)
        if (items[id]!['deleted'] != true && items[id]!['keyVersion'] == keyVersion) id,
    ])) {
      return _problem(409, 'rotation-incomplete');
    }
    keyVersion = body['toVersion']! as int;
    bundle = b64urlDecode(body['publicBundle']! as String);
    for (final entry in staged.values) {
      final id = entry['id']! as String;
      items[id] = {
        ...items[id]!,
        'revision': (entry['baseRevision']! as int) + 1,
        'keyVersion': keyVersion,
        'ciphertext': entry['ciphertext'],
        'itemKey': entry['itemKey'],
        'writer': entry['writer'],
        'writerKeyVersion': entry['writerKeyVersion'],
        'writeSignature': entry['writeSignature'],
      };
    }
    staged.clear();
    manifest = body['manifest']! as Map<String, Object?>;
    if (spaces > 0) previousKeys = b64urlDecode(body['sealedPreviousPrivateKeys']! as String);
    switch (now) {
      case _Fault.lostAnswer:
        throw http.ClientException('the answer was lost');
      case _Fault.lostAnswerThenDown:
        down = true;
        throw http.ClientException('the answer was lost');
      case _Fault.lostAnswerSessionEnded:
        signedOut = true;
        throw http.ClientException('the answer was lost');
      case _Fault.resent:
        return _problem(again.status, again.slug);
      case _Fault.sessionGone:
        tokensRefused = true;
        return _refusedToken();
      default:
        return jsonResponse({'tokens': _tokens, 'pendingReplicas': replicas});
    }
  }
}

/// Values whose write of the account fails once, as a phone that dies right after the install.
class _DyingValues extends MemoryValues {
  var dieOnAccount = false;

  @override
  Future<void> save(String key, Object? value) async {
    if (dieOnAccount && key == keyKlavidorAccount) {
      dieOnAccount = false;
      throw StateError('the phone stopped');
    }
    await super.save(key, value);
  }
}

void main() {
  late KmTestAccount keys;
  late KmAccount account;
  late Uint8List master;
  late _Server server;
  late _DyingValues values;
  late KmRotation rotation;
  late List<KmRotationToSave> shown;
  var confirm = true;

  setUpAll(() async {
    keys = await KmTestAccount.create(kmTestUser);
    master = await deriveMasterKey(_password, fakeSalt, runner: cheapArgon2);
    account = KmAccount(
      accountId: kmTestUser,
      keyVersion: 1,
      rootKey: keys.root,
      kx1PrivateKey: keys.kx1.privateKey,
      sig1PrivateKey: keys.sig1.privateKey,
      kx1PublicKey: keys.kx1.publicKey,
      sig1PublicKey: keys.sig1.publicKey,
      opaqueEnrolled: true,
    );
  });

  setUp(() async {
    confirm = true;
    shown = [];
    server = _Server(account, FakeKmOpaque.record(master));
    final session = account.openSession();
    final crypto = account.itemCrypto(session);
    final entries = <ManifestEntry>[];
    for (final (id, revision) in [(_itemA, 1), (_itemB, 4)]) {
      final sealed = await crypto.sealItem(
        itemId: id,
        revision: revision,
        kind: 'login',
        plaintext: Uint8List.fromList(utf8.encode('{"name":"$id"}')),
      );
      server.items[id] = KmWireItem(
        id: id,
        owner: crypto.owner.toWire(),
        kind: 'login',
        format: 'kem1',
        revision: revision,
        keyVersion: 1,
        deleted: false,
        ciphertext: sealed.ciphertext,
        itemKey: sealed.itemKey,
      ).toJson();
      entries.add(ManifestEntry.forItem(itemId: uuidBytes(id), revision: revision, ciphertext: sealed.ciphertext));
    }
    server.items[_itemGone] = KmWireItem(
      id: _itemGone,
      owner: crypto.owner.toWire(),
      kind: 'login',
      format: 'kem1',
      revision: 2,
      keyVersion: 1,
      deleted: true,
    ).toJson();
    entries.add(ManifestEntry.forItem(itemId: uuidBytes(_itemGone), revision: 2));
    final signed = await crypto.signManifest(Manifest(owner: crypto.owner, counter: 3, entries: entries));
    server.manifest = {'manifest': b64urlEncode(signed.bytes), 'signature': b64urlEncode(signed.signature)};

    final sendId = uuidBytes(_sendId);
    server.send = {
      'id': _sendId,
      'accessId': sendAccessId(sendId),
      'kind': sendKindText,
      'sealedKey': b64urlEncode(await wrapLinkKey(itemWrapKey: session.keys.itemWrapKey, sendId: sendId, keyVersion: 1, linkKey: _linkKey)),
      'meta': b64urlEncode(
        await sealSendPart(
          sealLabel: SendLabel.meta,
          key: sendMetaKey(session.keys.itemWrapKey, sendId, 1),
          sendId: sendId,
          kind: sendKindText,
          plaintext: utf8.encode('{"name":"a Send"}'),
        ),
      ),
      'payload': b64urlEncode(Uint8List(28)),
      'hasPassword': false,
      'accessCount': 0,
      'hideEmail': false,
      'disabled': false,
      'deletionAt': 1800000000000,
      'createdAt': 1700000000000,
      'revisedAt': 1700000000000,
    };
    session.dispose();

    values = _DyingValues();
    await values.save(keyKlavidorAccount, account.toJson());
    final connection = testConnection(server.handle, []);
    rotation = KmRotation(
      connection: connection,
      values: values,
      changes: KmAccountChanges(connection: connection, opaque: FakeKmOpaque(), argon2: cheapArgon2),
      spaceSync: (space, account) => throw UnimplementedError(),
    );
  });

  KmRotationPrompts prompts() => KmRotationPrompts(
    proof: (use) async => null,
    confirmSaved: (toSave) async {
      shown.add(toSave);
      return confirm;
    },
    passkeyPrf: (passkey, input) async => Uint8List.fromList(_prfOutput),
  );

  Future<KmRotationResult> rotate({String password = _password}) => rotation.rotate(KmRotationRequest(password: password), prompts());

  Future<KmAccount> held() async => KmAccount.fromJson((await values.load(keyKlavidorAccount))! as Map<String, Object?>);

  /// The server's items open under [next], and its list is signed by [next]'s key.
  Future<void> expectServerUnder(KmAccount next) async {
    final session = next.openSession();
    final crypto = next.itemCrypto(session);
    for (final id in [_itemA, _itemB]) {
      final item = KmWireItem.fromJson(server.items[id]).toKem1();
      final text = utf8.decode(await crypto.openItem(item));
      // Padded with spaces, which every JSON reader passes over
      expect(text.length, 256);
      expect(text.trimRight(), '{"name":"$id"}');
      expect(item.keyVersion, next.keyVersion);
    }
    final manifest = await crypto.verifyManifest(
      b64urlDecode(server.manifest!['manifest']! as String),
      b64urlDecode(server.manifest!['signature']! as String),
    );
    expect(manifest.counter, 4);
    expect(manifest.entryFor(uuidBytes(_itemA))!.revision, 2);
    expect(manifest.entryFor(uuidBytes(_itemB))!.revision, 5);
    expect(manifest.entryFor(uuidBytes(_itemGone))!.deleted, isTrue);
    session.dispose();
  }

  Matcher stopsWith(KmRotationIssue issue) => throwsA(isA<KmRotationError>().having((e) => e.issue, 'issue', issue));

  /// Makes the account one that signs in with a Secret Key, on a server that takes passkey copies made with it, and
  /// answers the key this device holds.
  Future<KmSecretKeyV2> withSecretKey() async {
    final secretKey = KmSecretKeyV2.generate();
    final session = account.openSession();
    server
      ..features = ['rotation-2', 'secret-key', 'prf-wrap-2']
      ..secretKeyVersion = 2
      ..record = FakeKmOpaque.record(derive2skdAuthSecretV3(passwordKey: master, secretKey: secretKey.bytes, salt: fakeSalt))
      ..sealedSecretKey = await rotationSealSecretKey(
        userKey: session.keys.userKey,
        accountId: uuidBytes(kmTestUser),
        keyVersion: 1,
        secretKey: secretKey.bytes,
      );
    session.dispose();
    return secretKey;
  }

  /// Puts [item] on the server and into its signed list.
  Future<void> serve(AccountItemCrypto crypto, KmWireItem item) async {
    server.items[item.id] = item.toJson();
    final listed = await crypto.verifyManifest(
      b64urlDecode(server.manifest!['manifest']! as String),
      b64urlDecode(server.manifest!['signature']! as String),
    );
    final signed = await crypto.signManifest(
      Manifest(
        owner: crypto.owner,
        counter: listed.counter,
        entries: [
          for (final entry in listed.entries)
            if (uuidText(entry.itemId) != item.id) entry,
          ManifestEntry.forItem(itemId: uuidBytes(item.id), revision: item.revision, ciphertext: item.ciphertext),
        ],
      ),
    );
    server.manifest = {'manifest': b64urlEncode(signed.bytes), 'signature': b64urlEncode(signed.signature)};
  }

  /// Adds a note this device reads and answers its item as served.
  Future<KmWireItem> serveNote(AccountItemCrypto crypto) async {
    const note = SecureNote(id: 'router', title: 'Router', addedAt: 1);
    final id = kmItemId(note.id, crypto.owner);
    final sealed = await crypto.sealItem(
      itemId: id,
      revision: 1,
      kind: KmKind.note,
      plaintext: Uint8List.fromList(utf8.encode(jsonEncode(note.toJson()))),
    );
    final item = KmWireItem(
      id: id,
      owner: crypto.owner.toWire(),
      kind: KmKind.note,
      format: 'kem1',
      revision: 1,
      keyVersion: 1,
      deleted: false,
      ciphertext: sealed.ciphertext,
      itemKey: sealed.itemKey,
    );
    await serve(crypto, item);
    return item;
  }

  Future<void> expectNothingChanged() async {
    expect(server.keyVersion, 1);
    expect((await held()).keyVersion, 1);
    expect((await held()).rootKey, account.rootKey);
  }

  test('a rotation installs everything under the new keys and keeps them', () async {
    final result = await rotate();

    expect(result.stage, KmRotationStage.done);
    expect(result.keyVersion, 2);
    expect(result.kitPieces, hasLength(3));
    expect(shown.single.kitPieces, result.kitPieces);

    final next = await held();
    expect(next.keyVersion, 2);
    expect(next.rootKey, isNot(account.rootKey));
    expect(next.sig1PublicKey, isNot(account.sig1PublicKey));
    expect(result.fingerprint, next.publicBundle.fingerprintDigits);
    expect(await KmRotation.pending(values), isNull);
    await expectServerUnder(next);

    final body = server.installs.single;
    expect(body['fromVersion'], 1);
    expect(body['toVersion'], 2);
    expect(body['loginState'], 'LS');
    expect(body['spacesHandled'], isFalse);
    expect(body.containsKey('upload'), isFalse);
    expect(body.containsKey('dropKit'), isFalse);
    expect(body.containsKey('sealedSecretKey'), isFalse, reason: 'the server does not list the feature');
    // A passkey copy without the Secret Key is never made
    expect(body['passkeys'], isEmpty);
    expect(body['dropPasskeys'], [_passkey]);
    expect(result.droppedPasskeys, [_passkey]);

    final root = await unwrapRootWithPassword(
      masterKey: master,
      exportKey: FakeKmOpaque.exportKey(master),
      accountId: uuidBytes(kmTestUser),
      keyVersion: 2,
      wrapped: b64urlDecode(body['wrappedRootKey']! as String),
    );
    expect(root, next.rootKey);

    final session = next.openSession();
    final send = (body['sends']! as List<Object?>).single! as Map<String, Object?>;
    expect(
      await unwrapLinkKey(
        itemWrapKey: session.keys.itemWrapKey,
        sendId: uuidBytes(_sendId),
        sealedKey: b64urlDecode(send['sealedKey']! as String),
      ),
      _linkKey,
    );
    final previous = await openDualPrivateKeys(
      privateKeysKey: session.keys.privateKeysKey,
      accountId: uuidBytes(kmTestUser),
      keyVersion: 1,
      sealed: b64urlDecode(body['sealedPreviousPrivateKeys']! as String),
    );
    expect(previous.sigPrivateKey, account.sig1PrivateKey);
    session.dispose();
  });

  test('a wrong password stops before anything is made or shown', () async {
    await expectLater(
      rotate(password: 'not the password'),
      throwsA(isA<KmRotationError>().having((e) => e.issue, 'issue', KmRotationIssue.wrongPassword)),
    );

    expect(shown, isEmpty);
    expect(server.seen, isNot(contains('PUT /account/rotation/items')));
    expect(await KmRotation.pending(values), isNull);
    await expectNothingChanged();
  });

  test('a network failure while staging leaves nothing behind', () async {
    server.stageFails = true;

    await expectLater(rotate(), throwsA(isA<KmError>()));

    expect(server.installs, isEmpty);
    expect(server.abandoned, 1);
    expect(await KmRotation.pending(values), isNull);
    await expectNothingChanged();
  });

  test('saying no to the sheet installs nothing', () async {
    confirm = false;

    await expectLater(rotate(), throwsA(isA<KmRotationError>().having((e) => e.issue, 'issue', KmRotationIssue.cancelled)));

    expect(server.installs, isEmpty);
    expect(server.abandoned, 1);
    expect(await KmRotation.pending(values), isNull);
    await expectNothingChanged();
  });

  test('an older list than the one served is not signed by the new key', () async {
    final session = account.openSession();
    final crypto = account.itemCrypto(session);
    final seenHere = await crypto.signManifest(Manifest(owner: crypto.owner, counter: 9, entries: const []));
    session.dispose();
    await values.save(keyKlavidorCache, {
      'manifest': {'bytes': b64urlEncode(seenHere.bytes), 'signature': b64urlEncode(seenHere.signature)},
    });

    await expectLater(rotate(), throwsA(isA<KmRotationError>().having((e) => e.issue, 'issue', KmRotationIssue.servedOlderItems)));

    expect(server.installs, isEmpty);
    await expectNothingChanged();
  });

  test('the new keys are stored before the install is sent, and a lost request is sent again with them', () async {
    server.fault = _Fault.lostRequest;

    await expectLater(rotate(), throwsA(isA<KmRotationError>().having((e) => e.issue, 'issue', KmRotationIssue.unconfirmed)));

    await expectNothingChanged();
    expect((await KmRotation.pending(values))!.toVersion, 2);
    await expectLater(rotate(), throwsA(isA<KmRotationError>().having((e) => e.issue, 'issue', KmRotationIssue.pending)));

    final result = await rotation.resume(prompts(), password: _password);

    expect(result.stage, KmRotationStage.done);
    expect(server.installs, hasLength(2));
    expect(server.installs.last['rotationId'], server.installs.first['rotationId']);
    expect(server.installs.last['publicBundle'], server.installs.first['publicBundle']);
    expect(result.kitPieces, shown.single.kitPieces, reason: 'the sheet the person kept is the one installed');
    await expectServerUnder(await held());
  });

  test('without the password an unfinished rotation waits', () async {
    server.fault = _Fault.lostRequest;
    await expectLater(rotate(), throwsA(isA<KmRotationError>()));

    final result = await rotation.resume(prompts());

    expect(result.stage, KmRotationStage.notInstalled);
    expect(server.installs, hasLength(1));
    expect(await KmRotation.pending(values), isNotNull);
  });

  test('a lost answer is settled by the account\'s key version', () async {
    server.fault = _Fault.lostAnswer;

    final result = await rotate();

    expect(result.stage, KmRotationStage.done);
    expect(server.installs, hasLength(1));
    expect((await held()).keyVersion, 2);
    await expectServerUnder(await held());
  });

  test('a lost answer with the server gone keeps the new keys until it can be asked', () async {
    server.fault = _Fault.lostAnswerThenDown;

    await expectLater(rotate(), throwsA(isA<KmRotationError>().having((e) => e.issue, 'issue', KmRotationIssue.unconfirmed)));

    expect((await held()).keyVersion, 1);
    expect(await KmRotation.pending(values), isNotNull);
    await expectLater(rotation.abandon(), throwsA(isA<KmRotationError>()));
    expect(await KmRotation.pending(values), isNotNull, reason: 'nothing is dropped while the key version is unknown');

    server.down = false;
    final result = await rotation.resume(prompts());

    expect(result.stage, KmRotationStage.done);
    expect(server.installs, hasLength(1));
    await expectServerUnder(await held());
  });

  test('a session that ended keeps the new keys for after the next sign-in', () async {
    server.fault = _Fault.lostAnswerSessionEnded;

    final result = await rotate();

    expect(result.stage, KmRotationStage.signInNeeded);
    expect(result.kitPieces, isNull);
    expect(await KmRotation.pending(values), isNotNull);

    server.signedOut = false;
    final resumed = await rotation.resume(prompts());

    expect(resumed.stage, KmRotationStage.done);
    await expectServerUnder(await held());
  });

  for (final answer in [
    (status: 401, slug: 'invalid-dpop-proof'),
    (status: 409, slug: 'rotation-stale-version'),
    (status: 409, slug: 'account-changed'),
  ]) {
    test('an install sent twice, and answered ${answer.slug}, is settled by the keys', () async {
      server
        ..fault = _Fault.resent
        ..again = answer;

      final result = await rotate();

      expect(result.stage, KmRotationStage.done);
      expect(server.installs, hasLength(1));
      await expectServerUnder(await held());
    });
  }

  test('a server busy with the account before the install says so and changes nothing', () async {
    server.fault = _Fault.lostRequest;
    await expectLater(rotate(), throwsA(isA<KmRotationError>()));
    server.planBusy = true;

    final result = await rotation.resume(prompts(), password: _password);

    expect(result.stage, KmRotationStage.notInstalled);
    expect(result.issue, KmRotationIssue.accountBusy);
    expect(server.installs, hasLength(1), reason: 'not sent while the server is busy');
    await expectNothingChanged();
  });

  test('an install answered that the account is busy, with its keys not yet said, keeps everything', () async {
    server
      ..fault = _Fault.answeredEarly
      ..early = (status: 503, slug: 'account-busy');
    // The keys are read once before the run's install, and busy from then on
    server.onInstall = () => server.keysBusy = true;

    await expectLater(rotate(), throwsA(isA<KmRotationError>().having((e) => e.issue, 'issue', KmRotationIssue.unconfirmed)));
    expect(await KmRotation.pending(values), isNotNull);

    await server.land();
    server.keysBusy = false;
    final result = await rotation.resume(prompts());

    expect(result.stage, KmRotationStage.done);
    await expectServerUnder(await held());
  });

  test('a replacement given up while the account is busy keeps the new keys, and its install finds nothing to write', () async {
    server
      ..fault = _Fault.answeredEarly
      ..early = (status: 503, slug: 'account-busy');
    server.onInstall = () => server.keysBusy = true;
    await expectLater(rotate(), throwsA(isA<KmRotationError>()));

    await expectLater(rotation.abandon(), throwsA(isA<KmRotationError>()));
    expect(await KmRotation.pending(values), isNotNull);

    expect((await server.land()).statusCode, 409);
    expect(server.keyVersion, 1);
    server.keysBusy = false;
    final result = await rotation.resume(prompts());

    expect(result.stage, KmRotationStage.notInstalled);
    await expectNothingChanged();
  });

  for (final answer in [
    (status: 401, slug: 'invalid-dpop-proof'),
    (status: 408, slug: 'request-timeout'),
    (status: 504, slug: 'request-timeout'),
  ]) {
    test('an install answered ${answer.status} before it shows keeps the new keys as unconfirmed', () async {
      server
        ..fault = _Fault.answeredEarly
        ..early = answer;

      await expectLater(rotate(), throwsA(isA<KmRotationError>().having((e) => e.issue, 'issue', KmRotationIssue.unconfirmed)));

      expect(server.installs, hasLength(1), reason: 'not sent again');
      expect((await held()).keyVersion, 1);
      expect(await KmRotation.pending(values), isNotNull);

      await server.land();
      final result = await rotation.resume(prompts());

      expect(result.stage, KmRotationStage.done);
      await expectServerUnder(await held());
    });
  }

  test('an install answered with a refused token and a refused refresh keeps the new keys for the next sign-in', () async {
    server.fault = _Fault.sessionGone;

    final result = await rotate();

    expect(result.stage, KmRotationStage.signInNeeded);
    expect(await KmRotation.pending(values), isNotNull);
    expect(server.installs, hasLength(1));

    server.tokensRefused = false;
    final connection = testConnection(server.handle, []);
    final signedIn = KmRotation(
      connection: connection,
      values: values,
      changes: KmAccountChanges(connection: connection, opaque: FakeKmOpaque(), argon2: cheapArgon2),
      spaceSync: (space, account) => throw UnimplementedError(),
    );
    final resumed = await signedIn.resume(prompts());

    expect(resumed.stage, KmRotationStage.done);
    await expectServerUnder(await held());
  });

  test('stopping right after the install is finished by the next run', () async {
    values.dieOnAccount = true;

    final stopped = await rotate();

    expect(stopped.stage, KmRotationStage.spacesPending);
    expect(stopped.issue, KmRotationIssue.notStored);
    expect(stopped.kitPieces, shown.single.kitPieces, reason: 'the new sheet is the valid one');
    expect(stopped.fingerprint, isNotNull);
    expect(server.keyVersion, 2);
    expect((await held()).keyVersion, 1);
    expect(await KmRotation.pending(values), isNotNull);

    final result = await rotation.resume(prompts());

    expect(result.stage, KmRotationStage.done);
    expect((await held()).keyVersion, 2);
    expect(await KmRotation.pending(values), isNull);
    await expectServerUnder(await held());
  });

  test('abandoning after the install finishes it instead', () async {
    server.fault = _Fault.lostAnswerThenDown;
    await expectLater(rotate(), throwsA(isA<KmRotationError>()));
    server.down = false;

    final finished = await rotation.abandon();

    expect(finished!.stage, KmRotationStage.done);
    expect(finished.kitPieces, shown.single.kitPieces);
    expect((await held()).keyVersion, 2);
    expect(await KmRotation.pending(values), isNull);
  });

  test('abandoning before the install drops the new keys', () async {
    server.fault = _Fault.lostRequest;
    await expectLater(rotate(), throwsA(isA<KmRotationError>()));

    expect(await rotation.abandon(), isNull, reason: 'dropped');

    expect(await KmRotation.pending(values), isNull);
    await expectNothingChanged();
  });

  test('a server that says the account changed is asked again', () async {
    server.fault = _Fault.incomplete;

    final result = await rotate();

    expect(result.stage, KmRotationStage.done);
    expect(server.installs, hasLength(2));
    await expectServerUnder(await held());
  });

  test('an install the server refuses keeps the new keys, which can still be tried or dropped', () async {
    server.fault = _Fault.refused;

    final result = await rotate();

    expect(result.stage, KmRotationStage.notInstalled);
    expect(result.issue, KmRotationIssue.failed);
    expect(await KmRotation.pending(values), isNotNull);
    await expectNothingChanged();

    final resumed = await rotation.resume(prompts(), password: _password);

    expect(resumed.stage, KmRotationStage.done);
    expect(resumed.kitPieces, shown.single.kitPieces);
    await expectServerUnder(await held());
  });

  /// Prompts that answer each proof from [codes], in turn, then nothing.
  KmRotationPrompts codePrompts(List<String> codes, {List<KmRotationProofUse>? refused}) => KmRotationPrompts(
    proof: (use) async => codes.isEmpty ? null : KmFreshProof.code(codes.removeAt(0)),
    proofRefused: (use) => refused?.add(use),
    confirmSaved: (toSave) async {
      shown.add(toSave);
      return true;
    },
  );

  for (final (name, answer) in [
    ('its own refusal', (status: 403, slug: 'proof-refused')),
    ('the refusal of an older server', (status: 400, slug: 'invalid-request')),
  ]) {
    test('a wrong code is asked for again, with $name', () async {
      server
        ..twoStep = true
        ..wrongProof = answer;
      final refused = <KmRotationProofUse>[];

      final result = await rotation.rotate(const KmRotationRequest(password: _password), codePrompts(['000000', _code], refused: refused));

      expect(result.stage, KmRotationStage.done);
      expect(refused, [KmRotationProofUse.install]);
      expect(server.installs, hasLength(2));
      expect(server.installs.last['publicBundle'], server.installs.first['publicBundle']);
      expect(server.abandoned, 0, reason: 'the staged items are kept');
      expect(shown, hasLength(1));
    });
  }

  test('codes refused over and over stop the asking, and keep the new keys', () async {
    server.twoStep = true;

    final result = await rotation.rotate(
      const KmRotationRequest(password: _password),
      codePrompts(List.filled(20, '000000', growable: true)),
    );

    expect(result.stage, KmRotationStage.notInstalled);
    expect(result.issue, KmRotationIssue.proofRefused);
    expect(server.installs, hasLength(5));
    expect(await KmRotation.pending(values), isNotNull);
    await expectNothingChanged();

    final resumed = await rotation.resume(codePrompts([_code]), password: _password);

    expect(resumed.stage, KmRotationStage.done);
  });

  test('a proof that is not given keeps the new keys and says why, in resume too', () async {
    server.twoStep = true;

    final result = await rotation.rotate(const KmRotationRequest(password: _password), codePrompts([]));

    expect(result.stage, KmRotationStage.notInstalled);
    expect(result.issue, KmRotationIssue.proofNeeded);
    expect(server.installs, isEmpty);
    expect(await KmRotation.pending(values), isNotNull);

    final cancelled = await rotation.resume(
      KmRotationPrompts(proof: (use) async => throw StateError('cancelled'), confirmSaved: (toSave) async => true),
      password: _password,
    );

    expect(cancelled.stage, KmRotationStage.notInstalled);
    expect(cancelled.issue, KmRotationIssue.cancelled);
    expect(await KmRotation.pending(values), isNotNull);
    await expectNothingChanged();
  });

  test('once the keys are in, a second proof that fails leaves the spaces and loses nothing', () async {
    server
      ..twoStep = true
      ..spaces = 1
      ..spaceList = [
        {
          'space': {'id': _space},
          'member': {'state': 'accepted'},
        },
      ];
    var asked = 0;

    final result = await rotation.rotate(
      const KmRotationRequest(password: _password),
      KmRotationPrompts(
        proof: (use) async => ++asked == 1 ? const KmFreshProof.code(_code) : throw Exception('the key was put away'),
        confirmSaved: (toSave) async {
          shown.add(toSave);
          return true;
        },
      ),
    );

    expect(result.stage, KmRotationStage.spacesPending);
    expect(result.issue, KmRotationIssue.cancelled);
    expect(result.kitPieces, shown.single.kitPieces);
    expect((await held()).keyVersion, 2);
    expect(await KmRotation.pending(values), isNull);
  });

  test('a crash while the sheet is shown leaves it pending, and it is shown again before an install', () async {
    Object? kept;
    confirm = false;
    await expectLater(
      rotation.rotate(
        const KmRotationRequest(password: _password),
        KmRotationPrompts(
          proof: (use) async => null,
          confirmSaved: (toSave) async {
            // What a phone that stopped here keeps
            kept = await values.load(keyKlavidorRotation);
            return false;
          },
        ),
      ),
      throwsA(isA<KmRotationError>()),
    );
    expect(kept, isNotNull, reason: 'kept before the sheet is shown');
    await values.save(keyKlavidorRotation, kept);
    confirm = true;

    final result = await rotation.resume(prompts(), password: _password);

    expect(result.stage, KmRotationStage.done);
    expect(shown.single.kitPieces, result.kitPieces);
    expect(server.installs, hasLength(1));
  });

  test('replicas that haven\'t got the new keys are told, also when the answer is lost', () async {
    server.replicas = [
      {'serverId': _space, 'address': 'https://replica.example', 'keepsOldCopies': true},
    ];
    server.fault = _Fault.lostAnswer;

    expect((await rotation.plan()).replicas, ['https://replica.example']);
    final result = await rotate();

    expect(result.replicasPending, ['https://replica.example']);
    expect(result.replicasKeepingOldCopies, ['https://replica.example']);
  });

  test('versions written apart are merged first, unless the person drops them', () async {
    server.conflicts = 1;

    await expectLater(rotate(), throwsA(isA<KmRotationError>().having((e) => e.issue, 'issue', KmRotationIssue.unsyncedVersions)));
    expect(server.installs, isEmpty);

    final result = await rotation.rotate(const KmRotationRequest(password: _password, dropConflicts: true), prompts());

    expect(result.stage, KmRotationStage.done);
    expect(server.installs.single['dropConflicts'], isTrue);
  });

  /// The item [id] as a server has it after a write under a key this account no longer has: a revision no list names.
  void writeUnderAnOlderKey(String id) {
    final item = server.items[id]!;
    server.items[id] = {...item, 'revision': (item['revision']! as int) + 1, 'keyVersion': 0, 'itemKey': b64urlEncode(Uint8List(60))};
  }

  test('an item under an older key is named first, and left behind only at the person\'s word', () async {
    writeUnderAnOlderKey(_itemB);

    expect([for (final item in (await rotation.plan()).older) item.id], [_itemB]);
    await expectLater(
      rotate(),
      throwsA(isA<KmRotationError>().having((e) => e.issue, 'issue', KmRotationIssue.olderItems).having((e) => e.items, 'items', {_itemB})),
    );
    expect(server.installs, isEmpty);
    await expectNothingChanged();

    final result = await rotation.rotate(const KmRotationRequest(password: _password, goOnWithout: {_itemB}), prompts());

    expect(result.stage, KmRotationStage.done);
    expect([for (final item in result.leftBehind) item.id], [_itemB]);
    expect(server.items[_itemA]!['revision'], 2);
    expect(server.items[_itemB]!['revision'], 5);
    final next = await held();
    final session = next.openSession();
    final manifest = await next
        .itemCrypto(session)
        .verifyManifest(b64urlDecode(server.manifest!['manifest']! as String), b64urlDecode(server.manifest!['signature']! as String));
    expect(manifest.entryFor(uuidBytes(_itemB))!.revision, 4, reason: 'as the list had it');
    session.dispose();
    final kept = (await values.load(keyKlavidorLeftBehind))! as Map<String, Object?>;
    final entry = (kept['kept']! as List<Object?>).single! as Map<String, Object?>;
    expect((entry['account']! as Map<String, Object?>)['keyVersion'], 1);
    expect(entry['items'], [_itemB]);
  });

  test('an item the signed list names is never taken as one to leave behind', () async {
    server.items[_itemB] = {...server.items[_itemB]!, 'keyVersion': 0, 'itemKey': b64urlEncode(Uint8List(60))};

    await expectLater(
      rotation.rotate(const KmRotationRequest(password: _password, goOnWithout: {_itemB}), prompts()),
      stopsWith(KmRotationIssue.servedOlderItems),
    );

    expect(server.installs, isEmpty);
    await expectNothingChanged();
  });

  test('an item a sync would hold back is not sealed again', () async {
    final session = account.openSession();
    final crypto = account.itemCrypto(session);
    final sealed = await crypto.sealItem(itemId: _itemNew, revision: 1, kind: 'login', plaintext: Uint8List.fromList(utf8.encode('{}')));
    server.items[_itemNew] = KmWireItem(
      id: _itemNew,
      owner: crypto.owner.toWire(),
      kind: 'login',
      format: 'kem1',
      revision: 1,
      keyVersion: 1,
      deleted: false,
      ciphertext: sealed.ciphertext,
      itemKey: sealed.itemKey,
    ).toJson();
    session.dispose();

    final plan = await rotation.plan();

    expect([for (final item in plan.held) item.id], [_itemNew]);
    expect(plan.blockers, [(issue: KmRotationIssue.heldItems, space: null)]);
    await expectLater(rotate(), stopsWith(KmRotationIssue.heldItems));
    expect(server.seen, isNot(contains('PUT /account/rotation/items')));
    await expectNothingChanged();
  });

  test('an item that does not open is named, and deleted only over the revision listed', () async {
    final session = account.openSession();
    final crypto = account.itemCrypto(session);
    final sealed = await crypto.sealItem(itemId: _itemNew, revision: 1, kind: 'login', plaintext: Uint8List.fromList(utf8.encode('{}')));
    final garbled = Uint8List(sealed.ciphertext.length);
    await serve(
      crypto,
      KmWireItem(
        id: _itemNew,
        owner: crypto.owner.toWire(),
        kind: 'login',
        format: 'kem1',
        revision: 1,
        keyVersion: 1,
        deleted: false,
        ciphertext: garbled,
        itemKey: sealed.itemKey,
      ),
    );

    final plan = await rotation.plan();

    expect([for (final item in plan.unreadable) (item.id, item.revision)], [(_itemNew, 1)]);
    expect(plan.blockers, [(issue: KmRotationIssue.unreadableItems, space: null)]);
    await expectLater(rotate(), stopsWith(KmRotationIssue.unreadableItems));
    expect(server.seen, isNot(contains('PUT /account/rotation/items')));

    final sync = KmScopeSync(
      connection: testConnection(server.handle, []),
      server: kmTestServer,
      crypto: crypto,
      loadCache: kmCacheStore(values).read,
      saveCache: kmCacheStore(values).write,
    );
    Future<void> delete(String id, int revision) =>
        sync.deleteUnreadable(id, revision: revision, now: DateTime.now().millisecondsSinceEpoch);
    Matcher refused(KmUnreadableProblem problem) => throwsA(isA<KmUnreadableError>().having((e) => e.problem, 'problem', problem));

    await expectLater(delete(_itemNew, 2), refused(KmUnreadableProblem.changed));
    await expectLater(delete(_itemA, 1), refused(KmUnreadableProblem.readable));
    expect(server.seen, isNot(contains('POST /items:batch')));

    await delete(_itemNew, 1);

    expect(server.items[_itemNew]!['deleted'], isTrue);
    expect(server.items[_itemNew]!['revision'], 2);
    expect((await rotation.plan()).blockers, isEmpty);
    session.dispose();
  });

  test('changes made elsewhere under replaced keys are named with what this device holds', () async {
    final session = account.openSession();
    final sync = KmScopeSync(
      connection: testConnection(server.handle, []),
      server: kmTestServer,
      crypto: account.itemCrypto(session),
      loadCache: kmCacheStore(values).read,
      saveCache: kmCacheStore(values).write,
    );
    Future<void> read() async {
      final stored = await kmCacheStore(values).read();
      final work = stored.copy()..cursor = null;
      await sync.read(work, stored, now: DateTime.now().millisecondsSinceEpoch, into: {});
      await kmCacheStore(values).write(work);
    }

    // A note this device reads; the two other items hold no entry, so it has no name for them
    final noteItem = (await serveNote(account.itemCrypto(session))).id;
    server.notKept = [
      {
        'serverId': _device,
        'address': 'https://other.example',
        'count': 2,
        'latest': '2026-12-26T00:00:00Z',
        'items': [_itemA, noteItem],
      },
    ];
    await read();

    expect((await kmCacheStore(values).read()).cursor, 'c1.1766707200', reason: 'kept whole');
    final lost = KmScopeSync.notKeptIn(await kmCacheStore(values).read()).single;
    expect((lost.address, lost.count), ('https://other.example', 2));
    expect(lost.items, [(id: _itemA, entryId: null, name: null), (id: noteItem, entryId: 'router', name: 'Router')]);

    // A server that saw none of them says nothing, which clears nothing
    server.notKept = [];
    await read();
    expect(KmScopeSync.notKeptIn(await kmCacheStore(values).read()).single.count, 2);

    // Dismissed, the same notice stays away when it is served again, until a later change is noted
    final cache = await kmCacheStore(values).read();
    KmScopeSync.forgetNotKeptIn(cache, KmScopeSync.notKeptIn(cache));
    await kmCacheStore(values).write(cache);
    Map<String, Object?> notice(String latest, int count) => {
      'serverId': _device,
      'address': 'https://other.example',
      'count': count,
      'latest': latest,
      'items': [_itemA],
    };
    server.notKept = [notice('2026-12-26T00:00:00Z', 2)];
    await read();
    expect(KmScopeSync.notKeptIn(await kmCacheStore(values).read()), isEmpty);

    server.notKept = [notice('2026-12-27T00:00:00Z', 1)];
    await read();
    expect(KmScopeSync.notKeptIn(await kmCacheStore(values).read()).single.latest, '2026-12-27T00:00:00Z');
    session.dispose();
  });

  test('a vault nothing has listed yet is synced first', () async {
    server.manifest = null;

    await expectLater(rotate(), stopsWith(KmRotationIssue.syncFirst));

    expect(server.installs, isEmpty);
    await expectNothingChanged();
  });

  test('an item said to be older than it is stops the rotation', () async {
    server.items[_itemB] = {...server.items[_itemB]!, 'keyVersion': 0};

    await expectLater(rotate(), throwsA(isA<KmRotationError>().having((e) => e.issue, 'issue', KmRotationIssue.servedOlderItems)));

    expect(server.installs, isEmpty);
    await expectNothingChanged();
  });

  /// A rotation whose spaces have no history this device reads.
  KmRotation inSpaces({ChainAnchor? anchor}) {
    final connection = testConnection(server.handle, []);
    return KmRotation(
      connection: connection,
      values: values,
      changes: KmAccountChanges(connection: connection, opaque: FakeKmOpaque(), argon2: cheapArgon2),
      spaceSync: (space, account) => KmSpaceSync(
        connection: connection,
        server: connection.server,
        account: account,
        space: space,
        loadCache: () async => KmCache(),
        saveCache: (cache) async {},
        loadAnchor: (space) async => anchor,
        loadCompared: (space) async => false,
        saveAnchor: (space, anchor, {bool afterFence = false, bool compared = false}) async {},
        loadRestores: (space) async => const [],
        saveRestore: (space, restore) async {},
      ),
    );
  }

  void oldSpace({required String role, required String otherRole}) {
    server
      ..spaces = 1
      ..spaceList = [
        {
          'space': {'id': _space},
          'member': {'state': 'confirmed'},
        },
      ]
      ..members = [
        {'user': kmTestUser, 'role': role, 'state': 'confirmed'},
        {'user': _device, 'role': otherRole, 'state': 'confirmed'},
      ];
  }

  test('an old space nobody else runs blocks the rotation', () async {
    oldSpace(role: 'owner', otherRole: 'admin');

    final plan = await inSpaces().plan();

    expect(plan.blockers, [(issue: KmRotationIssue.spaceWithoutChain, space: _space)]);
    await expectLater(inSpaces().rotate(const KmRotationRequest(password: _password), prompts()), throwsA(isA<KmRotationError>()));
    expect(server.installs, isEmpty);
  });

  test('an old space another owner runs is confirmed again afterwards, and does not hold the old keys back', () async {
    oldSpace(role: 'admin', otherRole: 'owner');

    final plan = await inSpaces().plan();

    expect(plan.blockers, isEmpty);
    expect(plan.reconfirmSpaces, [_space]);

    final result = await inSpaces().rotate(const KmRotationRequest(password: _password), prompts());

    expect(result.stage, KmRotationStage.done);
    expect(result.reconfirmSpaces, [_space]);
    expect(server.previousKeys, isNull);
  });

  test('a space this device has a history of never counts as one without', () async {
    oldSpace(role: 'admin', otherRole: 'owner');

    final plan = await inSpaces(anchor: ChainAnchor(epoch: 1, links: [Uint8List(32)])).plan();

    expect(plan.blockers, [(issue: KmRotationIssue.spaceUnchecked, space: _space)]);
  });

  test('a space the server leaves out keeps the previous keys', () async {
    server.spaces = 1;

    final result = await inSpaces().rotate(const KmRotationRequest(password: _password), prompts());

    expect(result.stage, KmRotationStage.spacesPending);
    expect(result.issue, KmRotationIssue.spaceUnchecked);
    expect(server.previousKeys, isNotNull);
  });

  test('when someone may have a copy, a space this account can not give new keys is named for its owner', () async {
    oldSpace(role: 'admin', otherRole: 'owner');

    server.hasPasskey = false;
    final result = await inSpaces().rotate(const KmRotationRequest(password: _password, mayBeCopied: true), prompts());

    expect(result.stage, KmRotationStage.done);
    expect(result.spacesToAsk, [_space]);
    expect(await KmRotation.spaceKeysToReplace(values), isFalse);
  });

  test('the previous keys are deleted once no space needs them, with the password', () async {
    final session = account.openSession();
    server.previousKeys = await sealDualPrivateKeys(
      privateKeysKey: session.keys.privateKeysKey,
      accountId: uuidBytes(kmTestUser),
      keyVersion: 0,
      kx1PrivateKey: account.kx1PrivateKey,
      sigPrivateKey: account.sig1PrivateKey,
      sigSuite: SigSuite.fromPublicKeyLength(Sig1.publicKeyLength),
    );
    session.dispose();

    final refused = await rotation.finishSpaces(prompts(), password: 'not the password');

    expect(refused.stage, KmRotationStage.spacesPending);
    expect(refused.issue, KmRotationIssue.wrongPassword);
    expect(server.previousKeys, isNotNull);

    final result = await rotation.finishSpaces(prompts(), password: _password);

    expect(result.stage, KmRotationStage.done);
    expect(server.deletedPrevious!['loginState'], 'LS');
    expect(server.previousKeys, isNull);
  });

  /// Leaves a rotation unfinished: its install never arrives.
  Future<void> leaveUnfinished() async {
    server.fault = _Fault.lostRequest;
    await expectLater(rotate(), throwsA(isA<KmRotationError>()));
  }

  test('finishing keeps the previous keys while a space this device knows is served without its history', () async {
    final session = account.openSession();
    server.previousKeys = await sealDualPrivateKeys(
      privateKeysKey: session.keys.privateKeysKey,
      accountId: uuidBytes(kmTestUser),
      keyVersion: 0,
      kx1PrivateKey: account.kx1PrivateKey,
      sigPrivateKey: account.sig1PrivateKey,
      sigSuite: SigSuite.fromPublicKeyLength(Sig1.publicKeyLength),
    );
    session.dispose();
    oldSpace(role: 'admin', otherRole: 'owner');

    final kept = await inSpaces(anchor: ChainAnchor(epoch: 1, links: [Uint8List(32)])).finishSpaces(prompts(), password: _password);

    expect(kept.stage, KmRotationStage.spacesPending);
    expect(kept.pendingSpaces, [_space]);
    expect(server.previousKeys, isNotNull);

    final result = await inSpaces().finishSpaces(prompts(), password: _password);

    expect(result.stage, KmRotationStage.done);
    expect(server.previousKeys, isNull);
  });

  test('a sign-out keeps an unfinished rotation, and removing the account forgets it', () async {
    await leaveUnfinished();

    kmSignOutKeys.forEach(values.remove);

    expect(await KmRotation.pending(values), isNotNull);
    expect(await KmRotation.pendingSecretKey(values, email: 'other@example.com'), isNull);
    expect(kmAccountKeys, contains(keyKlavidorRotation));
    expect(kmSignOutKeys, isNot(contains(keyKlavidorRotation)));

    await KmRotation.forget(values);

    expect(await KmRotation.pending(values), isNull);
  });

  test('another account\'s unfinished rotation is neither resumed nor written over', () async {
    await leaveUnfinished();
    final kept = await values.load(keyKlavidorRotation);
    await values.save(keyKlavidorAccount, {...account.toJson(), 'accountId': _device});

    expect((await KmRotation.pending(values))!.otherAccount, isTrue);
    await expectLater(rotate(), stopsWith(KmRotationIssue.otherAccount));
    await expectLater(rotation.resume(prompts(), password: _password), stopsWith(KmRotationIssue.otherAccount));
    await expectLater(rotation.abandon(), stopsWith(KmRotationIssue.otherAccount));
    expect(await values.load(keyKlavidorRotation), kept);
  });

  test('a journal nothing here can read is reported and never written over', () async {
    await values.save(keyKlavidorRotation, {'v': 2});

    expect((await KmRotation.pending(values))!.unreadable, isTrue);
    await expectLater(rotate(), stopsWith(KmRotationIssue.unreadableJournal));
    await expectLater(rotation.resume(prompts()), stopsWith(KmRotationIssue.unreadableJournal));
    expect(await values.load(keyKlavidorRotation), {'v': 2});

    expect(await rotation.abandon(), isNull);
    expect(await KmRotation.pending(values), isNull);
  });

  test('a server that serves older keys never drops the new ones', () async {
    await leaveUnfinished();
    server.keyVersion = 0;

    await expectLater(rotation.resume(prompts(), password: _password), stopsWith(KmRotationIssue.keysWentBack));

    expect(await KmRotation.pending(values), isNotNull);
  });

  test('a newer version the server only claims keeps the new keys until a sign-in opens them', () async {
    await leaveUnfinished();
    server.keyVersion = 3;

    final result = await rotation.resume(prompts(), password: _password);

    expect(result.stage, KmRotationStage.signInNeeded);
    expect(await KmRotation.pending(values), isNotNull);

    await values.save(keyKlavidorAccount, {...account.toJson(), 'keyVersion': 3});
    final later = await rotation.resume(prompts(), password: _password);

    expect(later.stage, KmRotationStage.superseded);
    expect(await KmRotation.pending(values), isNull);
  });

  test('dropping a rotation whose install may still be on its way leaves a list that install cannot pass', () async {
    await leaveUnfinished();

    await rotation.abandon();

    expect(server.listsSent, 1);
    final session = account.openSession();
    final manifest = await account
        .itemCrypto(session)
        .verifyManifest(b64urlDecode(server.manifest!['manifest']! as String), b64urlDecode(server.manifest!['signature']! as String));
    expect(manifest.counter, 4);
    expect(manifest.entryFor(uuidBytes(_itemB))!.revision, 4);
    session.dispose();
  });

  test('a rotation finished later still says what it dropped', () async {
    server.fault = _Fault.lostAnswerThenDown;
    final silent = KmRotationPrompts(proof: (use) async => null, confirmSaved: (toSave) async => true);
    await expectLater(rotation.rotate(const KmRotationRequest(password: _password), silent), stopsWith(KmRotationIssue.unconfirmed));
    server.down = false;

    final result = await rotation.resume(silent);

    expect(result.stage, KmRotationStage.done);
    expect(result.droppedPasskeys, [_passkey]);
  });

  test('the new vault key is sealed to each emergency contact whose keys were compared, and to no other', () async {
    final kx = await Kx1.generate();
    final sig = await Sig1.generate();
    final bundle = KeyBundle(accountId: uuidBytes(_device), keyVersion: 1, kx1PublicKey: kx.publicKey, sig1PublicKey: sig.publicKey);
    final signature = await signBundle(bundle, sig.privateKey);
    Map<String, Object?> grant(String id) => {
      'id': id,
      'state': 'confirmed',
      'granteeId': _device,
      'granteeEmail': 'contact@example.com',
      'granteeBundle': b64urlEncode(bundle.bytes),
      'granteeBundleSignature': b64urlEncode(signature),
    };
    server.emergency = [grant(_itemA), grant(_itemB)];

    final plan = await rotation.plan();
    expect(plan.contacts.first.fingerprint, bundle.fingerprintDigits);
    final result = await rotation.rotate(
      KmRotationRequest(password: _password, emergencyKeep: {_itemA: plan.contacts.first.bundle!}),
      prompts(),
    );

    expect(result.stage, KmRotationStage.done);
    expect(result.droppedContacts, 1);
    final body = server.installs.single;
    expect(body['dropEmergency'], [_itemB]);
    final kept = (body['emergency']! as List<Object?>).single! as Map<String, Object?>;
    expect(kept['id'], _itemA);
    final opened = await openBox(
      b64urlDecode(kept['sealedKey']! as String),
      kx.privateKey,
      context: SealContext.emergencyAccess,
      aad: uuidBytes(_device),
    );
    expect(opened, (await held()).rootKey);
  });

  test('an account with a Secret Key keeps it in every new wrap', () async {
    final secretKey = await withSecretKey();

    final result = await rotation.rotate(
      KmRotationRequest(
        password: _password,
        secretKey: KmHeldSecretKey(v2: secretKey),
        newSecretKey: false,
      ),
      prompts(),
    );

    expect(result.stage, KmRotationStage.done);
    expect(result.newSecretKey, isNull);
    expect(result.droppedPasskeys, isEmpty);
    final next = await held();
    final body = server.installs.single;
    final passkey = (body['passkeys']! as List<Object?>).single! as Map<String, Object?>;
    expect(passkey['wrapVersion'], 2);
    await expectLater(
      unwrapRootWithPrf(
        prfOutput: _prfOutput,
        credentialId: _credentialId,
        accountId: uuidBytes(kmTestUser),
        keyVersion: 2,
        wrapped: b64urlDecode(passkey['wrappedKey']! as String),
      ),
      throwsA(isA<Exception>()),
    );
    final session = next.openSession();
    expect(
      await rotationOpenSecretKey(
        userKey: session.keys.userKey,
        accountId: uuidBytes(kmTestUser),
        keyVersion: 2,
        sealed: b64urlDecode(body['sealedSecretKey']! as String),
      ),
      secretKey.bytes,
    );
    session.dispose();
    final authSecret = derive2skdAuthSecretV3(passwordKey: master, secretKey: secretKey.bytes, salt: fakeSalt);
    expect(
      await unwrapRootWithPasswordV3(
        passwordKey: master,
        secretKey: secretKey.bytes,
        exportKey: FakeKmOpaque.exportKey(authSecret),
        accountId: uuidBytes(kmTestUser),
        keyVersion: 2,
        wrapped: b64urlDecode(body['wrappedRootKey']! as String),
      ),
      next.rootKey,
    );
  });

  test('a server that asks for a sign-in without the Secret Key gets no wrap of the new key', () async {
    final secretKey = await withSecretKey();
    server
      ..secretKeyVersion = 0
      ..record = FakeKmOpaque.record(master)
      ..sealedSecretKey = null;

    // The held key is used whatever the server says, so the proof fails at the start
    await expectLater(
      rotation.rotate(
        KmRotationRequest(
          password: _password,
          secretKey: KmHeldSecretKey(v2: secretKey),
          newSecretKey: false,
        ),
        prompts(),
      ),
      stopsWith(KmRotationIssue.wrongPassword),
    );

    expect(server.installs, isEmpty);
    await expectNothingChanged();
  });

  test('an account this device saw use a password is not rotated as one without', () async {
    server.hasPassword = false;

    await expectLater(rotation.rotate(const KmRotationRequest(), prompts()), stopsWith(KmRotationIssue.weakerSignIn));

    expect(server.installs, isEmpty);
    await expectNothingChanged();
  });

  KmRotation pinned(MemoryKmSecretKeyStore pins) {
    final connection = testConnection(server.handle, []);
    return KmRotation(
      connection: connection,
      values: values,
      changes: KmAccountChanges(connection: connection, opaque: FakeKmOpaque(), argon2: cheapArgon2, pins: pins),
      spaceSync: (space, account) => throw UnimplementedError(),
    );
  }

  for (final (name, request) in [
    ('unless the person says not to', const KmRotationRequest(password: _password)),
    (
      'when someone may have a copy, whatever the switch says',
      const KmRotationRequest(password: _password, newSecretKey: false, mayBeCopied: true),
    ),
  ]) {
    test('a new Secret Key is made $name', () async {
      server.features = ['rotation-2', 'secret-key', 'prf-wrap-2'];
      final pins = MemoryKmSecretKeyStore();

      final result = await pinned(pins).rotate(request, prompts());

      expect(result.stage, KmRotationStage.done);
      final secretKey = result.newSecretKey!;
      expect(shown.single.secretKey!.bytes, secretKey.bytes);
      final body = server.installs.single;
      expect(body['secretKeyVersion'], 2);
      expect(body['ticket'], 'T');
      expect(body.containsKey('upload'), isTrue);
      expect(body.containsKey('kdf'), isTrue);
      expect((body['passkeys']! as List<Object?>).single, containsPair('wrapVersion', 2));
      final next = await held();
      final session = next.openSession();
      expect(
        await rotationOpenSecretKey(
          userKey: session.keys.userKey,
          accountId: uuidBytes(kmTestUser),
          keyVersion: 2,
          sealed: b64urlDecode(body['sealedSecretKey']! as String),
        ),
        secretKey.bytes,
      );
      session.dispose();
      expect(await pins.minSecretKeyVersion(testConnection(server.handle, []).server, 'me@example.com'), 2);
      expect(await pins.secretKeyKeyVersion(kmTestServer, kmTestUser), 2);
    });
  }

  test('keys that may be copied are not replaced where the server would lose the passkeys that open the vault', () async {
    for (final features in [
      ['rotation-2'],
      ['rotation-2', 'secret-key'],
      ['rotation-2', 'prf-wrap-2'],
    ]) {
      server.features = features;

      await expectLater(
        rotation.rotate(const KmRotationRequest(password: _password, mayBeCopied: true), prompts()),
        stopsWith(KmRotationIssue.unsupportedServer),
        reason: '$features',
      );
    }

    expect(server.installs, isEmpty);
    expect(await KmRotation.pending(values), isNull);
  });

  test('a copy that may be out keeps no old Secret Key', () async {
    final secretKey = await withSecretKey();
    server.features = ['rotation-2'];

    await expectLater(
      rotation.rotate(
        KmRotationRequest(
          password: _password,
          secretKey: KmHeldSecretKey(v2: secretKey),
          mayBeCopied: true,
        ),
        prompts(),
      ),
      stopsWith(KmRotationIssue.unsupportedServer),
    );

    expect(server.installs, isEmpty);
  });

  test('a server that names no Secret Key in the profile gets the old one into nothing either', () async {
    final secretKey = await withSecretKey();
    server
      ..features = ['rotation-2']
      ..secretKeyVersion = 0;

    await expectLater(
      rotation.rotate(
        KmRotationRequest(
          password: _password,
          secretKey: KmHeldSecretKey(v2: secretKey),
          mayBeCopied: true,
        ),
        prompts(),
      ),
      stopsWith(KmRotationIssue.unsupportedServer),
    );

    expect(server.installs, isEmpty);
    expect(await KmRotation.pending(values), isNull);
  });

  test('an account with no password gets a new Secret Key when a copy may be out, and the old one opens nothing', () async {
    final old = await withSecretKey();
    server
      ..hasPassword = false
      ..secretKeyVersion = 0;
    final passwordless = KmAccount(
      accountId: account.accountId,
      keyVersion: account.keyVersion,
      rootKey: account.rootKey,
      kx1PrivateKey: account.kx1PrivateKey,
      sig1PrivateKey: account.sig1PrivateKey,
      kx1PublicKey: account.kx1PublicKey,
      sig1PublicKey: account.sig1PublicKey,
    );
    await values.save(keyKlavidorAccount, passwordless.toJson());

    final result = await rotation.rotate(
      const KmRotationRequest(mayBeCopied: true),
      KmRotationPrompts(
        proof: (use) async => const KmFreshProof.webauthn({'id': 'key'}),
        confirmSaved: (toSave) async {
          shown.add(toSave);
          return true;
        },
        passkeyPrf: (passkey, input) async => Uint8List.fromList(_prfOutput),
      ),
    );

    expect(result.stage, KmRotationStage.done);
    final secretKey = result.newSecretKey!;
    expect(secretKey.bytes, isNot(old.bytes));
    expect(shown.single.secretKey!.bytes, secretKey.bytes);
    expect(shown.single.kitPieces, isNotNull);
    final body = server.installs.single;
    expect(body.containsKey('upload'), isFalse);
    expect(body.containsKey('wrappedRootKey'), isFalse);
    expect(body.containsKey('loginState'), isFalse);
    expect((body['passkeys']! as List<Object?>).single, containsPair('wrapVersion', 2));
    final next = await held();
    final session = next.openSession();
    expect(
      await rotationOpenSecretKey(
        userKey: session.keys.userKey,
        accountId: uuidBytes(kmTestUser),
        keyVersion: 2,
        sealed: b64urlDecode(body['sealedSecretKey']! as String),
      ),
      secretKey.bytes,
    );
    session.dispose();
  });

  test('dropping keeps the new keys while a server that was sent them serves older ones', () async {
    await leaveUnfinished();
    server
      ..keyVersion = 0
      ..bundle = Uint8List(server.bundle.length);

    await expectLater(rotation.abandon(), stopsWith(KmRotationIssue.keysWentBack));

    expect(await KmRotation.pending(values), isNotNull);
  });

  test('an install that lands while it is being dropped is finished', () async {
    await leaveUnfinished();
    server.onListPut = () {
      server
        ..keyVersion = 2
        ..bundle = b64urlDecode(server.installs.last['publicBundle']! as String);
    };

    final result = await rotation.abandon();

    expect(result!.stage, KmRotationStage.done);
    expect((await held()).keyVersion, 2);
  });

  test('the new keys stay while a late install cannot be ruled out', () async {
    await leaveUnfinished();
    server.listRefused = true;

    await expectLater(rotation.abandon(), stopsWith(KmRotationIssue.unconfirmed));

    expect(await KmRotation.pending(values), isNotNull);
  });

  for (final (name, version, taken) in [('from the same keys', 2, false), ('later', 3, true)]) {
    test('keys another rotation made $name say whether this try may have been taken', () async {
      await leaveUnfinished();
      final other = KmAccount(
        accountId: account.accountId,
        keyVersion: version,
        rootKey: account.rootKey,
        kx1PrivateKey: account.kx1PrivateKey,
        sig1PrivateKey: account.sig1PrivateKey,
        kx1PublicKey: account.kx1PublicKey,
        sig1PublicKey: account.sig1PublicKey,
        opaqueEnrolled: true,
      );
      await values.save(keyKlavidorAccount, other.toJson());

      final result = await rotation.resume(prompts(), password: _password);

      expect(result.stage, KmRotationStage.superseded);
      expect(result.mayHaveBeenInstalled, taken);
    });
  }

  test('a session that ends once the keys are in is said as one to sign in again', () async {
    final session = account.openSession();
    server.previousKeys = await sealDualPrivateKeys(
      privateKeysKey: session.keys.privateKeysKey,
      accountId: uuidBytes(kmTestUser),
      keyVersion: 0,
      kx1PrivateKey: account.kx1PrivateKey,
      sigPrivateKey: account.sig1PrivateKey,
      sigSuite: SigSuite.fromPublicKeyLength(Sig1.publicKeyLength),
    );
    session.dispose();
    server.sessionEndsAt = 'DELETE /account/rotation/previous-keys';

    final result = await rotation.finishSpaces(prompts(), password: _password);

    expect(result.stage, KmRotationStage.spacesPending);
    expect(result.issue, KmRotationIssue.signInAgain);
  });

  test('an item whose key the server damaged is sealed again from what this device holds, and never deleted', () async {
    final session = account.openSession();
    final crypto = account.itemCrypto(session);
    final note = await serveNote(crypto);
    final sync = KmScopeSync(
      connection: testConnection(server.handle, []),
      server: kmTestServer,
      crypto: crypto,
      loadCache: kmCacheStore(values).read,
      saveCache: kmCacheStore(values).write,
    );
    final stored = await kmCacheStore(values).read();
    final work = stored.copy();
    await sync.read(work, stored, now: DateTime.now().millisecondsSinceEpoch, into: {});
    await kmCacheStore(values).write(work);
    server.items[note.id] = {...server.items[note.id]!, 'itemKey': b64urlEncode(Uint8List(note.itemKey!.length))};

    final plan = await rotation.plan();

    expect(plan.unreadable, isEmpty);
    expect(plan.blockers, isEmpty);
    await expectLater(
      sync.deleteUnreadable(note.id, revision: 1, now: DateTime.now().millisecondsSinceEpoch),
      throwsA(isA<KmUnreadableError>().having((e) => e.problem, 'problem', KmUnreadableProblem.readable)),
    );
    session.dispose();

    final result = await rotate();

    expect(result.stage, KmRotationStage.done);
    final next = await held();
    final after = next.openSession();
    final item = KmWireItem.fromJson(server.items[note.id]);
    expect((item.revision, item.deleted), (2, false));
    final text = utf8.decode(await next.itemCrypto(after).openItem(item.toKem1()));
    expect((jsonDecode(text) as Map<String, Object?>)['title'], 'Router');
    after.dispose();
  });

  test('an item said to be under a key nobody has is deleted only as it was shown', () async {
    final session = account.openSession();
    final crypto = account.itemCrypto(session);
    final note = await serveNote(crypto);
    server.items[note.id] = {...server.items[note.id]!, 'keyVersion': 9};

    final plan = await rotation.plan();

    expect([for (final item in plan.unreadable) item.id], [note.id]);
    final sync = KmScopeSync(
      connection: testConnection(server.handle, []),
      server: kmTestServer,
      crypto: crypto,
      loadCache: kmCacheStore(values).read,
      saveCache: kmCacheStore(values).write,
    );
    final now = DateTime.now().millisecondsSinceEpoch;
    await expectLater(
      sync.deleteUnreadable(note.id, revision: 1, hash: 'another', now: now),
      throwsA(isA<KmUnreadableError>().having((e) => e.problem, 'problem', KmUnreadableProblem.changed)),
    );

    await sync.deleteUnreadable(note.id, revision: 1, hash: plan.unreadableHashes[note.id], now: now);

    expect(server.items[note.id]!['deleted'], isTrue);
    session.dispose();
  });

  /// Puts the account in [space], on a server that holds no items of its own, and answers a rotation over both.
  KmRotation withChain(SpaceHome space) {
    server
      ..home = space
      ..items.clear()
      ..manifest = null
      ..spaces = 1
      ..spaceList = [
        {
          'space': {'id': kitSpace},
          'member': {'state': 'confirmed'},
          'chainHead': 'head',
        },
      ];
    final connection = testConnection(server.handle, []);
    return KmRotation(
      connection: connection,
      values: values,
      changes: KmAccountChanges(connection: connection, opaque: FakeKmOpaque(), argon2: cheapArgon2),
      spaceSync: (_, holder) => space.sync(holder, connection),
    );
  }

  test('a space over a real chain moves with the account, and gets new keys after a copy', () async {
    final space = await SpaceHome.create(account: account, shape: KitShape.secondAdmin);

    server.hasPasskey = false;
    final result = await withChain(space).rotate(const KmRotationRequest(password: _password, mayBeCopied: true), prompts());

    expect(result.stage, KmRotationStage.done);
    expect(result.spaceIssues, isEmpty);
    expect(result.spacesToAsk, isEmpty);
    expect(result.finishOnThisDevice, isFalse);
    expect(space.chain.state.member(kmTestUser)!.bundle!.bytes, (await held()).publicBundle.bytes);
    expect(space.chain.state.spaceKeyVersion, 2);
    expect(space.chain.state.collections[kitCollection]!.keyVersion, 2);
    expect(server.previousKeys, isNull);
  });

  test('new space keys whose answer was lost are not replaced twice by finishing', () async {
    final space = await SpaceHome.create(account: account);
    space.loseKeysAnswer = true;
    final replacing = withChain(space);

    server.hasPasskey = false;
    final result = await replacing.rotate(const KmRotationRequest(password: _password, mayBeCopied: true), prompts());

    expect(result.stage, KmRotationStage.spacesPending);
    expect([for (final issue in result.spaceIssues) (issue.space, issue.reason)], [(kitSpace, KmRotationSpaceReason.unreachable)]);
    expect(result.finishOnThisDevice, isTrue);

    final finished = await replacing.finishSpaces(prompts(), password: _password);

    expect(finished.stage, KmRotationStage.done);
    expect(finished.finishOnThisDevice, isFalse);
    expect(space.chain.state.spaceKeyVersion, 2);
    expect(space.chain.state.collections[kitCollection]!.keyVersion, 2);
  });

  test('an item of a space that does not open is named as why its keys were not replaced', () async {
    final space = await SpaceHome.create(account: account);
    space.serveUnreadableItem(_itemNew);

    server.hasPasskey = false;
    final result = await withChain(space).rotate(const KmRotationRequest(password: _password, mayBeCopied: true), prompts());

    expect(result.stage, KmRotationStage.spacesPending);
    final issue = result.spaceIssues.single;
    expect((issue.space, issue.reason), (kitSpace, KmRotationSpaceReason.unreadableItems));
    expect(issue.items, [_itemNew]);
    expect(space.chain.state.spaceKeyVersion, 1);
  });

  test('a marked key of a space the account only reads is named as lost and as an owner to replace', () async {
    final space = await SpaceHome.create(account: account, shape: KitShape.member);
    final replacing = withChain(space);

    expect((await replacing.plan()).spacesLosingKeys, [kitSpace]);

    server.hasPasskey = false;
    final result = await replacing.rotate(const KmRotationRequest(password: _password, mayBeCopied: true), prompts());

    expect(result.stage, KmRotationStage.done);
    expect(result.spacesLosingKeys, [kitSpace]);
    expect(result.spacesToAsk, [kitSpace]);
  });

  test('a protocol 2 password record on a server that names no identity key is refused as a weaker sign-in', () async {
    server.protocol = 2;

    await expectLater(rotate(), stopsWith(KmRotationIssue.weakerSignIn));

    await expectNothingChanged();
  });
}
