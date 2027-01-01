@TestOn('vm')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/keccak.dart';
import 'package:klavidor_core/crypto/ml_dsa_provider.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_device_proof.dart';
import 'package:klavidor_core/features/sync/klavidor/km_dpop.dart';
import 'package:klavidor_core/features/sync/klavidor/km_session.dart';
import 'package:klavidor_core/features/sync/sync.dart' show SyncProblem, problemOf;
import 'package:test/test.dart';

import '../../../crypto/account/server_vectors.dart';
import '../../../crypto/vectors.dart';

/// A second key held in memory, as a client's store keeps one: the first made wins.
class _Store implements KmSecondKeyStore {
  Uint8List? seed;
  var made = 0;
  var busy = false;

  /// The keys it opened, each on a seed of its own, as a client's store opens them.
  final opened = <KmSoftwarePqDeviceKey>[];

  KmPqDeviceKey _open() {
    final key = KmSoftwarePqDeviceKey(Uint8List.fromList(seed!));
    opened.add(key);
    return key;
  }

  @override
  Future<KmPqDeviceKey?> read() async {
    if (busy) throw const KmSecondKeyBusy('locked');
    return seed == null ? null : _open();
  }

  @override
  Future<KmPqDeviceKey?> readOrMake() async {
    if (busy) throw const KmSecondKeyBusy('locked');
    if (seed == null) {
      made++;
      seed = KmSoftwarePqDeviceKey.newSeed();
    }
    return _open();
  }
}

/// A key that is found gone only when it is asked to sign, as a hardware key can be.
class _GoneKey implements KmPqDeviceKey {
  final _key = KmSoftwarePqDeviceKey(KmSoftwarePqDeviceKey.newSeed());

  @override
  String get protection => _key.protection;

  @override
  Future<Uint8List> publicKey() => _key.publicKey();

  @override
  Future<Uint8List> sign(Uint8List message) async => throw const KmSecondKeyGone();
}

class _GoneStore implements KmSecondKeyStore {
  final key = _GoneKey();

  @override
  Future<KmPqDeviceKey?> read() async => key;

  @override
  Future<KmPqDeviceKey?> readOrMake() async => key;
}

var _servers = 0;

/// A server that answers its config, and every other request with the next of [answers], else with new tokens.
class _Server {
  _Server({this.features = const [kmDeviceProofFeature]});

  /// Its own address, since what a config said is kept by address.
  final url = Uri.parse('https://proof-${_servers++}.example.com');

  List<String> features;
  final answers = <http.Response>[];
  final requests = <http.Request>[];
  var _tokens = 0;

  late final client = MockClient((request) async {
    if (request.url.path == '/kem/v1/config') {
      return _json(200, {
        'server': 'kemlock-server',
        'apiVersions': ['v1'],
        'serverId': 's',
        'domain': url.host,
        'version': '1',
        'features': features,
        'setup': 'complete',
      });
    }
    requests.add(request);
    if (answers.isNotEmpty) return answers.removeAt(0);
    _tokens++;
    return _json(200, {'accessToken': 'access-$_tokens', 'refreshToken': _refresh(_tokens), 'expiresIn': 600, 'refreshExpiresIn': 6000});
  });
}

http.Response _json(int status, Object body) => http.Response(jsonEncode(body), status, headers: {'content-type': 'application/json'});

http.Response _problem(int status, String slug) => _json(status, {'type': 'urn:kemlock:problem:$slug'});

/// A refresh token as the server makes them: 32 bytes, base64url.
String _refresh(int number) => b64urlEncode(Uint8List(32)..[0] = number);

Map<String, Object?> _body(http.Request request) => jsonDecode(request.body) as Map<String, Object?>;

/// Whether [request] carries a second proof of [purpose] over its own DPoP proof and [subject]; the hash of its key.
String _checkProof(http.Request request, KmDeviceProofPurpose purpose, List<int> subject) {
  final proof = _body(request)['deviceProof']! as Map<String, Object?>;
  expect(proof.keys, unorderedEquals(['publicKey', 'signature']));
  final publicKey = b64urlDecode(proof['publicKey']! as String);
  final signature = b64urlDecode(proof['signature']! as String);
  expect(publicKey.length, 2592);
  expect(signature.length, 4627);
  final message = kmDeviceProofMessage(purpose, request.headers['DPoP']!, subject);
  expect(mlDsa.verify(MlDsaLevel.l87, publicKey, message, signature), isTrue);
  return kmSecondKeyHash(publicKey);
}

KmSession _session({String? secondKey}) => KmSession(
  userId: 'u',
  deviceId: 'd',
  tokens: KmTokens(access: 'access-0', refresh: _refresh(0), accessExpiresAt: 0, refreshExpiresAt: 1 << 40),
  extra: {kmSecondKeyMember: ?secondKey},
);

void main() {
  late DeviceKey key;
  setUp(() => key = SoftwareDeviceKey.generate());

  test('the server vectors: the message, the key, its hash and the signature', () {
    for (final c in readServerCases('device-proof.json')) {
      final purpose = KmDeviceProofPurpose.values.singleWhere((p) => p.number == c['purpose']);
      final seed = fromHex(c['mldsa_seed']! as String);
      final message = kmDeviceProofMessage(purpose, c['proof']! as String, fromHex(c['subject']! as String));
      expect(message, fromHex(c['message']! as String), reason: '${c['name']} message');
      final publicKey = mlDsa.publicKeyFromSeed(MlDsaLevel.l87, seed);
      expect(publicKey, fromHex(c['public_key']! as String), reason: '${c['name']} public key');
      expect(b64urlDecode(kmSecondKeyHash(publicKey)), fromHex(c['key_hash']! as String), reason: '${c['name']} hash');
      final signature = fromHex(c['signature']! as String);
      expect(mlDsa.sign(MlDsaLevel.l87, seed, message, randomness: Uint8List(32)), signature, reason: '${c['name']} signature');
      expect(mlDsa.verify(MlDsaLevel.l87, publicKey, message, signature), isTrue);
    }
  }, skip: serverVectorSkip('device-proof.json'));

  test('the message is 88 bytes: the label, the purpose and two hashes', () {
    final message = kmDeviceProofMessage(KmDeviceProofPurpose.refresh, 'a.b.c', [1, 2]);
    expect(message.length, 88);
    expect(ascii.decode(message.sublist(0, 23)), 'kemlock/v1/device-proof');
    expect(message[23], 2);
    expect(message.sublist(24, 56), sha3_256(ascii.encode('a.b.c')));
    expect(message.sublist(56), sha3_256([1, 2]));
  });

  test('only the routes of the table take a proof, each over its decoded subject', () {
    expect(kmDeviceProofAsk('POST', '/kem/v2/auth/sign-in/start', {'loginState': 'AQID'}), isNull);
    final value = b64urlEncode([1, 2, 3]);
    KmDeviceProofAsk? ask(String route, Map<String, Object?> body) => kmDeviceProofAsk('POST', route, body);
    for (final route in ['/kem/v1/auth/opaque/finish', '/kem/v2/auth/login/finish']) {
      expect(ask(route, {'loginState': value})!.purpose, KmDeviceProofPurpose.signIn, reason: route);
    }
    expect(ask('/kem/v1/auth/sso/finish', {'code': value})!.subject, [1, 2, 3]);
    for (final route in [
      '/kem/v1/auth/passkey/verify',
      '/kem/v1/auth/device/verify',
      '/kem/v1/auth/two-factor',
      '/kem/v1/auth/two-factor/email',
      '/kem/v1/auth/two-factor/webauthn',
      '/kem/v1/auth/two-factor/recovery',
    ]) {
      expect(ask(route, {'challenge': value})!.purpose, KmDeviceProofPurpose.signIn, reason: route);
    }
    expect(ask('/kem/v1/auth/token', {'refreshToken': value})!.purpose, KmDeviceProofPurpose.refresh);
    expect(ask('/kem/v1/auth/device-key/verify', {'challenge': value})!.purpose, KmDeviceProofPurpose.deviceKeySignIn);

    const id = '00112233-4455-6677-8899-aabbccddeeff';
    final approval = ask('/kem/v1/devices/approvals/$id', {'decision': 'approve', 'sealedKey': value})!;
    expect(approval.purpose, KmDeviceProofPurpose.approval);
    expect(approval.subject, [...uuidBytes(id), 1, 2, 3]);
    expect(ask('/kem/v1/devices/approvals/$id', {'decision': 'deny'}), isNull);

    for (final route in ['/kem/v1/auth/two-factor/email/send', '/kem/v1/auth/device/challenge', '/kem/v1/auth/opaque/start']) {
      expect(ask(route, {'challenge': value, 'loginState': value}), isNull, reason: route);
    }
  });

  test('a refresh enrols the device, and the same key signs after a restart', () async {
    final server = _Server();
    final store = _Store();
    var saved = _session();
    KmConnection connection() => KmConnection(
      api: KmApi(server.client, proofs: KmDpop(key, second: store)),
      server: server.url,
      session: saved,
      save: (next) async => saved = next,
    );

    await connection().renewIfDue();

    final first = server.requests.single;
    final hash = _checkProof(first, KmDeviceProofPurpose.refresh, b64urlDecode(_refresh(0)));
    expect(saved.extra[kmSecondKeyMember], hash);
    // The P-256 key is the one it was
    final header = jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(first.headers['DPoP']!.split('.').first))));
    expect((header as Map<String, Object?>)['jwk'], key.publicJwk);

    saved = KmSession(
      userId: saved.userId,
      deviceId: saved.deviceId,
      tokens: KmTokens(access: 'a', refresh: saved.tokens.refresh, accessExpiresAt: 0, refreshExpiresAt: 1 << 40),
      extra: saved.extra,
    );
    await connection().renewIfDue();

    expect(_checkProof(server.requests.last, KmDeviceProofPurpose.refresh, b64urlDecode(_refresh(1))), hash);
    expect(store.made, 1);
  });

  test('two renewals at once end with one key', () async {
    final server = _Server();
    final store = _Store();
    var saved = _session();
    final api = KmApi(server.client, proofs: KmDpop(key, second: store));
    final holder = KmSessionHolder(saved, save: (next) async => saved = next, load: () async => saved);
    KmConnection connection() => KmConnection.shared(api: api, server: server.url, holder: holder);

    await Future.wait([connection().renewIfDue(), connection().renewIfDue()]);

    expect(server.requests, hasLength(1));
    expect(store.made, 1);
  });

  test('nothing is sent to a server that does not list the feature', () async {
    final server = _Server(features: const []);
    final store = _Store();
    await KmApi(server.client, proofs: KmDpop(key, second: store)).refresh(server.url, _refresh(0));

    expect(_body(server.requests.single).keys, isNot(contains('deviceProof')));
    expect(store.made, 0);
  });

  test('a lost key asks for a sign-in and sends nothing', () async {
    final server = _Server();
    final store = _Store();
    final connection = KmConnection(
      api: KmApi(server.client, proofs: KmDpop(key, second: store)),
      server: server.url,
      session: _session(secondKey: 'the-key-that-was'),
      save: (_) async {},
    );

    await expectLater(
      connection.renewIfDue(),
      throwsA(
        isA<KmError>().having((e) => e.problem, 'problem', KmProblem.sessionEnded).having((e) => e.reason, 'reason', kmDeviceKeyLost),
      ),
    );
    expect(server.requests, isEmpty);
    expect(store.made, 0);
  });

  test('a key that can not be used just now keeps the session, and no refresh goes without it', () async {
    final server = _Server();
    final store = _Store()..busy = true;
    final connection = KmConnection(
      api: KmApi(server.client, proofs: KmDpop(key, second: store)),
      server: server.url,
      session: _session(secondKey: 'enrolled'),
      save: (_) async {},
    );

    await expectLater(
      connection.renewIfDue(),
      throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.server).having((e) => e.slug, 'slug', kmDeviceKeyBusy)),
    );
    expect(server.requests, isEmpty);
  });

  test('a key found gone while signing asks for a sign-in and sends nothing', () async {
    final server = _Server();
    final store = _GoneStore();
    final connection = KmConnection(
      api: KmApi(server.client, proofs: KmDpop(key, second: store)),
      server: server.url,
      session: _session(secondKey: kmSecondKeyHash(await store.key.publicKey())),
      save: (_) async {},
    );

    await expectLater(
      connection.renewIfDue(),
      throwsA(
        isA<KmError>().having((e) => e.problem, 'problem', KmProblem.sessionEnded).having((e) => e.reason, 'reason', kmDeviceKeyLost),
      ),
    );
    expect(server.requests, isEmpty);
  });

  test('a key that stays busy is offered a new sign-in, and the session stays', () async {
    final server = _Server();
    final api = KmApi(server.client, proofs: KmDpop(key, second: _Store()..busy = true)..secondKeyHash = 'enrolled');
    final problems = <SyncProblem>[];

    for (var i = 0; i < kmDeviceKeyBusyTries; i++) {
      await api.refresh(server.url, _refresh(0)).then((_) {}, onError: (Object e) => problems.add(problemOf(e)));
    }

    expect(problems, [...List.filled(kmDeviceKeyBusyTries - 1, SyncProblem.deviceKeyBusy), SyncProblem.deviceKeyRefused]);
    expect(server.requests, isEmpty);
  });

  test('a refused second key offers a sign-in without ending the session', () {
    for (final slug in ['device-proof-invalid', 'device-proof-required']) {
      expect(problemOf(KmError(KmProblem.server, status: 401, slug: slug)), SyncProblem.deviceKeyRefused, reason: slug);
    }
  });

  test('the seeds opened for a request are wiped after it', () async {
    final server = _Server();
    final store = _Store();

    await KmApi(server.client, proofs: KmDpop(key, second: store)).refresh(server.url, _refresh(0));

    expect(store.opened, isNotEmpty);
    for (final opened in store.opened) {
      expect(opened.seed, everyElement(0));
      await expectLater(opened.sign(Uint8List(88)), throwsStateError);
    }
  });

  test('a 400 sends the request once more without the proof', () async {
    final server = _Server()..answers.add(_problem(400, 'invalid-request'));
    final api = KmApi(server.client, proofs: KmDpop(key, second: _Store()));

    await api.refresh(server.url, _refresh(0));

    expect(server.requests, hasLength(2));
    expect(_body(server.requests.first).keys, contains('deviceProof'));
    expect(_body(server.requests.last).keys, isNot(contains('deviceProof')));
  });

  test('told 400 with the proof and required without it, the client stops and keeps the session', () async {
    final server = _Server()..answers.addAll([_problem(400, 'invalid-request'), _problem(401, kmDeviceProofRequired)]);
    final api = KmApi(server.client, proofs: KmDpop(key, second: _Store()));

    await expectLater(
      api.refresh(server.url, _refresh(0)),
      throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.server).having((e) => e.slug, 'slug', kmDeviceProofRequired)),
    );
    expect(server.requests, hasLength(2));
  });

  test('a server that asks for the proof gets it, once', () async {
    final server = _Server(features: const []);
    final store = _Store()..seed = KmSoftwarePqDeviceKey.newSeed();
    final api = KmApi(server.client, proofs: KmDpop(key, second: store));
    await api.config(server.url);
    // The server was updated since its config was read
    server.features = const [kmDeviceProofFeature];
    server.answers.add(_problem(401, kmDeviceProofRequired));

    await api.refresh(server.url, _refresh(0));

    expect(server.requests, hasLength(2));
    expect(_body(server.requests.first).keys, isNot(contains('deviceProof')));
    _checkProof(server.requests.last, KmDeviceProofPurpose.refresh, b64urlDecode(_refresh(0)));
  });

  test('a signature the server refuses is made again once, and the session stays', () async {
    final server = _Server()..answers.addAll([_problem(401, kmDeviceProofInvalid), _problem(401, kmDeviceProofInvalid)]);
    final connection = KmConnection(
      api: KmApi(server.client, proofs: KmDpop(key, second: _Store())),
      server: server.url,
      session: _session(),
      save: (_) async {},
    );

    await expectLater(
      connection.renewIfDue(),
      throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.server).having((e) => e.slug, 'slug', kmDeviceProofInvalid)),
    );
    expect(server.requests, hasLength(2));
  });

  test('another key at the server asks for a sign-in, unless another tab has other tokens', () async {
    final server = _Server()..answers.add(_problem(401, kmDeviceProofMismatch));
    final api = KmApi(server.client, proofs: KmDpop(key, second: _Store()));
    final session = _session();
    final alone = KmConnection(api: api, server: server.url, session: session, save: (_) async {});

    await expectLater(
      alone.renewIfDue(),
      throwsA(
        isA<KmError>().having((e) => e.problem, 'problem', KmProblem.sessionEnded).having((e) => e.reason, 'reason', kmDeviceKeyLost),
      ),
    );

    server.answers.add(_problem(401, kmDeviceProofMismatch));
    final elsewhere = session.withTokens(
      KmTokens(access: 'other', refresh: _refresh(9), accessExpiresAt: 1 << 40, refreshExpiresAt: 1 << 40),
    );
    var reads = 0;
    final holder = KmSessionHolder(session, save: (_) async {}, load: () async => ++reads == 1 ? session : elsewhere);

    await KmConnection.shared(api: api, server: server.url, holder: holder).renewIfDue();

    expect(holder.session.tokens.access, 'other');
  });

  test('a sign-in signs its own state, and the session remembers the key', () async {
    // As the server answers a sign-in: the tokens are under `tokens`
    final server = _Server()
      ..answers.add(
        _json(200, {
          'status': 'signed_in',
          'tokens': {'accessToken': 'access-1', 'refreshToken': _refresh(1)},
        }),
      );
    final proofs = KmDpop(key, second: _Store());
    final state = b64urlEncode(List<int>.filled(48, 7));

    await KmApi(server.client, proofs: proofs).call('POST', server.url, '/auth/opaque/finish', body: {'loginState': state});

    final hash = _checkProof(server.requests.single, KmDeviceProofPurpose.signIn, b64urlDecode(state));
    expect(kmWithSecondKey(_session(), proofs).extra[kmSecondKeyMember], hash);
  });

  group('the combined sign-in of both protocols', () {
    final state = b64urlEncode(List<int>.filled(48, 7));

    Future<Map<String, Object?>?> finish(_Server server, KmDpop proofs) => KmApi(
      server.client,
      proofs: proofs,
    ).call('POST', server.url, '/kem/v2/auth/sign-in/finish', body: {'loginState': state}, root: true);

    http.Response signedIn() => _json(200, {
      'status': 'signed_in',
      'tokens': {'accessToken': 'access-1', 'refreshToken': _refresh(1)},
    });

    test('signs its login state', () async {
      final server = _Server()..answers.add(signedIn());
      final proofs = KmDpop(key, second: _Store());

      await finish(server, proofs);

      expect(proofs.secondKeyHash, _checkProof(server.requests.single, KmDeviceProofPurpose.signIn, b64urlDecode(state)));
    });

    test('sends none to a server that does not list the feature', () async {
      final server = _Server(features: const [])..answers.add(signedIn());

      await finish(server, KmDpop(key, second: _Store()));

      expect(_body(server.requests.single).keys, isNot(contains('deviceProof')));
    });

    test('goes without the proof after a 400', () async {
      final server = _Server()..answers.addAll([_problem(400, 'invalid-request'), signedIn()]);
      final proofs = KmDpop(key, second: _Store());

      await finish(server, proofs);

      expect([for (final request in server.requests) _body(request).containsKey('deviceProof')], [true, false]);
      expect(proofs.secondKeyHash, isNull);
    });

    test('sends the proof to a server that asks for it', () async {
      final server = _Server(features: const []);
      final api = KmApi(server.client, proofs: KmDpop(key, second: _Store()));
      await api.config(server.url);
      server.features = const [kmDeviceProofFeature];
      server.answers.addAll([_problem(401, kmDeviceProofRequired), signedIn()]);
      // A sign-in under way has a key: the one the server's answer asks for
      final store = _Store()..seed = KmSoftwarePqDeviceKey.newSeed();

      await finish(server, KmDpop(key, second: store));

      expect([for (final request in server.requests) _body(request).containsKey('deviceProof')], [false, true]);
    });

    test('signs once more when the signature is refused, then says so', () async {
      final server = _Server()..answers.addAll([_problem(401, kmDeviceProofInvalid), _problem(401, kmDeviceProofInvalid)]);

      await expectLater(
        finish(server, KmDpop(key, second: _Store())),
        throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.server).having((e) => e.slug, 'slug', kmDeviceProofInvalid)),
      );
      expect(server.requests, hasLength(2));
    });

    test('goes without the proof while the key is busy, as a sign-in does', () async {
      final server = _Server()..answers.add(signedIn());

      await finish(server, KmDpop(key, second: _Store()..busy = true));

      expect(_body(server.requests.single).keys, isNot(contains('deviceProof')));
    });
  });

  test('a step that asks for a second step remembers nothing', () async {
    final server = _Server()..answers.add(_json(200, {'status': 'two_factor_required'}));
    final proofs = KmDpop(key, second: _Store());

    await KmApi(server.client, proofs: proofs).call('POST', server.url, '/auth/two-factor', body: {'challenge': 'AQID'});

    expect(proofs.secondKeyHash, isNull);
  });
}
