@TestOn('vm')
library;

// Making an account (`POST /kem/v1/accounts/register/start` and `/finish`, or `/kem/v2/auth/register/*` for an `opaque2`
// one): what is sent, what stays on the phone, and the answers a person can act on.
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:klavidor_core/crypto/account/argon2id.dart';
import 'package:klavidor_core/crypto/account/bundle.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/keys.dart';
import 'package:klavidor_core/crypto/account/password_wrap.dart';
import 'package:klavidor_core/crypto/account/secret_key.dart';
import 'package:klavidor_core/crypto/account/secret_key_copy.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_register.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'km_account_kit.dart';

KmApi _api(Future<http.Response> Function(http.Request request, Object? body) handler, List<Seen> seen) =>
    testConnection(handler, seen).api;

final _secretKey = KmSecretKeyV2.fromBytes(List.generate(32, (i) => i + 3));

int _strong(String password, List<String> userInputs) => 4;

void main() {
  test('the registration is OPAQUE in two requests, with keys the new password opens', () async {
    final seen = <Seen>[];
    final api = _api((request, body) async {
      if (request.url.path.endsWith('/register/start')) return jsonResponse({'response': b64urlEncode(Uint8List(32))});
      return jsonResponse({'userId': kmTestUser, 'admin': true}, 201);
    }, seen);

    final done = await registerKmAccount(
      api: api,
      server: kmTestServer,
      email: ' me@example.com ',
      name: ' Me ',
      password: 'a long enough password',
      secretKey: _secretKey,
      strength: _strong,
      inviteToken: 'INVITE',
      opaque: FakeKmOpaque(),
      argon2: cheapArgon2,
      newId: () => kmTestUser,
    );

    expect(done, (userId: kmTestUser, admin: true, confirmationRequired: false));
    final start = seen.firstWhere((s) => s.path == '/accounts/register/start').body! as Map<String, Object?>;
    expect(start['email'], 'me@example.com');
    expect(start['inviteToken'], 'INVITE');
    final finish = seen.last.body! as Map<String, Object?>;
    expect(finish['userId'], kmTestUser);
    expect(finish['name'], 'Me');
    expect(finish['inviteToken'], 'INVITE');
    final kdf = finish['kdf']! as Map<String, Object?>;
    final master = await deriveMasterKey('a long enough password', b64urlDecode(kdf['salt']! as String), runner: cheapArgon2);
    final salt = b64urlDecode(kdf['salt']! as String);
    final authSecret = derive2skdAuthSecretV3(passwordKey: master, secretKey: _secretKey.bytes, salt: salt);
    expect(finish['upload'], b64urlEncode(FakeKmOpaque.record(authSecret)), reason: 'the record needs the Secret Key too');
    expect(finish['secretKeyVersion'], 2);
    final root = await unwrapRootWithPasswordV3(
      passwordKey: master,
      secretKey: _secretKey.bytes,
      exportKey: FakeKmOpaque.exportKey(authSecret),
      accountId: uuidBytes(kmTestUser),
      keyVersion: 1,
      wrapped: b64urlDecode(finish['wrappedRootKey']! as String),
    );
    expect(finish.containsKey('sealedSecretKey'), isFalse, reason: 'the server lists no secret-key');
    expect(root, hasLength(rootKeyLength));
    final bundle = KeyBundle.parse(b64urlDecode(finish['publicBundle']! as String));
    expect(uuidText(bundle.accountId), kmTestUser);
    expect(await verifyBundle(bundle, b64urlDecode(finish['bundleSignature']! as String)), isTrue);
    expect(finish.keys.any((key) => key.toLowerCase().contains('password')), isFalse);
    expect(finish.containsKey('opaqueEpoch'), isFalse, reason: 'the server named none, and an older one refuses the field');
  });

  test('the server key the start names is sent back with the finish', () async {
    final seen = <Seen>[];
    final api = _api((request, body) async {
      if (request.url.path.endsWith('/register/start')) {
        return jsonResponse({'response': b64urlEncode(Uint8List(32)), 'opaqueEpoch': 3});
      }
      return jsonResponse({'userId': kmTestUser, 'admin': false}, 201);
    }, seen);

    await registerKmAccount(
      api: api,
      server: kmTestServer,
      email: 'me@example.com',
      name: '',
      password: 'a long enough password',
      secretKey: _secretKey,
      strength: _strong,
      opaque: FakeKmOpaque(),
      argon2: cheapArgon2,
      newId: () => kmTestUser,
    );

    expect((seen.last.body! as Map<String, Object?>)['opaqueEpoch'], 3);
  });

  test('a server that lists secret-key gets a copy of the Secret Key sealed under the root key', () async {
    final seen = <Seen>[];
    final api = _api((request, body) async {
      if (request.url.path.endsWith('/register/start')) return jsonResponse({'response': b64urlEncode(Uint8List(32))});
      if (request.url.path.endsWith('/config')) {
        return jsonResponse({
          'features': ['secret-key'],
        });
      }
      return jsonResponse({'userId': kmTestUser, 'admin': false}, 201);
    }, seen);

    await registerKmAccount(
      api: api,
      server: kmTestServer,
      email: 'me@example.com',
      name: '',
      password: 'a long enough password',
      secretKey: _secretKey,
      strength: _strong,
      opaque: FakeKmOpaque(),
      argon2: cheapArgon2,
      newId: () => kmTestUser,
    );

    final finish = seen.last.body! as Map<String, Object?>;
    final kdf = finish['kdf']! as Map<String, Object?>;
    final salt = b64urlDecode(kdf['salt']! as String);
    final master = await deriveMasterKey('a long enough password', salt, runner: cheapArgon2);
    final authSecret = derive2skdAuthSecretV3(passwordKey: master, secretKey: _secretKey.bytes, salt: salt);
    final root = await unwrapRootWithPasswordV3(
      passwordKey: master,
      secretKey: _secretKey.bytes,
      exportKey: FakeKmOpaque.exportKey(authSecret),
      accountId: uuidBytes(kmTestUser),
      keyVersion: 1,
      wrapped: b64urlDecode(finish['wrappedRootKey']! as String),
    );
    final copy = await openSecretKey(
      rootKey: root,
      accountId: uuidBytes(kmTestUser),
      keyVersion: 1,
      sealed: b64urlDecode(finish['sealedSecretKey']! as String),
    );
    expect(copy, _secretKey);
  });

  test('a short password, or one the estimator scores low, is refused before anything is sent', () async {
    final seen = <Seen>[];
    final api = _api((request, body) async => http.Response('', 404), seen);

    for (final (password, score) in [('elevenchars', 4), ('a long enough password', 2)]) {
      await expectLater(
        registerKmAccount(
          api: api,
          server: kmTestServer,
          email: 'me@example.com',
          name: '',
          password: password,
          secretKey: _secretKey,
          strength: (password, userInputs) => score,
          opaque: FakeKmOpaque(),
          argon2: cheapArgon2,
        ),
        throwsA(isA<KmRegisterError>().having((e) => e.issue, 'issue', KmRegisterIssue.weakPassword)),
      );
    }
    expect(seen, isEmpty);
  });

  test('a server that holds the account back for its link says so', () async {
    final api = _api((request, body) async {
      if (request.url.path.endsWith('/register/start')) return jsonResponse({'response': b64urlEncode(Uint8List(32))});
      return jsonResponse({'userId': kmTestUser, 'admin': false, 'emailConfirmationRequired': true}, 201);
    }, []);

    final done = await registerKmAccount(
      api: api,
      server: kmTestServer,
      email: 'me@example.com',
      name: '',
      password: 'a long enough password',
      secretKey: _secretKey,
      strength: _strong,
      opaque: FakeKmOpaque(),
      argon2: cheapArgon2,
    );
    expect(done.confirmationRequired, isTrue);
  });

  test('closed sign-ups, an address with an account and a refused body are told apart', () async {
    for (final (status, issue) in [
      (403, KmRegisterIssue.signupsClosed),
      (409, KmRegisterIssue.accountExists),
      (422, KmRegisterIssue.refused),
    ]) {
      final api = _api((request, body) async {
        if (request.url.path.endsWith('/config')) return jsonResponse({'features': <String>[]});
        return http.Response('{}', status, headers: {'content-type': 'application/problem+json'});
      }, []);
      await expectLater(
        registerKmAccount(
          api: api,
          server: kmTestServer,
          email: 'me@example.com',
          name: '',
          password: 'a long enough password',
          secretKey: _secretKey,
          strength: _strong,
          opaque: FakeKmOpaque(),
          argon2: cheapArgon2,
        ),
        throwsA(isA<KmRegisterError>().having((e) => e.issue, 'issue', issue).having((e) => e.sent, 'sent', isFalse)),
        reason: 'status $status',
      );
    }
  });

  test('a refusal of the request that makes the account says that it had gone out', () async {
    final api = _api((request, body) async {
      if (request.url.path.endsWith('/register/start')) return jsonResponse({'response': b64urlEncode(Uint8List(32))});
      if (request.url.path.endsWith('/config')) return jsonResponse({'features': <String>[]});
      return http.Response('{}', 409, headers: {'content-type': 'application/problem+json'});
    }, []);

    await expectLater(
      registerKmAccount(
        api: api,
        server: kmTestServer,
        email: 'me@example.com',
        name: '',
        password: 'a long enough password',
        secretKey: _secretKey,
        strength: _strong,
        opaque: FakeKmOpaque(),
        argon2: cheapArgon2,
      ),
      throwsA(isA<KmRegisterError>().having((e) => e.issue, 'issue', KmRegisterIssue.accountExists).having((e) => e.sent, 'sent', isTrue)),
    );
  });

  group('on a server that offers opaque2', () {
    late FakeServerKeys keys;
    setUpAll(() async {
      keys = await FakeServerKeys.create(epochs: const [2, 1]);
    });

    Future<http.Response> Function(http.Request, Object?) server({bool signIn = true, String? refuses, Uint8List? identity}) =>
        (request, body) async {
          final path = request.url.path;
          if (path.endsWith('/config')) {
            return jsonResponse({
              'features': ['opaque2', 'secret-key'],
            });
          }
          if (path.endsWith('/auth/prelogin')) {
            return jsonResponse({
              'kdf': {'memoryKib': 65536, 'iterations': 3, 'parallelism': 4, 'salt': b64urlEncode(fakeSalt)},
              'secretKeyVersion': 0,
              ...signIn ? keys.prelogin() : {'opaqueEpoch': 2, 'authProtocolVersion': 1},
              if (identity != null) 'serverIdentityPublic': b64urlEncode(identity),
            });
          }
          if (refuses != null && path.endsWith('/kem/v2/auth/register/$refuses')) {
            return http.Response(
              '{"type":"urn:kemlock:problem:opaque2-not-offered","status":400}',
              400,
              headers: {'content-type': 'application/problem+json'},
            );
          }
          if (path.endsWith('/kem/v2/auth/register/start')) {
            return jsonResponse({'epoch': 2, 'sealedOprfResp': b64urlEncode(Uint8List(60)), 'response': b64urlEncode(Uint8List(60))});
          }
          if (path.endsWith('/accounts/register/start')) return jsonResponse({'response': b64urlEncode(Uint8List(32))});
          return jsonResponse({'userId': kmTestUser, 'admin': false}, 201);
        };

    Future<KmRegistered> register(List<Seen> seen, Future<http.Response> Function(http.Request, Object?) handler, {Uint8List? pinned}) =>
        registerKmAccount(
          api: _api(handler, seen),
          server: kmTestServer,
          email: 'me@example.com',
          name: '',
          password: 'a long enough password',
          secretKey: _secretKey,
          strength: _strong,
          opaque: FakeKmOpaque(),
          opaque2: FakeKmOpaque2(),
          pinnedOpaque2ServerKey: pinned,
          argon2: cheapArgon2,
          newId: () => kmTestUser,
        );

    Map<String, Object?> sentTo(List<Seen> seen, String path) => seen.firstWhere((s) => s.path == path).body! as Map<String, Object?>;

    test('makes an opaque2 account under the active epoch, with its sealed Secret Key', () async {
      final seen = <Seen>[];
      await register(seen, server());

      final start = sentTo(seen, '/kem/v2/auth/register/start');
      expect(start['epoch'], 2);
      final finish = sentTo(seen, '/kem/v2/auth/register/finish');
      final kdf = finish['kdf']! as Map<String, Object?>;
      final salt = b64urlDecode(kdf['salt']! as String);
      final master = await deriveMasterKey('a long enough password', salt, runner: cheapArgon2);
      final authSecret = derive2skdAuthSecretV3(passwordKey: master, secretKey: _secretKey.bytes, salt: salt);
      expect(finish['upload'], b64urlEncode(FakeKmOpaque2.record(authSecret)));
      expect(finish['opaqueEpoch'], 2);
      expect(finish['secretKeyVersion'], 2);
      expect(finish.containsKey('sealedSecretKey'), isTrue);
      expect(seen.any((s) => s.path.startsWith('/accounts/register')), isFalse);
    });

    test('makes an opaque1 account where the administrator turned opaque2 off, at the start or the finish', () async {
      for (final at in ['start', 'finish']) {
        final seen = <Seen>[];
        await register(seen, server(refuses: at));
        expect(sentTo(seen, '/accounts/register/finish')['secretKeyVersion'], 2, reason: at);
      }
    });

    test('makes an opaque1 account where the server cannot sign an opaque2 one in', () async {
      final seen = <Seen>[];
      await register(seen, server(signIn: false));
      expect(seen.any((s) => s.path.startsWith('/kem/v2/')), isFalse);
      expect(seen.any((s) => s.path == '/accounts/register/finish'), isTrue);
    });

    test('a server that names another identity key than the remembered one gets nothing of the password', () async {
      final seen = <Seen>[];
      await expectLater(
        register(seen, server(), pinned: Uint8List.fromList(keys.identity.publicKey)..[0] ^= 1),
        throwsA(isA<KmRegisterError>().having((e) => e.issue, 'issue', KmRegisterIssue.serverChanged)),
      );
      expect(seen.any((s) => s.path.contains('register')), isFalse);
    });
  });

  test('sign-ups are open unless the config says they are not, and a new link is asked for the address', () async {
    final seen = <Seen>[];
    var open = false;
    final api = _api((request, body) async {
      if (request.url.path.endsWith('/config')) return jsonResponse({'signupsAllowed': open});
      return http.Response('', 202);
    }, seen);

    expect(await kmSignupsOpen(api, kmTestServer), isFalse);
    open = true;
    expect(await kmSignupsOpen(api, kmTestServer), isTrue);
    await resendKmConfirmation(api, kmTestServer, ' me@example.com ');
    expect(seen.last.path, '/accounts/confirm-email/resend');
    expect(seen.last.body, {'email': 'me@example.com'});
  });
}
