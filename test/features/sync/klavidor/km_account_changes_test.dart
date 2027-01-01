@TestOn('vm')
library;

// The account's own changes (`crates/klavidor-api-kem/src/routes/profile.rs`, `account.rs`): each proves the password again as
// the end of a fresh OPAQUE login, makes a new record under the new keys, and wraps the same root key again.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:klavidor_core/crypto/account/argon2id.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/password_wrap.dart';
import 'package:klavidor_core/crypto/account/secret_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_account_changes.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_secret_key_store.dart';
import 'package:klavidor_core/features/sync/klavidor/km_session.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'km_account_kit.dart';

const _tokens = {
  'accessToken': 'new-access',
  'refreshToken': 'new-refresh',
  'expiresIn': 600,
  'refreshExpiresIn': 86400,
  'userId': kmTestUser,
  'deviceId': '22222222-2222-4222-8222-222222222222',
};

KmProfile _profile({bool twoStep = false, int secretKeyVersion = 0, int authProtocolVersion = 1}) => KmProfile(
  userId: kmTestUser,
  email: 'me@example.com',
  twoStep: twoStep,
  mail: true,
  secretKeyVersion: secretKeyVersion,
  authProtocolVersion: authProtocolVersion,
);

int _strong(String password, List<String> userInputs) => 4;

void main() {
  late List<Seen> seen;
  late List<KmSession> saved;
  late Uint8List record;
  late KmAccountChanges changes;
  late MemoryKmSecretKeyStore pins;
  var preloginSecretKeyVersion = 0;
  var loseAnswer = false;
  String? refusal;
  String? waiting;

  Future<http.Response> server(http.Request request, Object? body) async {
    final route = '${request.method} ${request.url.path.replaceFirst('/kem/v1', '')}';
    final map = body is Map<String, Object?> ? body : const <String, Object?>{};
    switch (route) {
      case 'POST /auth/prelogin':
        return jsonResponse({
          'kdf': {'memoryKib': 65536, 'iterations': 3, 'parallelism': 4, 'salt': b64urlEncode(fakeSalt)},
          'secretKeyVersion': preloginSecretKeyVersion,
          'authProtocolVersion': 1,
        });
      case 'POST /auth/opaque/start':
        return jsonResponse({'response': b64urlEncode(FakeKmOpaque.response(record)), 'loginState': 'LS'});
      case 'POST /account/credentials/start':
        return jsonResponse({'response': b64urlEncode(Uint8List(32)), 'ticket': 'TICKET'});
      case 'PUT /account/password':
        if (loseAnswer) throw http.ClientException('the answer was lost');
        if (refusal case final slug?) {
          return jsonResponse({'type': 'urn:kemlock:problem:$slug', 'title': slug, 'status': 403}, 403);
        }
        return jsonResponse({'tokens': map['signOutOthers'] == true ? _tokens : null});
      case 'GET /config':
        return jsonResponse({
          'server': 'kemlock-server',
          'serverId': '00000000-0000-4000-8000-000000000001',
          'domain': 'km.example',
          'version': '0.6.0',
          'apiVersions': ['v1'],
          'features': <String>[],
          'setup': 'complete',
        });
      case 'POST /account/email':
        if (loseAnswer) throw http.ClientException('the answer was lost');
        return jsonResponse({'pendingEmail': map['email'], 'expiresAt': '2026-12-08T10:00:00Z'});
      case 'DELETE /account':
        return http.Response('', 204);
      case 'PATCH /account/profile':
        return jsonResponse({});
      case 'GET /account/profile':
        return jsonResponse({
          'userId': kmTestUser,
          'email': 'me@example.com',
          'twoStep': true,
          'mail': true,
          'name': 'Me',
          'pendingEmail': ?waiting,
        });
      case 'DELETE /account/email':
        return http.Response('', 204);
      default:
        return http.Response('', 404);
    }
  }

  setUp(() async {
    seen = [];
    saved = [];
    preloginSecretKeyVersion = 0;
    refusal = null;
    waiting = null;
    pins = MemoryKmSecretKeyStore();
    record = FakeKmOpaque.record(await deriveMasterKey('old password 12', fakeSalt, runner: cheapArgon2));
    changes = KmAccountChanges(
      connection: testConnection(server, seen, saved: saved),
      opaque: FakeKmOpaque(),
      pins: pins,
      argon2: cheapArgon2,
    );
  });

  test('the profile is read, with what may change', () async {
    final profile = await changes.profile();

    expect(profile.email, 'me@example.com');
    expect(profile.name, 'Me');
    expect(profile.twoStep, isTrue);
    expect(profile.authProtocolVersion, 1);
    expect(profile.hasSecretKey, isFalse);
  });

  test('a new master password proves the old one, registers a record and wraps the same root key', () async {
    final account = testAccount();

    await changes.changePassword(
      profile: _profile(),
      account: account,
      current: 'old password 12',
      next: 'new password 34',
      strength: _strong,
    );

    final put = seen.firstWhere((s) => s.method == 'PUT').body! as Map<String, Object?>;
    expect(put['loginState'], 'LS');
    expect(put['finalization'], b64urlEncode(FakeKmOpaque.finalization(record)));
    expect(put['ticket'], 'TICKET');
    expect(put['signOutOthers'], isTrue);
    expect(put.containsKey('proof'), isFalse);
    expect(put.containsKey('secretKeyVersion'), isFalse, reason: 'a password-only account sends none, as the web vault does');
    final kdf = put['kdf']! as Map<String, Object?>;
    final master = await deriveMasterKey('new password 34', b64urlDecode(kdf['salt']! as String), runner: cheapArgon2);
    expect(put['upload'], b64urlEncode(FakeKmOpaque.record(master)));
    final root = await unwrapRootWithPassword(
      masterKey: master,
      exportKey: FakeKmOpaque.exportKey(master),
      accountId: uuidBytes(account.accountId),
      keyVersion: 1,
      wrapped: b64urlDecode(put['wrappedRootKey']! as String),
    );
    expect(root, account.rootKey);
  });

  test('signing the others out keeps this device\'s new tokens before the call returns', () async {
    await changes.changePassword(
      profile: _profile(),
      account: testAccount(),
      current: 'old password 12',
      next: 'new password 34',
      strength: _strong,
    );
    expect(saved.single.tokens.access, 'new-access');
    expect(saved.single.tokens.refresh, 'new-refresh');

    saved.clear();
    await changes.changePassword(
      profile: _profile(),
      account: testAccount(),
      current: 'old password 12',
      next: 'new password 34',
      strength: _strong,
      signOutOthers: false,
    );
    expect(saved, isEmpty);
  });

  test('after changing the password with signOutOthers, the next call sends the new access token', () async {
    final authHeaders = <String?>[];
    Future<http.Response> handler(http.Request request, Object? body) async {
      if (request.url.path.endsWith('/account/profile')) {
        authHeaders.add(request.headers['Authorization']);
      }
      return server(request, body);
    }

    final live = KmAccountChanges(
      connection: testConnection(handler, seen, saved: saved),
      opaque: FakeKmOpaque(),
      pins: pins,
      argon2: cheapArgon2,
    );

    await live.changePassword(
      profile: _profile(),
      account: testAccount(),
      current: 'old password 12',
      next: 'new password 34',
      strength: _strong,
    );
    expect(live.connection.session.tokens.access, 'new-access');
    expect(live.connection.session.tokens.refresh, 'new-refresh');

    // The change itself read the profile, still with the old token
    authHeaders.clear();
    await live.profile();
    expect(authHeaders, ['DPoP new-access']);
    expect(seen.any((s) => s.path == '/auth/token'), isFalse);
  });

  test('a change whose answer is lost says it may have been made', () async {
    loseAnswer = true;
    addTearDown(() => loseAnswer = false);

    await expectLater(
      changes.changePassword(
        profile: _profile(),
        account: testAccount(),
        current: 'old password 12',
        next: 'new password 34',
        strength: _strong,
      ),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.unconfirmed)),
    );
  });

  for (final (status, slug, header) in [
    (408, 'request-timeout', null),
    (504, 'request-timeout', null),
    (500, 'internal', null),
    (401, 'invalid-dpop-proof', 'DPoP error="invalid_dpop_proof"'),
    (401, 'unauthorized', 'DPoP error="invalid_token"'),
    (401, 'session-ended', null),
    (503, 'account-busy', null),
  ]) {
    test('a password change answered $status $slug may have been made', () async {
      final answered = KmAccountChanges(
        connection: testConnection((request, body) async {
          if (request.method != 'PUT') return server(request, body);
          return http.Response(
            jsonEncode({'type': 'urn:kemlock:problem:$slug', 'title': slug}),
            status,
            headers: {'content-type': 'application/problem+json', 'www-authenticate': ?header},
          );
        }, seen),
        opaque: FakeKmOpaque(),
        pins: pins,
        argon2: cheapArgon2,
      );

      await expectLater(
        answered.changePassword(
          profile: _profile(),
          account: testAccount(),
          current: 'old password 12',
          next: 'new password 34',
          strength: _strong,
        ),
        throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.unconfirmed)),
      );
      expect(seen.where((s) => s.method == 'PUT'), hasLength(1));
    });
  }

  for (final (name, held) in [('are the ones sent', true), ('are not', false), ('can\'t be read', null)]) {
    test('a password change answered that the account moved on, where the keys $name', () async {
      String? sent;
      final moved = KmAccountChanges(
        connection: testConnection((request, body) async {
          if (request.method == 'PUT') {
            sent = (body! as Map<String, Object?>)['wrappedRootKey']! as String;
            return jsonResponse({'type': 'urn:kemlock:problem:account-changed'}, 409);
          }
          if (request.url.path.endsWith('/account/keys')) {
            if (held == null) return jsonResponse({'type': 'urn:kemlock:problem:account-busy'}, 503);
            return jsonResponse({'keyVersion': 1, 'wrappedRootKey': held ? sent : b64urlEncode(Uint8List(60))});
          }
          return server(request, body);
        }, seen),
        opaque: FakeKmOpaque(),
        pins: pins,
        argon2: cheapArgon2,
      );
      Future<void> change() => moved.changePassword(
        profile: _profile(),
        account: testAccount(),
        current: 'old password 12',
        next: 'new password 34',
        strength: _strong,
      );

      switch (held) {
        case true:
          await change();
        case false:
          await expectLater(change(), throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.stale)));
        case null:
          await expectLater(change(), throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.unconfirmed)));
      }
    });
  }

  test('an address change with a lost answer leaves the earlier one held too', () async {
    await pins.pinAddressChange(kmTestServer, 'earlier@example.com', secretKeyVersion: 2, authProtocolVersion: 1);
    loseAnswer = true;
    addTearDown(() => loseAnswer = false);

    await expectLater(
      changes.requestEmailChange(
        profile: const KmProfile(userId: kmTestUser, email: 'me@example.com', mail: true, pendingEmail: 'earlier@example.com'),
        account: testAccount(),
        newEmail: 'new@example.com',
        current: 'old password 12',
      ),
      throwsA(isA<KmError>()),
    );

    expect(await pins.minSecretKeyVersion(kmTestServer, 'earlier@example.com'), 2);
  });

  test('a wrong current password stops before anything is registered', () async {
    await expectLater(
      changes.changePassword(profile: _profile(), account: testAccount(), current: 'not it', next: 'new password 34', strength: _strong),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.wrongPassword)),
    );
    expect(seen.any((s) => s.path == '/account/credentials/start'), isFalse);
    expect(seen.any((s) => s.method == 'PUT'), isFalse);
  });

  test('an account with a second step needs a fresh proof, which goes with the change', () async {
    await expectLater(
      changes.changePassword(
        profile: _profile(twoStep: true),
        account: testAccount(),
        current: 'old password 12',
        next: 'new password 34',
        strength: _strong,
      ),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.proofNeeded)),
    );
    expect(seen, isEmpty);

    await changes.changePassword(
      profile: _profile(twoStep: true),
      account: testAccount(),
      current: 'old password 12',
      next: 'new password 34',
      strength: _strong,
      proof: ' 123456 ',
    );
    expect((seen.firstWhere((s) => s.method == 'PUT').body! as Map<String, Object?>)['proof'], '123456');
  });

  test('an account with a Secret Key is refused without it, and a protocol this version does not know is not changed', () async {
    await expectLater(
      changes.changePassword(
        profile: _profile(secretKeyVersion: 1),
        account: testAccount(),
        current: 'old password 12',
        next: 'new password 34',
        strength: _strong,
      ),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.secretKeyRequired)),
    );
    await expectLater(
      changes.changePassword(
        profile: _profile(authProtocolVersion: 3),
        account: testAccount(),
        current: 'old password 12',
        next: 'new password 34',
        strength: _strong,
      ),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.unsupported)),
    );
    expect(seen.where((s) => s.method == 'PUT'), isEmpty);
  });

  test('a proof uses the Secret Key this phone holds, whatever prelogin says', () async {
    final held = KmHeldSecretKey(v1: KmSecretKey.generate());
    preloginSecretKeyVersion = 0;
    record = FakeKmOpaque.record(
      derive2skdAuthSecret(
        passwordKey: await deriveMasterKey('old password 12', fakeSalt, runner: cheapArgon2),
        secretKey: held.v1!.bytes,
        salt: fakeSalt,
      ),
    );

    final proof = await changes.proveCurrent(_profile(secretKeyVersion: 1), 'old password 12', secretKey: held);

    expect(proof.secretKeyVersion, 1);
  });

  test('a profile that says no Secret Key after this phone saw one is refused, in the proof and in the new record', () async {
    await pins.pinSecretKeyVersion(kmTestServer, 'me@example.com', 1);
    final held = KmHeldSecretKey(v1: KmSecretKey.generate());

    await expectLater(
      changes.proveCurrent(_profile(), 'old password 12'),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.secretKeyRequired)),
    );
    expect(seen.any((s) => s.path == '/auth/opaque/start'), isFalse);

    // A profile that lies: the new record is refused, nothing is registered
    await expectLater(
      changes.newCredential(_profile(), testAccount(), 'new password 34', secretKey: held, provedSecretKeyVersion: 1),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.downgrade)),
    );
    expect(seen.any((s) => s.path == '/account/credentials/start'), isFalse);
  });

  test('a short or weak new password is refused before anything is asked of the server', () async {
    for (final (next, score) in [('elevenchars', 4), ('new password 34', 2)]) {
      await expectLater(
        changes.changePassword(
          profile: _profile(),
          account: testAccount(),
          current: 'old password 12',
          next: next,
          strength: (password, userInputs) => score,
        ),
        throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.weakPassword)),
      );
    }
    expect(seen, isEmpty);
  });

  test('a new record is made at the version the password was proved with, and a profile that says less is refused (H1)', () async {
    final held = KmHeldSecretKey(v1: KmSecretKey.generate());
    preloginSecretKeyVersion = 1;
    record = FakeKmOpaque.record(
      derive2skdAuthSecret(
        passwordKey: await deriveMasterKey('old password 12', fakeSalt, runner: cheapArgon2),
        secretKey: held.v1!.bytes,
        salt: fakeSalt,
      ),
    );
    final proof = await changes.proveCurrent(_profile(secretKeyVersion: 1), 'old password 12', secretKey: held);
    expect(proof.secretKeyVersion, 1);

    await expectLater(
      changes.newCredential(_profile(), testAccount(), 'new password 34', secretKey: held, provedSecretKeyVersion: proof.secretKeyVersion),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.downgrade)),
    );

    final credential = await changes.newCredential(
      _profile(secretKeyVersion: 1),
      testAccount(),
      'new password 34',
      secretKey: held,
      provedSecretKeyVersion: proof.secretKeyVersion,
    );
    expect(credential['secretKeyVersion'], 1);
    expect(await pins.minSecretKeyVersion(kmTestServer, 'me@example.com'), 1, reason: 'a verified proof is pinned, as a sign-in pins');
  });

  test('an auth protocol lower than the phone pinned is a downgrade (H1)', () async {
    await pins.pinAuthProtocolVersion(kmTestServer, 'me@example.com', 2);

    await expectLater(
      changes.proveCurrent(_profile(), 'old password 12'),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.downgrade)),
    );
    await expectLater(
      changes.newCredential(_profile(), testAccount(), 'new password 34'),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.downgrade)),
    );
    expect(seen.map((s) => s.path).toSet(), {'/account/profile'}, reason: 'nothing but the profile is asked');
  });

  test('a 401 for a request that carries a login state is a wrong password and is not run again (L4)', () async {
    final refusing = KmAccountChanges(
      connection: testConnection((request, body) async {
        if (request.method == 'PUT') return jsonResponse({'type': 'unauthorized'}, 401);
        return server(request, body);
      }, seen),
      opaque: FakeKmOpaque(),
      pins: pins,
      argon2: cheapArgon2,
    );

    await expectLater(
      refusing.changePassword(
        profile: _profile(),
        account: testAccount(),
        current: 'old password 12',
        next: 'new password 34',
        strength: _strong,
      ),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.wrongPassword)),
    );

    expect(seen.where((s) => s.method == 'PUT'), hasLength(1), reason: 'the used login state is not spent a second time');
    expect(seen.any((s) => s.path == '/auth/token'), isFalse, reason: 'no token was renewed for it');
  });

  test('the held Secret Keys are wiped when the work is done (L2)', () {
    final v1 = KmSecretKey.generate();
    final v2 = KmSecretKeyV2.generate();
    final held = KmHeldSecretKey(v1: v1, v2: v2);

    held.wipeKeys();

    expect(v1.bytes.every((b) => b == 0), isTrue);
    expect(v2.bytes.every((b) => b == 0), isTrue);
    const KmHeldSecretKey().wipeKeys();
  });

  test('which bodies carry a login state or fresh proof', () {
    expect(kmCarriesLoginState({'loginState': 'LS', 'finalization': 'x'}), isTrue);
    expect(
      kmCarriesLoginState({
        'proof': {
          'password': {'loginState': 'LS'},
        },
      }),
      isTrue,
    );
    expect(
      kmCarriesLoginState({
        'proof': {
          'webauthn': {'id': 'cred-1'},
        },
      }),
      isTrue,
    );
    expect(
      kmCarriesLoginState({
        'proof': {'code': '123456'},
      }),
      isTrue,
    );
    expect(kmCarriesLoginState({'proof': '123456'}), isTrue);
    expect(kmCarriesLoginState({'proof': '   '}), isFalse);
    expect(kmCarriesLoginState({'proof': <String, Object?>{}}), isFalse);
    expect(kmCarriesLoginState({'name': 'Me'}), isFalse);
    expect(kmCarriesLoginState(null), isFalse);
  });

  test('a change does not put another Secret Key on an account that has one', () async {
    final held = KmSecretKeyV2.generate();
    record = FakeKmOpaque.record(
      derive2skdAuthSecretV3(
        passwordKey: await deriveMasterKey('old password 12', fakeSalt, runner: cheapArgon2),
        secretKey: held.bytes,
        salt: fakeSalt,
      ),
    );
    Future<void> change({int profileVersion = 0}) => changes.changePassword(
      profile: _profile(secretKeyVersion: profileVersion),
      account: testAccount(),
      current: 'old password 12',
      next: 'old password 12',
      strength: _strong,
      secretKey: KmHeldSecretKey(v2: held),
      newSecretKey: KmSecretKeyV2.generate(),
    );
    final refused = throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.otherSecretKey));

    // By the proof alone, whatever the profile says
    await expectLater(change(), refused);
    expect(seen.where((s) => s.path == '/account/credentials/start' || s.method == 'PUT'), isEmpty);

    // And before anything is asked, by the profile
    seen.clear();
    await expectLater(change(profileVersion: 2), refused);
    expect(seen, isEmpty);
  });

  test('a proof the server did not take is said as that, not as a wrong password', () async {
    refusal = 'proof-refused';

    await expectLater(
      changes.changePassword(
        profile: _profile(twoStep: true),
        account: testAccount(),
        current: 'old password 12',
        next: 'new password 34',
        strength: _strong,
        proof: '000000',
      ),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.proofRefused)),
    );
  });

  test('the pins of an address change count at once, also with no answer, and go when it is taken back', () async {
    final held = KmSecretKeyV2.generate();
    record = FakeKmOpaque.record(
      derive2skdAuthSecretV3(
        passwordKey: await deriveMasterKey('old password 12', fakeSalt, runner: cheapArgon2),
        secretKey: held.bytes,
        salt: fakeSalt,
      ),
    );
    loseAnswer = true;
    addTearDown(() => loseAnswer = false);

    await expectLater(
      changes.requestEmailChange(
        profile: _profile(secretKeyVersion: 2),
        account: testAccount(),
        newEmail: 'new@example.com',
        current: 'old password 12',
        secretKey: KmHeldSecretKey(v2: held),
      ),
      throwsA(isA<KmError>()),
    );
    expect(await pins.minSecretKeyVersion(kmTestServer, 'new@example.com'), 2);

    waiting = 'new@example.com';
    await changes.cancelEmailChange();
    expect(await pins.minSecretKeyVersion(kmTestServer, 'new@example.com'), 0);

    // An address's own pins are never taken off with a change
    await pins.pinSecretKeyVersion(kmTestServer, 'new@example.com', 1);
    await pins.pinAddressChange(kmTestServer, 'new@example.com', secretKeyVersion: 2, authProtocolVersion: 2);
    await pins.dropAddressChangePins(kmTestServer, 'new@example.com');
    expect(await pins.minSecretKeyVersion(kmTestServer, 'new@example.com'), 1);
    expect(await pins.minAuthProtocolVersion(kmTestServer, 'new@example.com'), 1);
  });

  test('a new address registers the record under it and waits for its link', () async {
    final change = await changes.requestEmailChange(
      profile: _profile(),
      account: testAccount(),
      newEmail: ' New@Example.com ',
      current: 'old password 12',
    );

    expect(change.pendingEmail, 'new@example.com');
    expect(change.expiresAt, DateTime.utc(2026, 12, 8, 10));
    final start = seen.firstWhere((s) => s.path == '/account/credentials/start').body! as Map<String, Object?>;
    expect(start['email'], 'new@example.com');
    final post = seen.firstWhere((s) => s.method == 'POST' && s.path == '/account/email').body! as Map<String, Object?>;
    expect(post['email'], 'new@example.com');
    expect(post['ticket'], 'TICKET');
  });

  test('a new address is held to the proof\'s Secret Key version before its link is opened', () async {
    final held = KmSecretKeyV2.generate();
    record = FakeKmOpaque.record(
      derive2skdAuthSecretV3(
        passwordKey: await deriveMasterKey('old password 12', fakeSalt, runner: cheapArgon2),
        secretKey: held.bytes,
        salt: fakeSalt,
      ),
    );

    await changes.requestEmailChange(
      profile: _profile(secretKeyVersion: 2),
      account: testAccount(),
      newEmail: 'new@example.com',
      current: 'old password 12',
      secretKey: KmHeldSecretKey(v2: held),
    );

    expect(await pins.minSecretKeyVersion(kmTestServer, 'new@example.com'), 2);
  });

  test('erasing the account sends the password proof and the second step\'s proof', () async {
    await expectLater(
      changes.deleteAccount(profile: _profile(twoStep: true), password: 'old password 12'),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.proofNeeded)),
    );

    await changes.deleteAccount(profile: _profile(twoStep: true), password: 'old password 12', proof: '654321');

    final delete = seen.firstWhere((s) => s.method == 'DELETE');
    expect(delete.path, '/account');
    expect(delete.body, {'loginState': 'LS', 'finalization': b64urlEncode(FakeKmOpaque.finalization(record)), 'proof': '654321'});
  });

  test('a wrong password for the erasure erases nothing', () async {
    await expectLater(
      changes.deleteAccount(profile: _profile(), password: 'guess'),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.wrongPassword)),
    );
    expect(seen.where((s) => s.method == 'DELETE'), isEmpty);
  });

  test('the link of an address change is opened with no session', () async {
    final email = await KmAccountChanges.confirmEmail(
      KmApi(
        MockClient((request) async {
          expect(request.headers.containsKey('authorization'), isFalse);
          expect(request.url.path, '/kem/v1/account/email/confirm');
          return jsonResponse({'email': 'new@example.com'});
        }),
      ),
      kmTestServer,
      ' TOKEN ',
    );
    expect(email, 'new@example.com');
  });

  test('the name is set, and a failing server is the server\'s error', () async {
    await changes.rename(' Me ');
    expect(seen.single.body, {'name': 'Me'});

    final failing = KmAccountChanges(
      connection: testConnection((request, body) async => http.Response('', 500), seen, saved: saved),
      opaque: FakeKmOpaque(),
      pins: pins,
      argon2: cheapArgon2,
    );
    await expectLater(failing.cancelEmailChange(), throwsA(isA<KmError>()));
  });
}
