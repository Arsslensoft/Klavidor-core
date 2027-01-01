@TestOn('vm')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/prf_wrap.dart';
import 'package:klavidor_core/crypto/account/sealed_box.dart';
import 'package:klavidor_core/crypto/account/secret_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_account.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_approvals.dart';
import 'package:klavidor_core/features/sync/klavidor/km_auth_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_dpop.dart';
import 'package:klavidor_core/features/sync/klavidor/km_passkey.dart';
import 'package:klavidor_core/features/sync/klavidor/km_session.dart';
import 'package:klavidor_core/features/sync/klavidor/km_signin.dart';
import 'package:klavidor_core/features/sync/klavidor/km_trust.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';

const _password = 'correct horse battery staple';
const _email = 'me@example.com';
const _device = KmDeviceInfo(name: 'Klavidor on Pixel 9', kind: 'kemlock-android');

late KmTestAccount _account;

({KmSignIn signIn, SoftwareDeviceKey key}) _signIn(
  FakeKlavidorAccountServer server, {
  KmDeviceInfo device = _device,
  KmSecretKeyV2? secretKey,
  Uri? url,
}) {
  final key = SoftwareDeviceKey.generate();
  final signIn = KmSignIn(
    api: KmApi(server.client, proofs: KmDpop(key)),
    server: url ?? FakeKlavidorServer.url,
    device: device,
    opaque: FakeKmOpaque(),
    deviceKey: const {'protection': 'software'},
    secretKeyV2: secretKey,
    argon2: cheapArgon2,
  );
  return (signIn: signIn, key: key);
}

Future<FakeKlavidorAccountServer> _opaqueServer() async {
  final server = FakeKlavidorAccountServer(userId: _account.userId);
  await server.registerOpaque(_password, _account);
  return server;
}

/// The paths the server was sent requests for, in order.
List<String> _paths(FakeKlavidorServer server) => [for (final request in server.requests) request.url.path.replaceFirst('/kem/v1', '')];

KmSignedIn _signedIn(KmSignInStep step) => step as KmSignedIn;

void main() {
  setUpAll(() async {
    _account = await KmTestAccount.create('00000000-0000-4000-8000-000000000001');
  });

  group('the ways in', () {
    test('reads the server\'s config, then the email\'s ways', () async {
      final server = await _opaqueServer();
      final methods = await _signIn(server).signIn.ways(_email);
      expect(methods.password, isTrue);
      expect(methods.sso, isFalse);
      expect(_paths(server), ['/config', '/auth/methods']);
    });

    test('a server that is not a Klavidor Server is an address problem, and the email is never sent', () async {
      final server = await _opaqueServer();
      server.respond = (request) async => http.Response('{"hello":"world"}', 200, headers: {'content-type': 'application/json'});
      await expectLater(
        _signIn(server).signIn.ways(_email),
        throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.address)),
      );
      expect(server.requests.map((r) => r.url.path), ['/kem/v1/config']);
    });

    test('SSO and its provider come from the methods answer', () async {
      final server = await _opaqueServer();
      server.methods = {
        'methods': ['sso', 'password'],
        'sso': {'providerName': 'Example Co'},
        'ssoRequired': true,
      };
      final methods = await _signIn(server).signIn.ways(_email);
      expect(methods.sso, isTrue);
      expect(methods.ssoProvider, 'Example Co');
      expect(methods.ssoRequired, isTrue);
    });
  });

  group('the master password through OPAQUE', () {
    test('signs in, opens the root key, and no request carried the password or a hash', () async {
      final server = await _opaqueServer();
      final (:signIn, key: _) = _signIn(server);
      final done = _signedIn(await signIn.password(_email, _password));
      expect(done.account!.rootKey, _account.root);
      expect(done.account!.accountId, _account.userId);
      expect(done.account!.opaqueEnrolled, isTrue);
      expect(done.session.userId, _account.userId);
      expect(done.session.deviceKey, {'protection': 'software'});
      // The salt and settings come first, so the master key exists before KE1
      expect(_paths(server).take(2), ['/auth/prelogin', '/auth/opaque/start']);
      for (final request in server.requests) {
        expect(request.body, isNot(contains(_password)));
      }
    });

    test('a wrong password is "wrong email or password", with no second try for the server to count', () async {
      final server = await _opaqueServer();
      await expectLater(
        _signIn(server).signIn.password(_email, 'not the password'),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.wrongPassword)),
      );
      expect(server.opaqueStarts, 1);
      expect(_paths(server), isNot(contains('/auth/opaque/finish')), reason: 'the phone stops at the server\'s proof');
    });

    test('a space that requires SSO is not a wrong password: the 403 comes after the proof, and says SSO', () async {
      final server = await _opaqueServer();
      server.ssoRequiredSpace = '5c9d0e1f-1111-4222-8333-444455556666';
      Object? caught;
      try {
        await _signIn(server).signIn.password(_email, _password);
      } on KmError catch (e) {
        caught = e;
      }

      expect(caught, isA<KmError>().having((e) => e.problem, 'problem', KmProblem.ssoRequired));
      expect((caught! as KmError).spaceId, '5c9d0e1f-1111-4222-8333-444455556666');
      expect(_paths(server), contains('/auth/opaque/finish'), reason: 'only after the caller proved who they are');
      final failure = kmSignInFailure(caught);
      expect(failure, isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.ssoRequired));
      expect((failure as KmSignInError).detail, '5c9d0e1f-1111-4222-8333-444455556666');
    });

    for (final (slug, issue) in [
      ('account-disabled', KmSignInIssue.accountDisabled),
      ('account-being-deleted', KmSignInIssue.accountBeingDeleted),
      ('email-not-confirmed', KmSignInIssue.emailNotConfirmed),
    ]) {
      test('the right password of an account the server refuses is not a wrong one: $slug', () async {
        final server = await _opaqueServer();
        server.refusal = slug;
        await expectLater(
          _signIn(server).signIn.password(_email, _password),
          throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', issue)),
        );
      });
    }

    test('a passkey the server does not know is not a wrong password', () async {
      final server = await _opaqueServer();
      server.passkeyKnown = false;
      await expectLater(
        kmPasskeySignIn(_signIn(server).signIn, _FakeAsserter(), _email, Uint8List(32)),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.passkeyRejected)),
      );
    });

    test('each way the server refuses single sign-on has a name of its own', () {
      KmSignInIssue? of(String slug, int status, KmProblem problem) =>
          switch (kmSignInFailure(KmError(problem, status: status, slug: slug))) {
            KmSignInError(:final issue) => issue,
            _ => null,
          };
      expect(of('sso-state-invalid', 400, KmProblem.server), KmSignInIssue.ssoFailed);
      expect(of('sso-provider-failed', 502, KmProblem.server), KmSignInIssue.ssoFailed);
      expect(of('sso-not-configured', 404, KmProblem.server), KmSignInIssue.ssoNotConfigured);
      expect(of('sso-token-refused', 401, KmProblem.auth), KmSignInIssue.ssoTokenRefused);
      expect(of('sso-email-not-verified', 403, KmProblem.auth), KmSignInIssue.ssoEmailNotVerified);
      expect(of('sso-domain-not-verified', 403, KmProblem.auth), KmSignInIssue.ssoDomainNotVerified);
      expect(of('sso-linking-off', 403, KmProblem.auth), KmSignInIssue.ssoLinkingOff);
      expect(of('sso-no-account', 403, KmProblem.auth), KmSignInIssue.ssoNoAccount);
      expect(of('unauthorized', 401, KmProblem.auth), isNull);
    });

    test('any other failure is left as it is', () {
      const other = KmError(KmProblem.auth, status: 403);
      expect(kmSignInFailure(other), same(other));
    });

    test('an Argon2id memory of 2 GiB stops before any work, and before anything is sent to OPAQUE', () async {
      final server = await _opaqueServer();
      server.memoryKib = 2 * 1024 * 1024;
      await expectLater(
        _signIn(server).signIn.password(_email, _password),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.kdfBounds)),
      );
      expect(_paths(server), ['/auth/prelogin']);
    });

    test('less than 64 MiB stops before any work', () async {
      final server = await _opaqueServer();
      server.memoryKib = 64 * 1024 - 1;
      await expectLater(
        _signIn(server).signIn.password(_email, _password),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.kdfBounds)),
      );
      expect(_paths(server), ['/auth/prelogin']);
    });

    test('too few passes or lanes, or too many, is outside the bounds too', () async {
      for (final (passes, lanes) in [(2, 4), (11, 4), (3, 3), (3, 17)]) {
        final server = await _opaqueServer();
        server
          ..iterations = passes
          ..parallelism = lanes;
        await expectLater(
          _signIn(server).signIn.password(_email, _password),
          throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.kdfBounds)),
          reason: 'passes $passes, lanes $lanes',
        );
      }
    });
  });

  group('a second step', () {
    test('an authenticator code finishes the sign-in', () async {
      final server = await _opaqueServer();
      server.secondStep = ['totp'];
      final (:signIn, key: _) = _signIn(server);
      final step = await signIn.password(_email, _password);
      expect(step, isA<KmSecondStep>());
      expect((step as KmSecondStep).methods, ['totp', 'recovery']);
      final done = _signedIn(await signIn.secondStep('totp', '123456'));
      expect(done.account!.rootKey, _account.root);
    });

    test('a wrong code is refused by the server', () async {
      final server = await _opaqueServer();
      server.secondStep = ['totp'];
      final (:signIn, key: _) = _signIn(server);
      await signIn.password(_email, _password);
      await expectLater(signIn.secondStep('totp', '000000'), throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.auth)));
    });

    test('methods the phone can\'t answer are named, and the recovery code is always offered after the others', () async {
      final server = await _opaqueServer();
      server.secondStep = ['duo', 'webauthn', 'email', 'totp', 'yubikey', 'email'];
      final step = await _signIn(server).signIn.password(_email, _password);
      expect((step as KmSecondStep).methods, ['webauthn', 'email', 'totp', 'recovery']);
      expect(step.unsupported, ['duo', 'yubikey']);
    });

    test('an account that offers only what the phone can\'t answer can still use its recovery code', () async {
      final server = await _opaqueServer();
      server.secondStep = ['duo'];
      final (:signIn, key: _) = _signIn(server);
      final step = await signIn.password(_email, _password);
      expect((step as KmSecondStep).methods, ['recovery']);
      expect(step.unsupported, ['duo']);
      final done = _signedIn(await signIn.secondStep('recovery', server.recoveryCode));
      expect(done.account!.rootKey, _account.root);
      expect(_paths(server), contains('/auth/two-factor/recovery'));
    });

    test('a list with no method at all (mail off) still owes a second step answered by the recovery code', () async {
      final server = await _opaqueServer();
      server.secondStep = [];
      final (:signIn, key: _) = _signIn(server);
      final step = await signIn.password(_email, _password);
      expect((step as KmSecondStep).methods, ['recovery']);
      expect(step.unsupported, isEmpty);
      await expectLater(
        signIn.secondStep('recovery', 'not the code'),
        throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.auth)),
      );
      final done = _signedIn(await signIn.secondStep('recovery', server.recoveryCode));
      expect(done.account!.rootKey, _account.root);
    });

    test('a method the phone can\'t answer is still refused when it is answered anyway', () async {
      final server = await _opaqueServer();
      server.secondStep = ['duo'];
      final (:signIn, key: _) = _signIn(server);
      await signIn.password(_email, _password);
      await expectLater(
        signIn.secondStep('duo', 'x'),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.webVaultOnly)),
      );
    });

    test('an emailed code is mailed by the server on request, then answers the step', () async {
      final server = await _opaqueServer();
      server.secondStep = ['email'];
      final (:signIn, key: _) = _signIn(server);
      final step = await signIn.password(_email, _password);
      expect((step as KmSecondStep).methods, ['email', 'recovery']);
      expect(server.emailsSent, 0);
      await signIn.sendEmailCode();
      await signIn.sendEmailCode();
      expect(server.emailsSent, 2, reason: 'a second request mails a new code');
      final done = _signedIn(await signIn.secondStep('email', server.emailCode));
      expect(done.account!.rootKey, _account.root);
    });

    test('a security key answers the step with the credential it signed for the options of its own route', () async {
      final server = await _opaqueServer();
      server.secondStep = ['webauthn'];
      final (:signIn, key: _) = _signIn(server);
      final step = await signIn.password(_email, _password);
      expect((step as KmSecondStep).methods, ['webauthn', 'recovery']);
      final asserter = _FakeAsserter();
      final done = _signedIn(await kmSecurityKeySecondStep(signIn, asserter, Uint8List(32)));
      expect(done.account!.rootKey, _account.root);
      expect(asserter.asked.single.rpId, 'kem.example.com');
      expect(asserter.asked.single.credentialIds.single, b64urlDecode(FakeKlavidorAccountServer.securityKeyId));
      expect(asserter.asked.single.userVerification, 'discouraged');
      expect(server.securityKeyAnswers.single['id'], FakeKlavidorAccountServer.securityKeyId);
      // The PRF output a key gave is wiped, not sent
      expect(asserter.prf, everyElement(0));
      expect(jsonEncode(server.securityKeyAnswers.single), isNot(contains('prf')));
    });

    test('a step that comes too late says to start again, whichever way it is answered', () async {
      final server = await _opaqueServer();
      server.secondStep = ['totp', 'email', 'webauthn'];
      final (:signIn, key: _) = _signIn(server);
      await signIn.password(_email, _password);
      server.challengeExpired = true;
      final late = throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.challengeExpired));
      await expectLater(signIn.secondStep('totp', '123456'), late);
      await expectLater(signIn.secondStep('recovery', server.recoveryCode), late);
      await expectLater(signIn.sendEmailCode(), late);
      await expectLater(signIn.securityKeyOptions(), late);

      // And from the password, it goes through
      server.challengeExpired = false;
      await signIn.password(_email, _password);
      expect(_signedIn(await signIn.secondStep('totp', '123456')).account!.rootKey, _account.root);
    });

    test('nothing is mailed and no key is asked before a second step is owed', () async {
      final server = await _opaqueServer();
      final (:signIn, key: _) = _signIn(server);
      await expectLater(signIn.sendEmailCode(), throwsStateError);
      await expectLater(signIn.securityKeyOptions(), throwsStateError);
    });
  });

  group('opening an account that signed in without opening', () {
    Future<({KmSignIn signIn, KmSignedIn done, FakeKlavidorAccountServer server})> external({KmSecretKeyV2? secretKey}) async {
      final server = FakeKlavidorAccountServer(userId: _account.userId)..material = _account.material();
      final (:signIn, :key) = _signIn(server, secretKey: secretKey);
      final answer = KmSignInAnswer.fromJson({
        'status': 'signed_in',
        'tokens': server.issueTokens(FakeKlavidorServer.thumbprint(key.publicJwk)),
      }, DateTime.now().millisecondsSinceEpoch);
      final done = _signedIn(await signIn.continueWith(answer, email: _email));
      return (signIn: signIn, done: done, server: server);
    }

    test('SSO and passkey sign-ins hold no account until it is opened', () async {
      final (:done, signIn: _, server: _) = await external();
      expect(done.account, isNull);
    });

    test('a passkey\'s PRF copy opens it with the Secret Key, and another output, credential or key version does not', () async {
      final credential = Uint8List.fromList(List.generate(16, (i) => 200 - i));
      final prf = Uint8List.fromList(List.generate(32, (i) => i));
      final secretKey = KmSecretKeyV2.generate();
      final wrapped = await wrapRootWithPrfV2(
        prfOutput: prf,
        secretKey: secretKey.bytes,
        credentialId: credential,
        accountId: uuidBytes(_account.userId),
        keyVersion: 1,
        rootKey: _account.root,
      );
      final wrap = KmPrfWrap(wrapped: wrapped, keyVersion: 1, wrapVersion: 2);
      final (:signIn, :done, server: _) = await external(secretKey: secretKey);
      final opened = await signIn.openWithPrf(done.session, prf, credential, wrap);
      expect(opened!.rootKey, _account.root);
      expect(signIn.accountSecretKey, secretKey);
      expect(await signIn.openWithPrf(done.session, Uint8List(32), credential, wrap), isNull);
      expect(
        await signIn.openWithPrf(done.session, prf, Uint8List.fromList([1, 2, 3]), wrap),
        isNull,
        reason: 'a copy opens only for the credential that made it',
      );
      expect(
        await signIn.openWithPrf(done.session, prf, credential, KmPrfWrap(wrapped: wrapped, keyVersion: 2, wrapVersion: 2)),
        isNull,
        reason: 'a copy for another key version is not the account\'s root',
      );
    });

    test('a root key from an approval opens it', () async {
      final (:signIn, :done, server: _) = await external();
      final opened = await signIn.openWithRoot(done.session, _account.root, keyVersion: 1);
      expect(opened.accountId, _account.userId);
      // A copy made at another version than the server's keys opens nothing
      await expectLater(
        signIn.openWithRoot(done.session, _account.root, keyVersion: 2),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.otherKeyVersion)),
      );
      expect((await signIn.openApprovedRoot(done.session, _account.root)).accountId, _account.userId);
    });

    test('keys that aren\'t the account\'s own are refused: another root key, or a bundle with a changed signature', () async {
      final (:signIn, :done, :server) = await external();
      await expectLater(
        signIn.openWithRoot(done.session, Uint8List.fromList(List.filled(64, 9)), keyVersion: 1),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.unreadable)),
      );
      final broken = Uint8List.fromList(_account.signature)..[10] ^= 1;
      server.material = {..._account.material(), 'bundleSignature': b64urlEncode(broken)};
      await expectLater(
        signIn.openWithRoot(done.session, _account.root, keyVersion: 1),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.unreadable)),
      );
    });
  });

  group('first keys whose enrolment is not answered plainly', () {
    Future<({KmSignIn signIn, KmSession session, FakeKlavidorAccountServer server, _Wrapper wrapper})> bare() async {
      final server = FakeKlavidorAccountServer(userId: _account.userId)..noKeys = true;
      final (:signIn, :key) = _signIn(server);
      final answer = KmSignInAnswer.fromJson({
        'status': 'signed_in',
        'tokens': server.issueTokens(FakeKlavidorServer.thumbprint(key.publicJwk)),
      }, DateTime.now().millisecondsSinceEpoch);
      final session = _signedIn(await signIn.continueWith(answer, email: _email)).session;
      return (signIn: signIn, session: session, server: server, wrapper: _Wrapper());
    }

    bool isEnrol(http.Request request) => request.method == 'POST' && request.url.path.endsWith('/account/keys/enrol');

    test('keeps this device\'s copy where the keys may have been stored', () async {
      final (:signIn, :session, :server, :wrapper) = await bare();
      server.respond = (request) async {
        final answer = await server.handle(request);
        return isEnrol(request) ? server.problem(408, 'request-timeout') : answer;
      };
      final tag = kmTrustTag('main', _account.userId);

      await expectLater(signIn.enrolKeys(session, KmTrust(wrapper: wrapper), tag), throwsA(isA<KmError>()));

      expect(await wrapper.exists(tag), isTrue);

      // The next try reads what became of the first, and makes nothing
      server.respond = null;
      expect(await signIn.enrolKeys(session, KmTrust(wrapper: wrapper), tag, newAccount: true), isNull);
      expect(server.keyEnrolments, hasLength(1));
      expect(await wrapper.exists(tag), isTrue);
    });

    test('a second try never takes the key of a first whose copy may still be on its way', () async {
      final (:signIn, :session, :server, :wrapper) = await bare();
      final tag = kmTrustTag('main', _account.userId);
      for (final (status, slug) in [(408, 'request-timeout'), (400, 'invalid-request')]) {
        server.respond = (request) async => isEnrol(request) ? server.problem(status, slug) : server.handle(request);
        await expectLater(signIn.enrolKeys(session, KmTrust(wrapper: wrapper), tag, newAccount: true), throwsA(isA<KmError>()));
      }

      expect(await wrapper.exists(tag), isTrue);
    });

    test('opens the account where "it has keys" is said of the very keys this device sent', () async {
      final (:signIn, :session, :server, :wrapper) = await bare();
      server.respond = (request) async {
        final answer = await server.handle(request);
        return isEnrol(request) ? server.problem(409, 'already-exists') : answer;
      };
      final tag = kmTrustTag('main', _account.userId);

      final account = await signIn.enrolKeys(session, KmTrust(wrapper: wrapper), tag);

      expect(account?.accountId, _account.userId);
      expect(await wrapper.exists(tag), isTrue);
    });
  });

  group('a trusted copy', () {
    test('an approval turned down uploads no copy and leaves the old key as it is', () async {
      final words = List.generate(7776, (i) => 'word$i');
      final server = FakeKlavidorAccountServer(userId: _account.userId)
        ..material = _account.material()
        ..approvalWords = words;
      final (:signIn, :key) = _signIn(server);
      final answer = KmSignInAnswer.fromJson({
        'status': 'signed_in',
        'tokens': server.issueTokens(FakeKlavidorServer.thumbprint(key.publicJwk)),
      }, DateTime.now().millisecondsSinceEpoch);
      final session = _signedIn(await signIn.continueWith(answer, email: _email)).session;
      final wrapper = _Wrapper();
      final trust = KmTrust(wrapper: wrapper);
      final tag = kmTrustTag('main', _account.userId);
      server.accountKeyVersion = 2;
      await trust.trust(
        api: signIn.api,
        server: FakeKlavidorServer.url,
        token: session.tokens.access,
        tag: tag,
        rootKey: _account.root,
        accountId: uuidBytes(_account.userId),
        deviceId: uuidBytes(session.deviceId),
        keyVersion: 2,
      );
      await expectLater(signIn.openWithTrust(session, trust, tag), throwsA(isA<KmTrustUnreadable>()));
      int uploads() => server.requests.where((r) => r.method == 'PUT' && r.url.path.endsWith('/devices/key-copy')).length;
      final (made, stored) = (wrapper.made, server.keyCopy);

      final flow = KmApprovalFlow(signIn, words: words, delay: (_) async {});
      await flow.start(_email);
      final asked = server.approvals[flow.requestId]!;
      asked.sealedKey = await sealBox(
        asked.publicKey,
        _account.root,
        context: SealContext.deviceApproval,
        aad: approvalAad(_account.userId, asked.id),
      );
      asked.status = 'approved';
      await (await flow.wait() as KmApproved).compare.reject();

      expect(uploads(), 1);
      expect(server.keyCopy, stored);
      expect(wrapper.made, made);
      expect(await wrapper.exists(tag), isTrue);
    });

    test('opens only keys of the version it was made at', () async {
      final server = FakeKlavidorAccountServer(userId: _account.userId)..material = _account.material();
      final (:signIn, :key) = _signIn(server);
      final session = _signedIn(
        await signIn.continueWith(
          KmSignInAnswer.fromJson({
            'status': 'signed_in',
            'tokens': server.issueTokens(FakeKlavidorServer.thumbprint(key.publicJwk)),
          }, DateTime.now().millisecondsSinceEpoch),
          email: _email,
        ),
      ).session;
      final trust = KmTrust(wrapper: _Wrapper());
      final tag = kmTrustTag('main', _account.userId);
      Future<void> trustAt(int keyVersion) => trust.trust(
        api: signIn.api,
        server: FakeKlavidorServer.url,
        token: session.tokens.access,
        tag: tag,
        rootKey: _account.root,
        accountId: uuidBytes(_account.userId),
        deviceId: uuidBytes(session.deviceId),
        keyVersion: keyVersion,
      );

      await trustAt(1);
      expect((await signIn.openWithTrust(session, trust, tag))!.rootKey, _account.root);

      final replaced = await KmTestAccount.create(_account.userId, root: _account.root, keyVersion: 2);
      server.material = replaced.material();
      await expectLater(signIn.openWithTrust(session, trust, tag), throwsA(isA<KmTrustUnreadable>()));

      server.accountKeyVersion = 2;
      await trustAt(2);
      server.material = _account.material();
      await expectLater(signIn.openWithTrust(session, trust, tag), throwsA(isA<KmTrustUnreadable>()));
    });
  });

  group('KmAccount', () {
    test('round trips through its sealed JSON, keeping keys it does not know', () async {
      final server = await _opaqueServer();
      final done = _signedIn(await _signIn(server).signIn.password(_email, _password));
      final json = {...done.account!.toJson(), 'later': 1};
      final again = KmAccount.fromJson(jsonDecode(jsonEncode(json)) as Map<String, Object?>);
      expect(again.rootKey, _account.root);
      expect(again.opaqueEnrolled, isTrue);
      expect(again.toJson()['later'], 1);
    });
  });

  group('what this build supports', () {
    // A server at an address of its own each time, so what its config listed stays with the test
    Uri at(String name) => Uri.parse('https://$name.example.com');
    Map<String, Object?> body(http.Request request) => jsonDecode(request.body) as Map<String, Object?>;

    /// Signs in at [url], having read its config as the sheet does.
    Future<({KmSignedIn done, SoftwareDeviceKey key})> signedInAt(FakeKlavidorAccountServer server, Uri url) async {
      final (:signIn, :key) = _signIn(server, url: url);
      await signIn.ways(_email);
      return (done: _signedIn(await signIn.password(_email, _password)), key: key);
    }

    test('a server that does not list client-features is not sent the member', () async {
      final server = await _opaqueServer();
      final url = at('older');
      final (:done, :key) = await signedInAt(server, url);
      await KmApi(server.client, proofs: KmDpop(key)).refresh(url, done.session.tokens.refresh);
      expect(server.devicesSeen.single.keys, isNot(contains('clientFeatures')));
      expect(body(server.requests.last).keys, isNot(contains('clientFeatures')));
    });

    test('a server that lists client-features is sent the list at sign-in and at a refresh', () async {
      final server = await _opaqueServer();
      server.features = [...server.features, 'client-features'];
      final url = at('newer');
      final (:done, :key) = await signedInAt(server, url);
      expect(server.devicesSeen.single['clientFeatures'], ['opaque2']);
      await KmApi(server.client, proofs: KmDpop(key)).refresh(url, done.session.tokens.refresh);
      expect(body(server.requests.last)['clientFeatures'], ['opaque2']);
    });

    test('a build with something to report reads the config first where nothing had', () async {
      final server = await _opaqueServer();
      server.features = [...server.features, 'client-features'];
      final (:done, :key) = await signedInAt(server, at('signed-in'));
      server.requests.clear();
      final api = KmApi(server.client, proofs: KmDpop(key), clientFeatures: const ['opaque2']);
      await api.refresh(at('unread'), done.session.tokens.refresh);
      expect(_paths(server).first, '/config');
      expect(body(server.requests.last)['clientFeatures'], ['opaque2']);
    });

    test('a server rolled back since its config was read is asked once more without the member', () async {
      final server = await _opaqueServer();
      server.features = [...server.features, 'client-features'];
      final url = at('rolled-back');
      final (:done, :key) = await signedInAt(server, url);
      server.features = [...server.features]..remove('client-features');
      server.respond = (request) async =>
          request.body.contains('clientFeatures') ? server.problem(400, 'invalid-request') : await server.handle(request);
      server.requests.clear();
      final tokens = await KmApi(server.client, proofs: KmDpop(key)).refresh(url, done.session.tokens.refresh);
      expect(tokens.refresh, isNot(done.session.tokens.refresh));
      expect(_paths(server), ['/auth/token', '/config', '/auth/token']);
      expect(body(server.requests.last).keys, isNot(contains('clientFeatures')));
    });
  });
}

/// A wrapping key that leaves the bytes as they are.
class _Wrapper implements KmKeyWrapper {
  final _tags = <String>{};

  /// How many keys were made, one over another included.
  var made = 0;

  @override
  String get protection => 'keystore';

  @override
  bool get makesTrust3 => false;

  @override
  Future<DateTime?> madeAt(String tag) async => null;

  @override
  Future<Uint8List> createAndWrap(String tag, Uint8List key) async {
    made++;
    _tags.add(tag);
    return Uint8List.fromList(key);
  }

  @override
  Future<bool> exists(String tag) async => _tags.contains(tag);

  @override
  Future<bool> usable(String tag, {Uint8List? wrapped}) async => _tags.contains(tag);

  @override
  Future<Uint8List> unwrap(String tag, Uint8List wrapped) async => Uint8List.fromList(wrapped);

  @override
  Future<void> delete(String tag) async => _tags.remove(tag);
}

/// A security key that signs whatever it is asked and gives a PRF output.
class _FakeAsserter implements KmPasskeyAsserter {
  final asked = <KmPasskeyOptions>[];
  final prf = Uint8List.fromList(List.filled(32, 7));

  @override
  Future<KmPasskeyAssertion> assertion(KmPasskeyOptions options, Uint8List prfInput, Uri server) async {
    asked.add(options);
    return KmPasskeyAssertion(
      credentialId: options.credentialIds.firstOrNull ?? Uint8List(16),
      authenticatorData: Uint8List.fromList([1, 2, 3]),
      clientData: Uint8List.fromList(utf8.encode('{"type":"webauthn.get"}')),
      signature: Uint8List.fromList([4, 5, 6]),
      prfOutput: prf,
    );
  }
}
