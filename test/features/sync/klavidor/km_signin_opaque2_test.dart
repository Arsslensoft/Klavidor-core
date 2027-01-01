@TestOn('vm')
library;

// The password sign-in on a server with `signIn: 2`: one request for both protocols, the server's identity proof, what the
// device remembers, and the move to `opaque2` (`docs/opaque2-pq-spec.md`, section 4). The OPAQUE messages are fakes; the
// identity keys, their signatures and every MAC are the real ones.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/secret_key.dart';
import 'package:klavidor_core/crypto/ml_dsa_provider.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_auth_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_device_proof.dart';
import 'package:klavidor_core/features/sync/klavidor/km_dpop.dart';
import 'package:klavidor_core/features/sync/klavidor/km_signin.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';

const _password = 'correct horse battery staple';
const _email = 'me@example.com';
const _device = KmDeviceInfo(name: 'Klavidor on Pixel 9', kind: 'kemlock-android');

late KmTestAccount _account;
late FakeServerKeys _keys;

/// A sign-in of one device, and what it was asked to remember.
class _Device {
  _Device(FakeKlavidorAccountServer server, {this.pin = 1, this.identity, FakeKmOpaque2? opaque2, KmSecondKeyStore? second})
    : opaque2 = opaque2 ?? FakeKmOpaque2(),
      proofs = KmDpop(SoftwareDeviceKey.generate(), second: second) {
    api = KmApi(server.client, proofs: proofs);
    signIn = KmSignIn(
      api: api,
      server: FakeKlavidorServer.url,
      device: _device,
      opaque: FakeKmOpaque(),
      opaque2: this.opaque2,
      deviceKey: const {'protection': 'software'},
      minAuthProtocolVersion: pin,
      rememberAuthProtocolVersion: (version) async => pins.add(version),
      pinnedOpaque2ServerKey: identity,
      rememberOpaque2ServerKey: (key) async => identities.add(key),
      argon2: cheapArgon2,
      pause: (wait) async => pauses.add(wait),
    );
  }

  final int pin;
  final Uint8List? identity;
  final FakeKmOpaque2 opaque2;
  final KmDpop proofs;
  late final KmApi api;
  late final KmSignIn signIn;
  final pins = <int>[];
  final identities = <Uint8List>[];
  final pauses = <Duration>[];

  Future<KmSignInStep> go([String password = _password]) => signIn.password(_email, password);
}

/// A second key that is opened anew each time, as a client's store opens one.
class _SecondKey implements KmSecondKeyStore {
  final _seed = KmSoftwarePqDeviceKey.newSeed();

  KmPqDeviceKey _open() => KmSoftwarePqDeviceKey(Uint8List.fromList(_seed));

  @override
  Future<KmPqDeviceKey?> read() async => _open();

  @override
  Future<KmPqDeviceKey?> readOrMake() async => _open();
}

/// The second proof [request] carried, checked over its own DPoP proof and the value of [member].
void _checkSecondProof(http.Request request, String member) {
  final body = jsonDecode(request.body) as Map<String, Object?>;
  final proof = body['deviceProof']! as Map<String, Object?>;
  final message = kmDeviceProofMessage(KmDeviceProofPurpose.signIn, request.headers['DPoP']!, b64urlDecode(body[member]! as String));
  final publicKey = b64urlDecode(proof['publicKey']! as String);
  expect(mlDsa.verify(MlDsaLevel.l87, publicKey, message, b64urlDecode(proof['signature']! as String)), isTrue);
}

/// A server with `signIn: 2`, epochs 2 and 1, and an `opaque1` account, or an `opaque2` one of [epoch].
Future<FakeKlavidorAccountServer> _server({int? epoch}) async {
  final server = FakeKlavidorAccountServer(userId: _account.userId)..serverKeys = _keys;
  if (epoch == null) {
    await server.registerOpaque(_password, _account);
  } else {
    await server.registerOpaque2(_password, _account, epoch: epoch);
  }
  return server;
}

List<String> _paths(FakeKlavidorServer server) => [for (final request in server.requests) request.url.path.replaceFirst('/kem/v1', '')];

Matcher _stopsWith(KmSignInIssue issue) => throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', issue));

void main() {
  setUpAll(() async {
    _account = await KmTestAccount.create('00000000-0000-4000-8000-000000000001');
    _keys = await FakeServerKeys.create(epochs: const [2, 1]);
  });

  group('one sign-in for both protocols', () {
    test('an opaque1 account signs in, and the identity key is remembered but no protocol pin', () async {
      final server = await _server();
      final device = _Device(server);
      final done = await device.go() as KmSignedIn;

      expect(done.account!.rootKey, _account.root);
      expect(server.signInStarts.single.containsKey('opaque1Request'), isTrue);
      expect(device.opaque2.logins, [2, 1], reason: 'a part for every offered epoch');
      expect(server.signInFinishes.single['protocol'], 1);
      expect(server.signInFinishes.single.containsKey('epoch'), isFalse);
      expect(device.identities.single, _keys.identity.publicKey);
      expect(device.pins, isEmpty);
      expect(server.moveCalls, isEmpty, reason: 'no grant, no move');
      expect(_paths(server), isNot(contains('/auth/opaque/start')));
    });

    test('an opaque2 account signs in at its own epoch, and the protocol is pinned', () async {
      final server = await _server(epoch: 1);
      final device = _Device(server);
      final done = await device.go() as KmSignedIn;

      expect(done.account!.rootKey, _account.root);
      expect(server.signInFinishes.single['protocol'], 2);
      expect(server.signInFinishes.single['epoch'], 1);
      expect(device.pins, [2]);
    });

    test('a pinned device sends no opaque1 request', () async {
      final server = await _server(epoch: 2);
      await _Device(server, pin: 2, identity: _keys.identity.publicKey).go();

      expect(server.signInStarts.single.containsKey('opaque1Request'), isFalse);
      expect(_paths(server), isNot(contains('/auth/opaque/start')));
    });

    test('a wrong password finishes nothing, and only a pinned device is offered the way out', () async {
      for (final pin in [1, 2]) {
        final server = await _server(epoch: 2);
        final device = _Device(server, pin: pin, identity: _keys.identity.publicKey);
        await expectLater(
          device.go('not the password'),
          throwsA(
            isA<KmSignInError>()
                .having((e) => e.issue, 'issue', KmSignInIssue.wrongPassword)
                .having((e) => e.offerServerRestored, 'offerServerRestored', pin == 2),
          ),
          reason: 'pin $pin',
        );
        expect(server.signInFinishes, isEmpty);
        expect(device.pins, isEmpty);
      }
    });

    test('another identity key than the remembered one stops before anything derived from the password is sent', () async {
      final server = await _server();
      final device = _Device(server, identity: Uint8List.fromList(_keys.identity.publicKey)..[0] ^= 1);

      await expectLater(device.go(), _stopsWith(KmSignInIssue.serverChanged));
      expect(_paths(server), ['/auth/prelogin']);
    });

    test('a server that does not prove the identity it named gets nothing remembered and no move', () async {
      final other = await FakeServerKeys.create(seed: 9);
      for (final wrong in [true, false]) {
        final server = await _server()
          ..offerMove = true
          ..badIdentityMac = wrong
          ..otherIdentityKey = wrong ? null : other.identity.publicKey;
        final device = _Device(server);

        await expectLater(device.go(), _stopsWith(KmSignInIssue.serverChanged));
        expect(device.identities, isEmpty);
        expect(device.pins, isEmpty);
        expect(server.moveCalls, isEmpty);
        expect(_paths(server), isNot(contains('/account/keys')));
      }
    });
  });

  group('the second device key', () {
    test('signs the finish of either protocol and the second step after it, and the session’s hash is kept', () async {
      for (final epoch in [null, 1]) {
        final server = await _server(epoch: epoch)
          ..base64Values = true
          ..secondStep = ['totp'];
        server.features = [...server.features, kmDeviceProofFeature];
        final device = _Device(server, second: _SecondKey());
        await device.api.config(FakeKlavidorServer.url);

        expect(await device.go(), isA<KmSecondStep>(), reason: 'epoch $epoch');
        expect(device.proofs.secondKeyHash, isNull, reason: 'no tokens yet');
        expect(await device.signIn.secondStep('totp', '123456'), isA<KmSignedIn>());

        _checkSecondProof(server.requests.singleWhere((r) => r.url.path.endsWith('/auth/sign-in/finish')), 'loginState');
        _checkSecondProof(server.requests.singleWhere((r) => r.url.path.endsWith('/auth/two-factor')), 'challenge');
        expect(device.proofs.secondKeyHash, isNotNull);
      }
    });
  });

  group('after a restored server', () {
    test('the held Secret Key can be left out, and a pinned Secret Key version still stops that', () async {
      final server = await _server();
      KmSignIn signIn({int minSecretKeyVersion = 0}) => KmSignIn(
        api: KmApi(server.client, proofs: KmDpop(SoftwareDeviceKey.generate())),
        server: FakeKlavidorServer.url,
        device: _device,
        opaque: FakeKmOpaque(),
        opaque2: FakeKmOpaque2(),
        secretKeyV2: KmSecretKeyV2.generate(),
        minSecretKeyVersion: minSecretKeyVersion,
        argon2: cheapArgon2,
      );

      await expectLater(signIn().password(_email, _password), _stopsWith(KmSignInIssue.wrongPassword));
      expect(await signIn().password(_email, _password, withoutSecretKey: true), isA<KmSignedIn>());
      await expectLater(
        signIn(minSecretKeyVersion: 2).password(_email, _password, withoutSecretKey: true),
        _stopsWith(KmSignInIssue.secretKeyRequired),
      );
    });
  });

  group('starting over', () {
    test('once when the server’s keys changed, then it says to try later', () async {
      final once = await _server()
        ..keysChangedStarts = 1;
      await _Device(once).go();
      expect(once.signInStarts, hasLength(2));

      final twice = await _server()
        ..keysChangedStarts = 2;
      await expectLater(_Device(twice).go(), _stopsWith(KmSignInIssue.tryAgainLater));
      expect(twice.signInFinishes, isEmpty);
    });

    test('once when the finish was refused as unreadable or its answer lost', () async {
      final unreadable = await _server()
        ..finishUnreadable = 1;
      expect(await _Device(unreadable).go(), isA<KmSignedIn>());
      expect(unreadable.signInFinishes, hasLength(2));

      final lost = await _server()
        ..finishLost = 1;
      expect(await _Device(lost).go(), isA<KmSignedIn>());
      expect(lost.signInStarts, hasLength(2));

      final gone = await _server()
        ..finishLost = 2;
      await expectLater(_Device(gone).go(), throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.network)));
    });

    test('once when the account changed before the finish, then the password is wrong', () async {
      final once = await _server()
        ..finishRefused = 1;
      expect(await _Device(once).go(), isA<KmSignedIn>());
      expect(once.signInStarts, hasLength(2));

      final twice = await _server()
        ..finishRefused = 2;
      await expectLater(_Device(twice).go(), _stopsWith(KmSignInIssue.wrongPassword));
      expect(twice.signInStarts, hasLength(2));
    });

    test('over the older routes when the server has no sign-in route after all', () async {
      final server = await _server()
        ..startMissing = 1;
      final device = _Device(server);

      expect(await device.go(), isA<KmSignedIn>());
      expect(_paths(server).where((path) => path == '/auth/prelogin'), hasLength(2));
      expect(_paths(server), contains('/auth/opaque/finish'));
      expect(device.identities, isEmpty, reason: 'the older routes prove no identity');
    });

    test('a busy server is waited for twice', () async {
      final server = await _server()
        ..busy = 2;
      final device = _Device(server);

      expect(await device.go(), isA<KmSignedIn>());
      expect(device.pauses, const [Duration(seconds: 1), Duration(seconds: 1)]);

      final still = await _server()
        ..busy = 3;
      await expectLater(_Device(still).go(), throwsA(isA<KmError>()));
    });
  });

  group('the move to opaque2', () {
    test('proves the new record and wrap before the commit, then pins the protocol', () async {
      final server = await _server()
        ..offerMove = true;
      final device = _Device(server);
      final done = await device.go() as KmSignedIn;

      expect(server.moveCalls, ['start', 'prove', 'commit']);
      expect(server.accountProtocol, 2);
      expect(server.accountEpoch, 2);
      expect(device.pins, [2]);
      expect(done.account!.rootKey, _account.root);

      // The new record and wrap open the same account
      final again = await _Device(server, pin: 2, identity: _keys.identity.publicKey).go() as KmSignedIn;
      expect(again.account!.rootKey, _account.root);
    });

    test('commits nothing when the trial’s export key does not open the new wrap', () async {
      final server = await _server()
        ..offerMove = true;
      final device = _Device(server, opaque2: _OtherExportKey());

      expect(await device.go(), isA<KmSignedIn>());
      expect(server.moveCalls, ['start', 'prove']);
      expect(server.accountProtocol, 1);
      expect(device.pins, isEmpty);
    });

    test('that the server refuses changes nothing and says nothing', () async {
      for (final at in ['prove', 'commit']) {
        final server = await _server()
          ..offerMove = true
          ..proveRefused = at == 'prove'
          ..commitRefused = at == 'commit';
        final device = _Device(server);

        expect(await device.go(), isA<KmSignedIn>(), reason: at);
        expect(server.accountProtocol, 1, reason: at);
        expect(device.pins, isEmpty, reason: at);
      }
    });

    test('asks a lost commit once more', () async {
      final server = await _server()
        ..offerMove = true
        ..commitLost = 1;
      final device = _Device(server);

      expect(await device.go(), isA<KmSignedIn>());
      expect(server.moveCalls, ['start', 'prove', 'commit', 'commit']);
      expect(device.pins, [2]);
    });

    test('whose commit answers are both lost leaves a device that signs in either way', () async {
      final server = await _server()
        ..offerMove = true
        ..commitLost = 2;
      final device = _Device(server);

      expect(await device.go(), isA<KmSignedIn>());
      expect(device.pins, isEmpty);
      expect(server.accountProtocol, 2, reason: 'the server had kept it');

      final next = _Device(server, identity: _keys.identity.publicKey);
      expect((await next.go() as KmSignedIn).account!.rootKey, _account.root);
      expect(next.pins, [2]);
    });

    test('waits for the second step, whose answer brings the grant', () async {
      final server = await _server()
        ..offerMove = true
        ..secondStep = ['totp'];
      final device = _Device(server);

      expect(await device.go(), isA<KmSecondStep>());
      expect(server.moveCalls, isEmpty);
      expect(await device.signIn.secondStep('totp', '123456'), isA<KmSignedIn>());
      expect(server.moveCalls, ['start', 'prove', 'commit']);
      expect(device.pins, [2]);
    });

    test('by another device between the sign-in and the keys is followed with one login that is never finished', () async {
      final server = await _server();
      var moved = false;
      server.respond = (request) async {
        if (!moved && request.url.path.endsWith('/account/keys')) {
          moved = true;
          await server.registerOpaque2(_password, _account, epoch: 1);
        }
        return server.handle(request);
      };
      final device = _Device(server);

      final done = await device.go() as KmSignedIn;
      expect(done.account!.rootKey, _account.root);
      expect(_paths(server), contains('/kem/v2/auth/login/start'));
      expect(server.oldLoginFinishes, isEmpty);
      expect(device.pins, isEmpty);
    });
  });
}

/// An `opaque2` whose logins finish with another export key than the registration gave.
class _OtherExportKey extends FakeKmOpaque2 {
  @override
  Future<({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey})> finish(
    Object state,
    Uint8List authSecret,
    Uint8List response,
  ) async {
    final done = await super.finish(state, authSecret, response);
    return (finalization: done.finalization, exportKey: done.exportKey..[0] ^= 1, sessionKey: done.sessionKey);
  }
}
