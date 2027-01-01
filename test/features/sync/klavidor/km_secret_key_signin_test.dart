@TestOn('vm')
library;

// The server's sealed copy of the Secret Key: sent by a sign-in that has the key when the server keeps none, read by one
// that opens the account, and put in place of a kept key only where that one is of an earlier key version.
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/secret_key.dart';
import 'package:klavidor_core/crypto/account/secret_key_copy.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_auth_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_dpop.dart';
import 'package:klavidor_core/features/sync/klavidor/km_signin.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';

const _userId = '00000000-0000-4000-8000-000000000001';
const _email = 'me@example.com';
const _password = 'correct horse battery';

late KmTestAccount _account;

Future<FakeKlavidorAccountServer> _server(KmSecretKeyV2 key, {bool copies = true}) async {
  final server = FakeKlavidorAccountServer(userId: _userId);
  await server.registerOpaqueV3(_password, key, _account);
  if (copies) server.features = [...server.features, 'secret-key'];
  return server;
}

Future<KmSignedIn> _signIn(FakeKlavidorAccountServer server, KmSecretKeyV2 key) async {
  final signIn = KmSignIn(
    api: KmApi(server.client, proofs: KmDpop(SoftwareDeviceKey.generate())),
    server: FakeKlavidorServer.url,
    device: const KmDeviceInfo(name: 'Klavidor on Pixel 9', kind: 'kemlock-android'),
    opaque: FakeKmOpaque(),
    deviceKey: const {'protection': 'software'},
    argon2: cheapArgon2,
  );
  await signIn.ways(_email);
  return await signIn.password(_email, _password, secretKeyV2: key) as KmSignedIn;
}

/// The session of a password sign-in with the key the server's record was made with.
Future<KmSignedIn> _signInWithItsKey(FakeKlavidorAccountServer server, KmSignIn signIn) async {
  final key = KmSecretKeyV2.generate();
  await server.registerOpaqueV3(_password, key, _account);
  return await signIn.password(_email, _password, secretKeyV2: key) as KmSignedIn;
}

Future<String> _copyOf(KmSecretKeyV2 key) async =>
    b64urlEncode(await sealSecretKey(rootKey: _account.root, accountId: uuidBytes(_userId), keyVersion: 1, secretKey: key));

void main() {
  setUpAll(() async => _account = await KmTestAccount.create(_userId));

  test('a sign-in with the key sends the server its sealed copy when it keeps none', () async {
    final key = KmSecretKeyV2.generate();
    final server = await _server(key);

    final step = await _signIn(server, key);

    expect(step.secretKey, key);
    expect(step.secretKeyNotice, isNull);
    final sent = server.secretKeyCopies.single;
    expect(sent['keyVersion'], 1);
    final opened = await openSecretKey(
      rootKey: _account.root,
      accountId: uuidBytes(_userId),
      keyVersion: 1,
      sealed: b64urlDecode(sent['sealedSecretKey']! as String),
    );
    expect(opened, key);

    await _signIn(server, key);
    expect(server.secretKeyCopies, hasLength(1), reason: 'the server has it now');
  });

  test('a server that does not list secret-key is sent none', () async {
    final key = KmSecretKeyV2.generate();
    final server = await _server(key, copies: false);

    await _signIn(server, key);

    expect(server.secretKeyCopies, isEmpty);
  });

  test('a copy of another key, or one that does not open, is said and the key used stays', () async {
    final key = KmSecretKeyV2.generate();
    for (final (copy, notice) in [
      (await _copyOf(KmSecretKeyV2.generate()), KmSecretKeyNotice.copyDiffers),
      (b64urlEncode(List.filled(60, 7)), KmSecretKeyNotice.copyUnreadable),
      ('AAAA', KmSecretKeyNotice.copyUnreadable),
    ]) {
      final server = await _server(key);
      server.material = {...server.material, 'sealedSecretKey': copy};

      final step = await _signIn(server, key);

      expect(step.secretKey, key);
      expect(step.secretKeyNotice, notice);
      expect(server.secretKeyCopies, isEmpty, reason: 'the server\'s copy is never replaced without the person');
    }
  });

  test('a refused password says when the key used was the one kept', () async {
    final server = await _server(KmSecretKeyV2.generate());
    final kept = KmSecretKeyV2.generate();
    KmSignIn signIn({KmSecretKeyV2? held}) => KmSignIn(
      api: KmApi(server.client, proofs: KmDpop(SoftwareDeviceKey.generate())),
      server: FakeKlavidorServer.url,
      device: const KmDeviceInfo(name: 'Klavidor on Pixel 9', kind: 'kemlock-android'),
      opaque: FakeKmOpaque(),
      deviceKey: const {'protection': 'software'},
      secretKeyV2: held,
      argon2: cheapArgon2,
    );
    Matcher refused({required bool held}) => throwsA(isA<KmSignInError>().having((e) => e.usedHeldSecretKey, 'held', held));

    await expectLater(signIn(held: kept).password(_email, _password), refused(held: true));
    await expectLater(signIn().password(_email, _password, secretKeyV2: kept), refused(held: false));
  });

  test('the key is pinned once the server proved the password record, whatever fails after', () async {
    final key = KmSecretKeyV2.generate();
    final server = await _server(key);
    server.material = {...server.material, 'sealedPrivateKeys': b64urlEncode(List.filled(80, 1))};
    final pinned = <int>[];
    final signIn = KmSignIn(
      api: KmApi(server.client, proofs: KmDpop(SoftwareDeviceKey.generate())),
      server: FakeKlavidorServer.url,
      device: const KmDeviceInfo(name: 'Klavidor on Pixel 9', kind: 'kemlock-android'),
      opaque: FakeKmOpaque(),
      deviceKey: const {'protection': 'software'},
      rememberSecretKeyVersion: (version) async => pinned.add(version),
      argon2: cheapArgon2,
    );

    await expectLater(
      signIn.password(_email, _password, secretKeyV2: key),
      throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.unreadable)),
    );

    expect(pinned, [2]);
    expect(server.signedOut, hasLength(1), reason: 'the session nobody gets is ended');
  });

  test('keys of another version than their bundle, or with none, are refused before anything is written', () async {
    final key = KmSecretKeyV2.generate();
    for (final change in <Map<String, Object?> Function(Map<String, Object?>)>[
      (material) => {...material, 'keyVersion': 2},
      (material) => {...material}..remove('publicBundle'),
    ]) {
      final server = await _server(key);
      server.material = change(server.material);

      await expectLater(_signIn(server, key), throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.unreadable)));

      expect(server.secretKeyCopies, isEmpty);
      expect(server.signedOut, hasLength(1));
    }
  });

  group('a way in that does not use the key', () {
    /// The account at [version] opened from its root key, with [held] as this device's key kept at [keptAt].
    Future<({KmSignIn signIn, FakeKlavidorAccountServer server})> opened({
      required KmSecretKeyV2? held,
      required KmSecretKeyV2? copy,
      int version = 1,
      int? keptAt,
    }) async {
      final account = version == 1 ? _account : await KmTestAccount.create(_userId, keyVersion: version);
      final server = await _server(KmSecretKeyV2.generate());
      final first = KmSignIn(
        api: KmApi(server.client, proofs: KmDpop(SoftwareDeviceKey.generate())),
        server: FakeKlavidorServer.url,
        device: const KmDeviceInfo(name: 'Klavidor on Pixel 9', kind: 'kemlock-android'),
        opaque: FakeKmOpaque(),
        deviceKey: const {'protection': 'software'},
        argon2: cheapArgon2,
      );
      final session = (await _signInWithItsKey(server, first)).session;
      // Whatever that sign-in sent: only what follows is looked at
      server.secretKeyCopies.clear();
      server.material = {
        ...account.material(),
        if (copy != null)
          'sealedSecretKey': b64urlEncode(
            await sealSecretKey(rootKey: account.root, accountId: uuidBytes(_userId), keyVersion: version, secretKey: copy),
          ),
      };
      final signIn = KmSignIn(
        api: first.api,
        server: FakeKlavidorServer.url,
        device: const KmDeviceInfo(name: 'Klavidor on Pixel 9', kind: 'kemlock-android'),
        opaque: FakeKmOpaque(),
        deviceKey: const {'protection': 'software'},
        secretKeyV2: held,
        secretKeyKeyVersion: keptAt,
        argon2: cheapArgon2,
      );
      await signIn.openWithRoot(session, account.root, keyVersion: version);
      return (signIn: signIn, server: server);
    }

    test('hands back no key that nothing proved', () async {
      final (:signIn, :server) = await opened(held: KmSecretKeyV2.generate(), copy: null);

      expect(signIn.accountSecretKey, isNull);
      expect(server.secretKeyCopies, isEmpty);
    });

    test('proves a held key that is the server\'s copy', () async {
      final key = KmSecretKeyV2.generate();
      final (:signIn, server: _) = await opened(held: key, copy: key);

      expect(signIn.accountSecretKey, key);
      expect(signIn.replaceKeptSecretKey, isTrue);
      expect(signIn.secretKeyNotice, isNull);
    });

    test('gives the copy, not over the kept key, when another was given at the same version', () async {
      final copy = KmSecretKeyV2.generate();
      final (:signIn, server: _) = await opened(held: KmSecretKeyV2.generate(), copy: copy);

      expect(signIn.accountSecretKey, copy);
      expect(signIn.replaceKeptSecretKey, isFalse);
      expect(signIn.secretKeyNotice, KmSecretKeyNotice.copyDiffers);
    });

    test('takes the newer key when the account moved to a higher version', () async {
      final copy = KmSecretKeyV2.generate();
      final (:signIn, server: _) = await opened(held: KmSecretKeyV2.generate(), copy: copy, version: 2, keptAt: 1);

      expect(signIn.accountSecretKey, copy);
      expect(signIn.accountSecretKeyVersion, 2);
      expect(signIn.replaceKeptSecretKey, isTrue);
      expect(signIn.secretKeyNotice, KmSecretKeyNotice.replaced);
    });
  });
}
