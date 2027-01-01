@TestOn('vm')
library;

// Opening an account with a passkey's copy of the root key: the new kind takes the Secret Key beside the PRF output, the
// old kind is taken only for keys this device has seen or the person compared, and is then replaced.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/fingerprint_check.dart';
import 'package:klavidor_core/crypto/account/prf_wrap.dart';
import 'package:klavidor_core/crypto/account/secret_key.dart';
import 'package:klavidor_core/crypto/account/secret_key_copy.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_auth_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_dpop.dart';
import 'package:klavidor_core/features/sync/klavidor/km_fresh_proof.dart';
import 'package:klavidor_core/features/sync/klavidor/km_marks.dart';
import 'package:klavidor_core/features/sync/klavidor/km_passkey.dart';
import 'package:klavidor_core/features/sync/klavidor/km_signin.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';

const _userId = '00000000-0000-4000-8000-000000000001';

late KmTestAccount _account;

/// What the fake asserter answers with.
final _prf = Uint8List.fromList(List.filled(32, 7));
final _credential = Uint8List(16);

class _Asserter implements KmPasskeyAsserter {
  @override
  Future<KmPasskeyAssertion> assertion(KmPasskeyOptions options, Uint8List prfInput, Uri server) async => KmPasskeyAssertion(
    credentialId: _credential,
    authenticatorData: Uint8List.fromList([1, 2, 3]),
    clientData: Uint8List.fromList(utf8.encode('{"type":"webauthn.get"}')),
    signature: Uint8List.fromList([4, 5, 6]),
    prfOutput: Uint8List.fromList(_prf),
  );
}

class _Prompts implements KmPasskeyPrompts {
  _Prompts({this.typed, this.compare, this.keeps = true, this.nothing = false, this.takesBack = false, this.fails = false});

  final KmSecretKeyV2? typed;

  /// What the person types for a comparison, or null to leave it.
  final List<String>? Function(KmFingerprintCheck check)? compare;
  final bool keeps;

  /// Answers "I have nothing to compare with".
  final bool nothing;
  final bool takesBack;
  final bool fails;

  /// Whether that answer was offered, once a comparison was asked.
  bool? offered;
  KmSecretKeyV2? shown;
  KmSecretKeyV2? given;

  // A copy each time: the core wipes the one it is given
  @override
  Future<KmSecretKeyV2?> secretKey() async => given = typed == null ? null : KmSecretKeyV2.fromBytes(typed!.bytes);

  @override
  Future<KmFingerprintAnswer?> fingerprint(KmFingerprintCheck check, {required bool mayHaveNothing}) async {
    if (fails) throw StateError('the sheet failed');
    offered = mayHaveNothing;
    if (nothing) return const KmNothingToCompare();
    final groups = compare?.call(check);
    return groups == null ? null : KmTypedGroups(groups);
  }

  @override
  Future<bool> takeBackRefusal() async => takesBack;

  @override
  Future<bool> keepNewSecretKey(KmSecretKeyV2 key) async {
    shown = key;
    return keeps;
  }
}

List<String> _right(KmFingerprintCheck check) => [for (final group in check.asked) check.fingerprint.split(' ')[group - 1]];

Future<Map<String, Object?>> _oldCopy() async => {
  'wrappedKey': b64urlEncode(
    await wrapRootWithPrf(prfOutput: _prf, credentialId: _credential, accountId: uuidBytes(_userId), keyVersion: 1, rootKey: _account.root),
  ),
  'keyVersion': 1,
};

Future<Map<String, Object?>> _newCopy(KmSecretKeyV2 key) async => {
  'wrappedKey': b64urlEncode(
    await wrapRootWithPrfV2(
      prfOutput: _prf,
      secretKey: key.bytes,
      credentialId: _credential,
      accountId: uuidBytes(_userId),
      keyVersion: 1,
      rootKey: _account.root,
    ),
  ),
  'keyVersion': 1,
  'wrapVersion': 2,
};

Future<String> _sealedCopy(KmSecretKeyV2 key) async =>
    b64urlEncode(await sealSecretKey(rootKey: _account.root, accountId: uuidBytes(_userId), keyVersion: 1, secretKey: key));

FakeKlavidorAccountServer _server(Map<String, Object?> copy) {
  final server = FakeKlavidorAccountServer(userId: _userId)
    ..material = _account.material()
    ..passkeyWrap = copy;
  server.features = [...server.features, 'prf-wrap-2', 'secret-key'];
  return server;
}

Future<KmSignedIn> _signIn(
  FakeKlavidorAccountServer server, {
  KmMarks? marks,
  KmSecretKey? secretKey,
  KmSecretKeyV2? held,
  String? heldFor,
  int minSecretKeyVersion = 0,
  int minAuthProtocolVersion = 1,
  KmPasskeyPrompts? prompts,
}) async {
  final signIn = KmSignIn(
    api: KmApi(server.client, proofs: KmDpop(SoftwareDeviceKey.generate())),
    server: FakeKlavidorServer.url,
    device: const KmDeviceInfo(name: 'Klavidor on Pixel 9', kind: 'kemlock-android'),
    opaque: FakeKmOpaque(),
    deviceKey: const {'protection': 'software'},
    secretKey: secretKey,
    secretKeyV2: held,
    secretKeyAccountId: heldFor,
    minSecretKeyVersion: minSecretKeyVersion,
    minAuthProtocolVersion: minAuthProtocolVersion,
    marks: marks,
    argon2: cheapArgon2,
  );
  return await kmPasskeySignIn(signIn, _Asserter(), 'me@example.com', Uint8List(32), prompts: prompts) as KmSignedIn;
}

void main() {
  setUpAll(() async => _account = await KmTestAccount.create(_userId));

  group('a version 2 copy', () {
    test('opens with the Secret Key held, or else the one typed', () async {
      final key = KmSecretKeyV2.generate();
      for (final (held, prompts) in [(key, null), (null, _Prompts(typed: key))]) {
        final step = await _signIn(_server(await _newCopy(key)), held: held, prompts: prompts);

        expect(step.account!.rootKey, _account.root);
        expect(step.secretKey, key);
        expect(step.passkeyNotice, isNull);
      }
    });

    test('without the key, or with another, signs in and leaves the account closed', () async {
      final key = KmSecretKeyV2.generate();

      final none = await _signIn(_server(await _newCopy(key)));
      expect(none.account, isNull);
      expect(none.passkeyNotice, KmPasskeyNotice.secretKeyNeeded);

      final other = await _signIn(_server(await _newCopy(key)), held: KmSecretKeyV2.generate());
      expect(other.account, isNull);
      expect(other.passkeyNotice, KmPasskeyNotice.secretKeyWrong);
    });
  });

  group('a version 1 copy', () {
    test('is not opened for keys this device has not seen, unless the person compares them', () async {
      final server = _server(await _oldCopy());

      final step = await _signIn(server, marks: MemoryKmMarks(), prompts: _Prompts());

      expect(step.account, isNull);
      expect(step.passkeyNotice, KmPasskeyNotice.fingerprintNotChecked);
      expect(step.replaceVaultKey, isFalse, reason: 'the old copy opened nothing');
      expect(step.secretKey, isNull);
      expect(server.passkeyPrfPuts, isEmpty);
    });

    test('whose comparison fails ends the session', () async {
      final server = _server(await _oldCopy());
      final marks = MemoryKmMarks();

      await expectLater(
        _signIn(
          server,
          marks: marks,
          prompts: _Prompts(compare: (check) => List.filled(4, '00000')),
        ),
        throwsA(isA<KmSignInError>().having((e) => e.issue, 'issue', KmSignInIssue.fingerprintMismatch)),
      );

      expect(server.signedOut, hasLength(1));
      expect(await marks.keyMark(_userId), isNull, reason: 'keys that did not compare are not remembered');
      expect(server.passkeyPrfPuts, isEmpty);
    });

    test('opened after the comparison is replaced by version 2, and never opened again', () async {
      final key = KmSecretKeyV2.generate();
      final old = await _oldCopy();
      final server = _server(old)..profile = {'hasPassword': true, 'secretKeyVersion': 2};
      server.material = {...server.material, 'sealedSecretKey': await _sealedCopy(key)};
      final marks = MemoryKmMarks();

      final step = await _signIn(
        server,
        marks: marks,
        held: key,
        prompts: _Prompts(compare: _right),
      );

      expect(step.account!.rootKey, _account.root);
      expect(step.replaceVaultKey, isTrue);
      expect(step.passkeyNotice, isNull);
      final put = server.passkeyPrfPuts.single;
      expect(put['wrapVersion'], 2);
      final root = await unwrapRootWithPrfV2(
        prfOutput: _prf,
        secretKey: key.bytes,
        credentialId: _credential,
        accountId: uuidBytes(_userId),
        keyVersion: 1,
        wrapped: b64urlDecode(put['wrappedKey']! as String),
      );
      expect(root, _account.root);

      server.passkeyWrap = old;
      final again = await _signIn(
        server,
        marks: marks,
        held: key,
        prompts: _Prompts(compare: _right),
      );
      expect(again.account, isNull);
      expect(again.passkeyNotice, KmPasskeyNotice.oldCopyRefused);
    });

    test('for keys this device has seen needs no comparison', () async {
      final marks = MemoryKmMarks();
      await marks.saveKeyMark(_userId, KmKeyMark.of(_account.bundle));

      final step = await _signIn(_server(await _oldCopy()), marks: marks);

      expect(step.account!.rootKey, _account.root);
      expect(step.passkeyNotice, KmPasskeyNotice.upgradeNeedsSecretKey, reason: 'the account has a password and no key');
      expect(step.replaceVaultKey, isTrue, reason: 'the old copy opened the account though it stays');
    });

    test('asks for a new vault key on a server that takes no version 2 copy', () async {
      final server = _server(await _oldCopy());
      server.features = [...server.features]..remove('prf-wrap-2');
      final marks = MemoryKmMarks();
      await marks.saveKeyMark(_userId, KmKeyMark.of(_account.bundle));

      final step = await _signIn(server, marks: marks);

      expect(step.account, isNotNull);
      expect(step.passkeyNotice, isNull);
      expect(step.replaceVaultKey, isTrue);
      expect(server.passkeyPrfPuts, isEmpty);
    });

    test('of an account with no password gets a Secret Key first, then the new copy', () async {
      final server = _server(await _oldCopy())..profile = {'hasPassword': false, 'secretKeyVersion': 0};
      final prompts = _Prompts(compare: _right);

      final step = await _signIn(server, marks: MemoryKmMarks(), prompts: prompts);

      expect(step.secretKey, prompts.shown);
      expect(server.secretKeyCopies, hasLength(1));
      final root = await unwrapRootWithPrfV2(
        prfOutput: _prf,
        secretKey: prompts.shown!.bytes,
        credentialId: _credential,
        accountId: uuidBytes(_userId),
        keyVersion: 1,
        wrapped: b64urlDecode(server.passkeyPrfPuts.single['wrappedKey']! as String),
      );
      expect(root, _account.root);
    });

    test('keeps the old copy when the person does not keep the new key', () async {
      final server = _server(await _oldCopy())..profile = {'hasPassword': false, 'secretKeyVersion': 0};

      final step = await _signIn(
        server,
        marks: MemoryKmMarks(),
        prompts: _Prompts(compare: _right, keeps: false),
      );

      expect(step.account, isNotNull);
      expect(step.passkeyNotice, KmPasskeyNotice.upgradeNeedsSecretKey);
      expect(step.replaceVaultKey, isTrue);
      expect(server.secretKeyCopies, isEmpty);
      expect(server.passkeyPrfPuts, isEmpty);
    });
  });

  test('the typed key is wiped once it has opened the copy', () async {
    final key = KmSecretKeyV2.generate();
    final prompts = _Prompts(typed: key);

    final step = await _signIn(_server(await _newCopy(key)), prompts: prompts);

    expect(step.secretKey, key);
    expect(prompts.given!.bytes, everyElement(0));
  });

  group('an old copy with nothing to compare with', () {
    test('opens an account with no password once the person goes on, and asks for a new vault key', () async {
      final server = _server(await _oldCopy())..profile = {'hasPassword': false};
      final marks = MemoryKmMarks();
      final prompts = _Prompts(nothing: true);

      final step = await _signIn(server, marks: marks, prompts: prompts);

      expect(prompts.offered, isTrue);
      expect(step.account!.rootKey, _account.root);
      expect(step.replaceVaultKey, isTrue);
      expect(server.passkeyPrfPuts.single['wrapVersion'], 2);
      expect(await marks.keyMark(_userId), isNotNull);
    });

    test('asks for a new vault key even where the copy stays as it is', () async {
      final server = _server(await _oldCopy())..profile = {'hasPassword': false};
      server.features = [...server.features]..remove('prf-wrap-2');

      final step = await _signIn(server, marks: MemoryKmMarks(), prompts: _Prompts(nothing: true));

      expect(step.account, isNotNull);
      expect(step.replaceVaultKey, isTrue);
      expect(server.passkeyPrfPuts, isEmpty);
    });

    test('is not offered to an account with a password, and not taken from it', () async {
      final server = _server(await _oldCopy())..profile = {'hasPassword': true, 'secretKeyVersion': 2};
      final prompts = _Prompts(nothing: true);

      final step = await _signIn(server, marks: MemoryKmMarks(), prompts: prompts);

      expect(prompts.offered, isFalse);
      expect(step.account, isNull);
      expect(step.passkeyNotice, KmPasskeyNotice.fingerprintNotChecked);
    });

    test('KC-N05: ignores untrusted server hasPassword: false when local pins or held keys prove a password', () async {
      final cases = <String, Future<KmSignedIn> Function(FakeKlavidorAccountServer, _Prompts)>{
        'minSecretKeyVersion > 0': (s, p) => _signIn(s, marks: MemoryKmMarks(), minSecretKeyVersion: 2, prompts: p),
        'minAuthProtocolVersion > 1': (s, p) => _signIn(s, marks: MemoryKmMarks(), minAuthProtocolVersion: 2, prompts: p),
        'secretKey != null': (s, p) => _signIn(s, marks: MemoryKmMarks(), secretKey: KmSecretKey.generate(), prompts: p),
        'held secretKeyV2 for account': (s, p) =>
            _signIn(s, marks: MemoryKmMarks(), held: KmSecretKeyV2.generate(), heldFor: _userId, prompts: p),
      };

      for (final MapEntry(:key, :value) in cases.entries) {
        // Compromised server lies with hasPassword: false
        final server = _server(await _oldCopy())..profile = {'hasPassword': false};
        final prompts = _Prompts(nothing: true);

        final step = await value(server, prompts);

        expect(prompts.offered, isFalse, reason: key);
        expect(step.account, isNull, reason: key);
        expect(step.passkeyNotice, KmPasskeyNotice.fingerprintNotChecked, reason: key);
      }
    });

    test('pins of the typed address count for its own account, not for another the passkey signs in', () async {
      for (final (heldFor, offered) in [(_userId.toUpperCase(), false), ('11111111-2222-4333-8444-555555555555', true)]) {
        final server = _server(await _oldCopy())..profile = {'hasPassword': false};
        final prompts = _Prompts(nothing: true);

        await _signIn(
          server,
          marks: MemoryKmMarks(),
          secretKey: KmSecretKey.generate(),
          heldFor: heldFor,
          minSecretKeyVersion: 2,
          minAuthProtocolVersion: 2,
          prompts: prompts,
        );

        expect(prompts.offered, offered, reason: heldFor);
      }
    });

    test('a refusal the person takes back is followed by the comparison', () async {
      final marks = MemoryKmMarks();
      await marks.notePrfWrap2(_credential);
      final server = _server(await _oldCopy())..profile = {'hasPassword': false};

      final refused = await _signIn(
        server,
        marks: marks,
        prompts: _Prompts(compare: _right),
      );
      expect(refused.passkeyNotice, KmPasskeyNotice.oldCopyRefused);

      final left = await _signIn(server, marks: marks, prompts: _Prompts(takesBack: true));
      expect(left.passkeyNotice, KmPasskeyNotice.fingerprintNotChecked);

      final step = await _signIn(
        server,
        marks: marks,
        prompts: _Prompts(takesBack: true, compare: _right),
      );
      expect(step.account!.rootKey, _account.root);
    });
  });

  group('a new Secret Key whose copy the server did not answer for', () {
    Future<KmSignedIn> upload(Future<http.Response?> Function(FakeKlavidorAccountServer server, http.Request request) answer) async {
      final server = _server(await _oldCopy())..profile = {'hasPassword': false};
      server.respond = (request) async => await answer(server, request) ?? await server.handle(request);
      return _signIn(
        server,
        marks: MemoryKmMarks(),
        prompts: _Prompts(compare: _right),
      );
    }

    bool isUpload(http.Request request) => request.method == 'PUT' && request.url.path.endsWith('/account/secret-key');

    test('is said to be of no use when the server holds none', () async {
      final step = await upload((server, request) async => isUpload(request) ? server.problem(400, 'invalid-request') : null);

      expect(step.passkeyNotice, KmPasskeyNotice.newSecretKeyNotSaved);
      expect(step.secretKey, isNull);
    });

    test('is used when the server holds it after all', () async {
      final step = await upload((server, request) async {
        if (!isUpload(request)) return null;
        await server.handle(request);
        throw http.ClientException('no answer');
      });

      expect(step.passkeyNotice, isNull);
      expect(step.secretKey, isNotNull);
    });

    test('is said to be unsure when the server can\'t be asked', () async {
      var lost = false;
      final step = await upload((server, request) async {
        if (isUpload(request)) lost = true;
        if (lost && request.url.path.contains('/account/')) throw http.ClientException('gone');
        return null;
      });

      expect(step.passkeyNotice, KmPasskeyNotice.newSecretKeyUnconfirmed);
    });
  });

  test('a passkey sign-in that stops after the server took it ends its session', () async {
    final server = _server(await _oldCopy());

    await expectLater(_signIn(server, marks: MemoryKmMarks(), prompts: _Prompts(fails: true)), throwsStateError);

    expect(server.signedOut, hasLength(1));
  });

  test('a held key kept for another account is left alone', () async {
    final key = KmSecretKeyV2.generate();
    final server = _server(await _oldCopy())..profile = {'hasPassword': true, 'secretKeyVersion': 2};
    server.material = {...server.material, 'sealedSecretKey': await _sealedCopy(key)};

    final step = await _signIn(
      server,
      marks: MemoryKmMarks(),
      held: KmSecretKeyV2.generate(),
      heldFor: '99999999-9999-4999-8999-999999999999',
      prompts: _Prompts(compare: _right),
    );

    expect(step.secretKey, key);
    expect(step.secretKeyNotice, isNull);
    expect(step.passkeyNotice, isNull);
    expect(server.passkeyPrfPuts, hasLength(1));
  });

  group('a key that opened nothing', () {
    test('makes no copy and is handed back only if the server keeps the same', () async {
      final server = _server(await _oldCopy())..profile = {'hasPassword': true, 'secretKeyVersion': 2};
      final marks = MemoryKmMarks();

      final step = await _signIn(
        server,
        marks: marks,
        held: KmSecretKeyV2.generate(),
        prompts: _Prompts(compare: _right),
      );

      expect(step.account, isNotNull);
      expect(step.secretKey, isNull);
      expect(step.passkeyNotice, KmPasskeyNotice.upgradeNeedsSecretKey);
      expect(server.passkeyPrfPuts, isEmpty);
      expect(server.secretKeyCopies, isEmpty);
    });

    test('of another key than the server\'s copy makes no passkey copy either', () async {
      final copy = KmSecretKeyV2.generate();
      final server = _server(await _oldCopy())..profile = {'hasPassword': true, 'secretKeyVersion': 2};
      server.material = {...server.material, 'sealedSecretKey': await _sealedCopy(copy)};

      final step = await _signIn(
        server,
        marks: MemoryKmMarks(),
        held: KmSecretKeyV2.generate(),
        prompts: _Prompts(compare: _right),
      );

      expect(step.secretKey, copy);
      expect(step.replaceKeptSecretKey, isFalse);
      expect(step.secretKeyNotice, KmSecretKeyNotice.copyDiffers);
      expect(step.passkeyNotice, KmPasskeyNotice.upgradeNeedsSecretKey);
      expect(server.passkeyPrfPuts, isEmpty);
    });
  });

  test('a copy of another key version is said, and a version 2 copy is noted whether or not it opens', () async {
    final marks = MemoryKmMarks();
    final copy = await _newCopy(KmSecretKeyV2.generate());

    final step = await _signIn(_server({...copy, 'keyVersion': 2}), marks: marks);

    expect(step.account, isNull);
    expect(step.passkeyNotice, KmPasskeyNotice.otherKeyVersion);
    expect(await marks.sawPrfWrap2(_credential), isTrue);
  });

  test('a credential from a platform channel is stripped too, and what is not understood is left out', () {
    final Map<Object?, Object?> extensions = <Object?, Object?>{
      'prf': <Object?, Object?>{
        'enabled': true,
        'results': <Object?, Object?>{'first': 'AAAA'},
      },
    };
    expect(kmCredentialWithoutPrfResults({'id': 'c', 'clientExtensionResults': extensions}), {
      'id': 'c',
      'clientExtensionResults': {
        'prf': {'enabled': true},
      },
    });
    expect(kmCredentialWithoutPrfResults({'id': 'c', 'clientExtensionResults': 'AAAA'}), {'id': 'c'});
  });

  test('a PRF output is taken out of any credential that is sent', () {
    final credential = {
      'id': 'c',
      'clientExtensionResults': {
        'prf': {
          'enabled': true,
          'results': {'first': 'AAAA'},
        },
        'credProps': {'rk': true},
      },
    };

    expect(kmCredentialWithoutPrfResults(credential), {
      'id': 'c',
      'clientExtensionResults': {
        'prf': {'enabled': true},
        'credProps': {'rk': true},
      },
    });
    expect(kmCredentialWithoutPrfResults(const {'id': 'c'}), const {'id': 'c'});
  });
}
