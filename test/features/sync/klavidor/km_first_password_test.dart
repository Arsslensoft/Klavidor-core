@TestOn('vm')
library;

// The first password of an account this server took over (`docs/crypto.md`, "Proof for a first password"): proved by a
// passkey's answer, or by the account's signing key, never both.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:klavidor_core/crypto/account/argon2id.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/first_password.dart';
import 'package:klavidor_core/crypto/account/password_wrap.dart';
import 'package:klavidor_core/crypto/account/secret_key.dart';
import 'package:klavidor_core/crypto/account/secret_key_copy.dart';
import 'package:klavidor_core/crypto/account/sig1.dart';
import 'package:klavidor_core/features/sync/klavidor/km_account.dart';
import 'package:klavidor_core/features/sync/klavidor/km_account_changes.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_fresh_proof.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'km_account_kit.dart';

const _profile = KmProfile(userId: kmTestUser, email: 'me@example.com', hasPassword: false, canSetFirstPassword: true);

int _strong(String password, List<String> userInputs) => 4;

void main() {
  late List<Seen> seen;
  late KmAccountChanges changes;
  late KmAccount account;
  var features = <String>[];
  String? keptCopy;
  // What the two writes are answered; null accepts them
  http.Response? answer;
  // What the server keeps of a write before it answers, and the password's wrap it then holds
  void Function(Map<String, Object?> body)? written;
  String? keptWrap;
  final secretKey = KmSecretKeyV2.generate();

  Future<http.Response> server(http.Request request, Object? body) async {
    switch ('${request.method} ${request.url.path.replaceFirst('/kem/v1', '')}') {
      case 'POST /account/password/first/start':
        return jsonResponse({'response': b64urlEncode(Uint8List(32)), 'ticket': b64urlEncode(utf8.encode('a ticket'))});
      case 'POST /account/password/first':
      case 'PUT /account/secret-key':
        written?.call(body! as Map<String, Object?>);
        return answer ?? http.Response('', 204);
      case 'GET /account/keys':
        return jsonResponse({'keyVersion': 1, 'sealedSecretKey': ?keptCopy, 'wrappedRootKey': ?keptWrap});
      case 'GET /account/profile':
        return jsonResponse({'userId': kmTestUser, 'email': 'me@example.com', 'hasPassword': false});
      case 'GET /config':
        return jsonResponse({
          'server': 'kemlock-server',
          'serverId': '00000000-0000-4000-8000-000000000001',
          'domain': 'km.example',
          'version': '0.6.0',
          'apiVersions': ['v1'],
          'features': features,
          'setup': 'complete',
        });
      default:
        return http.Response('', 404);
    }
  }

  setUp(() async {
    seen = [];
    features = [];
    keptCopy = null;
    answer = null;
    written = null;
    keptWrap = null;
    final blank = testAccount();
    final privateKey = Uint8List.fromList(List.generate(Sig1.privateKeyLength, (i) => i));
    account = KmAccount(
      accountId: blank.accountId,
      keyVersion: blank.keyVersion,
      rootKey: blank.rootKey,
      kx1PrivateKey: blank.kx1PrivateKey,
      sig1PrivateKey: privateKey,
      kx1PublicKey: blank.kx1PublicKey,
      sig1PublicKey: await Sig1.publicKeyOf(privateKey),
    );
    changes = KmAccountChanges(connection: testConnection(server, seen), opaque: FakeKmOpaque(), argon2: cheapArgon2);
  });

  Map<String, Object?> sent() => seen.singleWhere((s) => s.path == '/account/password/first').body! as Map<String, Object?>;

  /// What [body], a request that was sent, has to be signed over.
  Uint8List messageOf(Map<String, Object?> body) {
    final kdf = body['kdf']! as Map<String, Object?>;
    return firstPasswordMessage(
      ticket: b64urlDecode(body['ticket']! as String),
      upload: b64urlDecode(body['upload']! as String),
      wrappedRootKey: b64urlDecode(body['wrappedRootKey']! as String),
      salt: b64urlDecode(kdf['salt']! as String),
      memoryKib: kdf['memoryKib']! as int,
      iterations: kdf['iterations']! as int,
      parallelism: kdf['parallelism']! as int,
      secretKeyVersion: body['secretKeyVersion'] as int? ?? 0,
      authProtocolVersion: body['authProtocolVersion'] as int? ?? 1,
    );
  }

  test('the signed message is the known answer', () {
    final message = firstPasswordMessage(
      ticket: utf8.encode('ticket'),
      upload: utf8.encode('upload'),
      wrappedRootKey: utf8.encode('wrapped'),
      salt: List.generate(16, (i) => i),
      memoryKib: 65536,
      iterations: 3,
      parallelism: 4,
      secretKeyVersion: 0,
      authProtocolVersion: 1,
    );

    expect(
      message.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join(),
      '000000067469636b65740000000675706c6f6164000000077772617070656400000010000102030405060708090a0b0c0d0e0f'
      '0001000000000003000000040000000000000001',
    );
  });

  test('the profile says when the account may be given its first password', () {
    final profile = KmProfile.fromJson(const {'userId': 'u', 'email': 'e', 'hasPassword': false, 'canSetFirstPassword': true});

    expect(profile.hasPassword, isFalse);
    expect(profile.canSetFirstPassword, isTrue);
    expect(KmProfile.fromJson(const {'userId': 'u', 'email': 'e'}).canSetFirstPassword, isFalse);
  });

  test('with no passkey, the account’s signing key signs the ticket, the new records and their settings', () async {
    await changes.setFirstPassword(
      profile: _profile,
      account: account,
      password: 'first password 12',
      strength: _strong,
      secretKey: secretKey,
      heldSecretKey: null,
    );

    expect(seen.where((s) => s.method == 'POST').map((s) => s.path), ['/account/password/first/start', '/account/password/first']);
    final body = sent();
    expect(body.containsKey('proof'), isFalse);
    expect(body['secretKeyVersion'], 2, reason: 'an account never gets a password without a Secret Key');
    expect(body.containsKey('sealedSecretKey'), isFalse, reason: 'the server lists no secret-key');
    final message = messageOf(body);
    final signature = b64urlDecode(body['keyProof']! as String);
    expect(await Sig1.verify(account.sig1PublicKey, message, signature, context: SignContext.firstPassword), isTrue);
    expect(await Sig1.verify(account.sig1PublicKey, message, signature, context: SignContext.itemWrite), isFalse);

    final kdf = body['kdf']! as Map<String, Object?>;
    final salt = b64urlDecode(kdf['salt']! as String);
    final master = await deriveMasterKey('first password 12', salt, runner: cheapArgon2);
    final authSecret = derive2skdAuthSecretV3(passwordKey: master, secretKey: secretKey.bytes, salt: salt);
    final root = await unwrapRootWithPasswordV3(
      passwordKey: master,
      secretKey: secretKey.bytes,
      exportKey: FakeKmOpaque.exportKey(authSecret),
      accountId: uuidBytes(account.accountId),
      keyVersion: 1,
      wrapped: b64urlDecode(body['wrappedRootKey']! as String),
    );
    expect(root, account.rootKey);
  });

  test('the sealed copy goes with the first password, and a Secret Key made before is the one to use', () async {
    features = ['secret-key'];
    keptCopy = b64urlEncode(
      await sealSecretKey(rootKey: account.rootKey, accountId: uuidBytes(account.accountId), keyVersion: 1, secretKey: secretKey),
    );

    await expectLater(
      changes.setFirstPassword(
        profile: _profile,
        account: account,
        password: 'first password 12',
        strength: _strong,
        secretKey: KmSecretKeyV2.generate(),
        heldSecretKey: null,
      ),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.otherSecretKey)),
    );
    expect(seen.where((s) => s.method == 'POST'), isEmpty);

    await changes.setFirstPassword(
      profile: _profile,
      account: account,
      password: 'first password 12',
      strength: _strong,
      secretKey: secretKey,
      heldSecretKey: null,
    );

    final copy = await openSecretKey(
      rootKey: account.rootKey,
      accountId: uuidBytes(account.accountId),
      keyVersion: 1,
      sealed: b64urlDecode(sent()['sealedSecretKey']! as String),
    );
    expect(copy, secretKey);
  });

  test('a first password or a copy whose write may have been made is unconfirmed, and is not sent again', () async {
    features = ['secret-key'];
    final unconfirmed = throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.unconfirmed));
    for (final given in [
      jsonResponse({'type': 'urn:kemlock:problem:request-timeout'}, 408),
      http.Response('', 504),
      http.Response('{}', 401, headers: {'content-type': 'application/problem+json', 'www-authenticate': 'DPoP error="invalid_token"'}),
    ]) {
      answer = given;
      seen.clear();
      await expectLater(
        changes.setFirstPassword(
          profile: _profile,
          account: account,
          password: 'first password 12',
          strength: _strong,
          secretKey: secretKey,
          heldSecretKey: null,
        ),
        unconfirmed,
      );
      await expectLater(changes.saveSecretKeyCopy(account, secretKey), unconfirmed);

      expect(seen.where((s) => s.path == '/account/password/first'), hasLength(1), reason: '${given.statusCode}');
      expect(seen.where((s) => s.method == 'PUT' && s.path == '/account/secret-key'), hasLength(1), reason: '${given.statusCode}');
    }
  });

  test('"the account moved on" after a write that was made is that write made', () async {
    features = ['secret-key'];
    answer = jsonResponse({'type': 'urn:kemlock:problem:account-changed'}, 409);

    written = (body) => keptCopy = body['sealedSecretKey']! as String;
    await changes.saveSecretKeyCopy(account, secretKey);

    keptCopy = null;
    written = (body) => keptWrap = body['wrappedRootKey']! as String;
    await changes.setFirstPassword(
      profile: _profile,
      account: account,
      password: 'first password 12',
      strength: _strong,
      secretKey: secretKey,
      heldSecretKey: null,
    );

    // Where the keys are not the ones sent, it is the refusal it says
    keptWrap = null;
    written = null;
    await expectLater(changes.saveSecretKeyCopy(account, secretKey), throwsA(isA<KmError>()));
  });

  test('a passkey’s answer goes alone, with no key proof', () async {
    await changes.setFirstPassword(
      profile: _profile,
      account: account,
      password: 'first password 12',
      strength: _strong,
      secretKey: secretKey,
      heldSecretKey: null,
      passkey: const KmFreshProof.webauthn({'id': 'cred'}),
    );

    expect(sent()['proof'], {
      'webauthn': {'id': 'cred'},
    });
    expect(sent().containsKey('keyProof'), isFalse);
  });

  test('a second step with no passkey to answer asks nothing of the server', () async {
    await expectLater(
      changes.setFirstPassword(
        profile: const KmProfile(userId: kmTestUser, email: 'me@example.com', hasPassword: false, canSetFirstPassword: true, twoStep: true),
        account: account,
        password: 'first password 12',
        strength: _strong,
        secretKey: secretKey,
        heldSecretKey: null,
      ),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.proofNeeded)),
    );
    expect(seen, isEmpty);
  });

  test('a key this device keeps is the one a first password uses, when the server\'s copy says nothing', () async {
    await expectLater(
      changes.setFirstPassword(
        profile: _profile,
        account: account,
        password: 'first password 12',
        strength: _strong,
        secretKey: KmSecretKeyV2.generate(),
        heldSecretKey: secretKey,
      ),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.otherSecretKey)),
    );
    expect(seen.where((s) => s.method == 'POST'), isEmpty);
  });

  test('the server\'s copy is never replaced by another key, and the same key is left as it is', () async {
    features = ['secret-key'];
    keptCopy = b64urlEncode(
      await sealSecretKey(rootKey: account.rootKey, accountId: uuidBytes(account.accountId), keyVersion: 1, secretKey: secretKey),
    );

    await expectLater(
      changes.saveSecretKeyCopy(account, KmSecretKeyV2.generate(), proof: const KmFreshProof.code('123456')),
      throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', KmAccountIssue.otherSecretKey)),
    );
    await changes.saveSecretKeyCopy(account, secretKey);

    expect(seen.where((s) => s.method == 'PUT'), isEmpty);
  });
}
