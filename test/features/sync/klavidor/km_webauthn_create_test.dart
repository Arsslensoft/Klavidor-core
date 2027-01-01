@TestOn('vm')
library;

// Adding a security key or an account passkey through the connector page (`mode=create`): the page's address, the answer read from
// the app's callback, and the routes that store what it made.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/prf_wrap.dart';
import 'package:klavidor_core/crypto/account/secret_key.dart';
import 'package:klavidor_core/crypto/account/secret_key_copy.dart';
import 'package:klavidor_core/crypto/aes_gcm.dart';
import 'package:klavidor_core/crypto/bytes.dart';
import 'package:klavidor_core/crypto/hkdf.dart';
import 'package:klavidor_core/crypto/p256.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_fresh_proof.dart';
import 'package:klavidor_core/features/sync/klavidor/km_marks.dart';
import 'package:klavidor_core/features/sync/klavidor/km_signin.dart';
import 'package:klavidor_core/features/sync/klavidor/km_webauthn_create.dart';
import 'package:test/test.dart';

import 'km_account_kit.dart';

const _state = 'c3RhdGUtZm9yLXRoaXMtcmVxdWVzdA';

/// The app's one-time key of the tests, and what the page does with it (`docs/self-hosting.md` of the server): ECDH P-256 of a
/// one-time key and `rk`, HKDF-SHA-256 (salt `epk || rk`, info `kemlock-webauthn-result-v1`), AES-256-GCM with the state as AAD.
final _key = KmConnectorKey();

Future<Uri> _sealed(Map<String, Object?> body, {String state = _state, String? query, KmConnectorKey? to, String? sealState}) async {
  final recipient = b64urlDecode((to ?? _key).publicText);
  final page = newP256KeyPair();
  final key = hkdfSha256(
    p256SharedSecret(page.d, recipient),
    salt: concatBytes([page.point, recipient]),
    info: utf8.encode('kemlock-webauthn-result-v1'),
  );
  final box = await aesGcmEncrypt(key, utf8.encode(jsonEncode(body)), aad: utf8.encode(sealState ?? state));
  return Uri.parse(
    'kemlock://sso?epk=${b64urlEncode(page.point)}&result=${b64urlEncode(concatBytes([box.nonce, box.ct]))}&state=${query ?? state}',
  );
}

/// What a page that ignores `rk` answers: the plain form.
Uri _plain(Map<String, Object?> body) => Uri.parse('kemlock://sso?result=${b64urlEncode(utf8.encode(jsonEncode(body)))}&state=$_state');

/// The known answer of the second seal, the server's `web/src/lib/webauthnSeal2.vector.json`, which its page is held to as well.
Map<String, Object?> _vector() {
  final file = jsonDecode(File('test/fixtures/passkeys/webauthn-seal-2.json').readAsStringSync()) as Map<String, Object?>;
  expect(file['format'], 'webauthn-seal');
  expect(file['version'], 2);
  return (file['cases']! as List<Object?>).single! as Map<String, Object?>;
}

Uint8List _hex(Object? text) {
  final hex = text! as String;
  return Uint8List.fromList([for (var i = 0; i < hex.length; i += 2) int.parse(hex.substring(i, i + 2), radix: 16)]);
}

/// The app's key of the known answer, with [secret] or, by default, the vector's.
KmConnectorKey _vectorKey(Map<String, Object?> v, {Uint8List? secret}) =>
    KmConnectorKey.fromPair(P256KeyPair(_hex(v['app_private']), _hex(v['app_public'])), secret: secret ?? _hex(v['secret']));

/// The callback of the known answer, under the second seal.
Uri _vectorAnswer(Map<String, Object?> v) =>
    Uri.parse('kemlock://sso?epk=${b64urlEncode(_hex(v['epk']))}&result=${b64urlEncode(_hex(v['result']))}&v=2&state=${v['state']}');

Future<void> _refused(Future<Object?> read, KmWebauthnIssue issue) =>
    expectLater(read, throwsA(isA<KmWebauthnError>().having((e) => e.issue, 'issue', issue)));

Map<String, Object?> _credential() => {
  'id': 'cred-1',
  'rawId': b64urlEncode(List.generate(16, (i) => i)),
  'type': 'public-key',
  'response': {
    'attestationObject': 'YXR0',
    'clientDataJSON': 'Y2xp',
    'transports': ['usb'],
  },
  'clientExtensionResults': <String, Object?>{},
};

class _Creator implements KmPasskeyCreator {
  _Creator(this.answer);

  final KmNewCredential? answer;
  final asked = <({Map<String, Object?> options, bool prf, bool seal2})>[];

  @override
  Future<KmNewCredential?> create(Map<String, Object?> options, Uri server, {required bool prf, required bool seal2}) async {
    asked.add((options: options, prf: prf, seal2: seal2));
    return answer;
  }
}

/// What `/config` answers on a server that keeps version 2 passkey copies.
const _config = {
  'server': 'kemlock-server',
  'serverId': '00000000-0000-4000-8000-000000000001',
  'domain': 'km.example',
  'version': '0.6.0',
  'apiVersions': ['v1'],
  'features': ['prf-wrap-2'],
  'setup': 'complete',
};

final _secretKey = KmSecretKeyV2.fromBytes(List.generate(32, (i) => 90 + i));

void main() {
  group('the page address', () {
    test('carries signed options exactly as the server signed them', () {
      final address = kmCreationAddress(
        kmTestServer,
        {
          'challenge': 'Y2g',
          'connector': {'options': 'c2lnbmVk', 'signature': 'c2ln'},
        },
        'state',
        prf: true,
        key: _key,
      );
      final fragment = Uri.splitQueryString(address.fragment);

      expect(fragment['options'], 'c2lnbmVk');
      expect(fragment['sig'], 'c2ln');
    });

    test('carries the request in the fragment: options, state, the app callback and mode=create', () {
      final address = kmCreationAddress(
        kmTestServer,
        {
          'publicKey': {
            'challenge': 'Y2g',
            'rp': {'name': 'Klavidor'},
          },
        },
        _state,
        prf: true,
        key: _key,
      );

      expect(address.origin, 'https://km.example');
      expect(address.path, '/kem/v1/webauthn');
      expect(address.query, isEmpty, reason: 'no server sees the request');
      final params = Uri.splitQueryString(address.fragment);
      expect(params['state'], _state);
      expect(params['redirect'], 'kemlock://sso');
      expect(params['mode'], 'create');
      expect(params['rk'], _key.publicText, reason: 'the page seals its answer to this one-time key');
      expect(b64urlDecode(params['rk']!), hasLength(65));
      expect(params.containsKey('prf'), isFalse);
      final options = jsonDecode(utf8.decode(b64urlDecode(params['options']!))) as Map<String, Object?>;
      expect(options['challenge'], 'Y2g');
      expect(options['timeout'], 120000);
      expect(options.containsKey('publicKey'), isFalse, reason: 'the wrapper is taken off');
    });

    test('a security key leaves PRF out', () {
      final address = kmCreationAddress(kmTestServer, {'challenge': 'Y2g'}, _state, prf: false, key: _key);

      expect(Uri.splitQueryString(address.fragment)['prf'], '0');
    });

    test('only an https server is asked', () {
      expect(
        () => kmCreationAddress(Uri.parse('http://km.example'), {'challenge': 'Y2g'}, _state, prf: true, key: _key),
        throwsA(isA<KmError>().having((e) => e.problem, 'problem', KmProblem.insecure)),
      );
    });
  });

  group('the answer', () {
    test('is opened with the app\'s key and read for this request, with the PRF output', () async {
      final prf = Uint8List.fromList(List.filled(32, 9));
      final made = (await kmReadCreationAnswer(
        await _sealed({'state': _state, 'credential': _credential(), 'prf': b64urlEncode(prf)}),
        _state,
        _key,
      ))!;

      expect(made.credential['id'], 'cred-1');
      expect(made.prfOutput, prf);
    });

    test('a cancel on the page is null', () async {
      expect(await kmReadCreationAnswer(await _sealed({'state': _state, 'error': 'cancelled'}), _state, _key), isNull);
    });

    test('the page\'s other failures are told apart', () async {
      Future<KmWebauthnIssue> issue(String error) async {
        try {
          await kmReadCreationAnswer(await _sealed({'state': _state, 'error': error}), _state, _key);
        } on KmWebauthnError catch (e) {
          return e.issue;
        }
        throw StateError('no error');
      }

      expect(await issue('invalid'), KmWebauthnIssue.invalid);
      expect(await issue('unavailable'), KmWebauthnIssue.unavailable);
      expect(await issue('exists'), KmWebauthnIssue.exists, reason: 'a key that is already registered is its own answer');
      expect(await issue('something else'), KmWebauthnIssue.failed);
    });

    test('a callback for another request is refused, in the query and in the answer', () async {
      await _refused(
        kmReadCreationAnswer(await _sealed({'state': _state, 'credential': _credential()}, query: 'another-state'), _state, _key),
        KmWebauthnIssue.failed,
      );
      await _refused(
        kmReadCreationAnswer(await _sealed({'state': 'another-state', 'credential': _credential()}), _state, _key),
        KmWebauthnIssue.failed,
      );
    });

    test('an answer sealed to another key, or for another state, or changed on the way, does not open (M6)', () async {
      final body = {'state': _state, 'credential': _credential(), 'prf': b64urlEncode(List.filled(32, 9))};

      await _refused(kmReadCreationAnswer(await _sealed(body, to: KmConnectorKey()), _state, _key), KmWebauthnIssue.failed);
      // The additional data is the state: a blob sealed for another request does not open under this one
      await _refused(kmReadCreationAnswer(await _sealed(body, sealState: 'another-state'), _state, _key), KmWebauthnIssue.failed);
      final sealed = await _sealed(body);
      final raw = b64urlDecode(sealed.queryParameters['result']!);
      raw[raw.length - 1] ^= 1;
      final flipped = sealed.replace(queryParameters: {...sealed.queryParameters, 'result': b64urlEncode(raw)});
      await _refused(kmReadCreationAnswer(flipped, _state, _key), KmWebauthnIssue.failed);
      // An epk that is not a point of the curve
      final off = sealed.replace(
        queryParameters: {
          ...sealed.queryParameters,
          'epk': b64urlEncode([4, ...List.filled(64, 1)]),
        },
      );
      await _refused(kmReadCreationAnswer(off, _state, _key), KmWebauthnIssue.failed);
      // Nor does a truncated one
      final short = sealed.replace(queryParameters: {...sealed.queryParameters, 'result': b64urlEncode(raw.sublist(0, 20))});
      await _refused(kmReadCreationAnswer(short, _state, _key), KmWebauthnIssue.failed);
    });

    test(
      'an answer in the clear, which a page that does not seal sends, is read as nothing but a connector that is too old (M6)',
      () async {
        await _refused(
          kmReadCreationAnswer(_plain({'state': _state, 'credential': _credential()}), _state, _key),
          KmWebauthnIssue.connectorOld,
        );
      },
    );

    test('an assertion, which a page of before answers, is a connector that is too old', () async {
      final assertion = {
        'id': 'cred-1',
        'rawId': 'AAAA',
        'response': {'authenticatorData': 'AA', 'clientDataJSON': 'AA', 'signature': 'AA'},
      };

      await _refused(
        kmReadCreationAnswer(await _sealed({'state': _state, 'credential': assertion}), _state, _key),
        KmWebauthnIssue.connectorOld,
      );
    });

    test('no result at all is not an answer', () async {
      await _refused(kmReadCreationAnswer(Uri.parse('kemlock://sso?state=$_state'), _state, _key), KmWebauthnIssue.failed);
    });

    test('a wiped key opens nothing', () async {
      final mine = KmConnectorKey();
      final sealed = await _sealed({'state': _state, 'credential': _credential()}, to: mine);
      mine.wipeKey();

      await _refused(kmReadCreationAnswer(sealed, _state, mine), KmWebauthnIssue.failed);
    });
  });

  group('the second seal', () {
    test('the address names it, with a one-time secret of 32 bytes in the fragment', () {
      final key = KmConnectorKey(seal2: true);
      final address = kmCreationAddress(kmTestServer, {'challenge': 'Y2g'}, _state, prf: true, key: key);
      final params = Uri.splitQueryString(address.fragment);

      expect(params['v'], '2');
      expect(b64urlDecode(params['rs']!), hasLength(32));
      expect(address.query, isEmpty, reason: 'no server sees the secret');
      final other = kmCreationAddress(kmTestServer, {'challenge': 'Y2g'}, _state, prf: true, key: KmConnectorKey(seal2: true));
      expect(Uri.splitQueryString(other.fragment)['rs'], isNot(params['rs']), reason: 'one for each request');
    });

    test('a request for the first seal names no version and no secret', () {
      final address = kmCreationAddress(kmTestServer, {'challenge': 'Y2g'}, _state, prf: true, key: KmConnectorKey());
      final params = Uri.splitQueryString(address.fragment);

      expect(params.containsKey('v'), isFalse);
      expect(params.containsKey('rs'), isFalse);
    });

    test('the shared vector opens, and is read as the answer it is', () async {
      final v = _vector();
      final state = v['state']! as String;

      final plain = await _vectorKey(v).open(b64urlEncode(_hex(v['epk'])), b64urlEncode(_hex(v['result'])), state);
      expect(utf8.decode(plain), v['body']);
      final made = (await kmReadCreationAnswer(_vectorAnswer(v), state, _vectorKey(v)))!;
      expect(made.credential['type'], 'public-key');
      expect(made.prfOutput, List.filled(32, 9));
    });

    test('it does not open without the secret, or with another', () async {
      final v = _vector();
      final state = v['state']! as String;
      final other = _hex(v['secret']);
      other[0] ^= 1;
      final without = KmConnectorKey.fromPair(P256KeyPair(_hex(v['app_private']), _hex(v['app_public'])));

      await _refused(without.open(b64urlEncode(_hex(v['epk'])), b64urlEncode(_hex(v['result'])), state), KmWebauthnIssue.failed);
      await _refused(kmReadCreationAnswer(_vectorAnswer(v), state, _vectorKey(v, secret: other)), KmWebauthnIssue.failed);
    });

    test('an answer under the first seal to a request for the second is refused before it is opened', () async {
      final key = KmConnectorKey(seal2: true);
      // Sealed to the right key, as a page that ignores `v` and `rs` seals it
      final old = await _sealed({'state': _state, 'credential': _credential()}, to: key);

      await _refused(kmReadCreationAnswer(old, _state, key), KmWebauthnIssue.connectorOld);
    });

    test('an answer that claims a seal the request did not ask for is refused', () async {
      final v = _vector();
      final state = v['state']! as String;
      final first = KmConnectorKey.fromPair(P256KeyPair(_hex(v['app_private']), _hex(v['app_public'])));

      await _refused(kmReadCreationAnswer(_vectorAnswer(v), state, first), KmWebauthnIssue.failed);
      final sealed = _vectorAnswer(v);
      final third = sealed.replace(queryParameters: {...sealed.queryParameters, 'v': '3'});
      await _refused(kmReadCreationAnswer(third, state, _vectorKey(v)), KmWebauthnIssue.failed);
    });

    test('a wiped key has forgotten the secret too', () async {
      final v = _vector();
      final secret = _hex(v['secret']);
      final key = _vectorKey(v, secret: secret);
      key.wipeKey();

      expect(secret.every((b) => b == 0), isTrue);
      await _refused(kmReadCreationAnswer(_vectorAnswer(v), v['state']! as String, key), KmWebauthnIssue.failed);
    });

    test('a server that lists it is asked for it, for a security key and for a passkey', () async {
      for (final (features, seal2) in [
        (['prf-wrap-2', 'webauthn-seal-2'], true),
        (['prf-wrap-2'], false),
      ]) {
        final connection = testConnection((request, body) async {
          final route = request.url.path.replaceFirst('/kem/v1', '');
          if (route == '/config') return jsonResponse({..._config, 'features': features});
          if (route.endsWith('/options') || route == '/account/two-factor/webauthn') {
            return jsonResponse({
              'options': {'challenge': 'Y2g'},
            });
          }
          return jsonResponse({'id': 'pk-6', 'name': 'Phone', 'prf': false, 'keys': <Object?>[]});
        }, <Seen>[]);
        final creator = _Creator((credential: _credential(), prfOutput: null));
        final enrol = KmWebauthnEnrol(connection: connection, account: testAccount(), creator: creator);

        await enrol.addSecurityKey('Key', proof: const KmFreshProof.code('123456'));
        await enrol.addPasskey('Phone', proof: const KmFreshProof.code('123456'));

        expect(creator.asked.map((a) => a.seal2), [seal2, seal2], reason: '$features');
      }
    });

    test('a server whose features cannot be read opens no page', () async {
      final creator = _Creator((credential: _credential(), prfOutput: null));
      final connection = testConnection((request, body) async {
        if (request.url.path.endsWith('/config')) return jsonResponse({'type': 'urn:kemlock:problem:internal'}, 500);
        return jsonResponse({
          'options': {'challenge': 'Y2g'},
        });
      }, <Seen>[]);
      final enrol = KmWebauthnEnrol(connection: connection, account: testAccount(), creator: creator);

      await expectLater(enrol.addPasskey('Phone'), throwsA(isA<KmError>()));
      await expectLater(enrol.addSecurityKey('Key'), throwsA(isA<KmError>()));
      expect(creator.asked, isEmpty);
    });
  });

  group('storing what the page made', () {
    test('a security key is stored with its name and the fresh proof, and the keys come back', () async {
      final seen = <Seen>[];
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/config') return jsonResponse(_config);
        if (route == '/account/two-factor/webauthn') {
          return jsonResponse({
            'options': {
              'challenge': 'Y2g',
              'rp': {'name': 'Klavidor'},
            },
          });
        }
        return jsonResponse({
          'enabled': true,
          'keys': [
            {'id': 1, 'name': 'YubiKey'},
          ],
        });
      }, seen);
      final creator = _Creator((credential: _credential(), prfOutput: Uint8List.fromList(List.filled(32, 1))));

      final keys = await KmWebauthnEnrol(
        connection: connection,
        account: testAccount(),
        creator: creator,
      ).addSecurityKey(' YubiKey ', proof: const KmFreshProof.code(' 123456 '));

      expect(creator.asked.single.prf, isFalse);
      expect(keys!.single.name, 'YubiKey');
      expect(seen.last.path, '/account/two-factor/webauthn/confirm');
      final body = seen.last.body! as Map<String, Object?>;
      expect(body['name'], 'YubiKey');
      expect(body['proof'], '123456');
      expect((body['credential']! as Map<String, Object?>)['id'], 'cred-1');
      expect(body.containsKey('prf'), isFalse);
    });

    test('a dismissed prompt stores nothing', () async {
      final seen = <Seen>[];
      final connection = testConnection((request, body) async {
        if (request.url.path.endsWith('/config')) return jsonResponse(_config);
        return jsonResponse({
          'options': {'challenge': 'Y2g'},
        });
      }, seen);

      final keys = await KmWebauthnEnrol(connection: connection, account: testAccount(), creator: _Creator(null)).addSecurityKey('Key');

      expect(keys, isNull);
      expect(seen.map((s) => s.path), ['/account/two-factor/webauthn', '/config']);
    });

    test('a passkey with a PRF output stores a wrap of the root key that the output opens', () async {
      final seen = <Seen>[];
      final account = testAccount();
      final root = Uint8List.fromList(account.rootKey);
      final prf = Uint8List.fromList(List.generate(32, (i) => i + 5));
      final prfCopy = Uint8List.fromList(prf);
      final rawId = List.generate(16, (i) => i);
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/config') return jsonResponse(_config);
        if (route == '/account/keys') return jsonResponse({'keyVersion': 1});
        if (route == '/account/passkeys/options') {
          return jsonResponse({
            'options': {
              'challenge': 'Y2g',
              'user': {'id': 'dQ'},
            },
          });
        }
        return jsonResponse({'id': 'pk-1', 'name': 'Pixel', 'prf': true, 'createdAt': '2026-12-01T08:00:00Z'});
      }, seen);
      // As a browser writes it when a page does not take the PRF output out
      final creator = _Creator((
        credential: {
          ..._credential(),
          'clientExtensionResults': {
            'prf': {
              'enabled': true,
              'results': {'first': b64urlEncode(prfCopy)},
            },
          },
        },
        prfOutput: prf,
      ));

      final marks = MemoryKmMarks();

      final row = await KmWebauthnEnrol(
        connection: connection,
        account: account,
        creator: creator,
        secretKey: _secretKey,
        marks: marks,
      ).addPasskey('Pixel');

      expect(creator.asked.single.prf, isTrue);
      expect(row!.id, 'pk-1');
      expect(row.prf, isTrue);
      expect(await marks.sawPrfWrap2(Uint8List.fromList(rawId)), isTrue);
      final body = seen.last.body! as Map<String, Object?>;
      final stored = body['prf']! as Map<String, Object?>;
      expect(stored['keyVersion'], account.keyVersion);
      expect(stored['wrapVersion'], 2);
      expect((body['credential']! as Map<String, Object?>)['clientExtensionResults'], {
        'prf': {'enabled': true},
      });
      final opened = await unwrapRootWithPrfV2(
        secretKey: _secretKey.bytes,
        prfOutput: prfCopy,
        credentialId: rawId,
        accountId: uuidBytes(account.accountId),
        keyVersion: account.keyVersion,
        wrapped: b64urlDecode(stored['wrappedKey']! as String),
      );
      expect(opened, root);
      expect(prf.every((b) => b == 0), isTrue, reason: 'the PRF output is wiped once it has wrapped the key');
      expect(jsonEncode(body), isNot(contains(b64urlEncode(prfCopy))));
    });

    test('a passkey with no PRF output is stored without a wrap', () async {
      final seen = <Seen>[];
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/config') return jsonResponse(_config);
        if (route == '/account/passkeys/options') {
          return jsonResponse({
            'options': {'challenge': 'Y2g'},
          });
        }
        return jsonResponse({'id': 'pk-2', 'name': 'Phone', 'prf': false});
      }, seen);

      final row = await KmWebauthnEnrol(
        connection: connection,
        account: testAccount(),
        creator: _Creator((credential: _credential(), prfOutput: null)),
      ).addPasskey('Phone');

      expect(row!.prf, isFalse);
      expect((seen.last.body! as Map<String, Object?>).containsKey('prf'), isFalse);
    });

    const password = {'loginState': 'LS', 'finalization': 'Zmlu'};

    test('a security key sends a password proof that is made after the key was touched', () async {
      final seen = <Seen>[];
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/config') return jsonResponse(_config);
        if (route == '/account/two-factor/webauthn') {
          return jsonResponse({
            'options': {'challenge': 'Y2g'},
          });
        }
        return jsonResponse({'enabled': true, 'keys': <Object?>[]});
      }, seen);
      final creator = _Creator((credential: _credential(), prfOutput: null));
      var touchedWhenMade = -1;

      await KmWebauthnEnrol(connection: connection, account: testAccount(), creator: creator).addSecurityKey(
        'Key',
        proof: KmFreshProof.later(() {
          touchedWhenMade = creator.asked.length;
          return const KmFreshProof.password(password);
        }),
      );

      expect(touchedWhenMade, 1, reason: 'a login state is short-lived: the proof is made once the authenticator answered');
      expect((seen.last.body! as Map<String, Object?>)['proof'], {'password': password});
    });

    test('a passkey gets no copy of the root key with a Secret Key that is not the server\'s copy', () async {
      final seen = <Seen>[];
      final account = testAccount();
      final sealed = await sealSecretKey(
        rootKey: account.rootKey,
        accountId: uuidBytes(account.accountId),
        keyVersion: account.keyVersion,
        secretKey: KmSecretKeyV2.generate(),
      );
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/config') return jsonResponse(_config);
        if (route == '/account/keys') return jsonResponse({'keyVersion': 1, 'sealedSecretKey': b64urlEncode(sealed)});
        if (route == '/account/passkeys/options') {
          return jsonResponse({
            'options': {'challenge': 'Y2g'},
          });
        }
        return jsonResponse({'id': 'pk-4', 'name': 'Phone', 'prf': false});
      }, seen);
      final creator = _Creator((credential: _credential(), prfOutput: null));
      final enrol = KmWebauthnEnrol(connection: connection, account: account, creator: creator, secretKey: _secretKey);

      await enrol.addPasskey('Phone', proof: const KmFreshProof.code('123456'));

      expect(creator.asked.single.prf, isFalse);
      expect(enrol.secretKeyNotice, KmSecretKeyNotice.copyDiffers);
      expect((seen.last.body! as Map<String, Object?>).containsKey('prf'), isFalse);
    });

    test('a passkey of a vault opened before its key was replaced gets no copy, and says why', () async {
      final seen = <Seen>[];
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/config') return jsonResponse(_config);
        if (route == '/account/keys') return jsonResponse({'keyVersion': 2});
        if (route == '/account/passkeys/options') {
          return jsonResponse({
            'options': {'challenge': 'Y2g'},
          });
        }
        return jsonResponse({'id': 'pk-5', 'name': 'Phone', 'prf': false});
      }, seen);
      final creator = _Creator((credential: _credential(), prfOutput: null));
      final enrol = KmWebauthnEnrol(connection: connection, account: testAccount(), creator: creator, secretKey: _secretKey);

      await enrol.addPasskey('Phone', proof: const KmFreshProof.code('123456'));

      expect(creator.asked.single.prf, isFalse);
      expect(enrol.secretKeyNotice, KmSecretKeyNotice.otherKeyVersion);
    });

    test('a passkey sends a key answer as its proof, after the PRF wrap', () async {
      final seen = <Seen>[];
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/config') return jsonResponse(_config);
        if (route == '/account/keys') return jsonResponse({'keyVersion': 1});
        if (route == '/account/passkeys/options') {
          return jsonResponse({
            'options': {'challenge': 'Y2g'},
          });
        }
        return jsonResponse({'id': 'pk-3', 'name': 'Phone', 'prf': true});
      }, seen);

      await KmWebauthnEnrol(
        connection: connection,
        account: testAccount(),
        creator: _Creator((credential: _credential(), prfOutput: Uint8List.fromList(List.filled(32, 2)))),
        secretKey: _secretKey,
      ).addPasskey('Phone', proof: const KmFreshProof.webauthn({'id': 'old-key'}));

      final body = seen.last.body! as Map<String, Object?>;
      expect(seen.last.path, '/account/passkeys');
      expect(body['proof'], {
        'webauthn': {'id': 'old-key'},
      });
      expect(body['prf'], isA<Map<String, Object?>>());
    });

    test('a refused password proof is not run again after a 401, and a wrong one leaves nothing stored', () async {
      final seen = <Seen>[];
      final connection = testConnection((request, body) async {
        final route = request.url.path.replaceFirst('/kem/v1', '');
        if (route == '/config') return jsonResponse(_config);
        if (route == '/account/passkeys/options') {
          return jsonResponse({
            'options': {'challenge': 'Y2g'},
          });
        }
        return jsonResponse({'type': 'urn:kemlock:problem:unauthorized'}, 401);
      }, seen);

      await expectLater(
        KmWebauthnEnrol(
          connection: connection,
          account: testAccount(),
          creator: _Creator((credential: _credential(), prfOutput: null)),
        ).addPasskey('Phone', proof: const KmFreshProof.password(password)),
        throwsA(isA<KmError>().having((e) => e.status, 'status', 401)),
      );
      expect(seen.map((s) => s.path), [
        '/account/passkeys/options',
        '/config',
        '/account/passkeys',
      ], reason: 'no token renewal and second POST');
    });
  });
}
