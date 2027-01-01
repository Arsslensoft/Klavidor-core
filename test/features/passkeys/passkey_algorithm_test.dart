// The kinds of passkey and their keys, held to OpenSSL's ML-DSA (test/fixtures/passkeys/mldsa.json) and, for ES256, to the
// fixture the phone's providers share.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:klavidor_core/crypto/bytes.dart';
import 'package:klavidor_core/crypto/keys/der.dart';
import 'package:klavidor_core/crypto/ml_dsa_provider.dart';
import 'package:klavidor_core/crypto/p256.dart';
import 'package:klavidor_core/features/passkeys/passkey_algorithm.dart';
import 'package:klavidor_core/features/passkeys/passkey_bytes.dart';
import 'package:klavidor_core/models/passkey.dart';
import 'package:test/test.dart';

Map<String, Object?> _json(String name) => jsonDecode(File('test/fixtures/passkeys/$name').readAsStringSync()) as Map<String, Object?>;

/// Where [part] starts in [whole].
int _find(Uint8List whole, Uint8List part) {
  for (var at = 0; at + part.length <= whole.length; at++) {
    var i = 0;
    while (i < part.length && whole[at + i] == part[i]) {
      i++;
    }
    if (i == part.length) return at;
  }
  return -1;
}

const _levels = {
  -48: (algorithm: PasskeyAlgorithm.mlDsa44, level: MlDsaLevel.l44),
  -49: (algorithm: PasskeyAlgorithm.mlDsa65, level: MlDsaLevel.l65),
  -50: (algorithm: PasskeyAlgorithm.mlDsa87, level: MlDsaLevel.l87),
};

const _oids = {-48: '2.16.840.1.101.3.4.3.17', -49: '2.16.840.1.101.3.4.3.18', -50: '2.16.840.1.101.3.4.3.19'};

/// A provider whose keys and signatures are all one byte, so a test sees which provider made them.
final class _MarkingMlDsa implements MlDsaProvider {
  const _MarkingMlDsa();

  @override
  Uint8List publicKeyFromSeed(MlDsaLevel level, Uint8List seed) =>
      Uint8List(level.publicKeyLength)..fillRange(0, level.publicKeyLength, 0x5a);

  @override
  Uint8List sign(MlDsaLevel level, Uint8List seed, Uint8List message, {Uint8List? context, Uint8List? randomness}) =>
      Uint8List(level.signatureLength)..fillRange(0, level.signatureLength, 0x5a);

  @override
  bool verify(MlDsaLevel level, Uint8List publicKey, Uint8List message, Uint8List signature, {Uint8List? context}) =>
      throw UnimplementedError();

  @override
  MlDsaExpandedKey expand(MlDsaLevel level, Uint8List seed) => throw UnimplementedError();
}

MlDsaProvider _markingMlDsa() => const _MarkingMlDsa();

void main() {
  final shared = _json('passkeys.json');
  final credential = shared['credential']! as Map<String, Object?>;
  final registration = shared['registration']! as Map<String, Object?>;
  final assertion = shared['assertion']! as Map<String, Object?>;
  final vectors = _json('mldsa.json');
  final levels = (vectors['levels']! as List<Object?>).cast<Map<String, Object?>>();
  final signed = unb64(vectors['signedBytes']! as String);
  final rpId = vectors['rpId']! as String;
  final credentialId = unb64url(vectors['credentialId']! as String);
  Uint8List bytes(Map<String, Object?> from, String name) => unb64(from[name]! as String);
  Map<String, Object?> levelOf(int cose) => levels.firstWhere((level) => level['cose'] == cose);
  P256KeyPair es256Pair() => P256KeyPair(bytes(credential, 'd'), bytes(credential, 'point'));

  group('the choice', () {
    test('takes the strongest ML-DSA the site offers, whatever its order', () {
      expect(choosePasskeyAlgorithm([-7, -48, -50], mlDsa: true), PasskeyAlgorithm.mlDsa87);
      expect(choosePasskeyAlgorithm([-48, -49, -7], mlDsa: true), PasskeyAlgorithm.mlDsa65);
      expect(choosePasskeyAlgorithm([-7, -48], mlDsa: true), PasskeyAlgorithm.mlDsa44);
      expect(choosePasskeyAlgorithm([-257, -7], mlDsa: true), PasskeyAlgorithm.es256);
    });

    test('is ES256, or nothing, while ML-DSA is off', () {
      expect(choosePasskeyAlgorithm([-7, -48, -50], mlDsa: false), PasskeyAlgorithm.es256);
      expect(choosePasskeyAlgorithm([-49], mlDsa: false), isNull);
    });

    test('takes no list as WebAuthn’s defaults, and nothing from a list it can’t serve', () {
      expect(choosePasskeyAlgorithm(const [], mlDsa: false), PasskeyAlgorithm.es256);
      expect(choosePasskeyAlgorithm(const [], mlDsa: true), PasskeyAlgorithm.es256);
      expect(choosePasskeyAlgorithm([-257], mlDsa: true), isNull);
      expect(choosePasskeyAlgorithm([-257], mlDsa: false), isNull);
    });

    test('names each kind by its COSE number', () {
      expect([for (final algorithm in PasskeyAlgorithm.values) algorithm.cose], [-50, -49, -48, -7]);
      expect(PasskeyAlgorithm.of(-49), PasskeyAlgorithm.mlDsa65);
      expect(PasskeyAlgorithm.of(-999), isNull);
    });
  });

  for (final cose in _levels.keys) {
    final kind = _levels[cose]!;
    group(kind.algorithm.name, () {
      final vector = levelOf(cose);
      final seed = bytes(vector, 'seed');

      test('writes the seed alone as PKCS#8, the COSE key and the SubjectPublicKeyInfo as OpenSSL’s', () {
        final key = PasskeyKey.fromSeed(kind.algorithm, seed);
        expect(key.toPkcs8(), hasLength(54));
        expect(key.toPkcs8(), bytes(vector, 'pkcs8'));
        expect(key.coseKey(), bytes(vector, 'coseKey'));
        expect(key.spki(), bytes(vector, 'spki'));
      });

      test('makes the registration’s bytes of the vector', () {
        final key = PasskeyKey.fromSeed(kind.algorithm, seed);
        final authData = registrationAuthData(rpId: rpId, credentialId: credentialId, coseKey: key.coseKey());
        expect(authData, bytes(vector, 'authData'));
        expect(attestationObject(authData), bytes(vector, 'attestationObject'));
      });

      test('signs as OpenSSL does without randomness, and hedged with it', () async {
        final key = PasskeyKey.fromSeed(kind.algorithm, seed);
        expect(await key.sign(signed, randomness: Uint8List(32)), bytes(vector, 'signature'));
        final hedged = await key.sign(signed);
        expect(hedged, isNot(bytes(vector, 'signature')));
        expect(mlDsa.verify(kind.level, bytes(vector, 'publicKey'), signed, hedged), isTrue);
      });

      test('is read back from the vault’s PKCS#8', () async {
        final key = await readPasskeyKey(bytes(vector, 'pkcs8'), cose);
        expect(key.algorithm, kind.algorithm);
        expect(key.spki(), bytes(vector, 'spki'));
        // The vault keeps the seed alone: a fuller form isn't its record's
        await expectLater(readPasskeyKey(bytes(vector, 'pkcs8SeedAndExpanded'), cose), throwsFormatException);
        await expectLater(readPasskeyKey(bytes(vector, 'pkcs8Expanded'), cose), throwsFormatException);
      });

      test('is not read from any other form of its seed', () async {
        final version0 = derSmallInteger(0);
        final identifier = derSequence([derOid(_oids[cose]!)]);
        final tagged = derOctetString(derTlv(0x80, seed));
        final forms = {
          'a bare seed': derSequence([version0, identifier, derOctetString(seed)]),
          'attributes': derSequence([version0, identifier, tagged, derTlv(0xa0, const [])]),
          'version 1 with its public key': derSequence([
            derSmallInteger(1),
            identifier,
            tagged,
            derTlv(0x81, [0, ...bytes(vector, 'publicKey')]),
          ]),
          'version 1 without it': derSequence([derSmallInteger(1), identifier, tagged]),
        };
        for (final MapEntry(key: name, value: form) in forms.entries) {
          await expectLater(readPasskeyKey(form, cose), throwsFormatException, reason: name);
          // Each is a key all the same, which an import takes and keeps as the vault's form
          expect(importMlDsaPasskeyKey(form)!.toPkcs8(), bytes(vector, 'pkcs8'), reason: name);
        }
        final wrong = Uint8List.fromList(bytes(vector, 'publicKey'))..[0] ^= 1;
        final other = derSequence([
          derSmallInteger(1),
          identifier,
          tagged,
          derTlv(0x81, [0, ...wrong]),
        ]);
        expect(() => importMlDsaPasskeyKey(other), throwsFormatException);
      });

      test('is imported as its seed, checked against the expanded key that came with it', () {
        for (final form in ['pkcs8', 'pkcs8SeedAndExpanded']) {
          final key = importMlDsaPasskeyKey(bytes(vector, form))!;
          expect(key.algorithm, kind.algorithm, reason: form);
          expect(key.toPkcs8(), bytes(vector, 'pkcs8'), reason: form);
        }
        expect(() => importMlDsaPasskeyKey(bytes(vector, 'pkcs8Expanded')), throwsA(isA<ExpandedMlDsaKey>()));
        final other = Uint8List.fromList(bytes(vector, 'pkcs8SeedAndExpanded'));
        other[_find(other, seed)] ^= 1;
        expect(() => importMlDsaPasskeyKey(other), throwsFormatException);
      });
    });
  }

  group('the provider that was set', () {
    setUp(() => mlDsaFactory = _markingMlDsa);
    tearDown(() => mlDsaFactory = dartMlDsa);

    test('gives an ML-DSA passkey its public key and its signatures', () async {
      for (final cose in _levels.keys) {
        final kind = _levels[cose]!;
        final key = PasskeyKey.fromSeed(kind.algorithm, bytes(levelOf(cose), 'seed'));
        final publicKey = key.spki().sublist(key.spki().length - kind.level.publicKeyLength);
        expect(publicKey, everyElement(0x5a), reason: kind.algorithm.name);
        expect(await key.sign(signed), everyElement(0x5a), reason: kind.algorithm.name);
      }
    });
  });

  group('a key that disagrees with its algorithm', () {
    test('is refused', () async {
      await expectLater(readPasskeyKey(bytes(levelOf(-50), 'pkcs8'), -49), throwsFormatException);
      await expectLater(readPasskeyKey(bytes(levelOf(-50), 'pkcs8'), -7), throwsFormatException);
      await expectLater(readPasskeyKey(bytes(levelOf(-48), 'pkcs8'), -7), throwsFormatException);
      await expectLater(readPasskeyKey(unb64(credential['privateKey']! as String), -50), throwsFormatException);
      await expectLater(readPasskeyKey(bytes(levelOf(-48), 'pkcs8'), -999), throwsFormatException);
      await expectLater(readPasskeyKey(Uint8List.fromList([1, 2, 3]), -7), throwsFormatException);
    });
  });

  group('an ES256 key', () {
    test('writes and signs what it always did', () async {
      final pair = es256Pair();
      final key = PasskeyKey.fromP256(pair);
      expect(key.algorithm, PasskeyAlgorithm.es256);
      expect(key.toPkcs8(), pair.toPkcs8());
      expect(key.coseKey(), bytes(registration, 'coseKey'));
      expect(key.spki(), p256Spki(pair.point));
      expect(await key.sign(signed), es256Sign(pair, signed));
      expect(await key.sign(bytes(assertion, 'signedBytes')), bytes(assertion, 'signature'));
    });

    test('is read from the vault’s PKCS#8', () async {
      final key = await readPasskeyKey(unb64(credential['privateKey']! as String), coseEs256);
      expect(await key.sign(bytes(assertion, 'signedBytes')), bytes(assertion, 'signature'));
    });

    test('is not an ML-DSA key to import', () {
      expect(importMlDsaPasskeyKey(unb64(credential['privateKey']! as String)), isNull);
    });
  });

  test('a new key of each kind can be read back, and a wiped one can’t be used', () async {
    for (final algorithm in PasskeyAlgorithm.values) {
      final key = newPasskeyKey(algorithm);
      final read = await readPasskeyKey(key.toPkcs8(), algorithm.cose);
      expect(read.spki(), key.spki(), reason: algorithm.name);
      key.wipe();
      await expectLater(key.sign(Uint8List(1)), throwsStateError);
      expect(key.toPkcs8, throwsStateError);
    }
  });

  test('a caller’s pair is left alone when its key is wiped', () {
    final pair = es256Pair();
    PasskeyKey.fromP256(pair).wipe();
    expect(pair.d, bytes(credential, 'd'));
  });
}
