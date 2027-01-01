@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:klavidor_core/crypto/keys/der.dart';
import 'package:klavidor_core/crypto/ml_dsa.dart';
import 'package:test/test.dart';

import '../vectors.dart';
import 'fixtures.dart';

// openssl/ml-dsa-87.* are a key and a deterministic signature that OpenSSL made, written by
// tool/fixtures/ml_dsa_87_openssl.sh.

void main() {
  final skip = File('test/fixtures/keys/openssl/ml-dsa-87.seed.hex').existsSync()
      ? null
      : 'waits for the fixtures: run tool/fixtures/ml_dsa_87_openssl.sh';

  test('gives the key and the signature OpenSSL made from the same seed', () {
    final seed = fromHex(keyFixtureText('openssl/ml-dsa-87.seed.hex').trim());
    final (:publicKey, :secretKey) = MlDsa87.keygen(seed);
    final spki = readSequence(keyFixture('openssl/ml-dsa-87.spki.der'));
    expect(spki.sequence().oid(), '2.16.840.1.101.3.4.3.19');
    expect(publicKey, spki.bitString(), reason: 'the public key OpenSSL derived');

    final message = utf8.encode('an ML-DSA-87 signature made by OpenSSL');
    final signature = keyFixture('openssl/ml-dsa-87.sig');
    expect(signature, hasLength(MlDsa87.signatureLength));
    expect(MlDsa87.verify(publicKey, message, signature), isTrue);
    expect(MlDsa87.sign(secretKey, message, randomness: Uint8List(32)), signature, reason: "FIPS 204's deterministic signature");
  }, skip: skip);
}
