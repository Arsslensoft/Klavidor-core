@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:cryptography/cryptography.dart' as c;
import 'package:klavidor_core/crypto/account/bundle.dart';
import 'package:klavidor_core/crypto/account/ed25519_scalar.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/kx1.dart';
import 'package:klavidor_core/crypto/account/sig1.dart';
import 'package:test/test.dart';

/// The server's `test-vectors/sig1-edge.json`, byte for byte.
const _path = 'test/fixtures/account/sig1-edge.json';

Uint8List _bytes(String hex) => Uint8List.fromList([for (var i = 0; i < hex.length; i += 2) int.parse(hex.substring(i, i + 2), radix: 16)]);

Future<bool> _verify(Uint8List publicKey, Uint8List message, Uint8List signature) async =>
    signature.length == 64 &&
    passesEd25519Rule(publicKey, signature) &&
    await c.Ed25519().verify(
      message,
      signature: c.Signature(signature, publicKey: c.SimplePublicKey(publicKey, type: c.KeyPairType.ed25519)),
    );

void main() {
  final file = File(_path).readAsBytesSync();
  final cases = ((jsonDecode(utf8.decode(file)) as Map<String, Object?>)['cases']! as List<Object?>).cast<Map<String, Object?>>();

  test('the edge cases are the server\'s own', () {
    expect(sha256.convert(file).toString(), 'ddbf3d9c9114f9b765465041d872316b12c7a336b00519235cbd6efccc4e209c');
  });

  for (final edge in cases) {
    test('Ed25519 rule: ${edge['name']}', () async {
      final publicKey = _bytes(edge['public_key']! as String);
      expect(isStrictEd25519Point(publicKey), edge['key_ok'], reason: 'the key as parsed');
      final valid = await _verify(publicKey, _bytes(edge['message']! as String), _bytes(edge['signature']! as String));
      expect(valid, edge['valid'], reason: 'the signature');
    });
  }

  test('a bundle whose Ed25519 key is refused is not read', () async {
    final keys = await Sig1.generate(Uint8List.fromList(List.generate(64, (i) => i + 1)));
    final kx1 = await Kx1.publicKeyOf(Uint8List.fromList(List.generate(96, (i) => i + 3)));
    KeyBundle bundle(Uint8List signing) => KeyBundle(accountId: Uint8List(16), keyVersion: 1, kx1PublicKey: kx1, sig1PublicKey: signing);
    expect(KeyBundle.parse(bundle(keys.publicKey).bytes).sig1PublicKey, keys.publicKey);

    // The identity, a key of small order
    final weak = Uint8List.fromList(keys.publicKey)
      ..fillRange(Sig1.publicKeyLength - 32, Sig1.publicKeyLength, 0)
      ..[Sig1.publicKeyLength - 32] = 1;
    expect(() => KeyBundle.parse(bundle(weak).bytes), throwsA(isA<MalformedException>()));
  });
}
