@TestOn('vm')
library;

// The sealing a replacement of the root key does, against the server repository's `rotation.json` (copied byte for byte to
// `test/fixtures/rotation/`), and the Recovery Kit and Secret Key pieces it makes.
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;
import 'package:klavidor_core/crypto/account/bundle.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/kem1.dart';
import 'package:klavidor_core/crypto/account/keys.dart';
import 'package:klavidor_core/crypto/account/kx1.dart';
import 'package:klavidor_core/crypto/account/password_wrap.dart';
import 'package:klavidor_core/crypto/account/prf_wrap.dart';
import 'package:klavidor_core/crypto/account/private_keys.dart';
import 'package:klavidor_core/crypto/account/recovery_kit.dart';
import 'package:klavidor_core/crypto/account/rotation.dart';
import 'package:klavidor_core/crypto/account/sig1.dart';
import 'package:klavidor_core/crypto/account/sig2.dart';
import 'package:klavidor_core/crypto/aes_gcm.dart';
import 'package:klavidor_core/crypto/bytes.dart';
import 'package:klavidor_core/crypto/hkdf.dart';
import 'package:test/test.dart';

Uint8List _hex(Object? text) {
  final value = text! as String;
  return Uint8List.fromList([for (var i = 0; i < value.length; i += 2) int.parse(value.substring(i, i + 2), radix: 16)]);
}

final List<Map<String, Object?>> _cases =
    ((jsonDecode(File('test/fixtures/rotation/rotation.json').readAsStringSync()) as Map<String, Object?>)['cases']! as List<Object?>)
        .cast<Map<String, Object?>>();

Iterable<Map<String, Object?>> _of(String type) => _cases.where((c) => c['type'] == type);

/// Gives 0, 1, 2, … so that what is drawn is known.
class _Counting implements Random {
  var _next = 0;

  @override
  int nextInt(int max) => _next++ % max;

  @override
  bool nextBool() => throw UnimplementedError();

  @override
  double nextDouble() => throw UnimplementedError();
}

int _multiply(int a, int b) {
  var product = 0;
  var x = a;
  for (var y = b; y != 0; y >>= 1) {
    if (y & 1 != 0) product ^= x;
    x <<= 1;
    if (x & 0x100 != 0) x ^= 0x11b;
  }
  return product;
}

int _inverse(int a) => [for (var b = 1; b < 256; b++) b].firstWhere((b) => _multiply(a, b) == 1);

Uint8List _unbase32(String text) {
  var bits = 0;
  var value = 0;
  final out = <int>[];
  for (final char in text.split('')) {
    value = (value << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      out.add((value >> (bits - 8)) & 0xff);
      bits -= 8;
    }
    value &= (1 << bits) - 1;
  }
  return Uint8List.fromList(out);
}

void main() {
  test('the vectors are there', () {
    expect(_of('item'), isNotEmpty);
    expect(_of('send'), isNotEmpty);
    expect(_of('wraps'), isNotEmpty);
    expect(_of('keys'), isNotEmpty);
  });

  for (final vector in _of('item')) {
    test('an item is sealed again: ${vector['name']}', () async {
      final oldKeys = AccountKeys.fromRoot(_hex(vector['old_root_key']));
      final newKeys = AccountKeys.fromRoot(_hex(vector['new_root_key']));
      expect(newKeys.itemWrapKey, _hex(vector['new_item_wrap_key']));
      final newCiphertext = _hex(vector['new_ciphertext']);
      final newWrapped = _hex(vector['new_wrapped_item_key']);

      final moved = await rotationResealItem(
        Kem1Item(
          id: uuidText(_hex(vector['item_id'])),
          owner: Owner.fromBytes(_hex(vector['owner'])),
          kind: vector['kind']! as String,
          revision: vector['revision']! as int,
          keyVersion: vector['old_key_version']! as int,
          ciphertext: _hex(vector['old_ciphertext']),
          itemKey: _hex(vector['old_wrapped_item_key']),
        ),
        oldItemWrapKey: oldKeys.itemWrapKey,
        newItemWrapKey: newKeys.itemWrapKey,
        newKeyVersion: vector['new_key_version']! as int,
        newItemKey: _hex(vector['new_item_key']),
        nonce: newCiphertext.sublist(0, 12),
        wrapNonce: newWrapped.sublist(0, 12),
      );

      expect(moved.revision, vector['new_revision']);
      expect(moved.keyVersion, vector['new_key_version']);
      expect(moved.ciphertext, newCiphertext);
      expect(moved.itemKey, newWrapped);
    });
  }

  for (final vector in _of('send')) {
    test('a Send\'s link key and name move to the new keys: ${vector['name']}', () async {
      final sealedKey = _hex(vector['new_sealed_key']);
      final meta = _hex(vector['new_meta']);

      final moved = await rotationResealSend(
        sendId: _hex(vector['send_id']),
        kind: vector['send_kind']! as String,
        sealedKey: _hex(vector['old_sealed_key']),
        meta: _hex(vector['old_meta']),
        oldItemWrapKey: _hex(vector['old_item_wrap_key']),
        newItemWrapKey: _hex(vector['new_item_wrap_key']),
        newKeyVersion: vector['new_key_version']! as int,
        keyNonce: sealedKey.sublist(4, 16),
        metaNonce: meta.sublist(0, 12),
      );

      expect(moved.sealedKey, sealedKey);
      expect(moved.meta, meta);
    });
  }

  for (final vector in _of('wraps')) {
    test('the new root key is wrapped as the server\'s vectors have it: ${vector['name']}', () async {
      final password = _hex(vector['password_wrap_new']);
      final prf = _hex(vector['prf_wrap_new']);
      final account = _hex(vector['account_id']);
      final version = vector['new_key_version']! as int;

      expect(
        await wrapRootWithPassword(
          masterKey: _hex(vector['master_key']),
          exportKey: _hex(vector['export_key']),
          accountId: account,
          keyVersion: version,
          rootKey: _hex(vector['new_root_key']),
          nonce: password.sublist(0, 12),
        ),
        password,
      );
      expect(
        await wrapRootWithPrf(
          prfOutput: _hex(vector['prf_output']),
          credentialId: _hex(vector['credential_id']),
          accountId: account,
          keyVersion: version,
          rootKey: _hex(vector['new_root_key']),
          nonce: prf.sublist(0, 12),
        ),
        prf,
      );
    });
  }

  for (final vector in _of('keys')) {
    test('the new and the previous key pairs: ${vector['name']}', () async {
      final keys = AccountKeys.fromRoot(_hex(vector['new_root_key']));
      final account = _hex(vector['account_id']);
      expect(keys.userKey, _hex(vector['new_user_key']));
      for (final (which, version) in [
        ('sealed_private_keys', vector['new_key_version']! as int),
        ('sealed_previous_private_keys', vector['old_key_version']! as int),
      ]) {
        final prefix = which == 'sealed_private_keys' ? 'new' : 'old';
        final sealed = _hex(vector[which]);
        expect(
          await sealDualPrivateKeys(
            privateKeysKey: keys.privateKeysKey,
            accountId: account,
            keyVersion: version,
            kx1PrivateKey: _hex(vector['${prefix}_kx1_private_key']),
            sigPrivateKey: _hex(vector['${prefix}_sig1_private_key']),
            sigSuite: SigSuite.sig1,
            nonce: sealed.sublist(0, 12),
          ),
          sealed,
        );
      }
      final bundle = KeyBundle(
        accountId: account,
        keyVersion: vector['new_key_version']! as int,
        kx1PublicKey: await Kx1.publicKeyOf(_hex(vector['new_kx1_private_key'])),
        sig1PublicKey: await Sig1.publicKeyOf(_hex(vector['new_sig1_private_key'])),
      );
      expect(bundle.bytes, _hex(vector['new_bundle']));
      expect(await verifyBundle(bundle, _hex(vector['new_bundle_signature'])), isTrue);
    });
  }

  test('a new Recovery Kit: two of its pieces rebuild the key that opens the root key', () async {
    final rootKey = Uint8List.fromList(List.generate(64, (i) => 200 - i));
    final accountId = Uint8List.fromList(List.generate(16, (i) => i));

    final kit = await makeAccountKit(rootKey: rootKey, accountId: accountId, keyVersion: 3, random: _Counting());

    expect(kit.pieces, hasLength(3));
    final shares = <Uint8List>[];
    for (final (index, piece) in kit.pieces.indexed) {
      final parts = piece.split('-');
      expect(parts.sublist(0, 3), ['BMCKIT1', kit.kitId, '23${index + 1}']);
      expect(parts[3], hasLength(52));
      final digest = sha256.convert(utf8.encode(parts.sublist(0, 4).join('-'))).bytes;
      expect(_unbase32(parts[4]).first, digest.first, reason: 'the check is the start of the digest');
      shares.add(_unbase32(parts[3]));
    }
    // Lagrange at 0 for the points 1 and 3
    final over = _inverse(1 ^ 3);
    final kitKey = Uint8List.fromList([
      for (var i = 0; i < 32; i++) _multiply(shares[0][i], _multiply(3, over)) ^ _multiply(shares[2][i], _multiply(1, over)),
    ]);
    expect(kitKey, List.generate(32, (i) => i), reason: 'the first 32 bytes drawn');

    final wrapKey = hkdfSha256(kitKey, salt: const [], info: concatBytes([label('kemlock/v1/kit-wrap'), lp(label(kit.kitId))]), length: 32);
    final opened = await aesGcmDecrypt(
      wrapKey,
      kit.wrappedKey.sublist(0, 12),
      kit.wrappedKey.sublist(12),
      aad: concatBytes([label('kemlock/v1/root-wrap/kit'), accountId, u32be(3), lp(label(kit.kitId))]),
    );
    expect(opened, rootKey);
  });

  test('the sealed copy of the Secret Key opens only for the same account and key version', () async {
    final userKey = AccountKeys.fromRoot(Uint8List.fromList(List.generate(64, (i) => i))).userKey;
    final accountId = Uint8List(16);
    final secretKey = Uint8List.fromList(List.generate(32, (i) => 32 - i));

    final sealed = await rotationSealSecretKey(userKey: userKey, accountId: accountId, keyVersion: 2, secretKey: secretKey);

    expect(sealed, hasLength(60));
    expect(await rotationOpenSecretKey(userKey: userKey, accountId: accountId, keyVersion: 2, sealed: sealed), secretKey);
    await expectLater(
      rotationOpenSecretKey(userKey: userKey, accountId: accountId, keyVersion: 1, sealed: sealed),
      throwsA(isA<CorruptedException>()),
    );
  });

  test('the second passkey wrap needs the Secret Key beside the PRF output', () async {
    final prfOutput = Uint8List.fromList(List.filled(32, 1));
    final secretKey = Uint8List.fromList(List.filled(32, 2));
    final credentialId = [9, 8, 7];
    final accountId = Uint8List(16);
    final rootKey = Uint8List.fromList(List.generate(64, (i) => i));

    final wrapped = await rotationPrfWrapV2(
      prfOutput: prfOutput,
      secretKey: secretKey,
      credentialId: credentialId,
      accountId: accountId,
      keyVersion: 2,
      rootKey: rootKey,
    );

    expect(wrapped, hasLength(92));
    final wrapKey = hkdfSha256(
      concatBytes([prfOutput, secretKey]),
      salt: const [],
      info: concatBytes([label('kemlock/v2/prf-wrap'), lp(credentialId)]),
      length: 32,
    );
    expect(
      await aesGcmDecrypt(
        wrapKey,
        wrapped.sublist(0, 12),
        wrapped.sublist(12),
        aad: concatBytes([label('kemlock/v2/root-wrap/prf'), accountId, u32be(2), lp(credentialId)]),
      ),
      rootKey,
    );
  });
}
