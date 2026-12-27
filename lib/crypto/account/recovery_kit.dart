// The account's Recovery Kit, from `docs/crypto.md` "The Recovery Kit": a random 32-byte kit key is split into three
// pieces, any two of which rebuild it, and the root key is wrapped under it. The server keeps only the kit id, the key
// version and the wrap. The pieces are byte for byte the ones the app, the extension and the web vault read.
//
//   wrap key = HKDF(ikm = kit key (32), salt = absent, info = "kemlock/v1/kit-wrap" || lp(kit id), L = 32)
//   aad      = "kemlock/v1/root-wrap/kit" || account id (16) || u32be(key version) || lp(kit id)
//   wrapped  = AES-256-GCM(wrap key, nonce, root key, aad)       nonce (12) || ciphertext (64) || tag (16)
//
// A piece is `BMCKIT1-<kit id>-<needed><made><piece>-<share>-<check>`: Shamir's sharing over GF(2^8) with the AES field
// polynomial, the kit id 8 base32 characters, the share 52, the check the first 4 of the base32 SHA-256 of the rest.

library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;

import '../aes_gcm.dart';
import '../bytes.dart';
import '../hkdf.dart';
import 'encoding.dart';
import 'keys.dart';

/// Pieces needed to open the account, and pieces made.
const accountKitThreshold = 2;
const accountKitShares = 3;

/// A new kit: the pieces to show once, and the record the server keeps.
typedef AccountKit = ({String kitId, List<String> pieces, Uint8List wrappedKey});

/// Wraps [rootKey] under [kitKey] for the kit [kitId], bound to the account and its key version. [nonce] is random unless
/// given, for known-answer tests only.
Future<Uint8List> wrapRootWithKitKey({
  required Uint8List kitKey,
  required String kitId,
  required List<int> accountId,
  required int keyVersion,
  required List<int> rootKey,
  Uint8List? nonce,
}) async {
  requireLength(kitKey, 32, 'the kit key');
  requireLength(accountId, 16, 'an account id');
  requireLength(rootKey, rootKeyLength, 'the root key');
  final wrapKey = hkdfSha256(kitKey, salt: const [], info: concatBytes([label('kemlock/v1/kit-wrap'), lp(label(kitId))]), length: 32);
  try {
    final aad = concatBytes([label('kemlock/v1/root-wrap/kit'), accountId, u32be(keyVersion), lp(label(kitId))]);
    final sealed = await aesGcmEncrypt(wrapKey, rootKey, nonce: nonce, aad: aad);
    return concatBytes([sealed.nonce, sealed.ct]);
  } finally {
    wipe(wrapKey);
  }
}

/// A new Recovery Kit for [rootKey]. [random] is `Random.secure()` unless given, which is for tests.
Future<AccountKit> makeAccountKit({
  required List<int> rootKey,
  required List<int> accountId,
  required int keyVersion,
  Random? random,
}) async {
  final source = random ?? Random.secure();
  final kitKey = _draw(source, 32);
  try {
    final kitId = _base32(_draw(source, 5));
    final pieces = [for (final (x, share) in _split(kitKey, source)) _pieceText(kitId, x, share)];
    final wrappedKey = await wrapRootWithKitKey(
      kitKey: kitKey,
      kitId: kitId,
      accountId: accountId,
      keyVersion: keyVersion,
      rootKey: rootKey,
    );
    return (kitId: kitId, pieces: pieces, wrappedKey: wrappedKey);
  } finally {
    wipe(kitKey);
  }
}

Uint8List _draw(Random random, int length) => Uint8List.fromList([for (var i = 0; i < length; i++) random.nextInt(256)]);

String _pieceText(String kitId, int index, Uint8List share) {
  final body = 'BMCKIT1-$kitId-$accountKitThreshold$accountKitShares$index-${_base32(share)}';
  return '$body-${_base32(sha256.convert(utf8.encode(body)).bytes).substring(0, 4)}';
}

const _alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

String _base32(List<int> bytes) {
  var bits = 0;
  var value = 0;
  final out = StringBuffer();
  for (final byte in bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out.write(_alphabet[(value >> (bits - 5)) & 31]);
      bits -= 5;
    }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) out.write(_alphabet[(value << (5 - bits)) & 31]);
  return out.toString();
}

/// Each byte of the secret is the constant term of its own random line (threshold 2), evaluated at x = 1, 2, 3. The
/// coefficients are drawn byte by byte, as the app's split draws them.
Iterable<(int, Uint8List)> _split(Uint8List secret, Random random) {
  final slope = _draw(random, secret.length);
  final shares = [
    for (var x = 1; x <= accountKitShares; x++)
      (x, Uint8List.fromList([for (var i = 0; i < secret.length; i++) _multiply(slope[i], x) ^ secret[i]])),
  ];
  wipe(slope);
  return shares;
}

/// The product in GF(2^8) with the polynomial x^8 + x^4 + x^3 + x + 1.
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
