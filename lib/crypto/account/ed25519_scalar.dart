// The one Ed25519 verification rule of `docs/crypto.md` ("Ed25519 verification rule"), as far as it is a comparison of
// bytes: the public key and the R half of a signature are canonical encodings of points that don't have small order,
// and the S half is below the group order. The hybrid signatures (`sig1`, `sig2`) check it before the curve equation,
// which `package:cryptography` checks without the cofactor, so every implementation accepts the same signatures.

library;

import 'dart:typed_data';

/// Ed25519 group order L in little-endian bytes: 2^252 + 27742317777372353535851937790883648493.
const List<int> _ed25519OrderLe = [
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, //
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// p = 2^255 - 19, little endian.
final List<int> _p = List.unmodifiable([0xed, for (var i = 0; i < 30; i++) 0xff, 0x7f]);

/// The y coordinates (little endian) of the eight points of small order, whichever way their x goes: 0, 1, p - 1 and
/// the two of order 8.
final List<List<int>> _smallOrderY = List.unmodifiable([
  List<int>.filled(32, 0),
  [1, ...List<int>.filled(31, 0)],
  [0xec, for (var i = 0; i < 30; i++) 0xff, 0x7f],
  _hex('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05'),
  _hex('c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a'),
]);

List<int> _hex(String text) => [for (var i = 0; i < text.length; i += 2) int.parse(text.substring(i, i + 2), radix: 16)];

/// Whether the 32 little-endian bytes [a] are below [b].
bool _below(List<int> a, List<int> b) {
  for (var i = 31; i >= 0; i--) {
    if (a[i] < b[i]) return true;
    if (a[i] > b[i]) return false;
  }
  return false;
}

/// Whether [s], the 32 little-endian bytes of the S half of an Ed25519 signature, is below the group order.
bool isCanonicalEd25519Scalar(Uint8List s) => _below(s, _ed25519OrderLe);

/// Whether [encoded], the 32 bytes of a public key or of the R half of a signature, is a canonical encoding (its y
/// below p) of a point that doesn't have small order. Whether it is on the curve is the curve library's check.
bool isStrictEd25519Point(List<int> encoded) {
  if (encoded.length != 32) return false;
  final y = List<int>.of(encoded);
  y[31] &= 0x7f;
  if (!_below(y, _p)) return false;
  return !_smallOrderY.any((small) => Iterable<int>.generate(32).every((i) => small[i] == y[i]));
}

/// Whether [publicKey] and the 64 bytes [signature] pass the byte checks of the rule.
bool passesEd25519Rule(Uint8List publicKey, Uint8List signature) =>
    signature.length == 64 &&
    isStrictEd25519Point(publicKey) &&
    isStrictEd25519Point(Uint8List.sublistView(signature, 0, 32)) &&
    isCanonicalEd25519Scalar(Uint8List.sublistView(signature, 32, 64));
