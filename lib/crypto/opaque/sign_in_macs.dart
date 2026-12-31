// What both sides of a password sign-in make from its session key (`docs/opaque2-pq-spec.md`, 4.6 and 4.10), whichever
// protocol it was: `opaque1`'s session key is RFC 9807's, `opaque2`'s is the one of 4.2. Every value is an HMAC-SHA-512;
// labels are ASCII, joined to the data with no length in front. The server's `test-vectors/sign-in.json` pins them.

library;

import 'dart:typed_data';

import '../account/encoding.dart';
import '../bytes.dart';
import 'hkdf_sha512.dart';

/// The length of a session key, of either protocol, and of every value made here.
const kmSignInMacLength = 64;

/// The length of the server's long-term `sig2` public key.
const kmIdentityKeyLength = 2624;

final _deviceLabel = label('kemlock/v2/sign-in/device');
final _identityLabelOpaque1 = label('kemlock/v2/opaque1/identity');
final _identityLabelOpaque2 = label('kemlock/v2/opaque2/identity');
final _moveKeyLabel = label('kemlock/v2/account-move/key');
final _recordLabel = label('kemlock/v2/account-move/record');

Uint8List _mac(Uint8List key, List<List<int>> parts) {
  requireLength(key, kmSignInMacLength, 'a session key');
  return hmacSha512(key, concatBytes(parts));
}

/// `deviceMac`: ties the sign-in to the DPoP key the tokens are for. [jkt] is that key's RFC 7638 thumbprint as
/// base64url.
Uint8List kmDeviceMac(Uint8List sessionKey, String jkt) => _mac(sessionKey, [_deviceLabel, label(jkt)]);

/// `identity.mac`: the server's proof of its long-term `sig2` public key, under the session key of the sign-in over
/// [protocol] (1 for `opaque1`, 2 for `opaque2`).
Uint8List kmIdentityMac(int protocol, Uint8List sessionKey, Uint8List identityPublicKey) {
  final of = switch (protocol) {
    1 => _identityLabelOpaque1,
    2 => _identityLabelOpaque2,
    _ => throw ArgumentError.value(protocol, 'protocol', 'must be 1 or 2'),
  };
  return _mac(sessionKey, [of, identityPublicKey]);
}

/// Whether [mac] is [kmIdentityMac] of [publicKey] under [sessionKey], compared in constant time. False for any
/// wrong length.
bool verifyKmServerIdentity(int protocol, Uint8List sessionKey, Uint8List publicKey, Uint8List mac) =>
    publicKey.length == kmIdentityKeyLength &&
    mac.length == kmSignInMacLength &&
    constantTimeEquals(mac, kmIdentityMac(protocol, sessionKey, publicKey));

/// The move key, which ties a new password record to the sign-in that earned the move. Neither side sends it.
Uint8List kmMoveKey(Uint8List sessionKey) => _mac(sessionKey, [_moveKeyLabel]);

/// `recordMac`: the client's proof that the record and the wrap an account moves to are its own, under the move key:
/// `label ‖ u32be(epoch) ‖ u32be(keyVersion) ‖ lp(upload) ‖ lp(wrap)`.
Uint8List kmRecordMac({
  required Uint8List moveKey,
  required int epoch,
  required int keyVersion,
  required Uint8List upload,
  required Uint8List wrappedRootKey,
}) => _mac(moveKey, [_recordLabel, u32be(epoch), u32be(keyVersion), lp(upload), lp(wrappedRootKey)]);
