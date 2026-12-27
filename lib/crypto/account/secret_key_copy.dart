// The copy of the account's Secret Key the server keeps for the person's other
// devices, sealed under the root key, so a device that opened the account by
// any way (an approval, a trusted-device copy, a passkey) gets the key too and
// the person doesn't type it again.
//
//   child key = HKDF(ikm = user key, salt = absent,
//                    info = "kemlock/v1/secret-key", L = 32)
//   aad       = "kemlock/v1/secret-key" || account id (16) || u32be(key version)
//   sealed    = nonce (12) || AES-256-GCM(child key, nonce, sk (32), aad)
//
// 60 bytes. The server can't open it: it has neither the root key nor any
// wrap of it that works without what only the person or a device holds.
//
// Pure Dart.

library;

import 'dart:typed_data';

import '../aes_gcm.dart';
import '../bytes.dart';
import 'encoding.dart';
import 'keys.dart';
import 'secret_key.dart';

/// The length of a sealed Secret Key: nonce, 32-byte key and tag.
const sealedSecretKeyLength = 12 + secretKeyV2Length + 16;

/// Seals [secretKey] under [rootKey] for the account and key version. [nonce] is random unless given, for
/// known-answer tests only.
Future<Uint8List> sealSecretKey({
  required Uint8List rootKey,
  required List<int> accountId,
  required int keyVersion,
  required KmSecretKeyV2 secretKey,
  Uint8List? nonce,
}) async {
  final aad = _aad(accountId, keyVersion);
  final key = _childKey(rootKey);
  try {
    final sealed = await aesGcmEncrypt(key, secretKey.bytes, nonce: nonce, aad: aad);
    return concatBytes([sealed.nonce, sealed.ct]);
  } finally {
    wipe(key);
  }
}

/// Opens a sealed Secret Key. A value of another length is a [MalformedException]; another root key, account or
/// key version, or a changed byte, is a [CorruptedException]. The caller wipes the key it gets.
Future<KmSecretKeyV2> openSecretKey({
  required Uint8List rootKey,
  required List<int> accountId,
  required int keyVersion,
  required List<int> sealed,
}) async {
  requireLength(sealed, sealedSecretKeyLength, 'a sealed Secret Key');
  final aad = _aad(accountId, keyVersion);
  final key = _childKey(rootKey);
  Uint8List? raw;
  try {
    raw = await aesGcmDecrypt(key, sealed.sublist(0, 12), sealed.sublist(12), aad: aad);
    return KmSecretKeyV2.fromBytes(raw);
  } on AesGcmAuthError {
    throw const CorruptedException();
  } finally {
    if (raw != null) wipe(raw);
    wipe(key);
  }
}

Uint8List _childKey(Uint8List rootKey) {
  final userKey = deriveUserKey(rootKey);
  try {
    return deriveChildKey(userKey, KeyLabel.secretKey);
  } finally {
    wipe(userKey);
  }
}

Uint8List _aad(List<int> accountId, int keyVersion) {
  requireLength(accountId, 16, 'an account id');
  return concatBytes([label(KeyLabel.secretKey), accountId, u32be(keyVersion)]);
}
