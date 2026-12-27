// The sealing a rotation of the root key does, from `docs/crypto.md` "Rotating the root key": each item sealed again
// under a fresh item key at the next revision, each Send's link key and name moved under the new item-wrap key, and the
// two values that hold the client Secret Key beside the root key (its sealed copy and a passkey's `v2` wrap).
//
//   secret key copy  key = HKDF(user key, "kemlock/v1/secret-key"),
//                    aad = "kemlock/v1/secret-key" || account id (16) || u32be(key version); 60 bytes
//   PRF wrap v2      key = HKDF(ikm = PRF output (32) || Secret Key (32), info = "kemlock/v2/prf-wrap" || lp(credential id)),
//                    aad = "kemlock/v2/root-wrap/prf" || account id || u32be(key version) || lp(credential id); 92 bytes
//
// Nonces are random unless given, which is for known-answer tests only. Pure Dart.

library;

import 'dart:typed_data';

import '../aes_gcm.dart';
import '../bytes.dart';
import '../hkdf.dart';
import 'encoding.dart';
import 'kem1.dart';
import 'keys.dart';
import 'send.dart';

/// [item], a live item of the account's own vault, as the rotation writes it: the same JSON under a fresh item key at the
/// next revision, the item key wrapped under [newItemWrapKey] for [newKeyVersion]. [pad] lengthens the JSON with the
/// spaces a client adds before sealing. An item that doesn't open under [oldItemWrapKey] is a [CorruptedException] or a
/// [MalformedException], and nothing of it is made.
Future<Kem1Item> rotationResealItem(
  Kem1Item item, {
  required Uint8List oldItemWrapKey,
  required Uint8List newItemWrapKey,
  required int newKeyVersion,
  Uint8List? newItemKey,
  Uint8List? nonce,
  Uint8List? wrapNonce,
  Uint8List Function(Uint8List plaintext)? pad,
}) async {
  final ciphertext = item.ciphertext;
  final wrapped = item.itemKey;
  if (ciphertext == null || wrapped == null) throw const MalformedException('a tombstone holds nothing to seal again');
  final id = uuidBytes(item.id);
  final oldKey = await Kem1.unwrapItemKey(
    itemWrapKey: oldItemWrapKey,
    itemId: id,
    owner: item.owner,
    keyVersion: item.keyVersion,
    wrapped: wrapped,
  );
  Uint8List? plaintext;
  Uint8List? padded;
  final key = newItemKey == null ? Kem1.newItemKey() : copyBytes(newItemKey);
  try {
    plaintext = await Kem1.openItem(
      itemKey: oldKey,
      itemId: id,
      revision: item.revision,
      kind: item.kind,
      owner: item.owner,
      ciphertext: ciphertext,
    );
    final revision = item.revision + 1;
    padded = pad?.call(plaintext);
    final sealed = await Kem1.sealItem(
      itemKey: key,
      itemId: id,
      revision: revision,
      kind: item.kind,
      owner: item.owner,
      plaintext: padded ?? plaintext,
      nonce: nonce,
    );
    final sealedKey = await Kem1.wrapItemKey(
      itemWrapKey: newItemWrapKey,
      itemId: id,
      owner: item.owner,
      keyVersion: newKeyVersion,
      itemKey: key,
      nonce: wrapNonce,
    );
    return Kem1Item(
      id: item.id,
      owner: item.owner,
      kind: item.kind,
      revision: revision,
      keyVersion: newKeyVersion,
      ciphertext: sealed,
      itemKey: sealedKey,
    );
  } finally {
    wipe(oldKey);
    wipe(key);
    if (plaintext != null) wipe(plaintext);
    if (padded != null) wipe(padded);
  }
}

/// A Send's `sealedKey` and `meta` moved under [newItemWrapKey] for [newKeyVersion]. The link key is the same, so links
/// already given out keep working.
Future<({Uint8List sealedKey, Uint8List meta})> rotationResealSend({
  required List<int> sendId,
  required String kind,
  required List<int> sealedKey,
  required List<int> meta,
  required Uint8List oldItemWrapKey,
  required Uint8List newItemWrapKey,
  required int newKeyVersion,
  Uint8List? keyNonce,
  Uint8List? metaNonce,
}) async {
  final linkKey = await unwrapLinkKey(itemWrapKey: oldItemWrapKey, sendId: sendId, sealedKey: sealedKey);
  final oldMetaKey = sendMetaKey(oldItemWrapKey, sendId, sealedKeyVersion(sealedKey));
  final newMetaKey = sendMetaKey(newItemWrapKey, sendId, newKeyVersion);
  Uint8List? plaintext;
  try {
    plaintext = await openSendPart(sealLabel: SendLabel.meta, key: oldMetaKey, sendId: sendId, kind: kind, sealed: meta);
    return (
      sealedKey: await wrapLinkKey(
        itemWrapKey: newItemWrapKey,
        sendId: sendId,
        keyVersion: newKeyVersion,
        linkKey: linkKey,
        nonce: keyNonce,
      ),
      meta: await sealSendPart(
        sealLabel: SendLabel.meta,
        key: newMetaKey,
        sendId: sendId,
        kind: kind,
        plaintext: plaintext,
        nonce: metaNonce,
      ),
    );
  } finally {
    wipe(linkKey);
    wipe(oldMetaKey);
    wipe(newMetaKey);
    if (plaintext != null) wipe(plaintext);
  }
}

const _secretKeyLabel = 'kemlock/v1/secret-key';

/// The sealed copy of the client Secret Key (`sealedSecretKey`) under the account's [userKey].
Future<Uint8List> rotationSealSecretKey({
  required Uint8List userKey,
  required List<int> accountId,
  required int keyVersion,
  required List<int> secretKey,
  Uint8List? nonce,
}) async {
  requireLength(secretKey, 32, 'a Secret Key');
  final key = deriveChildKey(userKey, _secretKeyLabel);
  try {
    final sealed = await aesGcmEncrypt(key, secretKey, nonce: nonce, aad: _secretKeyAad(accountId, keyVersion));
    return concatBytes([sealed.nonce, sealed.ct]);
  } finally {
    wipe(key);
  }
}

/// The Secret Key a sealed copy holds. A copy of another account, key version or user key is a [CorruptedException].
Future<Uint8List> rotationOpenSecretKey({
  required Uint8List userKey,
  required List<int> accountId,
  required int keyVersion,
  required List<int> sealed,
}) async {
  requireLength(sealed, 60, 'a sealed Secret Key');
  final key = deriveChildKey(userKey, _secretKeyLabel);
  try {
    return await aesGcmDecrypt(key, sealed.sublist(0, 12), sealed.sublist(12), aad: _secretKeyAad(accountId, keyVersion));
  } on AesGcmAuthError {
    throw const CorruptedException();
  } finally {
    wipe(key);
  }
}

Uint8List _secretKeyAad(List<int> accountId, int keyVersion) =>
    concatBytes([label(_secretKeyLabel), requireLength(accountId, 16, 'an account id'), u32be(keyVersion)]);

/// The `v2` PRF wrap of the root key, which needs the passkey's PRF output and the Secret Key together.
Future<Uint8List> rotationPrfWrapV2({
  required Uint8List prfOutput,
  required List<int> secretKey,
  required List<int> credentialId,
  required List<int> accountId,
  required int keyVersion,
  required List<int> rootKey,
  Uint8List? nonce,
}) async {
  requireLength(prfOutput, 32, 'the PRF output');
  requireLength(secretKey, 32, 'a Secret Key');
  requireLength(accountId, 16, 'an account id');
  requireLength(rootKey, rootKeyLength, 'the root key');
  if (credentialId.isEmpty) throw const MalformedException('a credential id is not empty');
  final ikm = concatBytes([prfOutput, secretKey]);
  final wrapKey = hkdfSha256(ikm, salt: const [], info: concatBytes([label('kemlock/v2/prf-wrap'), lp(credentialId)]), length: 32);
  try {
    final aad = concatBytes([label('kemlock/v2/root-wrap/prf'), accountId, u32be(keyVersion), lp(credentialId)]);
    final sealed = await aesGcmEncrypt(wrapKey, rootKey, nonce: nonce, aad: aad);
    return concatBytes([sealed.nonce, sealed.ct]);
  } finally {
    wipe(ikm);
    wipe(wrapKey);
  }
}
