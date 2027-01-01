// A Credential Exchange passkey as Klavidor keeps it (the
// add-credential-exchange plan, design decision 4 "Passkeys").
//
// Klavidor signs ES256 and ML-DSA passkeys, so the PKCS#8
// `AlgorithmIdentifier` decides: `id-ecPublicKey` on `prime256v1` is kept, and
// so is ML-DSA-44, -65 or -87, as its seed alone (an ML-DSA key without its
// seed is skipped); Ed25519, RSA, P-384 and anything else are skipped and
// named. Pure Dart, like the reader.
import 'dart:typed_data';

import '../../../crypto/bytes.dart';
import '../../../crypto/keys/algorithms.dart';
import '../../../crypto/keys/key_error.dart';
import '../../../crypto/keys/pkcs8.dart';
import '../../../models/passkey.dart';
import '../../passkeys/passkey_algorithm.dart';
import 'cxf.dart';
import 'import_extras.dart';

/// What [readCxfPasskey] made of a passkey: the [passkey], or the [skip]
/// reason (with a [detail] naming the key's kind), and whether the exporter
/// held extra secrets that weren't kept ([extras]).
typedef CxfPasskeyResult = ({Passkey? passkey, SkipReason? skip, String? detail, bool extras});

/// The kind of key a PKCS#8 key holds, as a skipped passkey names it.
String _kindOf(KeyMaterial material) => switch (material) {
  EcMaterial(:final curve) => curve == EcCurve.p256 ? 'p256' : 'p384',
  Ed25519Material() => 'ed25519',
  RsaMaterial() => 'rsa',
  _ => 'other',
};

/// Reads [source] into a passkey with the id [id], added at [addedAt] (epoch
/// ms) and tagged [tags]. The credential id and user handle are decoded from
/// base64url and stored as the model stores them, and the relying party in
/// lower case; the username and display name stay as given. The key is read
/// whole, so one whose point doesn't belong to its scalar is skipped.
Future<CxfPasskeyResult> readCxfPasskey(CxfPasskey source, {required String id, required int addedAt, List<String>? tags}) async {
  final extras = source.fido2Extensions;
  final lost = extras != null && (extras.hmacCredentials || extras.credBlob || extras.largeBlob);
  CxfPasskeyResult skipped(SkipReason reason, [String? detail]) => (passkey: null, skip: reason, detail: detail, extras: false);

  final Uint8List credentialId;
  final Uint8List userHandle;
  final Uint8List key;
  try {
    credentialId = unb64url(source.credentialId);
    userHandle = unb64url(source.userHandle);
    key = unb64url(source.key);
  } on FormatException {
    return skipped(SkipReason.unreadable);
  }
  Uint8List? stored;
  try {
    // Lower case and without a trailing dot, as a relying party id is matched and hashed
    var rpId = source.rpId.trim().toLowerCase();
    if (rpId.endsWith('.')) rpId = rpId.substring(0, rpId.length - 1);
    if (credentialId.isEmpty || userHandle.isEmpty || rpId.isEmpty) {
      return skipped(SkipReason.unreadable);
    }
    if (key.isEmpty || key.length > cxfMaxPasskeyKeyBytes) {
      return skipped(SkipReason.passkeyKey);
    }

    // ML-DSA first: whatever form the file holds, the seed alone is kept
    final PasskeyKey? mlDsaKey;
    try {
      mlDsaKey = importMlDsaPasskeyKey(key);
    } on ExpandedMlDsaKey {
      return skipped(SkipReason.passkeyKey, 'ml-dsa without seed');
    } on FormatException {
      return skipped(SkipReason.passkeyKey);
    }
    final int algorithm;
    if (mlDsaKey != null) {
      stored = mlDsaKey.toPkcs8();
      algorithm = mlDsaKey.algorithm.cose;
      mlDsaKey.wipe();
    } else {
      final KeyMaterial material;
      try {
        material = await readPkcs8(key);
      } on KeyFormatException catch (error) {
        // A multi-prime RSA key is a kind of key; any other failure is a key that can't be read
        return error.problem == KeyProblem.unsupportedKeyType
            ? skipped(SkipReason.passkeyAlgorithm, 'rsa')
            : skipped(SkipReason.passkeyKey);
      }
      if (material is! EcMaterial || material.curve != EcCurve.p256) {
        return skipped(SkipReason.passkeyAlgorithm, _kindOf(material));
      }
      stored = key;
      algorithm = coseEs256;
    }

    final displayName = source.userDisplayName.trim();
    final passkey = Passkey(
      id: id,
      credentialId: b64url(credentialId),
      rpId: rpId,
      userHandle: b64url(userHandle),
      userName: source.username,
      userDisplayName: displayName.isEmpty ? null : source.userDisplayName,
      privateKey: b64(stored),
      algorithm: algorithm,
      addedAt: addedAt,
      tags: tags == null || tags.isEmpty ? null : tags,
    );
    return (passkey: passkey, skip: null, detail: null, extras: lost);
  } finally {
    key.fillRange(0, key.length, 0);
    stored?.fillRange(0, stored.length, 0);
  }
}
