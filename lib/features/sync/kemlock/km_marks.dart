/// What a device remembers of an account beyond its sessions, so that a server can't hand it something older than it has
/// seen: the newest key version of the account with the fingerprint of its keys, and which passkeys it has seen hold a
/// copy of the root key that needs the Secret Key (version 2).
///
/// The host keeps these where they outlive a sign-out, by account id, so the same account at another address of the same
/// server is held to them too. They only ever go forward by themselves. Going back is the person's choice: the host
/// saves the older mark once the person said so.
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../../../crypto/account/bundle.dart';
import '../../../crypto/account/encoding.dart';

/// The newest keys of an account this device has seen.
class KmKeyMark {
  const KmKeyMark({required this.keyVersion, required this.fingerprint});

  factory KmKeyMark.of(KeyBundle bundle) => KmKeyMark(keyVersion: bundle.keyVersion, fingerprint: bundle.fingerprintDigits);

  factory KmKeyMark.fromJson(Map<String, Object?> json) {
    final keyVersion = json['keyVersion'];
    final fingerprint = json['fingerprint'];
    if (keyVersion is! int || fingerprint is! String) throw const FormatException('a key mark');
    return KmKeyMark(keyVersion: keyVersion, fingerprint: fingerprint);
  }

  final int keyVersion;

  /// The fingerprint of the bundle, as `KeyBundle.fingerprintDigits` writes it.
  final String fingerprint;

  Map<String, Object?> toJson() => {'keyVersion': keyVersion, 'fingerprint': fingerprint};
}

/// Where the host keeps the marks. Nothing here is secret.
abstract interface class KmMarks {
  Future<KmKeyMark?> keyMark(String accountId);

  Future<void> saveKeyMark(String accountId, KmKeyMark mark);

  /// Whether this device has seen the passkey [credentialId] hold a version 2 copy of the root key.
  Future<bool> sawPrfWrap2(Uint8List credentialId);

  Future<void> notePrfWrap2(Uint8List credentialId);
}

/// [KmMarks] in memory, for tests.
class MemoryKmMarks implements KmMarks {
  final _keys = <String, KmKeyMark>{};
  final _wraps = <String>{};

  @override
  Future<KmKeyMark?> keyMark(String accountId) async => _keys[accountId];

  @override
  Future<void> saveKeyMark(String accountId, KmKeyMark mark) async => _keys[accountId] = mark;

  @override
  Future<bool> sawPrfWrap2(Uint8List credentialId) async => _wraps.contains(b64urlEncode(credentialId));

  @override
  Future<void> notePrfWrap2(Uint8List credentialId) async => _wraps.add(b64urlEncode(credentialId));
}

/// The server answered with older keys than this device has seen for the account, or with other keys under the same
/// version. Nothing of the account is to be read, written or dropped until the person chooses. To go on with what the
/// server has, the host saves [served] ([KmMarks.saveKeyMark]) and signs in again.
class KmKeysWentBack implements Exception {
  const KmKeysWentBack({required this.accountId, required this.known, required this.served});

  final String accountId;
  final KmKeyMark known;

  /// What the server answered with; key version 0 when it says the account has no keys at all.
  final KmKeyMark served;

  @override
  String toString() => 'KmKeysWentBack(version ${served.keyVersion}, seen ${known.keyVersion})';
}

/// Throws [KmKeysWentBack] when [served] is behind the mark this device keeps for [accountId].
Future<void> kmCheckKeyMark(KmMarks? marks, String accountId, KeyBundle served) async {
  final known = await marks?.keyMark(accountId);
  if (known == null) return;
  final mark = KmKeyMark.of(served);
  if (mark.keyVersion < known.keyVersion || (mark.keyVersion == known.keyVersion && mark.fingerprint != known.fingerprint)) {
    throw KmKeysWentBack(accountId: accountId, known: known, served: mark);
  }
}

/// Remembers [bundle], keys that are the account's own, when they are newer than the mark.
Future<void> kmRaiseKeyMark(KmMarks? marks, String accountId, KeyBundle bundle) async {
  if (marks == null) return;
  final known = await marks.keyMark(accountId);
  if (known == null || bundle.keyVersion > known.keyVersion) await marks.saveKeyMark(accountId, KmKeyMark.of(bundle));
}
