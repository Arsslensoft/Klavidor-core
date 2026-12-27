/// Secure per-account client Secret Key (`sk1`) + downgrade-pin storage interface
/// (`docs/resilience-spec.md`, Pillars 1.5 & 1.6).
///
/// Implementations on mobile use OS Keychain / Keystore; the browser extension uses
/// local storage sealed under the extension's unlock key. Pure Dart, no `dart:io`.
library;

import 'dart:math' show max;

import '../../../crypto/account/secret_key.dart';

/// Persists a device's known `KmSecretKey` / `KmSecretKeyV2` (by `(server, userId)`) and highest
/// verified `secretKeyVersion` and `authProtocolVersion` downgrade pins (by `(server, email)`).
abstract interface class KmSecretKeyStore {
  Future<KmSecretKey?> loadSecretKey(Uri server, String userId);
  Future<void> saveSecretKey(Uri server, String userId, KmSecretKey key);
  Future<void> deleteSecretKey(Uri server, String userId);

  Future<KmSecretKeyV2?> loadSecretKeyV2(Uri server, String userId);
  Future<void> saveSecretKeyV2(Uri server, String userId, KmSecretKeyV2 key);
  Future<void> deleteSecretKeyV2(Uri server, String userId);

  /// The account key version kept beside the `KL2-` key of [userId], or null when none was kept.
  Future<int?> secretKeyKeyVersion(Uri server, String userId);

  /// Keeps [keyVersion] beside the `KL2-` key of [userId].
  Future<void> saveSecretKeyKeyVersion(Uri server, String userId, int keyVersion);

  Future<int> minSecretKeyVersion(Uri server, String email);
  Future<void> pinSecretKeyVersion(Uri server, String email, int version);

  Future<int> minAuthProtocolVersion(Uri server, String email);
  Future<void> pinAuthProtocolVersion(Uri server, String email, int version);

  /// Keeps the pins of an address a change of the account waits on. [minSecretKeyVersion] and [minAuthProtocolVersion]
  /// answer the higher of these and the address's own.
  Future<void> pinAddressChange(Uri server, String email, {required int secretKeyVersion, required int authProtocolVersion});

  /// Drops what [pinAddressChange] kept for [email], never the address's own pins.
  Future<void> dropAddressChangePins(Uri server, String email);
}

/// In-memory [KmSecretKeyStore] for tests and ephemeral sessions.
final class MemoryKmSecretKeyStore implements KmSecretKeyStore {
  final _keys = <String, String>{};
  final _keysV2 = <String, String>{};
  final _keyVersions = <String, int>{};
  final _pins = <String, int>{};
  final _authPins = <String, int>{};
  final _changePins = <String, ({int secretKey, int authProtocol})>{};

  String _keySlot(Uri server, String userId) => '${server.origin}|$userId';
  String _pinSlot(Uri server, String email) => '${server.origin}|${email.trim().toLowerCase()}';

  @override
  Future<KmSecretKey?> loadSecretKey(Uri server, String userId) async {
    final text = _keys[_keySlot(server, userId)];
    return text == null ? null : KmSecretKey.parse(text);
  }

  @override
  Future<void> saveSecretKey(Uri server, String userId, KmSecretKey key) async {
    _keys[_keySlot(server, userId)] = key.format();
  }

  @override
  Future<void> deleteSecretKey(Uri server, String userId) async {
    _keys.remove(_keySlot(server, userId));
  }

  @override
  Future<KmSecretKeyV2?> loadSecretKeyV2(Uri server, String userId) async {
    final text = _keysV2[_keySlot(server, userId)];
    return text == null ? null : KmSecretKeyV2.parse(text);
  }

  @override
  Future<void> saveSecretKeyV2(Uri server, String userId, KmSecretKeyV2 key) async {
    _keysV2[_keySlot(server, userId)] = key.format();
  }

  @override
  Future<void> deleteSecretKeyV2(Uri server, String userId) async {
    _keysV2.remove(_keySlot(server, userId));
    _keyVersions.remove(_keySlot(server, userId));
  }

  @override
  Future<int?> secretKeyKeyVersion(Uri server, String userId) async => _keyVersions[_keySlot(server, userId)];

  @override
  Future<void> saveSecretKeyKeyVersion(Uri server, String userId, int keyVersion) async {
    _keyVersions[_keySlot(server, userId)] = keyVersion;
  }

  @override
  Future<int> minSecretKeyVersion(Uri server, String email) async {
    final slot = _pinSlot(server, email);
    return max(_pins[slot] ?? 0, _changePins[slot]?.secretKey ?? 0);
  }

  @override
  Future<void> pinSecretKeyVersion(Uri server, String email, int version) async {
    final slot = _pinSlot(server, email);
    final prev = _pins[slot] ?? 0;
    if (version > prev) _pins[slot] = version;
  }

  @override
  Future<int> minAuthProtocolVersion(Uri server, String email) async {
    final slot = _pinSlot(server, email);
    return max(_authPins[slot] ?? 1, _changePins[slot]?.authProtocol ?? 1);
  }

  @override
  Future<void> pinAuthProtocolVersion(Uri server, String email, int version) async {
    final slot = _pinSlot(server, email);
    final prev = _authPins[slot] ?? 1;
    if (version > prev) _authPins[slot] = version;
  }

  @override
  Future<void> pinAddressChange(Uri server, String email, {required int secretKeyVersion, required int authProtocolVersion}) async {
    _changePins[_pinSlot(server, email)] = (secretKey: secretKeyVersion, authProtocol: authProtocolVersion);
  }

  @override
  Future<void> dropAddressChangePins(Uri server, String email) async {
    _changePins.remove(_pinSlot(server, email));
  }
}
