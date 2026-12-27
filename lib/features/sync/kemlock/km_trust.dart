/// "Trust this phone": the trusted-device flow of a Klavidor Server sign-in.
/// After SSO the account opens by an approval from another device, by this
/// phone's trusted-device key, or by the master password. Trusting the phone
/// keeps a copy of the account's root key on the server that only this phone's
/// hardware opens, so turning sync off and on again with SSO opens the
/// account without an approval. An account that SSO made with no keys has no
/// other way to open, so the phone that makes its keys (`KmSignIn.enrolKeys`)
/// seals its copy here and sends it with them. The primitive is
/// `add-account-crypto`'s (`crypto/account/trusted_device.dart`); this is the
/// flow around it.
///
/// What the server holds is one blob, `crypto.md`'s "trusted-device copy":
///
///   blob = sealed root (94 bytes: u8(1) || u8(platform) || nonce || ciphertext || tag)
///          || the hardware's wrap of K_td
///
/// K_td is a random 32-byte key the root is sealed under, bound to the
/// account, the device and the key version. The hardware wraps K_td: ECIES
/// with a Secure Enclave key on iOS, a non-exportable Keystore key on
/// Android. The root is never given to the hardware. The server stores the
/// blob as opaque bytes; only the phone whose hardware holds the wrapping
/// key reads it. The wrap's place after the sealed root is this plan's own
/// layout, which the server doesn't read (the prefix is `crypto.md`'s).
///
/// The hardware key stays when sync is turned off. Removing trust deletes
/// the copy on the server and the key.
///
/// The key opens nothing without the person at an unlocked phone, so
/// whoever runs code as the app can't use it unseen. Keys of earlier
/// versions asked for nothing: [KmTrust.upgrade] moves their copy to a key
/// that does.
///
/// A new key is made beside the one in use ([kmTrustTags]), never over it,
/// so the copy the server holds has its key here. Which key that is isn't
/// tried out, since trying asks the person.
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/trusted_device.dart';
import 'km_api.dart';

/// The hardware's side of trust: a wrapping key per tag.
abstract interface class KmKeyWrapper {
  /// Where the key lives, the `protection` the server's key copy names: `secure-enclave` or `keystore`.
  String get protection;

  /// Makes the wrapping key under [tag], replacing any earlier one. Throws a [KmTrustUnavailable]
  /// when the phone has no hardware key: a software key would keep the copy as safe as the vault, and
  /// that is no trust.
  Future<void> create(String tag);

  /// Whether a wrapping key is under [tag].
  Future<bool> exists(String tag);

  /// Wraps [key] under the key under [tag]; only this phone's hardware opens it again.
  Future<Uint8List> wrap(String tag, Uint8List key);

  /// Opens what [wrap] returned. A key that is gone, or wrapped by another, throws. The phone asks the person to
  /// confirm it's them first, for a key under a [kmTrustTag] tag, and throws a [KmTrustCancelled] when they don't.
  Future<Uint8List> unwrap(String tag, Uint8List wrapped);

  /// Deletes the key under [tag], if there is one.
  Future<void> delete(String tag);
}

/// The phone has no hardware key, so it can't be trusted.
class KmTrustUnavailable implements Exception {
  const KmTrustUnavailable();

  @override
  String toString() => 'This phone has no hardware key to trust.';
}

/// The person didn't confirm it's them: nothing was opened.
class KmTrustCancelled implements Exception {
  const KmTrustCancelled();

  @override
  String toString() => 'The person didn’t confirm it’s them.';
}

/// A copy of the root key this phone can't open: another version's blob, a key the phone lost, or a
/// copy the server changed.
class KmTrustUnreadable implements Exception {
  const KmTrustUnreadable([this.reason]);

  final String? reason;

  @override
  String toString() => 'The trusted-device copy can’t be opened${reason != null ? ': $reason' : ''}.';
}

/// The tag of the wrapping key for [accountId] in [vault]: keys are tagged by vault and account, so
/// vaults stay apart. The phone asks for the person before a key under it opens anything.
String kmTrustTag(String vault, String accountId) => '$_prefix$vault.$accountId';

const _prefix = 'trust2.';

/// What [kmTrustTag] began with in earlier versions, whose keys ask for nothing.
const _olderPrefix = 'trust.';

/// The two tags a wrapping key of [tag] is made under.
List<String> _slots(String tag) => [tag, '$tag.2'];

List<String> _olderSlots(String tag) => tag.startsWith(_prefix) ? _slots('$_olderPrefix${tag.substring(_prefix.length)}') : const [];

/// Every tag the wrapping key of [tag] can be under, those of earlier versions included: whoever removes
/// the key deletes them all.
List<String> kmTrustTags(String tag) => [..._slots(tag), ..._olderSlots(tag)];

/// Trusts this phone, opens an account with the trust, and removes it.
class KmTrust {
  KmTrust({required this.wrapper});

  final KmKeyWrapper wrapper;

  TrustedDevicePlatform get _platform =>
      wrapper.protection == 'secure-enclave' ? TrustedDevicePlatform.secureEnclave : TrustedDevicePlatform.androidKeystore;

  /// The blob to store: [rootKey] sealed under a fresh K_td bound to the account, the device and the key
  /// version, with the hardware's wrap of K_td after it. The wrapping key under [tag] is made here,
  /// replacing any earlier one. K_td is wiped before this returns.
  Future<Uint8List> seal({
    required String tag,
    required Uint8List rootKey,
    required List<int> accountId,
    required List<int> deviceId,
    required int keyVersion,
  }) async {
    await wrapper.create(tag);
    final trustedKey = newTrustedDeviceKey();
    try {
      final sealed = await sealRootForTrustedDevice(
        platform: _platform,
        trustedKey: trustedKey,
        accountId: accountId,
        deviceId: deviceId,
        keyVersion: keyVersion,
        rootKey: rootKey,
      );
      final wrapped = await wrapper.wrap(tag, trustedKey);
      return Uint8List.fromList([...sealed, ...wrapped]);
    } catch (_) {
      // A copy that can't be made leaves no key behind that no copy needs
      await wrapper.delete(tag);
      rethrow;
    } finally {
      wipe(trustedKey);
    }
  }

  /// The root key [blob] holds, opened with a wrapping key of [tag]. Another phone's hardware, another
  /// account, device or key version, or a changed byte throws a [KmTrustUnreadable]; a person who doesn't
  /// confirm, a [KmTrustCancelled]. The caller wipes the root.
  Future<Uint8List> open({
    required String tag,
    required Uint8List blob,
    required List<int> accountId,
    required List<int> deviceId,
    required int keyVersion,
  }) async {
    if (blob.length <= trustedDeviceBlobLength) throw const KmTrustUnreadable('too short');
    Uint8List? trustedKey;
    Object? failure;
    for (final candidate in kmTrustTags(tag)) {
      if (!await wrapper.exists(candidate)) continue;
      try {
        trustedKey = await wrapper.unwrap(candidate, Uint8List.sublistView(blob, trustedDeviceBlobLength));
        break;
      } on KmTrustCancelled {
        rethrow;
      } catch (e) {
        failure ??= e;
      }
    }
    if (trustedKey == null) throw KmTrustUnreadable('$failure');
    try {
      return await openRootForTrustedDevice(
        platform: _platform,
        trustedKey: trustedKey,
        accountId: accountId,
        deviceId: deviceId,
        keyVersion: keyVersion,
        sealed: Uint8List.sublistView(blob, 0, trustedDeviceBlobLength),
      );
    } on MalformedException catch (e) {
      throw KmTrustUnreadable(e.message);
    } on CorruptedException {
      throw const KmTrustUnreadable();
    } finally {
      wipe(trustedKey);
    }
  }

  /// [seal] under the key the copy in use wasn't made with, for a copy that goes to the server with other things (a
  /// replacement of the root key): until the server has it, the stored copy still opens. `spare` is the tag of the
  /// other key, to delete once the server has `blob`, so opening it asks the person once. Null, and the copy is then
  /// dropped, when this phone holds no key, or two, of which the one in use would take a prompt to tell.
  Future<({Uint8List blob, String spare})?> sealBeside({
    required String tag,
    required Uint8List rootKey,
    required List<int> accountId,
    required List<int> deviceId,
    required int keyVersion,
  }) async {
    final [first, second] = _slots(tag);
    final hasFirst = await wrapper.exists(first);
    final hasSecond = await wrapper.exists(second);
    if (hasFirst == hasSecond && (hasFirst || (await _olderKeys(tag)).isEmpty)) return null;
    final next = hasFirst ? second : first;
    final blob = await seal(tag: next, rootKey: rootKey, accountId: accountId, deviceId: deviceId, keyVersion: keyVersion);
    return (blob: blob, spare: next == first ? second : first);
  }

  /// The tag to make a key under without touching one a stored copy may need: the second of [tag]'s two while the first
  /// holds a key, else the first.
  Future<String> freeSlot(String tag) async {
    final [first, second] = _slots(tag);
    return await wrapper.exists(first) ? second : first;
  }

  /// Deletes the other of [tag]'s two keys once the server is known to hold the copy made under [kept].
  Future<void> dropSpare(String tag, String kept) async {
    final [first, second] = _slots(tag);
    try {
      await wrapper.delete(kept == first ? second : first);
    } catch (_) {
      // A spare key opens nothing the server holds
    }
  }

  /// "Trust this phone": seals [rootKey] and uploads the blob. The new key is made beside the one the copy the
  /// server holds was made with, and that one goes only once the new copy is stored: a run cut short at any point
  /// leaves a copy this phone opens. With two keys already there, left by such a run, the stored copy goes first,
  /// since telling which key opens it would ask the person.
  Future<void> trust({
    required KmApi api,
    required Uri server,
    required String token,
    required String tag,
    required Uint8List rootKey,
    required List<int> accountId,
    required List<int> deviceId,
    required int keyVersion,
  }) async {
    final [first, second] = _slots(tag);
    // Asked before any key is made: a server that can't be reached leaves the phone as it was
    final stored = await api.keyCopy(server, token);
    final hasFirst = await wrapper.exists(first);
    final hasSecond = await wrapper.exists(second);
    if (stored != null && hasFirst && hasSecond) await api.deleteKeyCopy(server, token);
    final next = hasFirst && !hasSecond ? second : first;
    final blob = await seal(tag: next, rootKey: rootKey, accountId: accountId, deviceId: deviceId, keyVersion: keyVersion);
    try {
      await api.putKeyCopy(server, token, blob, wrapper.protection);
    } catch (e) {
      // Only the server's refusal says nothing was stored ([kmNothingWritten]). Else it may hold either copy, so both
      // keys stay
      if (kmNothingWritten(e)) await wrapper.delete(next);
      rethrow;
    }
    await dropSpare(tag, next);
  }

  /// Whether a key of an earlier version is here, so [upgrade] has something to do. No request is made.
  Future<bool> needsUpgrade(String tag) async => (await _olderKeys(tag)).isNotEmpty;

  Future<List<String>> _olderKeys(String tag) async => [
    for (final candidate in _olderSlots(tag))
      if (await wrapper.exists(candidate)) candidate,
  ];

  /// Moves a trust an earlier version made, whose key asks for nothing, to one that asks for the person, and
  /// deletes the old key. For an account that is open, and it asks the person nothing. A phone that can't hold
  /// such a key (it has no screen lock) keeps the old one: the account may have no password to fall back on. A
  /// trust removed since, with no copy on the server, only loses its old key.
  Future<void> upgrade({
    required KmApi api,
    required Uri server,
    required String token,
    required String tag,
    required Uint8List rootKey,
    required List<int> accountId,
    required List<int> deviceId,
    required int keyVersion,
  }) async {
    final older = await _olderKeys(tag);
    if (older.isEmpty) return;
    final copy = await api.keyCopy(server, token);
    if (copy != null && await _anyOpens(older, copy.wrappedKey)) {
      try {
        await trust(
          api: api,
          server: server,
          token: token,
          tag: tag,
          rootKey: rootKey,
          accountId: accountId,
          deviceId: deviceId,
          keyVersion: keyVersion,
        );
      } on KmTrustUnavailable {
        return;
      }
    }
    for (final candidate in older) {
      await wrapper.delete(candidate);
    }
  }

  /// Whether one of the keys of an earlier version under [tags] opens the hardware's wrap in [blob]. It asks
  /// the person nothing, as only those keys are tried.
  Future<bool> _anyOpens(List<String> tags, Uint8List blob) async {
    if (blob.length <= trustedDeviceBlobLength) return false;
    for (final candidate in tags) {
      try {
        wipe(await wrapper.unwrap(candidate, Uint8List.sublistView(blob, trustedDeviceBlobLength)));
        return true;
      } catch (_) {
        // Another key's wrap
      }
    }
    return false;
  }

  /// After SSO: fetches this device's copy and opens the root with it, or null when the phone is not
  /// trusted (no copy, or no key for it), so the sign-in goes on to an approval or the password.
  /// A copy this phone can't open throws a [KmTrustUnreadable], and a person who doesn't confirm it's
  /// them a [KmTrustCancelled]. A copy an earlier version's key opened is moved ([upgrade]).
  Future<Uint8List?> openAfterSso({
    required KmApi api,
    required Uri server,
    required String token,
    required String tag,
    required List<int> accountId,
    required List<int> deviceId,
    required int keyVersion,
  }) async {
    var held = false;
    for (final candidate in kmTrustTags(tag)) {
      if (await wrapper.exists(candidate)) held = true;
    }
    if (!held) return null;
    final copy = await api.keyCopy(server, token);
    if (copy == null) return null;
    final root = await open(tag: tag, blob: copy.wrappedKey, accountId: accountId, deviceId: deviceId, keyVersion: keyVersion);
    try {
      await upgrade(
        api: api,
        server: server,
        token: token,
        tag: tag,
        rootKey: root,
        accountId: accountId,
        deviceId: deviceId,
        keyVersion: keyVersion,
      );
    } catch (_) {
      // The account opens all the same, and the move is tried again later
    }
    return root;
  }

  /// Removes trust: deletes the hardware keys, so no copy can open again, then the copy on the server.
  /// A server that can't be reached throws after the keys are gone, and the sheet says the copy is left.
  Future<void> removeTrust({required KmApi api, required Uri server, required String token, required String tag}) async {
    for (final candidate in kmTrustTags(tag)) {
      await wrapper.delete(candidate);
    }
    await api.deleteKeyCopy(server, token);
  }
}
