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
/// The hardware's wrap rests on RSA or P-256. A version 3 wrap, made under a
/// `trust3.` key, also needs a secret that never leaves the phone, so the
/// server's copy can't be opened by working out the hardware key's private
/// half ([KmKeyWrapper.makesTrust3], iPhone only so far). It starts with
/// `u8(3) || u8(slot)`, naming the key it was made with.
/// [KmTrust.moveToTrust3] moves an earlier copy to it without opening
/// anything.
///
/// A new key is made beside the one in use ([kmTrustTags]), never over it,
/// so the copy the server holds has its key here. Which key that is isn't
/// tried out, since trying asks the person. A key goes only once the server
/// is known to hold a copy made under another.
///
/// Pure Dart, no Flutter.
library;

import 'dart:async';
import 'dart:typed_data';

import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/trusted_device.dart';
import '../../../crypto/bytes.dart' show constantTimeEquals;
import 'km_api.dart';

/// The hardware's side of trust: a wrapping key per tag.
abstract interface class KmKeyWrapper {
  /// Where the key lives, the `protection` the server's key copy names: `secure-enclave` or `keystore`.
  String get protection;

  /// Whether this phone makes version 3 keys (the `trust3.` tags of [kmTrustTags]), whose wrap also needs a secret
  /// that never leaves the phone. A phone that doesn't makes and uses `trust2.` keys, and nothing of its trust is
  /// moved.
  bool get makesTrust3;

  /// Makes the wrapping key under [tag], replacing any earlier one, and wraps [key] under it; only this phone's
  /// hardware opens it again. Throws a [KmTrustUnavailable] when the phone has no hardware key: a software key would
  /// keep the copy as safe as the vault, and that is no trust. Also for a `trust3.` tag on a phone that doesn't
  /// [makesTrust3]: such a key is never made without a prompt instead.
  Future<Uint8List> createAndWrap(String tag, Uint8List key);

  /// Whether a wrapping key is under [tag]. A version 3 key is there only with its secret.
  Future<bool> exists(String tag);

  /// Whether the key under [tag] is there and can still be used, asked with no prompt. With [wrapped], the hardware's
  /// wrap of a copy, also false when the phone knows the key sealed another one: a version 3 key seals one copy, and a
  /// later key of the same tag doesn't open an earlier one's.
  Future<bool> usable(String tag, {Uint8List? wrapped});

  /// When the version 3 key under [tag] was made, or null when the phone can't say. A move takes a slot back from an
  /// upload that got no answer only once its key is old enough.
  Future<DateTime?> madeAt(String tag);

  /// Opens what [createAndWrap] returned. A key that is gone, or wrapped by another, throws. The phone asks the person
  /// to confirm it's them first, for a `trust2.` or `trust3.` key, and throws a [KmTrustCancelled] when they don't.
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
/// vaults stay apart. The phone asks for the person before a key under it opens anything. A phone that makes version 3
/// keys ([KmKeyWrapper.makesTrust3]) keeps them under the same name after `trust3.`.
String kmTrustTag(String vault, String accountId) => '$_prefix$vault.$accountId';

const _prefix = 'trust2.';

/// What [kmTrustTag] began with in earlier versions, whose keys ask for nothing.
const _olderPrefix = 'trust.';

/// What the tags of version 3 keys begin with.
const _newestPrefix = 'trust3.';

/// The two tags a wrapping key of [tag] is made under.
List<String> _slots(String tag) => [tag, '$tag.2'];

/// The two tags of [tag]'s keys of the generation [prefix] names, when [tag] is a [kmTrustTag].
List<String> _generation(String tag, String prefix) =>
    tag.startsWith(_prefix) ? _slots('$prefix${tag.substring(_prefix.length)}') : const [];

/// Every tag the wrapping key of [tag] can be under, those of other versions included: whoever removes
/// the key deletes them all.
List<String> kmTrustTags(String tag) => [..._generation(tag, _newestPrefix), ..._slots(tag), ..._generation(tag, _olderPrefix)];

/// Trusts this phone, opens an account with the trust, and removes it.
class KmTrust {
  KmTrust({required this.wrapper, DateTime Function()? clock}) : _clock = clock ?? DateTime.now;

  final KmKeyWrapper wrapper;

  final DateTime Function() _clock;

  /// How long after a key was made its copy may still reach the server: it refuses a proof older than a minute.
  static const _onItsWay = Duration(minutes: 2);

  /// Whether no upload of a copy made under one of [tags] can still be on its way. A key whose age the phone can't say
  /// may have one.
  Future<bool> _settled(List<String> tags) async {
    for (final candidate in tags) {
      final made = await wrapper.madeAt(candidate);
      // Either way from now: a key dated by a clock since set back would else never be old
      if (made == null || _clock().difference(made).abs() <= _onItsWay) return false;
    }
    return true;
  }

  TrustedDevicePlatform get _platform =>
      wrapper.protection == 'secure-enclave' ? TrustedDevicePlatform.secureEnclave : TrustedDevicePlatform.androidKeystore;

  /// The length of a version 3 wrap of K_td. An iPhone's is `u8(3) || u8(slot) || ECIES(inner) (113) || nonce (12) ||
  /// AES-256-GCM(k, K_td) (48)`; Android's has no ECIES part.
  int get _trust3Length => _platform == TrustedDevicePlatform.secureEnclave ? 175 : 62;

  /// The slot of the key the version 3 copy [blob] names, or null for a copy of an earlier version. Both the length and
  /// the first byte have to fit: an RSA wrap can begin with a 3 too.
  int? _namedSlot(Uint8List blob) {
    if (blob.length != trustedDeviceBlobLength + _trust3Length) return null;
    final slot = blob[trustedDeviceBlobLength + 1];
    return blob[trustedDeviceBlobLength] == 3 && (slot == 1 || slot == 2) ? slot : null;
  }

  /// Whether the keys made for [tag] are version 3 ones.
  bool _makesNewest(String tag) => wrapper.makesTrust3 && tag.startsWith(_prefix);

  /// The two tags a new key of [tag] is made under.
  List<String> _current(String tag) => _makesNewest(tag) ? _generation(tag, _newestPrefix) : _slots(tag);

  /// The tags of the generations before [_current]'s.
  List<String> _older(String tag) => [if (_makesNewest(tag)) ..._slots(tag), ..._generation(tag, _olderPrefix)];

  Future<List<String>> _present(List<String> tags) async => [
    for (final candidate in tags)
      if (await wrapper.exists(candidate)) candidate,
  ];

  Future<void>? _changing;

  /// Runs [change] once no other change of the phone's keys is under way: two at once could take the same free slot, or
  /// delete the key the other has just made.
  Future<T> _oneAtATime<T>(Future<T> Function() change) async {
    while (_changing != null) {
      await _changing;
    }
    final done = Completer<void>();
    _changing = done.future;
    try {
      return await change();
    } finally {
      _changing = null;
      done.complete();
    }
  }

  /// Whether this phone holds a key of any version for [tag]. No request is made.
  Future<bool> holdsKey(String tag) async => (await _present(kmTrustTags(tag))).isNotEmpty;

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
      final wrapped = await wrapper.createAndWrap(tag, trustedKey);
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
    // A version 3 copy names its key, so the person is asked once. An earlier one is under a key that asks nothing,
    // tried first, or a `trust2.` one; no version 3 key is tried on it, which would ask the person for nothing
    final named = _namedSlot(blob);
    final candidates = named == null
        ? [..._generation(tag, _olderPrefix), ..._slots(tag)]
        : _generation(tag, _newestPrefix).skip(named - 1).take(1).toList();
    Uint8List? trustedKey;
    Object? failure;
    for (final candidate in candidates) {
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

  /// [seal] under a key the copy in use wasn't made with, for a copy that goes to the server with other things (a
  /// replacement of the root key): until the server has it, the stored copy still opens. `made` is the tag of the new
  /// key, and `spare` those of every other key here, to delete once the server has `blob`, so opening it asks the
  /// person once. Null, and the copy is then dropped, when this phone holds no key, or two of the version it makes, of
  /// which the one in use would take a prompt to tell. A version 3 copy names its own, so with two version 3 keys
  /// [stored], the wrap of the copy the server holds, is asked for and the other is taken, once no upload can still be on
  /// its way.
  Future<({Uint8List blob, String made, List<String> spare})?> sealBeside({
    required String tag,
    required Uint8List rootKey,
    required List<int> accountId,
    required List<int> deviceId,
    required int keyVersion,
    Future<Uint8List?> Function()? stored,
  }) => _oneAtATime(() async {
    final [first, second] = _current(tag);
    final hasFirst = await wrapper.exists(first);
    final hasSecond = await wrapper.exists(second);
    var next = hasFirst ? second : first;
    if (hasFirst && hasSecond) {
      if (!_makesNewest(tag) || stored == null || !await _settled([first, second])) return null;
      final held = await stored();
      if (held == null) return null;
      next = _namedSlot(held) == 1 ? second : first;
    } else if (!hasFirst && !hasSecond && (await _present(_older(tag))).isEmpty) {
      return null;
    }
    final spare = [
      for (final other in await _present(kmTrustTags(tag)))
        if (other != next) other,
    ];
    final blob = await seal(tag: next, rootKey: rootKey, accountId: accountId, deviceId: deviceId, keyVersion: keyVersion);
    return (blob: blob, made: next, spare: spare);
  });

  /// The tag to make a key under without touching one a stored copy may need: the second of [tag]'s two while the first
  /// holds a key, else the first.
  Future<String> freeSlot(String tag) async {
    final [first, second] = _current(tag);
    return await wrapper.exists(first) ? second : first;
  }

  /// Deletes the other of [tag]'s two keys once the server is known to hold the copy made under [kept].
  Future<void> dropSpare(String tag, String kept) async {
    final [first, second] = _current(tag);
    try {
      await wrapper.delete(kept == first ? second : first);
    } catch (_) {
      // A spare key opens nothing the server holds
    }
  }

  static Future<bool> _may(Future<bool> Function()? mayMove) async => mayMove == null || await mayMove();

  /// Deletes every key of [tag] but [kept], whose copy the server holds.
  Future<void> _deleteAllBut(String tag, String kept) async {
    for (final candidate in kmTrustTags(tag)) {
      if (candidate == kept) continue;
      try {
        await wrapper.delete(candidate);
      } catch (_) {
        // A key no stored copy names opens nothing
      }
    }
  }

  /// [_deleteAllBut] once the server is read to hold [blob], the copy made under [kept], [kept] can still be used and
  /// [mayMove] still says so. Short of any, every key stays.
  Future<void> _keepOnly(
    KmApi api,
    Uri server,
    String token,
    String tag,
    String kept,
    Uint8List blob,
    Future<bool> Function()? mayMove,
  ) async {
    final held = await api.keyCopy(server, token);
    if (held == null || !constantTimeEquals(held.wrappedKey, blob) || !await wrapper.usable(kept) || !await _may(mayMove)) return;
    await _deleteAllBut(tag, kept);
  }

  /// Stores [blob], the copy made under [next]. [next] goes only when the server refused it ([kmNothingWritten]) and is
  /// then read not to hold it. Else the server may hold either copy, so every key stays.
  Future<void> _upload(KmApi api, Uri server, String token, String next, Uint8List blob, int keyVersion) async {
    try {
      await api.putKeyCopy(server, token, blob, wrapper.protection, keyVersion: keyVersion);
    } catch (e) {
      if (kmNothingWritten(e) && await _notStored(api, server, token, blob)) await wrapper.delete(next);
      rethrow;
    }
  }

  /// Whether the server is read to hold no copy, or another than [blob].
  Future<bool> _notStored(KmApi api, Uri server, String token, Uint8List blob) async {
    try {
      final held = await api.keyCopy(server, token);
      return held == null || !constantTimeEquals(held.wrappedKey, blob);
    } catch (_) {
      return false;
    }
  }

  /// "Trust this phone": seals [rootKey] and uploads the blob. The new key is made beside the one the copy the
  /// server holds was made with, and that one goes only once the new copy is stored: a run cut short at any point
  /// leaves a copy this phone opens. A version 3 copy says which key is its own. With two `trust2.` keys already
  /// there, left by such a run, the stored copy goes first, since telling which of them opens it would ask the person.
  ///
  /// [mayMove] is asked once no other change of the keys is under way, for a caller the person didn't ask: false while
  /// a replacement of the account's keys may still need one of them, and then nothing is made or deleted.
  Future<void> trust({
    required KmApi api,
    required Uri server,
    required String token,
    required String tag,
    required Uint8List rootKey,
    required List<int> accountId,
    required List<int> deviceId,
    required int keyVersion,
    Future<bool> Function()? mayMove,
  }) => _oneAtATime(
    () => _trust(
      api: api,
      server: server,
      token: token,
      tag: tag,
      rootKey: rootKey,
      accountId: accountId,
      deviceId: deviceId,
      keyVersion: keyVersion,
      mayMove: mayMove,
    ),
  );

  Future<void> _trust({
    required KmApi api,
    required Uri server,
    required String token,
    required String tag,
    required Uint8List rootKey,
    required List<int> accountId,
    required List<int> deviceId,
    required int keyVersion,
    Future<bool> Function()? mayMove,
  }) async {
    if (!await _may(mayMove)) return;
    final newest = _makesNewest(tag);
    final [first, second] = _current(tag);
    // Asked before any key is made: a server that can't be reached leaves the phone as it was
    final stored = await api.keyCopy(server, token);
    final hasFirst = await wrapper.exists(first);
    final hasSecond = await wrapper.exists(second);
    final named = newest && stored != null ? _namedSlot(stored.wrappedKey) : null;
    // While version 3 keys are made, a copy of an earlier version is under none of them, so it stays
    if (!newest && stored != null && hasFirst && hasSecond) await api.deleteKeyCopy(server, token);
    final next = switch (named) {
      1 => second,
      2 => first,
      _ => hasFirst && !hasSecond ? second : first,
    };
    final blob = await seal(tag: next, rootKey: rootKey, accountId: accountId, deviceId: deviceId, keyVersion: keyVersion);
    await _upload(api, server, token, next, blob, keyVersion);
    if (!await _may(mayMove)) return;
    await dropSpare(tag, next);
    if (!newest || (await _present(_older(tag))).isEmpty) return;
    try {
      await _keepOnly(api, server, token, tag, next, blob, mayMove);
    } catch (_) {
      // The phone is trusted all the same; [moveToTrust3] deletes the older keys another time
    }
  }

  /// Whether a key of an earlier version is here, so [upgrade] has something to do. No request is made.
  Future<bool> needsUpgrade(String tag) async => (await _present(_older(tag))).isNotEmpty;

  /// Moves a trust an earlier version made to the keys this one makes. For an account that is open, and it asks the
  /// person nothing.
  ///
  /// A phone that makes version 3 keys does this with [moveToTrust3]. Another one moves a trust whose key asks for
  /// nothing to one that asks for the person, and deletes the old key. A phone that can't hold such a key (it has no
  /// screen lock) keeps the old one: the account may have no password to fall back on. A trust removed since, with no
  /// copy on the server, only loses its old key.
  ///
  /// [mayMove] is asked once no other change of the keys is under way, and again before a key is deleted: false while a
  /// replacement of the account's keys may still need one of them.
  Future<void> upgrade({
    required KmApi api,
    required Uri server,
    required String token,
    required String tag,
    required Uint8List rootKey,
    required List<int> accountId,
    required List<int> deviceId,
    required int keyVersion,
    Future<bool> Function()? mayMove,
  }) async {
    if (_makesNewest(tag)) {
      return moveToTrust3(
        api: api,
        server: server,
        token: token,
        tag: tag,
        rootKey: rootKey,
        accountId: accountId,
        deviceId: deviceId,
        keyVersion: keyVersion,
        mayMove: mayMove,
      );
    }
    return _oneAtATime<void>(() async {
      final older = await _present(_older(tag));
      if (older.isEmpty || !await _may(mayMove)) return;
      final copy = await api.keyCopy(server, token);
      if (copy != null && await _anyOpens(older, copy.wrappedKey)) {
        try {
          await _trust(
            api: api,
            server: server,
            token: token,
            tag: tag,
            rootKey: rootKey,
            accountId: accountId,
            deviceId: deviceId,
            keyVersion: keyVersion,
            mayMove: mayMove,
          );
        } on KmTrustUnavailable {
          return;
        }
      }
      if (!await _may(mayMove)) return;
      for (final candidate in older) {
        await wrapper.delete(candidate);
      }
    });
  }

  /// Moves a trusted phone's copy to a version 3 key. [rootKey] is the open account's, so nothing is opened and the
  /// person is asked nothing: an `unwrap` here could be cancelled, which would read as a key that doesn't work.
  /// [mayMove] is as for [upgrade].
  ///
  /// The order makes every step safe to cut short. No copy on the server: the trust was removed, and the keys go. A
  /// version 3 copy: an earlier run got that far, and the other keys go, once the one it names is usable and is the one
  /// that sealed it; when it isn't, a new copy is made under the other. An earlier copy: a version 3 key is made in a free slot, its copy is
  /// uploaded and read back, and only then do the older keys go. With both slots taken either may be named by a copy
  /// still on its way, so a slot is taken back only once their keys are over two minutes old, as is one the new copy
  /// would be made over. A phone that can't make the key (it has no
  /// screen lock) keeps the old ones. Does nothing on a phone that doesn't make version 3 keys.
  ///
  /// A phone with no older key mends here too: a copy of an earlier version, or one naming a key that isn't usable, as a
  /// server restored from an older backup holds, opens with nothing on this phone, so a new one takes its place.
  Future<void> moveToTrust3({
    required KmApi api,
    required Uri server,
    required String token,
    required String tag,
    required Uint8List rootKey,
    required List<int> accountId,
    required List<int> deviceId,
    required int keyVersion,
    Future<bool> Function()? mayMove,
  }) => _oneAtATime<void>(() async {
    if (!_makesNewest(tag)) return;
    final slots = _current(tag);
    final older = (await _present(_older(tag))).isNotEmpty;
    if (!older && (await _present(slots)).isEmpty) return;
    if (!await _may(mayMove)) return;
    final stored = await api.keyCopy(server, token);
    if (stored == null) {
      // The trust was removed. With no earlier key there is nothing to move
      if (!older || !await _may(mayMove)) return;
      for (final candidate in kmTrustTags(tag)) {
        await wrapper.delete(candidate);
      }
      return;
    }
    final named = _namedSlot(stored.wrappedKey);
    if (named != null &&
        await wrapper.usable(slots[named - 1], wrapped: Uint8List.sublistView(stored.wrappedKey, trustedDeviceBlobLength))) {
      if (older && await _may(mayMove)) await _deleteAllBut(tag, slots[named - 1]);
      return;
    }
    // The server's copy is an earlier one, or opens with no key here
    final held = await _present(slots);
    final String next;
    if (named != null) {
      next = slots[2 - named];
    } else {
      next = held.contains(slots.first) && !held.contains(slots.last) ? slots.last : slots.first;
    }
    // A key made over, or with both slots taken, may be one an upload still on its way is of
    if (held.contains(next) && !await _settled(held)) return;
    final Uint8List blob;
    try {
      blob = await seal(tag: next, rootKey: rootKey, accountId: accountId, deviceId: deviceId, keyVersion: keyVersion);
    } on KmTrustUnavailable {
      return;
    }
    await _upload(api, server, token, next, blob, keyVersion);
    await _keepOnly(api, server, token, tag, next, blob, mayMove);
  });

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
  /// them a [KmTrustCancelled]. A copy an earlier version's key opened is moved ([upgrade], which [mayMove] is for).
  Future<Uint8List?> openAfterSso({
    required KmApi api,
    required Uri server,
    required String token,
    required String tag,
    required List<int> accountId,
    required List<int> deviceId,
    required int keyVersion,
    Future<bool> Function()? mayMove,
  }) async {
    if (!await holdsKey(tag)) return null;
    final copy = await api.keyCopy(server, token);
    if (copy == null) return null;
    final root = await open(tag: tag, blob: copy.wrappedKey, accountId: accountId, deviceId: deviceId, keyVersion: keyVersion);
    try {
      // The copy opened, so only a move from an earlier key is left
      if (await needsUpgrade(tag)) {
        await upgrade(
          api: api,
          server: server,
          token: token,
          tag: tag,
          rootKey: root,
          accountId: accountId,
          deviceId: deviceId,
          keyVersion: keyVersion,
          mayMove: mayMove,
        );
      }
    } catch (_) {
      // The account opens all the same, and the move is tried again later
    }
    return root;
  }

  /// Removes trust: deletes the hardware keys, so no copy can open again, then the copy on the server.
  /// A server that can't be reached throws after the keys are gone, and the sheet says the copy is left.
  Future<void> removeTrust({required KmApi api, required Uri server, required String token, required String tag}) =>
      _oneAtATime<void>(() async {
        for (final candidate in kmTrustTags(tag)) {
          await wrapper.delete(candidate);
        }
        await api.deleteKeyCopy(server, token);
      });
}
