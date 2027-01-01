/// The vault's items as a rotation reads and judges them: as a sync does, writing nothing. What a sync would hold back
/// is never sealed again, and what the server calls older than it is is never left out without the person being told.
library;

import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/kem1.dart';
import '../../../crypto/account/manifest.dart';
import '../../../crypto/bytes.dart';
import 'km_account.dart';
import 'km_api.dart';
import 'km_cache.dart';
import 'km_host.dart';
import 'km_kinds.dart';
import 'km_rotation_types.dart';
import 'km_session.dart';
import 'km_signed_writes.dart';
import 'km_sync.dart';
import 'km_unreadable.dart';

/// The vault as one whole read found it.
class KmRotationVault {
  const KmRotationVault({
    required this.items,
    required this.work,
    required this.stored,
    required this.listed,
    required this.served,
    required this.siblings,
  });

  /// Each item of the vault as served, by id.
  final Map<String, KmWireItem> items;

  /// The stored cache with the read applied to it; what a sync would hold back is held here.
  final KmCache work;
  final KmCache stored;

  /// The newest signed list this device accepts, and the one the server serves.
  final Manifest listed;
  final Manifest? served;

  /// Versions written apart wait to be merged.
  final bool siblings;
}

/// What each live item of a [KmRotationVault] is to a rotation.
typedef KmRotationJudged = ({
  /// Under the account's key and accepted: sealed again.
  List<KmWireItem> live,

  /// Held back: nothing vouches for them.
  List<KmRotationItem> held,

  /// Accepted and under the account's key, and they don't open.
  List<KmRotationItem> unreadable,

  /// Said to be older than they are: they open under the account's key, or the signed list or this device vouches for them
  /// as they are served.
  List<KmRotationItem> lied,

  /// Under an older key, which nothing here opens.
  List<KmRotationItem> older,

  /// The item carrying the spaces' anchors is held back, which the next sync writes again.
  bool anchorsHeld,

  /// Neither the server nor this device has a signed list, so nothing says what the vault holds.
  bool unlisted,
});

/// Reads the whole vault of [account] and checks it against its signed list, as a sync does. Throws
/// [KmRotationError] where a sync would stop.
Future<KmRotationVault> kmReadRotationVault(KmConnection connection, KmVaultValues values, KmAccount account, {required int now}) async {
  final owner = 'user:${account.accountId}';
  final stored = await kmCacheStore(values, keyKlavidorCache, owner).read();
  final work = stored.copy()..cursor = null;
  final items = <String, KmWireItem>{};
  final session = account.openSession();
  try {
    final sync = KmScopeSync(
      connection: connection,
      server: connection.server,
      crypto: account.itemCrypto(session),
      loadCache: () async => stored,
      saveCache: (cache) async {},
      loadSignedOnly: () => kmReadKeptSignedWrites(values.load, owner),
      saveSignedOnly: () => kmKeepSignedWrites(values.load, values.save, owner),
    );
    final reading = await sync.read(work, stored, now: now, into: items);
    return KmRotationVault(
      items: items,
      work: work,
      stored: stored,
      listed: reading.listed,
      served: reading.served,
      siblings: reading.siblings.isNotEmpty,
    );
  } on KmSyncError catch (e) {
    final unreadable = e.detail == kmManifestUnverified || e.detail == kmManifestMalformed;
    throw KmRotationError(unreadable ? KmRotationIssue.manifestUnreadable : KmRotationIssue.servedOlderItems, detail: e.detail);
  } finally {
    session.dispose();
  }
}

/// Whether a sync would hold [item] back. The one place a rotation asks.
bool _syncWouldHold(KmRotationVault vault, KmWireItem item) => kmSyncWouldHold(vault.work, item);

/// Sorts the live items of [vault] for a rotation from [account]'s keys.
Future<KmRotationJudged> kmJudgeRotationItems(KmRotationVault vault, KmAccount account, KmVaultValues values) async {
  final live = <KmWireItem>[];
  final held = <KmRotationItem>[];
  final lied = <KmRotationItem>[];
  final older = <KmRotationItem>[];
  final unreadable = <KmRotationItem>[];
  var anchorsHeld = false;
  // Those an earlier rotation here left behind: the list still names them as they were
  final leftBefore = {for (final kept in await _leftBehind(values)) ...kept.items};
  final session = account.openSession();
  try {
    final crypto = account.itemCrypto(session);
    for (final item in vault.items.values) {
      if (item.deleted) continue;
      if (item.keyVersion < account.keyVersion) {
        final opens = await _opensAt(item, session.keys.itemWrapKey, account.keyVersion);
        if (opens || (!leftBefore.contains(item.id) && _vouched(vault, item))) {
          lied.add(kmRotationItem(vault, item));
        } else {
          older.add(kmRotationItem(vault, item));
        }
      } else if (_syncWouldHold(vault, item)) {
        if (item.kind == KmKind.spaceAnchors) {
          anchorsHeld = true;
        } else {
          held.add(kmRotationItem(vault, item));
        }
      } else if (vault.work.items[item.id]?.entry == null && await kmItemUnreadable(crypto, item)) {
        unreadable.add(kmRotationItem(vault, item));
      } else {
        live.add(item);
      }
    }
  } finally {
    session.dispose();
  }
  return (
    live: live,
    held: held,
    lied: lied,
    older: older,
    unreadable: unreadable,
    anchorsHeld: anchorsHeld,
    unlisted: vault.served == null && vault.stored.manifest == null && live.length + held.length + unreadable.length > 0,
  );
}

/// Whether the signed list names [item] live as it is served, or this device opened it so.
bool _vouched(KmRotationVault vault, KmWireItem item) {
  final ciphertext = item.ciphertext;
  if (ciphertext == null) return false;
  final sum = Uint8List.fromList(sha256.convert(ciphertext).bytes);
  final entry = vault.listed.entryFor(uuidBytes(item.id));
  if (entry != null && !entry.deleted && entry.revision == item.revision && constantTimeEquals(entry.ciphertextHash, sum)) return true;
  final had = vault.stored.items[item.id];
  return had != null && !had.opaque && had.entry != null && had.revision == item.revision && had.hash == b64urlEncode(sum);
}

/// [item] as a screen names it: by what this device opened of it.
KmRotationItem kmRotationItem(KmRotationVault vault, KmWireItem item) {
  final entry = vault.work.items[item.id]?.entry ?? vault.stored.items[item.id]?.entry;
  String? name;
  for (final member in const ['name', 'title', 'issuer', 'label', 'rpName', 'rpId']) {
    if (entry?[member] case final String text when text.isNotEmpty) {
      name = text;
      break;
    }
  }
  return (id: item.id, kind: item.kind, name: name, revision: item.revision);
}

/// Whether [item]'s key unwraps as one wrapped at [keyVersion].
Future<bool> _opensAt(KmWireItem item, Uint8List itemWrapKey, int keyVersion) async {
  final wrapped = item.itemKey;
  if (wrapped == null) return false;
  try {
    wipe(
      await Kem1.unwrapItemKey(
        itemWrapKey: itemWrapKey,
        itemId: uuidBytes(item.id),
        owner: Owner.fromWire(item.owner),
        keyVersion: keyVersion,
        wrapped: wrapped,
      ),
    );
    return true;
  } on CorruptedException {
    return false;
  } on MalformedException {
    return false;
  }
}

/// The keys kept for items left behind, each with the ids it was kept for.
Future<List<({Map<String, Object?> account, List<String> items})>> _leftBehind(KmVaultValues values) async {
  final stored = await values.load(keyKlavidorLeftBehind);
  return [
    if (stored case {'v': 1, 'kept': final List<Object?> kept})
      for (final entry in kept)
        if (entry case {'account': final Map<String, Object?> account, 'items': final List<Object?> items})
          (account: account, items: [...items.whereType<String>()]),
  ];
}

/// Keeps [old]'s keys for the items of [ids] no earlier entry keeps a key for, and forgets the entries that are for none
/// of [ids] any more: every item still left behind is in [ids].
Future<void> kmKeepLeftBehind(KmVaultValues values, KmAccount old, List<String> ids) async {
  final left = ids.toSet();
  final kept = <Map<String, Object?>>[];
  for (final entry in await _leftBehind(values)) {
    final still = [...entry.items.where(left.remove)];
    if (still.isNotEmpty) kept.add({'account': entry.account, 'items': still});
  }
  if (left.isNotEmpty) {
    kept.add({
      'account': old.toJson(),
      'items': [...left],
    });
  }
  if (kept.isEmpty) {
    values.remove(keyKlavidorLeftBehind);
  } else {
    await values.save(keyKlavidorLeftBehind, {'v': 1, 'kept': kept});
  }
}
