/// The lists once a new item has taken an old one's place: the new one added, every link moved to it, the old one trashed, deleted
/// or kept, and what gives it all back.
///
/// Pure: the client saves what [ConversionResult] names, the new item first where its store can't take the change at once.
library;

import 'package:collection/collection.dart';

import '../../crypto/account/encoding.dart' show Owner;
import '../../models/backup_service.dart';
import '../../models/contact.dart';
import '../../models/identity.dart';
import '../../models/item_link.dart';
import '../../models/json.dart' show jsonEquals, unset;
import '../../models/key_account.dart';
import '../../models/login.dart';
import '../../models/otp_account.dart';
import '../../models/passkey.dart';
import '../../models/payment_card.dart';
import '../../models/safe_code.dart';
import '../../models/secure_note.dart';
import '../../models/trash.dart';
import '../../models/vault_entry.dart';
import '../../models/vault_file.dart';
import '../../models/vault_key.dart';
import '../../vault/item_links.dart';
import '../sync/sync_merge.dart' show Lists;

/// What happens to the item a new one takes the place of.
enum OldItem {
  /// It goes to the Trash.
  trash,

  /// It is deleted for good: the kinds with no Trash page, when the person says so.
  delete,

  /// It stays, linked to the new one: a note with files, or when the person keeps both.
  keep,
}

/// What [applyConversion] did.
class ConversionResult {
  const ConversionResult({required this.lists, required this.created, required this.changed, this.deleted, required this.undo});

  /// The lists after the change.
  final Lists lists;

  /// The new item as it is to be added, with its links.
  final VaultEntry<Object?> created;

  /// The other items to save: those whose links moved, and the old one when it was trashed or changed.
  final List<VaultEntry<Object?>> changed;

  /// The old item, when it is to be deleted for good.
  final VaultEntry<Object?>? deleted;

  final ConversionUndo undo;
}

/// Gives back what a change of type touched.
class ConversionUndo {
  const ConversionUndo({required this.remove, required this.restore, required this.made, this.place});

  /// The new item, to take away.
  final VaultEntry<Object?> remove;

  /// The items the change touched, as they were before it.
  final List<VaultEntry<Object?>> restore;

  /// Each of [restore] as the change left it, in the same order; null for the one it deleted.
  final List<VaultEntry<Object?>?> made;

  /// Where in its list the deleted item was.
  final int? place;

  /// [lists] with [remove] gone and the change to each of [restore] taken back. An item still as the change left it comes back
  /// exactly as it was. One changed since keeps its changes: it is only given its links back, and the old item leaves the Trash.
  /// One deleted since stays deleted. Without [now] an item comes back with its own stamp. With [now] (epoch ms) each is stamped
  /// after the copy it replaces, so that sync keeps it over the change already sent.
  Lists apply(Lists lists, {int? now}) {
    final held = entriesOf(lists);
    final back = <VaultEntry<Object?>>[];
    for (final (index, was) in restore.indexed) {
      final left = made[index];
      final current = held.firstWhereOrNull((other) => _same(other, was));
      // Only what the change itself deleted is brought back
      if ((current == null) != (left == null)) continue;
      final entry = current == null || jsonEquals(current.toJson(), left!.toJson()) ? was : _givenBack(current, was, left);
      back.add(now == null ? entry : _stamped(entry, changeStamp(now, current?.changedAt ?? entry.changedAt)));
    }
    return _edited(lists, put: back, remove: remove, place: place);
  }
}

/// [current], changed since the change that made [left] of [was], with what that change did to its links and its place in the
/// Trash taken back.
VaultEntry<Object?> _givenBack(VaultEntry<Object?> current, VaultEntry<Object?> was, VaultEntry<Object?> left) {
  var out = current;
  if (was.toJson()['trashedAt'] == null && left.toJson()['trashedAt'] != null) out = _untrashed(out);
  bool added(ItemLink link) => link.isReadable && left.links.names(link.key) && !was.links.names(link.key);
  final links = [
    for (final link in out.links)
      if (!added(link)) link,
    for (final link in was.links)
      if (link.isReadable && !left.links.names(link.key) && !out.links.names(link.key)) link,
  ];
  if (!const ListEquality<ItemLink>().equals(links, out.links)) out = _linked(out, links, [out.id.toLowerCase()]);
  if (was case final OtpAccount was) {
    if ((left, out) case (final OtpAccount left, final OtpAccount code)
        when was.linkedLoginId != left.linkedLoginId && code.linkedLoginId == left.linkedLoginId) {
      out = code.copyWith(linkedLoginId: was.linkedLoginId ?? unset);
    }
  }
  if (was case final Login was) {
    if ((left, out) case (final Login left, final Login login) when was.accountId != left.accountId && login.accountId == left.accountId) {
      out = login.copyWith(accountId: was.accountId ?? unset);
    }
  }
  return out;
}

/// [lists] with [created] added, the links of [source] moved to it, and [source] trashed, deleted or kept. Every item linked to
/// [source] links to [created] instead, both ways. A code's `linkedLoginId` and a login's `accountId` stay so when the new item
/// can hold them, and become ordinary links when it can't. [account] is the Klavidor Server account's user owner, which a legacy
/// entry id needs to be given its item id.
ConversionResult applyConversion(
  Lists lists, {
  required VaultEntry<Object?> source,
  required VaultEntry<Object?> created,
  required OldItem old,
  required int now,
  Owner? account,
}) {
  final entries = entriesOf(lists);
  final held = entries.firstWhere((entry) => _same(entry, source), orElse: () => source);

  Set<String> names(VaultEntry<Object?> entry) => {linkIdOf(entry, account: account).toLowerCase(), entry.id.toLowerCase()};
  String? linkId(VaultEntry<Object?> entry) {
    final id = linkIdOf(entry, account: account).toLowerCase();
    return isLinkId(id) ? id : null;
  }

  final mine = names(held);
  final newId = linkId(created);
  var next = created;
  final links = <ItemLink>[...created.links];
  final changed = <VaultEntry<Object?>>[];
  final before = <VaultEntry<Object?>>[];
  // The names of the items the old one was linked with
  final matched = <String>{};

  for (final other in entries) {
    if (_same(other, held) || _same(other, created)) continue;
    final theirs = names(other);
    final forward = held.links.readable.firstWhereOrNull((link) => theirs.contains(link.key));
    final back = other.links.readable.firstWhereOrNull((link) => mine.contains(link.key));
    final codeNamesIt = held is Login && other is OtpAccount && mine.contains(other.linkedLoginId?.toLowerCase());
    final loginNamesIt = held is OtpAccount && other is Login && other.accountId == held.id;
    final itNamesLogin = held is OtpAccount && other is Login && theirs.contains(held.linkedLoginId?.toLowerCase());
    final itNamesCode = held is Login && other is OtpAccount && held.accountId == other.id;
    if (forward == null && back == null && !codeNamesIt && !loginNamesIt && !itNamesLogin && !itNamesCode) continue;
    matched.addAll(theirs);

    var updated = other;
    if (back != null && newId != null) {
      updated = _linked(updated, [
        for (final link in updated.links)
          if (!link.isReadable || !mine.contains(link.key)) link,
      ], theirs);
    }
    var ordinary = forward != null || back != null;
    if (codeNamesIt && newId != null) {
      if (updated case final OtpAccount code) {
        final stays = created is Login;
        updated = code.copyWith(linkedLoginId: stays ? newId : unset);
        ordinary = ordinary || !stays;
      }
    }
    if (loginNamesIt) {
      if (updated case final Login login) {
        final stays = created is OtpAccount;
        updated = login.copyWith(accountId: stays ? created.id : unset);
        ordinary = ordinary || !stays;
      }
    }
    if (itNamesLogin) {
      final id = linkId(other);
      if (next case final OtpAccount code when id != null) {
        next = code.copyWith(linkedLoginId: id);
      } else {
        ordinary = true;
      }
    }
    if (itNamesCode) {
      if (next case final Login login) {
        next = login.copyWith(accountId: other.id);
      } else {
        ordinary = true;
      }
    }
    if (ordinary) {
      if (newId != null && !updated.links.names(newId)) {
        updated = _linked(updated, [...updated.links, ItemLink(newId, extra: back?.extra ?? const {})], theirs);
      }
      if (linkId(other) case final id?) links.add(ItemLink(id, extra: forward?.extra ?? const {}));
    }
    if (!jsonEquals(updated.toJson(), other.toJson())) {
      before.add(other);
      changed.add(_stamped(updated, changeStamp(now, other.changedAt)));
    }
  }

  // Links to items the lists don't hold, and entries this version can't read, go to the new item as they are
  for (final link in held.links) {
    if (!link.isReadable || (!matched.contains(link.key) && !mine.contains(link.key))) links.add(link);
  }
  switch (held) {
    case OtpAccount(:final linkedLoginId?) when !matched.contains(linkedLoginId.toLowerCase()):
      if (next case final OtpAccount code) {
        next = code.copyWith(linkedLoginId: linkedLoginId);
      } else if (isLinkId(linkedLoginId.toLowerCase())) {
        links.add(ItemLink(linkedLoginId.toLowerCase()));
      }
    case Login(:final accountId?) when !matched.contains(accountId.toLowerCase()):
      if (next case final Login login) {
        next = login.copyWith(accountId: accountId);
      } else if (isLinkId(accountId.toLowerCase())) {
        links.add(ItemLink(accountId.toLowerCase()));
      }
    default:
  }

  VaultEntry<Object?>? left;
  if (old != OldItem.delete) {
    var stays = held;
    if (newId != null) {
      if (stays case final OtpAccount code when code.linkedLoginId != null) stays = code.copyWith(linkedLoginId: unset);
      if (stays case final Login login when login.accountId != null) stays = login.copyWith(accountId: unset);
      stays = _linked(stays, [
        for (final link in held.links)
          if (!link.isReadable) link,
        if (old == OldItem.keep) ItemLink(newId),
      ], mine);
    }
    if (old == OldItem.trash) {
      stays = _trashed(stays, now);
    } else if (!jsonEquals(stays.toJson(), held.toJson())) {
      stays = _stamped(stays, changeStamp(now, held.changedAt));
    }
    left = stays;
  }
  if (old == OldItem.keep) {
    if (linkId(held) case final id?) links.add(ItemLink(id));
  }
  next = _linked(next, links, names(next));

  final touched = left == null || !jsonEquals(left.toJson(), held.toJson());
  final place = _listOf(lists, held).indexWhere((entry) => entry.id == held.id);
  return ConversionResult(
    lists: _edited(lists, put: [next, ...changed, ?left], remove: old == OldItem.delete ? held : null),
    created: next,
    changed: [...changed, if (touched) ?left],
    deleted: old == OldItem.delete ? held : null,
    undo: ConversionUndo(
      remove: next,
      restore: [...before, if (touched) held],
      made: [...changed, if (touched) left],
      place: old == OldItem.delete && place >= 0 ? place : null,
    ),
  );
}

bool _same(VaultEntry<Object?> a, VaultEntry<Object?> b) => a.runtimeType == b.runtimeType && a.id == b.id;

/// [lists] with each of [put] in its list, in the place of the entry it replaces, else at [place] or the end, and [remove] gone.
Lists _edited(Lists lists, {required List<VaultEntry<Object?>> put, VaultEntry<Object?>? remove, int? place}) {
  List<T> edit<T extends VaultEntry<T>>(List<T> items) {
    final incoming = {for (final entry in put.whereType<T>()) entry.id: entry};
    final gone = {
      for (final entry in [?remove].whereType<T>()) entry.id,
    };
    if (incoming.isEmpty && gone.isEmpty) return items;
    final out = [
      for (final item in items)
        if (!gone.contains(item.id)) incoming.remove(item.id) ?? item,
    ];
    for (final entry in incoming.values) {
      if (place != null && place <= out.length) {
        out.insert(place, entry);
      } else {
        out.add(entry);
      }
    }
    return out;
  }

  return Lists(
    accounts: edit(lists.accounts),
    backupServices: edit(lists.backupServices),
    keys: edit(lists.keys),
    notes: edit(lists.notes),
    passkeys: edit(lists.passkeys),
    keyAccounts: edit(lists.keyAccounts),
    contacts: edit(lists.contacts),
    logins: edit(lists.logins),
    cards: edit(lists.cards),
    identities: edit(lists.identities),
    files: edit(lists.files),
    safeCodes: edit(lists.safeCodes),
    settings: lists.settings,
  );
}

List<VaultEntry<Object?>> _listOf(Lists lists, VaultEntry<Object?> entry) => switch (entry) {
  OtpAccount() => lists.accounts,
  BackupService() => lists.backupServices,
  VaultKey() => lists.keys,
  SecureNote() => lists.notes,
  Passkey() => lists.passkeys,
  KeyAccount() => lists.keyAccounts,
  Contact() => lists.contacts,
  Login() => lists.logins,
  PaymentCard() => lists.cards,
  Identity() => lists.identities,
  VaultFile() => lists.files,
  SafeCode() => lists.safeCodes,
  _ => const [],
};

/// A copy of [entry] linked to [links], by its kind's own `withLinks`, never to itself: [ownIds] are the ids that name it.
VaultEntry<Object?> _linked(VaultEntry<Object?> entry, List<ItemLink> links, Iterable<String> ownIds) => switch (entry) {
  final OtpAccount entry => entry.withLinks(links, ownIds: ownIds),
  final BackupService entry => entry.withLinks(links, ownIds: ownIds),
  final VaultKey entry => entry.withLinks(links, ownIds: ownIds),
  final SecureNote entry => entry.withLinks(links, ownIds: ownIds),
  final Passkey entry => entry.withLinks(links, ownIds: ownIds),
  final KeyAccount entry => entry.withLinks(links, ownIds: ownIds),
  final Contact entry => entry.withLinks(links, ownIds: ownIds),
  final Login entry => entry.withLinks(links, ownIds: ownIds),
  final PaymentCard entry => entry.withLinks(links, ownIds: ownIds),
  final Identity entry => entry.withLinks(links, ownIds: ownIds),
  final VaultFile entry => entry.withLinks(links, ownIds: ownIds),
  final SafeCode entry => entry.withLinks(links, ownIds: ownIds),
  _ => entry,
};

VaultEntry<Object?> _stamped(VaultEntry<Object?> entry, int at) => switch (entry) {
  final OtpAccount entry => entry.stamped(at),
  final BackupService entry => entry.stamped(at),
  final VaultKey entry => entry.stamped(at),
  final SecureNote entry => entry.stamped(at),
  final Passkey entry => entry.stamped(at),
  final KeyAccount entry => entry.stamped(at),
  final Contact entry => entry.stamped(at),
  final Login entry => entry.stamped(at),
  final PaymentCard entry => entry.stamped(at),
  final Identity entry => entry.stamped(at),
  final VaultFile entry => entry.stamped(at),
  final SafeCode entry => entry.stamped(at),
  _ => entry,
};

VaultEntry<Object?> _trashed(VaultEntry<Object?> entry, int at) => switch (entry) {
  final OtpAccount entry => entry.movedToTrash(at),
  final BackupService entry => entry.movedToTrash(at),
  final VaultKey entry => entry.movedToTrash(at),
  final SecureNote entry => entry.movedToTrash(at),
  final Passkey entry => entry.movedToTrash(at),
  final KeyAccount entry => entry.movedToTrash(at),
  final Contact entry => entry.movedToTrash(at),
  final Login entry => entry.movedToTrash(at),
  final PaymentCard entry => entry.movedToTrash(at),
  final Identity entry => entry.movedToTrash(at),
  final VaultFile entry => entry.movedToTrash(at),
  final SafeCode entry => entry.movedToTrash(at),
  _ => entry,
};

VaultEntry<Object?> _untrashed(VaultEntry<Object?> entry) => switch (entry) {
  final OtpAccount entry => entry.withTrashedAt(null),
  final BackupService entry => entry.withTrashedAt(null),
  final VaultKey entry => entry.withTrashedAt(null),
  final SecureNote entry => entry.withTrashedAt(null),
  final Passkey entry => entry.withTrashedAt(null),
  final KeyAccount entry => entry.withTrashedAt(null),
  final Contact entry => entry.withTrashedAt(null),
  final Login entry => entry.withTrashedAt(null),
  final PaymentCard entry => entry.withTrashedAt(null),
  final Identity entry => entry.withTrashedAt(null),
  final VaultFile entry => entry.withTrashedAt(null),
  final SafeCode entry => entry.withTrashedAt(null),
  _ => entry,
};
