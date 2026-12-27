/// The security-report settings an account keeps in one synced item of the kind `settings` (docs/security-reports.md,
/// section 7), sealed like every item:
///
/// ```json
/// {
///   "id": "<settingsItemId>",
///   "leakCheck":       { "value": false, "changedAt": 0 },
///   "listRefresh":     { "value": false, "changedAt": 0 },
///   "oldPasswordDays": { "value": 365,   "changedAt": 0 },
///   "chainedSpaces":   ["<space id>"],
///   "chainHeads":      { "<space id>": { "epoch": 1, "seq": 12, "link": "<base64url of 32 bytes>" } }
/// }
/// ```
///
/// Each field merges on its own: the later `changedAt` wins, and on a tie the value that sends less over the network does.
/// Fields this version doesn't know are kept. Nothing is written until the person changes a setting, so an account with no
/// item has the defaults. `chainedSpaces`, the spaces a client saw a chain for, only grows: two copies' lists merge as one.
/// `chainHeads` keeps beside it the head of each chain ([ChainHead]), so that a new device of the account refuses a chain
/// that is shorter or differs there; a space listed with no head stays as valid as before.
library;

import 'dart:convert';

import 'package:crypto/crypto.dart' as hash;

import 'item_link.dart';
import 'json.dart';
import 'vault_entry.dart';

/// The days after which a password counts as old, unless the person chose another number.
const defaultOldPasswordDays = 365;

/// One setting and when it was last changed (epoch ms), 0 for a default nobody set. Keys of the field this version doesn't know
/// are kept in [extra].
class SettingValue<T extends Object> {
  const SettingValue(this.value, this.changedAt, {this.extra = const {}});

  final T value;
  final int changedAt;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  Map<String, Object?> toJson() => {'value': value, 'changedAt': changedAt, ...extra};

  @override
  bool operator ==(Object other) => other is SettingValue<T> && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => Object.hash(value, changedAt);

  @override
  String toString() => 'SettingValue($value, $changedAt)';
}

/// The head of a space's chain as a device of the account saved it with its anchor: the epoch, sequence number and link of
/// its last record (docs/crypto.md, "The head a new device expects").
class ChainHead {
  const ChainHead({required this.epoch, required this.seq, required this.link, this.extra = const {}});

  /// [json] as [toJson] wrote it, or null for anything else.
  static ChainHead? tryRead(Object? json) {
    if (json is! Map<String, Object?>) return null;
    final epoch = asInt(json['epoch']);
    final seq = asInt(json['seq']);
    final link = json['link'];
    if (epoch == null || seq == null || seq < 0 || link is! String || link.isEmpty) return null;
    return ChainHead(epoch: epoch, seq: seq, link: link, extra: extraKeys(json, const {'epoch', 'seq', 'link'}));
  }

  final int epoch;
  final int seq;

  /// The link of the record at [seq], base64url without padding.
  final String link;

  /// Keys another client wrote that this one doesn't know, kept as they were.
  final Map<String, Object?> extra;

  Map<String, Object?> toJson() => {'epoch': epoch, 'seq': seq, 'link': link, ...extra};

  /// The one of two copies' heads of a space that both keep: of the higher epoch, then of the higher `seq`. Two that differ
  /// at one `seq` are two chains, and every device keeps the same one.
  static ChainHead newer(ChainHead a, ChainHead b) {
    if (a.epoch != b.epoch) return a.epoch > b.epoch ? a : b;
    if (a.seq != b.seq) return a.seq > b.seq ? a : b;
    return a.link.compareTo(b.link) <= 0 ? a : b;
  }

  @override
  bool operator ==(Object other) => other is ChainHead && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => Object.hash(epoch, seq, link);

  @override
  String toString() => 'ChainHead($seq, epoch $epoch)';
}

/// The account's report settings. See the library's comment.
class ReportSettings implements VaultEntry<ReportSettings> {
  const ReportSettings({
    required this.id,
    this.leakCheck = const SettingValue(false, 0),
    this.listRefresh = const SettingValue(false, 0),
    this.oldPasswordDays = const SettingValue(defaultOldPasswordDays, 0),
    this.chainedSpaces = const [],
    this.chainHeads = const {},
    this.extra = const {},
  });

  /// The defaults, for an account whose item doesn't exist yet.
  factory ReportSettings.defaults(String id) => ReportSettings(id: id);

  factory ReportSettings.fromJson(Map<String, Object?> json) => ReportSettings(
    id: asString(json['id']),
    leakCheck: _flag(json['leakCheck']),
    listRefresh: _flag(json['listRefresh']),
    oldPasswordDays: _days(json['oldPasswordDays']),
    chainedSpaces: _spaces(json['chainedSpaces']),
    chainHeads: _heads(json['chainHeads']),
    extra: extraKeys(json, _keys),
  );

  static const _keys = {'id', 'leakCheck', 'listRefresh', 'oldPasswordDays', 'chainedSpaces', 'chainHeads'};

  /// Whether Pwned Passwords is asked about the vault's passwords. Each device still needs its own confirmation before the first
  /// request (see `LeakCheckConfirmation`).
  final SettingValue<bool> leakCheck;

  /// Whether the breach, 2FA and passkey lists are refreshed online.
  final SettingValue<bool> listRefresh;

  /// The age in days at which a password is old; 0 turns the check off.
  final SettingValue<int> oldPasswordDays;

  /// The ids of the spaces that have had a chain, sorted: a space listed here and served with no chain is refused.
  final List<String> chainedSpaces;

  /// The head of each chain, by the space's id.
  final Map<String, ChainHead> chainHeads;

  @override
  final String id;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  /// The latest change of any field, which sync compares.
  @override
  int get changedAt {
    var latest = leakCheck.changedAt;
    if (listRefresh.changedAt > latest) latest = listRefresh.changedAt;
    if (oldPasswordDays.changedAt > latest) latest = oldPasswordDays.changedAt;
    return latest;
  }

  /// Settings belong to the account, never to a space.
  @override
  String? get spaceId => null;

  @override
  List<ItemLink> get links => const [];

  @override
  ReportSettings withLinks(List<ItemLink> links) => this;

  /// Each field is stamped when it changes: a settings item has no stamp of its own.
  @override
  ReportSettings stamped(int at) => this;

  @override
  ReportSettings inSpace(String? scope) => this;

  @override
  Map<String, Object?> toJson() => {
    'id': id,
    'leakCheck': leakCheck.toJson(),
    'listRefresh': listRefresh.toJson(),
    'oldPasswordDays': oldPasswordDays.toJson(),
    if (chainedSpaces.isNotEmpty) 'chainedSpaces': chainedSpaces,
    if (chainHeads.isNotEmpty)
      'chainHeads': {
        for (final space in _sorted({...chainHeads.keys})) space: chainHeads[space]!.toJson(),
      },
    ...extra,
  };

  /// A copy with the given settings changed, each one that differs stamped [now].
  ReportSettings copyWith({bool? leakCheck, bool? listRefresh, int? oldPasswordDays, required int now}) => ReportSettings(
    id: id,
    leakCheck: leakCheck == null || leakCheck == this.leakCheck.value
        ? this.leakCheck
        : SettingValue(leakCheck, now, extra: this.leakCheck.extra),
    listRefresh: listRefresh == null || listRefresh == this.listRefresh.value
        ? this.listRefresh
        : SettingValue(listRefresh, now, extra: this.listRefresh.extra),
    oldPasswordDays: oldPasswordDays == null || oldPasswordDays == this.oldPasswordDays.value
        ? this.oldPasswordDays
        : SettingValue(oldPasswordDays < 0 ? 0 : oldPasswordDays, now, extra: this.oldPasswordDays.extra),
    chainedSpaces: chainedSpaces,
    chainHeads: chainHeads,
    extra: extra,
  );

  /// These settings with [head] as the head of [space], in place of what was kept, and the space listed as chained. The
  /// sync engine says when a head is to be kept: after a shorter chain was accepted by hand it is lower than before.
  ReportSettings withChainHead(String space, ChainHead head) => ReportSettings(
    id: id,
    leakCheck: leakCheck,
    listRefresh: listRefresh,
    oldPasswordDays: oldPasswordDays,
    chainedSpaces: _sorted({...chainedSpaces, space}),
    chainHeads: {...chainHeads, space: head},
    extra: extra,
  );

  /// The settings two copies of the account's item make together: each field from the copy that changed it later, and on a tie
  /// the value that sends less (`false` for [leakCheck] and [listRefresh], the smaller number for [oldPasswordDays]). Keys this
  /// version doesn't know are those of both, the later copy's where they differ. The same whichever copy is [this].
  ReportSettings merge(ReportSettings other) {
    final later = _laterThan(other) ? this : other;
    final earlier = identical(later, this) ? other : this;
    return ReportSettings(
      id: later.id,
      leakCheck: _pick(leakCheck, other.leakCheck, (a, b) => !a && b),
      listRefresh: _pick(listRefresh, other.listRefresh, (a, b) => !a && b),
      oldPasswordDays: _pick(oldPasswordDays, other.oldPasswordDays, (a, b) => a < b),
      chainedSpaces: _sorted({...chainedSpaces, ...other.chainedSpaces}),
      chainHeads: {
        ...chainHeads,
        for (final MapEntry(:key, :value) in other.chainHeads.entries)
          key: chainHeads[key] == null ? value : ChainHead.newer(chainHeads[key]!, value),
      },
      extra: {...earlier.extra, ...later.extra},
    );
  }

  bool _laterThan(ReportSettings other) {
    if (changedAt != other.changedAt) return changedAt > other.changedAt;
    return jsonEncode(toJson()).compareTo(jsonEncode(other.toJson())) >= 0;
  }

  @override
  bool operator ==(Object other) => other is ReportSettings && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => id.hashCode;

  @override
  String toString() => 'ReportSettings($id)';
}

/// The setting of [a] and [b] with the later `changedAt`; on a tie [lessSent] tells whether [a]'s value sends less than [b]'s, and
/// when neither does, whichever has the larger JSON, so the answer never depends on the order.
SettingValue<T> _pick<T extends Object>(SettingValue<T> a, SettingValue<T> b, bool Function(T a, T b) lessSent) {
  if (a.changedAt != b.changedAt) return a.changedAt > b.changedAt ? a : b;
  if (lessSent(a.value, b.value)) return a;
  if (lessSent(b.value, a.value)) return b;
  return jsonEncode(a.toJson()).compareTo(jsonEncode(b.toJson())) >= 0 ? a : b;
}

List<String> _spaces(Object? json) =>
    json is List<Object?> ? _sorted({...json.whereType<String>().where((id) => id.isNotEmpty)}) : const [];

List<String> _sorted(Set<String> ids) => ids.toList()..sort();

Map<String, ChainHead> _heads(Object? json) => json is Map<String, Object?>
    ? {
        for (final MapEntry(:key, :value) in json.entries)
          if (key.isNotEmpty) key: ?ChainHead.tryRead(value),
      }
    : const {};

SettingValue<bool> _flag(Object? json) {
  if (json is Map<String, Object?> && json['value'] is bool) {
    return SettingValue(json['value']! as bool, asInt(json['changedAt']) ?? 0, extra: extraKeys(json, const {'value', 'changedAt'}));
  }
  return const SettingValue(false, 0);
}

SettingValue<int> _days(Object? json) {
  final days = json is Map<String, Object?> ? asInt(json['value']) : null;
  if (json is Map<String, Object?> && days != null && days >= 0) {
    return SettingValue(days, asInt(json['changedAt']) ?? 0, extra: extraKeys(json, const {'value', 'changedAt'}));
  }
  return const SettingValue(defaultOldPasswordDays, 0);
}

/// The id of the account's settings item: the first 16 bytes of `SHA-256("kemlock-settings-v1|" + userId)` with the version
/// nibble set to 8 and the variant to RFC 4122, as a lower-case UUID. Every device of the account computes the same id, so two
/// first writes merge instead of making two items. [userId] is the Klavidor Server user id; without an account use
/// [localSettingsItemId].
String settingsItemId(String userId) {
  final bytes = [...hash.sha256.convert(utf8.encode('kemlock-settings-v1|$userId')).bytes.take(16)];
  bytes[6] = (bytes[6] & 0x0f) | 0x80;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  final hex = [for (final byte in bytes) byte.toRadixString(16).padLeft(2, '0')].join();
  return '${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}';
}

/// The id of the settings item of a vault with no Klavidor Server account (local or WebDAV only): [settingsItemId] of
/// `"local:" + vaultId`, [vaultId] being the vault's identity core already has.
String localSettingsItemId(String vaultId) => settingsItemId('local:$vaultId');
