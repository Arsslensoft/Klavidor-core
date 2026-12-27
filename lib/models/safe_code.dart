import 'custom_field.dart';
import 'item_link.dart';
import 'json.dart';
import 'trash.dart';

/// Default rotation period for a Safe Code: 5 minutes, long enough to speak
/// and verify calmly during a stressful phone call.
const safeCodeDefaultPeriod = 300;

/// Compatibility rotation period for relatives using authenticators that
/// ignore custom `period` parameters in `otpauth://` links (such as Apple
/// Passwords and Google Authenticator).
const safeCodeCompatibilityPeriod = 30;

/// Default spoken wordlist identifier stored on a [SafeCode].
const safeCodeDefaultWordlist = 'eff_en';

/// Minimum and maximum rotation periods accepted for a [SafeCode] (15 seconds to 24 hours).
const safeCodeMinPeriod = 15;
const safeCodeMaxPeriod = 86400;

/// A shared rotating verification code used to confirm a family member's or
/// contact's identity during a phone or VoIP call.
///
/// Each Safe Code holds a shared secret (canonical base32) from which both a
/// standard 6-digit RFC 6238 TOTP and two spoken words from [wordlist] are
/// derived deterministically. Keys this version doesn't know are kept in
/// [extra] and written back, as on every model.
class SafeCode implements Trashable<SafeCode> {
  const SafeCode({
    required this.id,
    required this.name,
    required this.secret,
    this.period = safeCodeDefaultPeriod,
    this.wordlist = safeCodeDefaultWordlist,
    this.note,
    this.tags,
    this.pinned,
    this.spaceId,
    required this.addedAt,
    this.updatedAt,
    this.rotatedAt,
    this.trashedAt,
    this.links = const [],
    this.fields = const [],
    this.extra = const {},
  });

  factory SafeCode.fromJson(Map<String, Object?> json) {
    final added = asInt(json['addedAt']) ?? 0;
    final updated = asInt(json['updatedAt']);
    final rawPeriod = asInt(json['period']);
    final rawWordlist = asOptionalString(json['wordlist'])?.trim();
    return SafeCode(
      id: asString(json['id']),
      name: asString(json['name']),
      secret: asString(json['secret']),
      period: rawPeriod != null && rawPeriod >= safeCodeMinPeriod && rawPeriod <= safeCodeMaxPeriod ? rawPeriod : safeCodeDefaultPeriod,
      wordlist: rawWordlist != null && rawWordlist.isNotEmpty ? rawWordlist : safeCodeDefaultWordlist,
      note: readNote(json),
      tags: asStrings(json['tags']),
      pinned: readPinned(json),
      spaceId: asOptionalString(json['spaceId']),
      addedAt: added,
      updatedAt: updated,
      rotatedAt: asInt(json['rotatedAt']),
      trashedAt: readTrashedAt(json['trashedAt'], fallback: updated ?? added),
      links: readLinks(json['links']),
      fields: readFields(json['fields']),
      extra: extraKeysOfBody(json, {..._keys, if (json['favorite'] is bool) 'favorite', if (json['notes'] is String) 'notes'}),
    );
  }

  static const _keys = {
    'id',
    'name',
    'secret',
    'period',
    'wordlist',
    'note',
    'tags',
    'pinned',
    'spaceId',
    'addedAt',
    'updatedAt',
    'rotatedAt',
    'trashedAt',
  };

  @override
  final String id;

  /// Human-readable label for the circle or person, e.g. "Family" or "Mom".
  final String name;

  /// Shared secret encoded as canonical upper-case base32 without padding.
  final String secret;

  /// Rotation period in seconds: [safeCodeDefaultPeriod] (300) by default,
  /// or [safeCodeCompatibilityPeriod] (30) in compatibility mode.
  final int period;

  /// Wordlist identifier used to derive spoken words, e.g. `eff_en`. Stored on
  /// the item so every member derives identical words regardless of UI locale.
  final String wordlist;

  /// Optional note, such as who belongs to this circle.
  final String? note;

  /// Optional tags for filtering.
  final List<String>? tags;

  /// Shown first in the list when true.
  final bool? pinned;

  /// The shared space this Safe Code belongs to; absent for the vault's own.
  @override
  final String? spaceId;

  /// Epoch ms the Safe Code was added.
  final int addedAt;

  /// Epoch ms of the last change, so sync can tell which copy is newer.
  final int? updatedAt;

  /// Epoch ms the secret was last rotated, or null if never rotated since creation.
  final int? rotatedAt;

  /// Epoch ms the item was moved to the Trash; null while live.
  @override
  final int? trashedAt;

  /// Two-way links to related items (such as Contacts).
  @override
  final List<ItemLink> links;

  /// Optional custom fields.
  final List<CustomField> fields;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  bool get isPinned => pinned ?? false;

  /// Whether this Safe Code uses the 30-second compatibility period for third-party authenticators.
  bool get isCompatibilityMode => period <= safeCodeCompatibilityPeriod;

  /// A Safe Code needs a non-empty name and secret.
  bool get isComplete => name.trim().isNotEmpty && secret.trim().isNotEmpty && period > 0;

  @override
  Map<String, Object?> toJson() => {
    'id': id,
    'name': name,
    'secret': secret,
    'period': period,
    'wordlist': wordlist,
    'note': ?note,
    'tags': ?tags,
    'pinned': ?pinned,
    'spaceId': ?spaceId,
    'addedAt': addedAt,
    'updatedAt': ?updatedAt,
    'rotatedAt': ?rotatedAt,
    'trashedAt': ?writeTrashedAt(trashedAt),
    'links': ?writeLinks(links),
    'fields': ?writeFields(fields),
    ...extra,
  };

  SafeCode copyWith({
    String? id,
    String? name,
    String? secret,
    int? period,
    String? wordlist,
    Object? note = keep,
    Object? tags = keep,
    Object? pinned = keep,
    Object? spaceId = keep,
    int? addedAt,
    Object? updatedAt = keep,
    Object? rotatedAt = keep,
    Object? trashedAt = keep,
    List<ItemLink>? links,
    List<CustomField>? fields,
    Map<String, Object?>? extra,
  }) => SafeCode(
    id: id ?? this.id,
    name: name ?? this.name,
    secret: secret ?? this.secret,
    period: period ?? this.period,
    wordlist: wordlist ?? this.wordlist,
    note: pick(note, this.note),
    tags: pick(tags, this.tags),
    pinned: pick(pinned, this.pinned),
    spaceId: pick(spaceId, this.spaceId),
    addedAt: addedAt ?? this.addedAt,
    updatedAt: pick(updatedAt, this.updatedAt),
    rotatedAt: pick(rotatedAt, this.rotatedAt),
    trashedAt: pick(trashedAt, this.trashedAt),
    links: links ?? this.links,
    fields: fields ?? this.fields,
    extra: extraSetting(extra ?? this.extra, links: links != null, fields: fields != null),
  );

  @override
  bool operator ==(Object other) => other is SafeCode && jsonEquals(toJson(), other.toJson());

  @override
  int get hashCode => id.hashCode;

  @override
  int get changedAt => updatedAt ?? addedAt;

  @override
  SafeCode withLinks(List<ItemLink> links, {Iterable<String> ownIds = const []}) =>
      copyWith(links: normaliseLinks(links, ownIds: [id, ...ownIds]));

  @override
  SafeCode stamped(int at) => copyWith(updatedAt: at);

  @override
  SafeCode withTrashedAt(int? at) => copyWith(trashedAt: at ?? unset);

  @override
  SafeCode inSpace(String? scope) => copyWith(spaceId: scope != null && scope.isNotEmpty ? scope : unset);

  /// Never the secret, which logs and test failures would show.
  @override
  String toString() => 'SafeCode($id, $name)';
}
