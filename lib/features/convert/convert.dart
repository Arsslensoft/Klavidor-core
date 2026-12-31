/// Changing an item's type (`docs/change-item-type.md`): what an item can become ([convertTargets]), the draft of the new item
/// ([convertEntry]), which the client shows in the type's own create form, and what saving it does to the vault
/// ([applyConversion]).
///
/// An item's kind is never changed in place: the new item has a new id. Pure Dart, no Flutter. Nothing here puts a value of an
/// item in an exception, a `toString` or a log.
library;

import '../../models/secure_note.dart';
import '../../models/trash.dart' show readTrashedAt;
import '../../models/vault_entry.dart';
import '../../models/vault_key.dart';
import 'build.dart';
import 'codes_reading.dart';
import 'key_reading.dart';
import 'kinds.dart';
import 'reading.dart';
import 'source.dart';

export 'apply.dart' show ConversionResult, ConversionUndo, OldItem, applyConversion;
export 'kinds.dart'
    show ConvertException, ConvertKind, ConvertLabel, ConvertNotice, ConvertProblem, ConvertTarget, Converted, convertKindOf;
export 'labels.dart' show convertLabelKeys;

/// The types an item can be changed to, in the order they are listed.
const _types = [
  ConvertKind.login,
  ConvertKind.note,
  ConvertKind.code,
  ConvertKind.backupCodes,
  ConvertKind.card,
  ConvertKind.identity,
  ConvertKind.key,
  ConvertKind.contact,
];

/// Past this much text nothing is suggested from what an item says, only a key.
const _maxSuggestedText = 256 * 1024;

/// The types whose items can ask for the vault password again.
const _canAskAgain = {
  ConvertKind.login,
  ConvertKind.note,
  ConvertKind.code,
  ConvertKind.backupCodes,
  ConvertKind.card,
  ConvertKind.identity,
};

/// Whether a body's `reprompt` member asks for the vault password again.
bool _asksAgain(Object? member) => member != null && member != false && member != 0 && member != '';

/// The types [entry] may become, before its content is looked at; with [reprompt], those that can go on asking for the password.
List<ConvertKind> _allowed(VaultEntry<Object?> entry, bool reprompt) {
  final kind = convertKindOf(entry);
  if (kind == null || kind == ConvertKind.file || kind == ConvertKind.passkey) return const [];
  final body = entry.toJson();
  if (readTrashedAt(body['trashedAt'], fallback: entry.changedAt) != null) return const [];
  // A note that keeps a security key's management key, and a key on a card, say which device they go with
  if ((entry is SecureNote && body['piv'] != null) || (entry is VaultKey && entry.isOnCard)) return const [];
  if (kind == ConvertKind.safeCode) return const [ConvertKind.note];
  // A contact is only ever one's own, so an item of a space can't become one
  final shared = entry.spaceId?.isNotEmpty ?? false;
  final asks = reprompt || _asksAgain(body['reprompt']);
  return [
    for (final to in _types)
      if (to != kind && !(shared && to == ConvertKind.contact) && (!asks || _canAskAgain.contains(to))) to,
  ];
}

bool _hasAddress(Reading reading) {
  if (reading.says('website', isWebsite)) return true;
  for (var i = 0; i < reading.text.length; i++) {
    final line = reading.text[i];
    if (line != null && urlsIn(line).isNotEmpty) return true;
  }
  return false;
}

bool _hasUser(Reading reading) {
  if (reading.says('username') || reading.says('email', isEmail)) return true;
  for (var i = 0; i < reading.text.length; i++) {
    final line = reading.text[i];
    if (line != null && isEmail(stripListMarker(line).text)) return true;
  }
  return false;
}

bool _looksLikeCodes(Reading reading) =>
    reading.says('codes') ||
    sureCodes(reading.text, reading.names).codes.length >= 2 ||
    (saysRecoveryCodes(reading.source.title) && reading.text.original.trim().isNotEmpty);

bool _looksLikeCard(Reading reading) {
  if (reading.says('number', isCardNumber)) return true;
  for (var i = 0; i < reading.text.length; i++) {
    final line = reading.text[i];
    if (line != null && cardNumberIn(line) != null) return true;
  }
  return false;
}

bool _looksLikeIdentity(Reading reading) {
  final person = const [
    'givenName',
    'middleName',
    'familyName',
    'fullName',
    'birthDate',
    'address',
    'postalCode',
  ].where(reading.says).length;
  final other = const ['title', 'company', 'phone', 'email', 'city', 'region', 'country'].where(reading.says).length;
  return person > 0 && person + other >= 2;
}

bool _looksLikeContact(Reading reading) {
  final reach = const ['phone', 'email'].where(reading.says).length;
  final who = const ['fullName', 'givenName', 'familyName', 'company', 'address'].where(reading.says).length;
  return reach > 0 && reach + who >= 2;
}

/// The types [entry] can become: those its content says it is first, marked suggested, then the others. Empty when there are
/// none. Whether the person may change the item (read-only, secrets hidden) is the client's to say.
///
/// [reprompt] says that the item asks for the vault password again where the client keeps that beside the items, not in them:
/// the types that can't ask are then not offered, and the client sets it on the new item.
Future<List<ConvertTarget>> convertTargets(VaultEntry<Object?> entry, {bool reprompt = false}) async {
  final allowed = _allowed(entry, reprompt);
  if (allowed.isEmpty) return const [];
  final reading = Reading(await sourceOf(entry));
  var key = false;
  if (allowed.contains(ConvertKind.key)) {
    try {
      key = await findKey(reading.text.original, reading.fields) != null;
    } on ConvertException {
      // An encrypted key is a key: its passphrase is asked for once it is chosen
      key = true;
    }
  }
  final code = allowed.contains(ConvertKind.code) && findOtp(reading) != null;
  final long = reading.text.original.length > _maxSuggestedText;
  bool suggested(ConvertKind to) => switch (to) {
    ConvertKind.key => key,
    ConvertKind.code => code,
    ConvertKind.login => reading.says('password') || (_hasAddress(reading) && _hasUser(reading)),
    ConvertKind.backupCodes => !key && _looksLikeCodes(reading),
    ConvertKind.card => _looksLikeCard(reading),
    ConvertKind.identity => _looksLikeIdentity(reading),
    ConvertKind.contact => _looksLikeContact(reading),
    ConvertKind.note || ConvertKind.safeCode || ConvertKind.file || ConvertKind.passkey => false,
  };
  final targets = [
    for (final to in allowed)
      if ((to != ConvertKind.key || key) && (to != ConvertKind.code || code))
        ConvertTarget(to, suggested: (!long || to == ConvertKind.key) && suggested(to)),
  ];
  return [...targets.where((target) => target.suggested), ...targets.where((target) => !target.suggested)];
}

/// The draft of [entry] as [to], under the new [id], made [now] (epoch ms). Its space, tags, pin and custom fields are carried;
/// its links are left out ([applyConversion] writes them). [label] names what has no place in the new type, and [passphrase]
/// opens an encrypted key. A body's `reprompt` member is carried; [reprompt] is as in [convertTargets]. Throws a
/// [ConvertException].
Future<Converted> convertEntry(
  VaultEntry<Object?> entry,
  ConvertKind to, {
  required String id,
  required int now,
  required ConvertLabel label,
  String? passphrase,
  bool reprompt = false,
}) async {
  if (!_allowed(entry, reprompt).contains(to)) throw const ConvertException(ConvertProblem.notConvertible);
  final body = entry.toJson();
  final built = await buildTarget(
    await sourceOf(entry),
    to,
    id: id,
    now: now,
    label: label,
    passphrase: passphrase,
    reprompt: _asksAgain(body['reprompt']) ? body['reprompt'] : null,
  );
  bool holds(String key) => switch (body[key]) {
    final List<Object?> list => list.isNotEmpty,
    _ => false,
  };
  return Converted(
    built.entry,
    notices: {
      if (entry is SecureNote && holds('attachments')) ConvertNotice.filesStay,
      if (holds('history') || holds('previousPasswords') || holds('passwordHistory')) ConvertNotice.historyStays,
      if (built.unsure) ConvertNotice.codesUnsure,
    },
  );
}
