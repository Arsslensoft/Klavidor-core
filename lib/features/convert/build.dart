/// The draft of each type, built from what the source holds and what its free text and custom fields say.
library;

import 'package:collection/collection.dart';

import '../../crypto/keys/keys.dart' as crypto;
import '../../models/backup_service.dart';
import '../../models/contact.dart';
import '../../models/custom_field.dart';
import '../../models/identity.dart';
import '../../models/login.dart';
import '../../models/otp_account.dart';
import '../../models/payment_card.dart';
import '../../models/secure_note.dart';
import '../../models/vault_entry.dart';
import '../../models/vault_key.dart';
import '../../models/website_rule.dart';
import '../../vault/trash.dart' show codeName;
import '../accounts/otp.dart';
import '../import/formats/foreign_items.dart' show addressOf;
import '../keys/key_bridge.dart' show vaultKeyOf;
import 'codes_reading.dart';
import 'key_reading.dart';
import 'kinds.dart';
import 'labels.dart';
import 'reading.dart';
import 'source.dart';
import 'website_rules.dart';

/// Whether a custom field's value can be read into a form: a text or hidden one of the person's own.
bool readableField(CustomField field) =>
    field.isEditable && !field.isAdmin && field.kind != CustomFieldKind.boolean && field.value.isNotEmpty;

/// A source while a draft is made of it: what a target takes leaves, and what is left is carried.
class Reading {
  Reading(this.source, {ConvertLabel? label, this.reprompt})
    : names = LabelNames(label),
      text = NoteText(source.note),
      fields = [...source.fields],
      values = [...source.values],
      rules = [...source.rules],
      codes = [...source.codes],
      armour = source.armour,
      certificate = source.certificate;

  final Source source;
  final LabelNames names;

  /// The source's `reprompt` member, when it asks for the vault password again.
  final Object? reprompt;
  NoteText text;
  final List<CustomField> fields;
  final List<Value> values;
  final List<WebsiteRule> rules;
  final List<BackupCode> codes;
  String? armour;
  String? certificate;

  /// Words that go to the new item's note: the names of fields used up that said more than what they held.
  final List<String> kept = [];

  /// Takes the custom field at [index], whose value is now [key]'s; a name that isn't one of [key]'s stays in the note, before
  /// the names [kept] holds from [at] on.
  void use(int index, String key, {int? at}) {
    final name = fields.removeAt(index).name.trim();
    if (name.isNotEmpty && !names.says(name, key)) kept.insert(at ?? kept.length, name);
  }

  /// The first custom field named [key] that [valid] takes, or -1.
  int fieldIndex(String key, [bool Function(String value)? valid]) =>
      fields.indexWhere((field) => readableField(field) && names.says(field.name, key) && (valid == null || valid(field.value)));

  /// The value of [key], which leaves where it was: the source's own, else a custom field, else a line of the note before the
  /// line [before].
  String? take(String key, {bool Function(String value)? valid, int? before}) {
    final held = values.indexWhere((value) => value.key == key && value.of == null && (valid == null || valid(value.value)));
    if (held >= 0) return values.removeAt(held).value;
    final field = fieldIndex(key, valid);
    if (field >= 0) return fields.removeAt(field).value;
    return text.take(names.of(key), valid: valid, before: before);
  }

  /// Every value of [key]: the source's own when it has any, else those of the fields and the note.
  List<String> takeAll(String key, {bool Function(String value)? valid}) {
    bool own(Value value) => value.key == key && value.of == null && (valid == null || valid(value.value));
    final out = [
      for (final value in values)
        if (own(value)) value.value,
    ];
    if (out.isNotEmpty) {
      values.removeWhere(own);
      return out;
    }
    bool named(CustomField field) => readableField(field) && names.says(field.name, key) && (valid == null || valid(field.value));
    out.addAll([
      for (final field in fields)
        if (named(field)) field.value,
    ]);
    fields.removeWhere(named);
    return out..addAll(text.takeAll(names.of(key), valid: valid));
  }

  /// Drops what says [value] again under [key].
  void forget(String key, String value) {
    values.removeWhere((held) => held.key == key && held.of == null && held.value == value);
    fields.removeWhere((field) => readableField(field) && names.says(field.name, key) && field.value == value);
    text.take(names.of(key), valid: (said) => said == value);
  }

  /// Whether a custom field or a line of the note gives [key] a value.
  bool says(String key, [bool Function(String value)? valid]) => fieldIndex(key, valid) >= 0 || text.has(names.of(key), valid: valid);
}

/// A one-time secret found: an otpauth address read into [account], or a bare [secret]; [consume] takes it out of where it was.
typedef FoundOtp = ({OtpAccount? account, String? secret, void Function() consume});

/// The one-time secret of [reading]: an otpauth address anywhere, else a labelled secret or a note that is only one.
FoundOtp? findOtp(Reading reading) {
  final Reading(:values, :fields, :text, :names) = reading;
  for (final (index, value) in values.indexed) {
    if (value.key != 'secret') continue;
    if (otpUriIn(value.value) case final found?) {
      final whole = found.end - found.start == value.value.trim().length;
      return (account: found.account, secret: null, consume: () => whole ? values.removeAt(index) : null);
    }
  }
  for (final (index, field) in fields.indexed) {
    if (!readableField(field)) continue;
    if (otpUriIn(field.value) case final found?) {
      // A field that says more than the address stays
      final whole = found.end - found.start == field.value.trim().length;
      return (account: found.account, secret: null, consume: () => whole ? reading.use(index, 'secret') : null);
    }
  }
  for (var i = 0; i < text.length; i++) {
    final line = text[i];
    if (line == null) continue;
    if (otpUriIn(line) case final found?) {
      return (
        account: found.account,
        secret: null,
        consume: () => reading.text.cut(i, [(start: found.start, end: found.end)], names.of('secret')),
      );
    }
  }
  for (final (index, value) in values.indexed) {
    final secret = normalizeSecret(value.value);
    if (value.key == 'secret' && isValidSecret(secret)) {
      return (account: null, secret: secret.replaceAll('=', ''), consume: () => values.removeAt(index));
    }
  }
  for (final (index, field) in fields.indexed) {
    if (!readableField(field) || !names.says(field.name, 'secret')) continue;
    if (secretIn(field.value, labelled: true) case final secret?) {
      return (account: null, secret: secret, consume: () => reading.use(index, 'secret'));
    }
  }
  for (var i = 0; i < text.length; i++) {
    final said = text.said(i);
    if (said == null || !names.of('secret').contains(said.name)) continue;
    if (secretIn(said.value, labelled: true) case final secret?) {
      return (account: null, secret: secret, consume: () => reading.text.drop(i));
    }
  }
  if (secretIn(text.original) case final secret?) {
    return (account: null, secret: secret, consume: text.clear);
  }
  return null;
}

/// A draft, and whether its recovery codes are to be checked.
typedef Built = ({VaultEntry<Object?> entry, bool unsure});

/// What every draft is given.
typedef _Making = ({String id, int now, ConvertLabel label});

String? _space(Reading reading) => (reading.source.spaceId?.isEmpty ?? true) ? null : reading.source.spaceId;

bool? _pin(Reading reading) => reading.source.pinned ? true : null;

/// The wish to be asked for the password again, which a body keeps as it keeps what it doesn't read.
Map<String, Object?> _kept(Reading reading) => {'reprompt': ?reading.reprompt};

/// The tags and pin of a kind whose model has none: its body keeps them as it keeps what it doesn't read.
Map<String, Object?> _marks(Reading reading) => {
  'tags': ?reading.source.tags,
  if (reading.source.pinned) 'pinned': true,
  ..._kept(reading),
};

Value _ruleValue(WebsiteRule rule) {
  final written = writtenRule(rule);
  return Value(written.key, written.value);
}

/// Takes the website rules the custom fields and then the lines of the note say, in that order.
List<WebsiteRule> _takeRules(Reading reading) {
  final keys = {
    for (final key in ruleKeys)
      for (final name in reading.names.of(key)) name: key,
  };
  WebsiteRule? said(String name, String value) => switch (keys[name]) {
    final key? => readRule(key, value),
    null => null,
  };
  final out = <WebsiteRule>[];
  reading.fields.removeWhere((field) {
    final rule = readableField(field) ? said(labelName(field.name), field.value) : null;
    if (rule != null) out.add(rule);
    return rule != null;
  });
  final text = reading.text;
  for (var i = 0; i < text.length; i++) {
    final line = text.said(i);
    if (line == null || line.value.isEmpty) continue;
    if (said(line.name, line.value) case final rule?) {
      out.add(rule);
      text.drop(i);
    }
  }
  return out;
}

/// When the codes were used, for a type whose codes keep no time.
Value? _usedOn(Reading reading) {
  final lines = usedOnLines(reading.codes);
  return lines.isEmpty ? null : Value('usedOn', lines.join('\n'), secret: true);
}

/// The custom fields and note of a draft, once its form has taken what it has a place for.
({List<CustomField> fields, String? note}) _carried(Reading reading, ConvertLabel label) {
  final values = [
    ...reading.values,
    for (final rule in reading.rules) _ruleValue(rule),
    if (reading.codes.isNotEmpty) Value('codes', codeLines(reading.codes).join(', '), secret: true),
    ?_usedOn(reading),
    if (reading.armour case final armour?) Value('privateKey', armour, secret: true),
    if (reading.certificate case final certificate?) Value('certificate', certificate),
  ];
  final added = <CustomField>[];
  final long = <String>[];
  for (final value in values) {
    final name = value.name(label);
    // A field's box holds one line, so a longer text goes to the note
    if (!value.secret && value.value.contains('\n')) {
      long.add('$name:\n${value.value}');
    } else {
      added.add(CustomField(name: name, value: value.value, kind: value.secret ? CustomFieldKind.hidden : CustomFieldKind.text));
    }
  }
  final note = [reading.text.rest, reading.kept.join('\n'), ...long].where((part) => part.trim().isNotEmpty).join('\n\n');
  return (fields: [...reading.fields, ...added], note: note.isEmpty ? null : note);
}

/// The websites of [reading]: the source's, those labelled, and with [anyAddress] every http(s) address of the note.
List<WebsiteRule> _websites(Reading reading, {bool anyAddress = false}) {
  final rules = [...reading.rules];
  reading.rules.clear();
  for (final rule in _takeRules(reading)) {
    if (!rules.contains(rule)) rules.add(rule);
  }
  if (!anyAddress) return rules;
  final seen = {for (final rule in rules) rule.uri};
  void add(String url) {
    if (seen.add(url)) rules.add(WebsiteRule(url));
  }

  final text = reading.text;
  // A rule that couldn't be read says its address too, and that is no ordinary website
  final unread = {...reading.names.of('websiteRule'), ...reading.names.of('neverFill')};
  for (var i = 0; i < text.length; i++) {
    final line = text[i];
    if (line == null || unread.contains(text.said(i)?.name)) continue;
    final found = urlsIn(line).toList();
    if (found.isEmpty) continue;
    for (final (:url, start: _, end: _) in found) {
      add(url);
    }
    // A line that is only the address leaves; an address in a sentence leaves the sentence as it is
    if (trimAddress(stripListMarker(line).text) == found.first.url) text.drop(i);
  }
  return rules;
}

/// A line that is only an email address.
String? _emailLine(NoteText text) {
  for (var i = 0; i < text.length; i++) {
    final line = text[i];
    if (line == null) continue;
    final bare = stripListMarker(line).text;
    if (isEmail(bare)) {
      text.drop(i);
      return bare;
    }
  }
  return null;
}

/// The first email address of the note; its line leaves when it says no more.
String? _anyEmail(NoteText text) {
  for (var i = 0; i < text.length; i++) {
    final line = text[i];
    if (line == null) continue;
    if (emailIn(line) case final email?) {
      if (stripListMarker(line).text == email) text.drop(i);
      return email;
    }
  }
  return null;
}

/// The person's name in one, from its parts or a contact's name.
String? _personName(Reading reading) {
  final parts = [
    for (final key in const ['givenName', 'middleName', 'familyName']) ?reading.take(key),
  ];
  if (parts.isNotEmpty) return parts.join(' ');
  return reading.source.kind == ConvertKind.contact && reading.source.title.isNotEmpty ? reading.source.title : null;
}

Login _login(Reading reading, _Making making) {
  var username = reading.take('username');
  var said = 'username';
  if (username == null) {
    username = reading.take('email', valid: isEmail);
    said = 'email';
  }
  // A password after a second user name in the note is that user's, not this one's
  final password = reading.take('password', before: username == null ? null : reading.text.another(reading.names.of(said), username));
  final sites = websitesOf(_websites(reading, anyAddress: true));
  username ??= _emailLine(reading.text);
  final carried = _carried(reading, making.label);
  return Login(
    id: making.id,
    name: reading.source.title,
    username: username,
    password: password,
    websites: sites.websites,
    uris: sites.uris,
    note: carried.note,
    tags: reading.source.tags,
    pinned: _pin(reading),
    spaceId: _space(reading),
    addedAt: making.now,
    fields: carried.fields,
    extra: _kept(reading),
  );
}

SecureNote _note(Reading reading, _Making making) {
  final label = making.label;
  final hidden = <CustomField>[];
  final plain = <Value>[];
  for (final value in [...reading.values.where((value) => !value.carried), for (final rule in reading.rules) _ruleValue(rule)]) {
    if (value.secret) {
      hidden.add(CustomField(name: value.name(label), value: value.value, kind: CustomFieldKind.hidden));
    } else {
      plain.add(value);
    }
  }
  final codes = reading.codes;
  var block = codes.isNotEmpty ? codeLines(codes).join('\n') : [?reading.armour, ?reading.certificate].join('\n');
  final moved = <Value>{};
  // A value of several lines goes under its name, after those that fit on one
  String compose() {
    final kept = plain.where((value) => !moved.contains(value));
    return [
      block,
      [
        for (final value in kept)
          if (!value.value.contains('\n')) '${value.name(label)}: ${value.value}',
      ].join('\n'),
      for (final value in kept)
        if (value.value.contains('\n')) '${value.name(label)}:\n${value.value}',
      reading.source.note,
    ].where((part) => part.trim().isNotEmpty).join('\n\n');
  }

  var text = compose();
  // What the note has no room for is kept in a hidden field, where a change back finds it
  if (text.length > noteTextLimit && block.isNotEmpty) {
    if (codes.isNotEmpty) {
      hidden.add(CustomField(name: label('codes'), value: codeLines(codes).join(', '), kind: CustomFieldKind.hidden));
      block = '';
    } else if (reading.armour case final armour?) {
      hidden.add(CustomField(name: label('privateKey'), value: armour, kind: CustomFieldKind.hidden));
      block = reading.certificate ?? '';
    }
    text = compose();
  }
  // Then the longest of the other values, until the note fits
  final longest = [...plain];
  mergeSort(longest, compare: (a, b) => b.value.length - a.value.length);
  for (final value in longest) {
    if (text.length <= noteTextLimit) break;
    moved.add(value);
    text = compose();
  }
  if (text.length > noteTextLimit && block.isNotEmpty) {
    hidden.add(CustomField(name: label('certificate'), value: block, kind: CustomFieldKind.hidden));
    block = '';
    text = compose();
  }
  if (_usedOn(reading) case final dates?) {
    hidden.add(CustomField(name: dates.name(label), value: dates.value, kind: CustomFieldKind.hidden));
  }
  return SecureNote(
    id: making.id,
    title: reading.source.title,
    text: text,
    tags: reading.source.tags,
    pinned: _pin(reading),
    spaceId: _space(reading),
    addedAt: making.now,
    fields: [
      ...reading.fields,
      ...hidden,
      for (final value in plain)
        if (moved.contains(value)) CustomField(name: value.name(label), value: value.value, kind: CustomFieldKind.text),
    ],
    extra: _kept(reading),
  );
}

OtpAccount _code(Reading reading, _Making making) {
  final found = findOtp(reading);
  if (found == null) throw const ConvertException(ConvertProblem.nothingFound);
  found.consume();
  final title = reading.source.title;
  final OtpAccount read;
  if (found.account case final parsed?) {
    reading.forget('username', parsed.label);
    final named = title.isNotEmpty && title != parsed.issuer && title != parsed.label && title != codeName(parsed);
    read = parsed.copyWith(name: named ? title : null);
  } else {
    final issuer = reading.take('issuer') ?? title;
    final account = reading.take('username') ?? reading.take('account') ?? '';
    final algorithm = reading.take('algorithm', valid: const {'SHA1', 'SHA256', 'SHA512'}.contains);
    final digits = reading.take('digits', valid: const {'6', '8'}.contains);
    final period = reading.take('period', valid: (value) => (int.tryParse(value) ?? 0) > 0);
    read = OtpAccount(
      id: '',
      type: OtpType.totp,
      name: title.isEmpty || title == issuer ? null : title,
      issuer: issuer,
      label: account,
      secret: found.secret!,
      algorithm: algorithm ?? 'SHA1',
      digits: int.parse(digits ?? '6'),
      period: int.parse(period ?? '30'),
      addedAt: 0,
    );
  }
  final sites = websitesOf(_websites(reading));
  final carried = _carried(reading, making.label);
  return OtpAccount(
    id: making.id,
    type: read.type,
    name: read.name,
    issuer: read.issuer,
    label: read.label,
    secret: read.secret,
    algorithm: read.algorithm,
    digits: read.digits,
    period: read.period,
    counter: read.counter,
    pinned: _pin(reading),
    tags: reading.source.tags,
    note: carried.note,
    spaceId: _space(reading),
    addedAt: making.now,
    websites: sites.websites,
    uris: sites.uris,
    fields: carried.fields,
    extra: _kept(reading),
  );
}

Built _backupCodes(Reading reading, _Making making) {
  var codes = [...reading.codes];
  reading.codes.clear();
  if (codes.isEmpty) {
    final field = reading.fieldIndex('codes', (value) => fieldCodes(value).isNotEmpty);
    if (field >= 0) codes = fieldCodes(reading.fields.removeAt(field).value);
  }
  final sites = websitesOf(_websites(reading));
  final service = reading.take('service');
  var unsure = false;
  if (codes.isEmpty) {
    var found = sureCodes(reading.text, reading.names);
    // A note's lines are then taken as they are, to be checked; another item's note stays where it is
    if (found.codes.isEmpty && reading.source.kind == ConvertKind.note) {
      found = lineCodes(reading.text);
      unsure = found.codes.isNotEmpty;
    }
    codes = found.codes;
    found.lines.forEach(reading.text.drop);
  }
  final dated = reading.fieldIndex('usedOn', (value) => datedCodes(codes, value) != null);
  if (dated >= 0) codes = datedCodes(codes, reading.fields.removeAt(dated).value)!;
  final title = reading.source.title;
  final carried = _carried(reading, making.label);
  final entry = BackupService(
    id: making.id,
    name: service != null && title.isNotEmpty && title != service ? title : null,
    serviceName: service ?? serviceOfTitle(title),
    codes: codes,
    note: carried.note,
    spaceId: _space(reading),
    addedAt: making.now,
    websites: sites.websites,
    uris: sites.uris,
    fields: carried.fields,
    extra: _marks(reading),
  );
  return (entry: entry, unsure: unsure);
}

final _securityCode = RegExp(r'^\d{3,4}$');
final _pinCode = RegExp(r'^\d{3,12}$');

PaymentCard _card(Reading reading, _Making making) {
  var cardholder = reading.take('cardholder') ?? reading.take('fullName');
  cardholder ??= _personName(reading);
  final text = reading.text;
  var number = reading.take('number', valid: isCardNumber);
  for (var i = 0; number == null && i < text.length; i++) {
    final line = text[i];
    if (line == null) continue;
    if (cardNumberIn(line) case final found?) {
      number = found.digits;
      text.cut(i, [(start: found.start, end: found.end)], reading.names.of('number'));
    }
  }
  final validFrom = reading.take('validFrom', valid: (value) => expiryOf(value) != null);
  final expires = reading.take('expires', valid: (value) => expiryOf(value) != null);
  var expiry = expires == null ? null : expiryOf(expires);
  var from = validFrom == null ? null : expiryOf(validFrom);
  if (number != null) {
    // A date named as the expiry, else the only date no name stands before; a date a card is valid from is never the expiry
    final dates = cardDates(text, reading.names);
    final alone = [
      for (final date in dates)
        if (date.key == null) date,
    ];
    final ends = expiry != null
        ? null
        : dates.firstWhereOrNull((date) => date.key == 'expires') ?? (alone.length == 1 ? alone.single : null);
    final begins = from != null ? null : dates.firstWhereOrNull((date) => date.key == 'validFrom');
    if (ends != null) expiry = (month: ends.month, year: ends.year);
    if (begins != null) from = (month: begins.month, year: begins.year);
    final labels = {...reading.names.of('expires'), ...reading.names.of('validFrom')};
    final taken = [?ends, ?begins]..sort((a, b) => a.start - b.start);
    for (final line in {for (final date in taken) date.line}) {
      text.cut(line, [
        for (final date in taken)
          if (date.line == line) (start: date.start, end: date.end),
      ], labels);
    }
  }
  final brand = reading.take('brand');
  final code = reading.take('cvv', valid: _securityCode.hasMatch);
  final pin = reading.take('pin', valid: _pinCode.hasMatch);
  final carried = _carried(reading, making.label);
  return PaymentCard(
    id: making.id,
    name: reading.source.title,
    cardholder: cardholder,
    number: number == null ? null : cardDigits(number),
    brand: brand,
    expMonth: expiry?.month,
    expYear: expiry?.year,
    code: code,
    pin: pin,
    validFromMonth: from?.month,
    validFromYear: from?.year,
    note: carried.note,
    tags: reading.source.tags,
    pinned: _pin(reading),
    spaceId: _space(reading),
    addedAt: making.now,
    fields: carried.fields,
    extra: _kept(reading),
  );
}

final _spaces = RegExp(r'\s+');

Identity _identity(Reading reading, _Making making) {
  final title = reading.take('title');
  var given = reading.take('givenName');
  var middle = reading.take('middleName');
  var family = reading.take('familyName');
  if (given == null && middle == null && family == null) {
    final full = reading.take('fullName') ?? reading.take('cardholder');
    final whole = full ?? (reading.source.kind == ConvertKind.contact ? reading.source.title : null);
    final parts = [...?whole?.split(_spaces).where((part) => part.isNotEmpty)];
    if (parts.length == 2 || parts.length == 3) {
      given = parts.first;
      middle = parts.length == 3 ? parts[1] : null;
      family = parts.last;
    } else if (full != null) {
      if (parts.length == 1) {
        given = full;
      } else {
        reading.values.add(Value('fullName', full));
      }
    }
  }
  final company = reading.take('company');
  var email = reading.take('email', valid: isEmail);
  final username = reading.take('username');
  if (email == null && username != null && isEmail(username)) email = username;
  email ??= _anyEmail(reading.text);
  final phone = reading.take('phone');
  final birthDate = reading.take('birthDate', valid: isIsoDate);
  final lines = reading.takeAll('address');
  final city = reading.take('city');
  final region = reading.take('region');
  final postalCode = reading.take('postalCode');
  final country = reading.take('country');
  final carried = _carried(reading, making.label);
  return Identity(
    id: making.id,
    name: reading.source.title,
    title: title,
    givenName: given,
    middleName: middle,
    familyName: family,
    company: company,
    email: email,
    phone: phone,
    username: username,
    birthDate: birthDate,
    address: addressOf(lines, city: city, region: region, postalCode: postalCode, country: country),
    note: carried.note,
    tags: reading.source.tags,
    pinned: _pin(reading),
    spaceId: _space(reading),
    addedAt: making.now,
    fields: carried.fields,
    extra: _kept(reading),
  );
}

Contact _contact(Reading reading, _Making making) {
  final name = reading.source.title;
  if (reading.source.kind == ConvertKind.identity) {
    final full = _personName(reading);
    if (full != null && full != name) reading.values.add(Value('fullName', full));
  }
  if (reading.source.kind == ConvertKind.card) reading.forget('cardholder', name);
  final company = reading.take('company');
  final email = reading.take('email', valid: isEmail) ?? reading.take('username', valid: isEmail) ?? _anyEmail(reading.text);
  final phone = reading.take('phone');
  final lines = reading.takeAll('address');
  final city = reading.take('city');
  final postalCode = reading.take('postalCode');
  final region = reading.take('region');
  final country = reading.take('country');
  final locality = [?postalCode, ?city].join(' ');
  final address = [...lines, if (locality.isNotEmpty) locality, ?region, ?country].join('\n');
  final carried = _carried(reading, making.label);
  return Contact(
    id: making.id,
    name: name,
    source: ContactSource.manual,
    company: company,
    email: email,
    phone: phone,
    address: address.isEmpty ? null : address,
    note: carried.note,
    addedAt: making.now,
    fields: carried.fields,
    extra: _marks(reading),
  );
}

Future<VaultKey> _key(Reading reading, _Making making, String? passphrase) async {
  final found = await findKey(reading.text.original, reading.fields, passphrase: passphrase);
  if (found == null) throw const ConvertException(ConvertProblem.nothingFound);
  reading.text = NoteText(found.text);
  // The later field first, so that the earlier keeps its place
  final used = [
    if (found.field case final index?) (index: index, key: 'privateKey'),
    if (found.certificateField case final index?) (index: index, key: 'certificate'),
  ]..sort((a, b) => b.index - a.index);
  for (final (:index, :key) in used) {
    reading.use(index, key, at: 0);
  }
  var key = found.key;
  if (reading.take('keyKind', valid: (value) => value.toLowerCase() == KeyKind.ssh) != null && key.kind != crypto.KeyKind.pgp) {
    key = key.withKind(crypto.KeyKind.ssh);
  }
  // A PGP key's expiry is inside the key: a date said about it stays where it is
  final expiresOn = key.kind == crypto.KeyKind.pgp ? null : reading.take('expires', valid: isIsoDate);
  final certificate = found.certificate;
  final title = reading.source.title;
  final comment = key.comment?.trim() ?? '';
  final name = title.isNotEmpty ? title : comment;
  if (comment.isNotEmpty && comment != name) reading.kept.add(comment);
  final carried = _carried(reading, making.label);
  return vaultKeyOf(key, id: making.id, name: name, origin: KeyOrigin.imported).copyWith(
    addedAt: making.now,
    note: carried.note,
    tags: reading.source.tags,
    pinned: _pin(reading),
    spaceId: _space(reading),
    expiresOn: expiresOn,
    fields: carried.fields,
    extra: certificate == null ? null : {'certificate': certificate},
  );
}

/// The draft of [source] as [to], a type it can become.
Future<Built> buildTarget(
  Source source,
  ConvertKind to, {
  required String id,
  required int now,
  required ConvertLabel label,
  String? passphrase,
  Object? reprompt,
}) async {
  final reading = Reading(source, label: label, reprompt: reprompt);
  final making = (id: id, now: now, label: label);
  Built sure(VaultEntry<Object?> entry) => (entry: entry, unsure: false);
  return switch (to) {
    ConvertKind.login => sure(_login(reading, making)),
    ConvertKind.note => sure(_note(reading, making)),
    ConvertKind.code => sure(_code(reading, making)),
    ConvertKind.backupCodes => _backupCodes(reading, making),
    ConvertKind.card => sure(_card(reading, making)),
    ConvertKind.identity => sure(_identity(reading, making)),
    ConvertKind.contact => sure(_contact(reading, making)),
    ConvertKind.key => sure(await _key(reading, making, passphrase)),
    ConvertKind.safeCode || ConvertKind.file || ConvertKind.passkey => throw const ConvertException(ConvertProblem.notConvertible),
  };
}
