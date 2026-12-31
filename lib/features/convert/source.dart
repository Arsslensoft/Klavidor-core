/// What an item of each type holds, as the values a new type takes by their meaning. What no target takes stays in [Source.values]
/// and becomes a custom field or a note's line, so nothing is left out unsaid.
library;

import '../../crypto/keys/keys.dart' as crypto;
import '../../models/backup_service.dart';
import '../../models/contact.dart';
import '../../models/custom_field.dart';
import '../../models/identity.dart';
import '../../models/json.dart';
import '../../models/login.dart';
import '../../models/otp_account.dart';
import '../../models/payment_card.dart';
import '../../models/safe_code.dart';
import '../../models/secure_note.dart';
import '../../models/trash.dart' show writeTrashedAt;
import '../../models/vault_entry.dart';
import '../../models/vault_key.dart';
import '../../models/website_rule.dart';
import '../../vault/trash.dart' show codeName;
import '../accounts/otpauth.dart';
import '../keys/key_bridge.dart' show parsedKeyOf;
import 'codes_reading.dart';
import 'kinds.dart';
import 'reading.dart';

/// One value of an item: [key] is one of `convertLabelKeys`.
class Value {
  const Value(this.key, this.value, {this.secret = false, this.of, this.carried = false});

  final String key;
  final String value;
  final bool secret;

  /// The key of what this is a detail of, such as a document's issuing country.
  final String? of;

  /// Whether a note leaves it out, since another value of the item already says it (an otpauth address names its account).
  final bool carried;

  String name(ConvertLabel label) => of == null ? label(key) : '${label(of!)} ${label(key)}';

  /// Never the value.
  @override
  String toString() => 'Value($key)';
}

/// An item read for a change of type.
class Source {
  const Source({
    required this.kind,
    required this.title,
    this.note = '',
    this.tags,
    this.pinned = false,
    this.spaceId,
    this.fields = const [],
    this.rules = const [],
    this.codes = const [],
    this.armour,
    this.certificate,
    this.values = const [],
  });

  final ConvertKind kind;
  final String title;

  /// A note's text, or another item's note.
  final String note;
  final List<String>? tags;
  final bool pinned;
  final String? spaceId;
  final List<CustomField> fields;
  final List<WebsiteRule> rules;
  final List<BackupCode> codes;

  /// A key's private half in the form its kind is exported in.
  final String? armour;
  final String? certificate;
  final List<Value> values;

  /// Never the content.
  @override
  String toString() => 'Source(${kind.name})';
}

const _documentKeys = {'passport', 'driversLicence', 'idCard', 'taxNumber'};

/// `MM/YYYY`, or the part there is.
String? _month(int? month, int? year) {
  final text = month == null ? null : '$month'.padLeft(2, '0');
  if (year == null) return text;
  return text == null ? '$year' : '$text/$year';
}

String? _uriOf(OtpAccount account) {
  try {
    return buildOtpUri(account);
  } on Object {
    // A secret that is no base32, or a type or algorithm unknown here: the values go one by one. The error would hold the secret.
    return null;
  }
}

/// The private half of [key] armoured, and whether a reader would lose that it is an SSH key; a null text for one this version
/// can't write.
Future<({String? text, bool ssh})> _armour(VaultKey key) async {
  try {
    final parsed = parsedKeyOf(key);
    if (parsed.kind == crypto.KeyKind.ssh && parsed.hasSshForm) {
      return (text: (await crypto.exportOpenSsh(parsed, comment: key.name)).trim(), ssh: false);
    }
    if (parsed.kind == crypto.KeyKind.pgp) return (text: crypto.exportPgpSecretKey(parsed).trim(), ssh: false);
    return (text: crypto.exportPkcs8Pem(parsed).trim(), ssh: parsed.kind == crypto.KeyKind.ssh);
  } on Object {
    return (text: null, ssh: false);
  }
}

/// [entry] read for a change of type. Throws a [ConvertException] for a type that can't be changed.
Future<Source> sourceOf(VaultEntry<Object?> entry) async {
  final values = <Value>[];
  void add(String key, String? value, {bool secret = false, String? of, bool carried = false}) {
    if (value != null && value.isNotEmpty) values.add(Value(key, value, secret: secret, of: of, carried: carried));
  }

  switch (entry) {
    case final Login login:
      add('username', login.username);
      add('password', login.password, secret: true);
      // An old import's one-time secret, which the model doesn't read
      for (final old in [login.extra['totp'], login.extra['otp']]) {
        if (old is String) add('secret', old, secret: true);
      }
      // A body with `urls` alone is read as their hosts: the addresses themselves are what is carried
      final urls = login.extra['urls'];
      final addresses = [
        if (login.sitesFromUrls && urls is List)
          for (final url in urls)
            if (url is String && url.isNotEmpty) WebsiteRule(url),
      ];
      return Source(
        kind: ConvertKind.login,
        title: login.name,
        note: login.note ?? '',
        tags: login.tags,
        pinned: login.isPinned,
        spaceId: login.spaceId,
        fields: login.fields,
        rules: addresses.isEmpty ? login.rules : addresses,
        values: values,
      );
    case final SecureNote note:
      return Source(
        kind: ConvertKind.note,
        title: note.title,
        note: note.text,
        tags: note.tags,
        pinned: note.isPinned,
        spaceId: note.spaceId,
        fields: note.fields,
      );
    case final OtpAccount account:
      final uri = _uriOf(account);
      add('username', account.label, carried: uri != null);
      if (account.name != null && account.name != account.issuer) add('issuer', account.issuer, carried: uri != null);
      add('secret', uri ?? account.secret, secret: true);
      if (uri == null) {
        add('type', account.type?.name ?? asOptionalString(account.extra['type']));
        add('algorithm', account.algorithm);
        add('digits', '${account.digits}');
        add('period', '${account.period}');
        add('counter', account.counter?.toString());
      }
      return Source(
        kind: ConvertKind.code,
        title: account.name ?? codeName(account),
        note: account.note ?? '',
        tags: account.tags,
        pinned: account.pinned ?? false,
        spaceId: account.spaceId,
        fields: account.fields,
        rules: account.rules,
        values: values,
      );
    case final BackupService service:
      final title = service.name ?? service.serviceName;
      // A line says the service when the title alone would not give it back
      if ((service.name != null && service.name != service.serviceName) || serviceOfTitle(title) != service.serviceName) {
        add('service', service.serviceName);
      }
      return Source(
        kind: ConvertKind.backupCodes,
        title: title,
        note: service.note ?? '',
        tags: asStrings(service.extra['tags']),
        pinned: service.extra['pinned'] == true || service.extra['favorite'] == true,
        spaceId: service.spaceId,
        fields: service.fields,
        rules: service.rules,
        codes: service.codes,
        values: values,
      );
    case final PaymentCard card:
      add('cardholder', card.cardholder);
      add('number', card.number, secret: true);
      add('brand', card.brand);
      add('expires', _month(card.expMonth, card.expYear));
      add('validFrom', _month(card.validFromMonth, card.validFromYear));
      add('cvv', card.code, secret: true);
      add('pin', card.pin, secret: true);
      return Source(
        kind: ConvertKind.card,
        title: card.name,
        note: card.note ?? '',
        tags: card.tags,
        pinned: card.isPinned,
        spaceId: card.spaceId,
        fields: card.fields,
        values: values,
      );
    case final Identity identity:
      add('title', identity.title);
      add('givenName', identity.givenName);
      add('middleName', identity.middleName);
      add('familyName', identity.familyName);
      add('company', identity.company);
      add('email', identity.email);
      add('phone', identity.phone);
      add('username', identity.username);
      add('birthDate', identity.birthDate);
      for (final line in identity.address?.lines ?? const <String>[]) {
        add('address', line);
      }
      add('city', identity.address?.city);
      add('region', identity.address?.region);
      add('postalCode', identity.address?.postalCode);
      add('country', identity.address?.country);
      for (final document in identity.documents ?? const <IdentityDocument>[]) {
        final type = _documentKeys.contains(document.type) ? document.type : 'document';
        add(type, document.number, secret: true);
        if (type == 'document' && document.type != IdentityDocumentType.other.wire) add('type', document.type, of: type);
        add('issuingCountry', document.issuingCountry, of: type);
        add('issuingAuthority', document.issuingAuthority, of: type);
        add('issuedOn', document.issuedOn, of: type);
        add('expiresOn', document.expiresOn, of: type);
      }
      return Source(
        kind: ConvertKind.identity,
        title: identity.name,
        note: identity.note ?? '',
        tags: identity.tags,
        pinned: identity.isPinned,
        spaceId: identity.spaceId,
        fields: identity.fields,
        values: values,
      );
    case final Contact contact:
      add('company', contact.company);
      add('email', contact.email);
      add('phone', contact.phone);
      for (final line in (contact.address ?? '').split(lineBreak)) {
        add('address', line.trim());
      }
      add('publicKey', contact.publicKey);
      add('sourceEmail', contact.sourceEmail);
      add('fingerprint', contact.checkedFingerprint);
      add('checkedOn', writeTrashedAt(contact.checkedAt)?.split('T').first);
      add('checkedAddresses', contact.checkedAddresses?.join(', '));
      return Source(
        kind: ConvertKind.contact,
        title: contact.name,
        note: contact.note ?? '',
        tags: asStrings(contact.extra['tags']),
        pinned: contact.extra['pinned'] == true || contact.extra['favorite'] == true,
        fields: contact.fields,
        values: values,
      );
    case final VaultKey key:
      final armour = await _armour(key);
      if (armour.text == null) {
        add('privateKey', key.privateKey, secret: true);
        add('publicKey', key.publicKey);
      }
      if (armour.ssh) add('keyKind', KeyKind.ssh);
      add('expires', key.expiresOn);
      return Source(
        kind: ConvertKind.key,
        title: key.name,
        note: key.note ?? '',
        tags: key.tags,
        pinned: key.isPinned,
        spaceId: key.spaceId,
        fields: key.fields,
        armour: armour.text,
        certificate: asOptionalString(key.extra['certificate'])?.trim(),
        values: values,
      );
    case final SafeCode code:
      add('secret', code.secret, secret: true);
      add('period', '${code.period}');
      add('wordlist', code.wordlist);
      return Source(
        kind: ConvertKind.safeCode,
        title: code.name,
        note: code.note ?? '',
        tags: code.tags,
        pinned: code.isPinned,
        spaceId: code.spaceId,
        fields: code.fields,
        values: values,
      );
    default:
      throw const ConvertException(ConvertProblem.notConvertible);
  }
}
