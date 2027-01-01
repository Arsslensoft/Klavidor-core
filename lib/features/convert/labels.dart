/// The names a value goes by, in a note's `label: value` line or a custom field's name: English and French, matched without
/// regard to case or accents, and whatever the client's own [ConvertLabel] calls it.
library;

import 'package:unorm_dart/unorm_dart.dart' as unorm;

import 'kinds.dart';

/// Every key a [ConvertLabel] is asked for.
const convertLabelKeys = <String>[
  'account',
  'address',
  'algorithm',
  'birthDate',
  'brand',
  'cardholder',
  'certificate',
  'checkedAddresses',
  'checkedOn',
  'city',
  'codes',
  'company',
  'counter',
  'country',
  'cvv',
  'digits',
  'document',
  'driversLicence',
  'email',
  'expires',
  'expiresOn',
  'familyName',
  'fingerprint',
  'fullName',
  'givenName',
  'idCard',
  'issuedOn',
  'issuer',
  'issuingAuthority',
  'issuingCountry',
  'keyKind',
  'middleName',
  'neverFill',
  'number',
  'passport',
  'password',
  'period',
  'phone',
  'pin',
  'postalCode',
  'privateKey',
  'publicKey',
  'region',
  'secret',
  'service',
  'sourceEmail',
  'taxNumber',
  'title',
  'type',
  'usedOn',
  'username',
  'validFrom',
  'website',
  'websiteRule',
  'wordlist',
];

/// The words a note uses for a key, folded as [labelName] folds them, beside the key itself.
const _words = <String, List<String>>{
  'username': ['user name', 'user', 'user id', 'login', 'login name', 'identifiant', "nom d'utilisateur", 'utilisateur', 'pseudo'],
  'email': ['e-mail', 'mail', 'email address', 'e-mail address', 'courriel', 'adresse e-mail', 'adresse email', 'adresse mail'],
  'password': ['pass', 'passwd', 'pwd', 'mot de passe', 'mdp'],
  'website': ['web site', 'site', 'site web', 'url', 'link', 'web', 'lien', 'adresse web'],
  'usedOn': ['used on', 'utilise le', 'utilises le'],
  'neverFill': ['never fill', 'never fill on', 'ne jamais remplir', 'ne jamais remplir sur'],
  'websiteRule': ['website rule', 'regle de site', 'regle du site'],
  'number': ['card number', 'card no', 'card', 'numero', 'numero de carte', 'carte', 'n° de carte', 'no de carte'],
  'cardholder': ['card holder', 'holder', 'name on card', 'titulaire', 'titulaire de la carte', 'nom sur la carte'],
  'expires': [
    'expiry',
    'expiration',
    'expiry date',
    'expiration date',
    'exp',
    'valid thru',
    'valid until',
    'good thru',
    "date d'expiration",
    'expire le',
    'expire',
  ],
  'validFrom': ['valid from', 'valable a partir de', 'valide a partir du', 'debut de validite'],
  'cvv': ['cvc', 'cvv2', 'cvc2', 'security code', 'code de securite', 'cryptogramme', 'cryptogramme visuel'],
  'pin': ['pin code', 'code pin', 'code secret'],
  'brand': ['card type', 'marque', 'type de carte', 'reseau'],
  'secret': [
    'totp',
    '2fa',
    'mfa',
    'key',
    'cle',
    'otp',
    'secret key',
    'setup key',
    'setup code',
    'setup secret',
    'manual key',
    'manual entry key',
    'manual entry code',
    'authenticator key',
    'authenticator secret',
    'totp key',
    'totp secret',
    'otp key',
    'otp secret',
    '2fa key',
    '2fa secret',
    '2fa setup key',
    'mfa key',
    'mfa secret',
    'two-factor key',
    'two factor key',
    'cle secrete',
    'cle de configuration',
    'cle de configuration manuelle',
    "cle d'authentification",
    'cle manuelle',
    'cle totp',
    'cle 2fa',
    'code de configuration',
    'secret totp',
    'secret 2fa',
  ],
  'codes': [
    'recovery codes',
    'recovery code',
    'backup codes',
    'backup code',
    'codes de recuperation',
    'code de recuperation',
    'codes de secours',
    'code de secours',
  ],
  'title': ['civility', 'civilite'],
  'givenName': ['given name', 'first name', 'firstname', 'prenom'],
  'middleName': ['middle name', 'deuxieme prenom', 'second prenom'],
  'familyName': ['family name', 'last name', 'lastname', 'surname', 'nom de famille', 'nom'],
  'fullName': ['full name', 'name', 'nom complet'],
  'company': ['organisation', 'organization', 'societe', 'entreprise', 'employer', 'employeur'],
  'phone': ['phone number', 'telephone', 'tel', 'mobile', 'portable', 'numero de telephone', 'gsm'],
  'address': ['adresse', 'street', 'rue', 'postal address', 'adresse postale'],
  'city': ['ville', 'town'],
  'region': ['state', 'province', 'etat'],
  'postalCode': ['postal code', 'zip', 'zip code', 'code postal'],
  'country': ['pays'],
  'birthDate': ['birth date', 'birthday', 'date of birth', 'dob', 'date de naissance', 'ne le'],
  'keyKind': ['key type', 'key kind', 'type de cle'],
  'issuer': ['emetteur'],
  'account': ['compte'],
  'publicKey': ['public key', 'cle publique'],
  'privateKey': ['private key', 'cle privee'],
  'certificate': ['certificat'],
};

const _plain = {
  'à': 'a',
  'á': 'a',
  'â': 'a',
  'ã': 'a',
  'ä': 'a',
  'å': 'a',
  'ç': 'c',
  'è': 'e',
  'é': 'e',
  'ê': 'e',
  'ë': 'e',
  'ì': 'i',
  'í': 'i',
  'î': 'i',
  'ï': 'i',
  'ñ': 'n',
  'ò': 'o',
  'ó': 'o',
  'ô': 'o',
  'õ': 'o',
  'ö': 'o',
  'ù': 'u',
  'ú': 'u',
  'û': 'u',
  'ü': 'u',
  'ÿ': 'y',
  '’': "'",
};

/// [text] in lower case and without accents, one code unit for one, so that a place found in it is the same place in [text]
/// (which is to be in NFC).
String foldText(String text) {
  final out = StringBuffer();
  for (var i = 0; i < text.length; i++) {
    final unit = text[i];
    final lower = unit.toLowerCase();
    final one = lower.length == 1 ? lower : unit;
    out.write(_plain[one] ?? one);
  }
  return out.toString();
}

final _notAscii = RegExp(r'[^\x00-\x7f]');

/// [text] in the Unicode form the words here are written in. Plain ASCII is in it already.
String composed(String text) => _notAscii.hasMatch(text) ? unorm.nfc(text) : text;

final _spaces = RegExp(r'\s+');
final _marks = RegExp(r'^[*_ ]+|(?<![*_ .])[*_ .]+$');

/// [name], a label or a field's name, as it is compared.
String labelName(String name) => foldText(composed(name)).replaceAll(_spaces, ' ').trim().replaceAll(_marks, '');

/// The longest text taken for a label.
const maxLabelLength = 60;

/// The names each key goes by, the client's [label] among them.
class LabelNames {
  LabelNames([this.label]);

  final ConvertLabel? label;
  final _known = <String, Set<String>>{};

  Set<String> of(String key) => _known[key] ??= {labelName(key), ...?_words[key], if (label case final label?) labelName(label(key))};

  /// Whether [name] says [key].
  bool says(String name, String key) => name.length <= maxLabelLength && of(key).contains(labelName(name));
}
