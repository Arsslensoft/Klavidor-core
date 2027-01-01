import 'dart:convert';
import 'dart:io';

import 'package:klavidor_core/features/convert/convert.dart';
import 'package:klavidor_core/models/backup_service.dart';
import 'package:klavidor_core/models/contact.dart';
import 'package:klavidor_core/models/identity.dart';
import 'package:klavidor_core/models/login.dart';
import 'package:klavidor_core/models/otp_account.dart';
import 'package:klavidor_core/models/payment_card.dart';
import 'package:klavidor_core/models/safe_code.dart';
import 'package:klavidor_core/models/secure_note.dart';
import 'package:klavidor_core/models/vault_entry.dart';
import 'package:klavidor_core/models/vault_key.dart';

/// What the key fixtures are protected with.
const passphrase = 'fixture passphrase';

const now = 1800000000000;

String keyFixture(String name) => File('test/fixtures/keys/$name').readAsStringSync().trim();

/// The base64 lines of a PEM block, without its markers.
List<String> bodyLines(String pem) => [
  for (final line in const LineSplitter().convert(pem))
    if (!line.startsWith('-----')) line,
];

/// The label of a value is its key, as in the shared fixture.
String keyLabel(String key) => key;

Future<Converted> convert(VaultEntry<Object?> entry, ConvertKind to, {String? passphrase, ConvertLabel label = keyLabel}) =>
    convertEntry(entry, to, id: 'new', now: now, label: label, passphrase: passphrase);

SecureNote note(String text, {String title = 'Sample'}) => SecureNote(id: 'n', title: title, text: text, addedAt: 1);

/// An entry from a body of the shared fixture's [kind].
VaultEntry<Object?> entryFrom(String kind, Map<String, Object?> body) => switch (kind) {
  'login' => Login.fromJson(body),
  'note' => SecureNote.fromJson(body),
  'otp' => OtpAccount.fromJson(body),
  'backup-codes' => BackupService.fromJson(body),
  'card' => PaymentCard.fromJson(body),
  'identity' => Identity.fromJson(body),
  'contact' => Contact.fromJson(body),
  'ssh-key' || 'pgp-key' || 'certificate' || 'key' => VaultKey.fromJson(body),
  'safe-code' => SafeCode.fromJson(body),
  _ => throw ArgumentError(kind),
};

/// The fixture kind of [entry].
String kindOf(VaultEntry<Object?> entry) => switch (entry) {
  Login() => 'login',
  SecureNote() => 'note',
  OtpAccount() => 'otp',
  BackupService() => 'backup-codes',
  PaymentCard() => 'card',
  Identity() => 'identity',
  Contact() => 'contact',
  VaultKey(kind: KeyKind.ssh) => 'ssh-key',
  VaultKey(kind: KeyKind.pgp) => 'pgp-key',
  VaultKey(:final extra) => extra['certificate'] != null ? 'certificate' : 'key',
  _ => throw ArgumentError(entry.runtimeType),
};
