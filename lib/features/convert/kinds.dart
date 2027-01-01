/// What an item is and can become when its type is changed, and what a change says (`docs/change-item-type.md`).
library;

import '../../models/backup_service.dart';
import '../../models/contact.dart';
import '../../models/identity.dart';
import '../../models/key_account.dart';
import '../../models/login.dart';
import '../../models/otp_account.dart';
import '../../models/passkey.dart';
import '../../models/payment_card.dart';
import '../../models/safe_code.dart';
import '../../models/secure_note.dart';
import '../../models/vault_entry.dart';
import '../../models/vault_file.dart';
import '../../models/vault_key.dart';

/// The types of item a change of type knows.
enum ConvertKind { login, note, code, backupCodes, card, identity, contact, key, safeCode, file, passkey }

/// What the person is told about a draft, above its form.
enum ConvertNotice {
  /// The note has files, which only a note holds: it is kept beside the new item.
  filesStay,

  /// Earlier versions or previous passwords stay with the original.
  historyStays,

  /// No line looked like a recovery code for certain, so every line was taken.
  codesUnsure,
}

/// Why an item couldn't be changed.
enum ConvertProblem {
  /// The item can't become that type.
  notConvertible,

  /// The type needs a secret or a key and the item holds none.
  nothingFound,

  /// The item holds an encrypted key and no passphrase was given.
  passphraseNeeded,

  /// The passphrase given doesn't open the key.
  wrongPassphrase,
}

/// A type an item can become; [suggested] when the content says it is one.
class ConvertTarget {
  const ConvertTarget(this.kind, {this.suggested = false});

  final ConvertKind kind;
  final bool suggested;

  @override
  bool operator ==(Object other) => other is ConvertTarget && other.kind == kind && other.suggested == suggested;

  @override
  int get hashCode => Object.hash(kind, suggested);

  @override
  String toString() => 'ConvertTarget(${kind.name}${suggested ? ', suggested' : ''})';
}

/// An item couldn't be changed; [problem] says why. It never holds anything of the item.
class ConvertException implements Exception {
  const ConvertException(this.problem);

  final ConvertProblem problem;

  @override
  String toString() => 'ConvertException: ${problem.name}';
}

/// The label a value without a place gets as a custom field or a note's line; the client translates it. The keys it is asked for
/// are `convertLabelKeys`.
typedef ConvertLabel = String Function(String key);

/// The draft of an item's change of type, and what to tell about it.
class Converted {
  const Converted(this.entry, {this.notices = const {}});

  final VaultEntry<Object?> entry;
  final Set<ConvertNotice> notices;

  /// Never the entry's content.
  @override
  String toString() => 'Converted(${convertKindOf(entry)?.name}, ${[for (final notice in notices) notice.name].join(', ')})';
}

/// The type of [entry]; null for an account on a security key, and for what is no item.
ConvertKind? convertKindOf(VaultEntry<Object?> entry) => switch (entry) {
  Login() => ConvertKind.login,
  SecureNote() => ConvertKind.note,
  OtpAccount() => ConvertKind.code,
  BackupService() => ConvertKind.backupCodes,
  PaymentCard() => ConvertKind.card,
  Identity() => ConvertKind.identity,
  Contact() => ConvertKind.contact,
  VaultKey() => ConvertKind.key,
  SafeCode() => ConvertKind.safeCode,
  VaultFile() => ConvertKind.file,
  Passkey() => ConvertKind.passkey,
  KeyAccount() => null,
  _ => null,
};
