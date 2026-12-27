/// Entering and showing an account's Secret Key (`docs/resilience-spec.md`, Pillars 1.5 and 1.6).
///
/// An account that uses 2SKD holds a client Secret Key the server never sees: `KL1-...` (128 bits, `secretKeyVersion` 1)
/// or `KL2-...` (256 bits, version 2). A new device needs it, with the password, to sign in. The person gets it from the
/// Emergency Sheet, which has it printed and as a QR code (`klavidor-setup:1?server=...&email=...&key=KL2-...`), so it is
/// typed, pasted or scanned. [parseKmSecretKeyEntry] reads a key on its own, a scanned QR (also the `kemlock-sk://` one
/// of earlier sheets) or the pasted text of a whole sheet, and says what is wrong with it. [KmEmergencySheetText] makes
/// the sheet's text and QR payload for either version.
///
/// Pure Dart, no Flutter.
library;

import '../../../crypto/account/secret_key.dart';
import 'km_account_changes.dart' show KmHeldSecretKey;

/// Why typed or scanned text is no Secret Key.
enum KmSecretKeyEntryProblem {
  /// Not a `KL1-` or `KL2-` key at all: wrong prefix, length or characters.
  format,

  /// Well formed, but its check doesn't match: a typo.
  checksum,

  /// The key is of another version than the account's.
  version,

  /// A scanned sheet names another server or another account than the one this phone is signed in to.
  mismatch,
}

/// Typed or scanned text that is not a usable Secret Key.
class KmSecretKeyEntryError implements Exception {
  const KmSecretKeyEntryError(this.problem);

  final KmSecretKeyEntryProblem problem;

  @override
  String toString() => 'KmSecretKeyEntryError(${problem.name})';
}

/// A Secret Key read from the person, with what a scanned QR also said.
class KmSecretKeyEntry {
  const KmSecretKeyEntry({this.v1, this.v2, this.serverUrl, this.email});

  final KmSecretKey? v1;
  final KmSecretKeyV2? v2;

  /// The server and the email a scanned Emergency Sheet named, or null for typed text.
  final String? serverUrl;
  final String? email;

  /// Whether a scanned sheet is for this [server] and [email]: a sheet that names another one is another account's key, which would
  /// be kept for this one and fail every password change after. Typed text names nothing and fits.
  bool namesAccount(Uri server, String email) {
    final mail = this.email;
    if (mail != null && mail.trim().toLowerCase() != email.trim().toLowerCase()) return false;
    final url = serverUrl;
    if (url != null) {
      final named = Uri.tryParse(url.trim());
      if (named == null ||
          named.scheme.toLowerCase() != server.scheme.toLowerCase() ||
          named.host.toLowerCase() != server.host.toLowerCase()) {
        return false;
      }
      if (named.port != server.port) return false;
    }
    return true;
  }

  /// The version of the key: 1 or 2.
  int get version => v1 != null ? 1 : 2;

  /// The key as [KmSignIn]-side code takes it.
  KmHeldSecretKey get held => KmHeldSecretKey(v1: v1, v2: v2);

  /// The formatted text of the key, which is what the device stores.
  String get formatted => (v1?.format() ?? v2!.format());

  /// Zeroes the key's buffer.
  void wipeKey() {
    v1?.wipeKey();
    v2?.wipeKey();
  }
}

/// The start of the QR text of a sheet. The `1` is the version of the text.
const _setupPrefix = 'klavidor-setup:1?';

/// A formatted key inside a longer text: `KL2-` and 11 groups of 5, or `KL1-` and its four groups of 6 and one of 5.
final _keyInText = RegExp(r'KL2(?:-[0-9A-Z]{5}){11}(?![0-9A-Z])|KL1(?:-[0-9A-Z]{6}){4}-[0-9A-Z]{5}(?![0-9A-Z])', caseSensitive: false);

/// What a sheet's QR text says, or null when [text] is not one.
({String server, String email, String key})? _setup(String text) {
  if (!text.toLowerCase().startsWith(_setupPrefix)) return null;
  final values = <String, String>{};
  try {
    for (final part in text.substring(_setupPrefix.length).split('&')) {
      final at = part.indexOf('=');
      if (at > 0) values[part.substring(0, at)] = Uri.decodeComponent(part.substring(at + 1));
    }
  } on ArgumentError {
    return null;
  }
  final server = values['server'];
  final email = values['email'];
  final key = values['key'];
  if (server == null || email == null || key == null) return null;
  return (server: server, email: email, key: key);
}

/// The key, server and address in the pasted text of a whole sheet, or null when it holds none.
({String? server, String? email, String key})? _sheet(String text) {
  final line = RegExp(r'klavidor-setup:1\?\S+', caseSensitive: false).firstMatch(text)?.group(0);
  if (line != null) {
    final setup = _setup(line);
    if (setup != null) return (server: setup.server, email: setup.email, key: setup.key);
  }
  final key = _keyInText.firstMatch(text)?.group(0);
  if (key == null) return null;
  String? after(String name) => RegExp('^\\s*$name:\\s*(\\S+)', multiLine: true).firstMatch(text)?.group(1);
  return (server: after('Server'), email: after('Account'), key: key);
}

/// Reads [raw] as a typed Secret Key (`KL1-...` or `KL2-...`, any case, with or without dashes and spaces), a scanned
/// QR payload of a sheet (`klavidor-setup:1?...&key=...`, or `kemlock-sk://v1?...&sk=...`) or a sheet's pasted text. When [expectedVersion] is given (the account's `secretKeyVersion`), a key of
/// another version is refused with [KmSecretKeyEntryProblem.version]. Throws a [KmSecretKeyEntryError].
KmSecretKeyEntry parseKmSecretKeyEntry(String raw, {int? expectedVersion}) {
  var text = raw.trim();
  String? serverUrl;
  String? email;
  if (text.toLowerCase().startsWith(_setupPrefix)) {
    // The line has no spaces of its own: what follows it was pasted along
    final setup = _setup(text.split(RegExp(r'\s')).first);
    if (setup == null) throw const KmSecretKeyEntryError(KmSecretKeyEntryProblem.format);
    serverUrl = setup.server;
    email = setup.email;
    text = setup.key.trim();
  } else if (text.contains('\n')) {
    final sheet = _sheet(text);
    if (sheet == null) throw const KmSecretKeyEntryError(KmSecretKeyEntryProblem.format);
    serverUrl = sheet.server;
    email = sheet.email;
    text = sheet.key;
  } else if (text.toLowerCase().startsWith('kemlock-sk://')) {
    final uri = Uri.tryParse(text);
    final sk = uri?.queryParameters['sk'];
    if (uri == null || sk == null) throw const KmSecretKeyEntryError(KmSecretKeyEntryProblem.format);
    serverUrl = uri.queryParameters['server'];
    email = uri.queryParameters['email'];
    text = sk.trim();
  }
  final prefix = text.length >= 3 ? text.substring(0, 3).toUpperCase() : '';
  final int version = switch (prefix) {
    'KL1' => 1,
    'KL2' => 2,
    _ => throw const KmSecretKeyEntryError(KmSecretKeyEntryProblem.format),
  };
  if (expectedVersion != null && expectedVersion >= 1 && expectedVersion != version) {
    throw const KmSecretKeyEntryError(KmSecretKeyEntryProblem.version);
  }
  try {
    return version == 1
        ? KmSecretKeyEntry(v1: KmSecretKey.parse(text), serverUrl: serverUrl, email: email)
        : KmSecretKeyEntry(v2: KmSecretKeyV2.parse(text), serverUrl: serverUrl, email: email);
  } on Sk1Exception catch (e) {
    throw KmSecretKeyEntryError(e.problem == Sk1Problem.checksum ? KmSecretKeyEntryProblem.checksum : KmSecretKeyEntryProblem.format);
  } on Sk2Exception catch (e) {
    throw KmSecretKeyEntryError(e.problem == Sk2Problem.checksum ? KmSecretKeyEntryProblem.checksum : KmSecretKeyEntryProblem.format);
  }
}

/// An Emergency Sheet for a `KL1-` or `KL2-` Secret Key: the text to save or print, and the QR payload a new device scans.
/// The sheet is made from the formatted key, so a caller wipes nothing here; it holds only text.
class KmEmergencySheetText {
  KmEmergencySheetText({required this.serverUrl, required this.email, required this.formattedSecretKey, required this.createdAt});

  final String serverUrl;
  final String email;
  final String formattedSecretKey;
  final DateTime createdAt;

  /// The QR payload, which is also a line a person can paste: `klavidor-setup:1?server=...&email=...&key=KL2-...`.
  String get qrText =>
      '${_setupPrefix}server=${Uri.encodeComponent(serverUrl)}&email=${Uri.encodeComponent(email.trim().toLowerCase())}'
      '&key=$formattedSecretKey';

  /// [qrText] as a [Uri].
  Uri toQrUri() => Uri.parse(qrText);

  /// Plain text for saving or printing offline.
  String toPrintableText() {
    final isoDate = createdAt.toUtc().toIso8601String().split('T').first;
    return [
      '====================================================',
      '             KLAVIDOR EMERGENCY SHEET               ',
      '====================================================',
      'Keep this sheet in a safe offline place.',
      'A new device needs this Secret Key with your master password.',
      'Without the Secret Key AND without a signed-in device or a Recovery',
      'Kit, nobody can open the vault, us included.',
      '',
      'Server:     $serverUrl',
      'Account:    ${email.trim()}',
      'Created:    $isoDate',
      'Secret Key: $formattedSecretKey',
      '',
      'Master Password (write down if needed):',
      '____________________________________________________',
      '',
      'To set up a device, scan the QR code or paste this line:',
      qrText,
      '====================================================',
    ].join('\n');
  }
}
