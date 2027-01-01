// Deterministic 6-digit TOTP and 2-word spoken codes for Safe Codes, plus
// standard otpauth:// QR link building and parsing so third-party
// authenticators can scan the same QR code for numeric verification.
//
// The derivation is identical across Dart (here), Swift (iOS WidgetKit /
// Shared) and Kotlin (Android widget / reveal sheet), pinned by shared test
// vectors.
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import '../../models/otp_account.dart';
import '../../models/safe_code.dart';
import '../accounts/otp.dart';
import '../generator/generator.dart';

/// Domain separation label for deriving spoken words from the shared secret
/// and TOTP time counter, keeping spoken words cryptographically independent
/// of the RFC 6238 6-digit numeric code.
const safeCodeWordsDomain = 'kemlock-safe-words-v1';

/// Seconds after a rollover during which the previous window is still shown as
/// a subtle hint for standard (5-minute) Safe Codes.
const safeCodeRolloverGraceSeconds = 45;

/// Default issuer written into shared `otpauth://totp/` Safe Code QR links.
const safeCodeDefaultIssuer = 'Klavidor Safe Code';

/// Secret byte length for newly generated Safe Codes (160 bits = 32 unpadded
/// base32 characters, matching RFC 6238 SHA-1 and accepted by every
/// third-party authenticator app).
const safeCodeSecretBytes = 20;

/// Minimum and maximum decoded secret byte lengths accepted when parsing an
/// external Safe Code link (80 bits to 1024 bits, matching `isValidSecret`).
const _minSafeCodeSecretBytes = 10;
const _maxSafeCodeSecretBytes = 128;

/// Maximum Safe Code URI and label lengths accepted when parsing external input.
const _maxSafeCodeUriLength = 2048;
const _maxSafeCodeNameLength = 128;

final _safeCodeWordsDomainBytes = Uint8List.fromList(utf8.encode(safeCodeWordsDomain));

/// Generates a fresh 160-bit Safe Code secret encoded as canonical upper-case
/// base32 without padding.
String generateSafeCodeSecret([ByteSource? source]) {
  final bytes = source ?? SecureByteSource();
  final raw = Uint8List(safeCodeSecretBytes);
  for (var i = 0; i < raw.length; i++) {
    raw[i] = bytes.nextByte();
  }
  return base32Encode(raw);
}

/// Parses an EFF wordlist file (`11111\tabacus` per line, or bare words) into
/// an ordered list of non-empty words.
List<String> parseEffWordlist(String text) {
  final words = <String>[];
  for (final rawLine in const LineSplitter().convert(text)) {
    final line = rawLine.trim();
    if (line.isEmpty) continue;
    final tab = line.lastIndexOf('\t');
    final word = (tab >= 0 ? line.substring(tab + 1) : line).trim();
    if (word.isNotEmpty) words.add(word);
  }
  return words;
}

/// The time-step counter for [nowSec] (Unix seconds) and [period], shifted by
/// [offset] windows (e.g. `-1` for the previous window).
int safeCodeCounter(int period, int nowSec, {int offset = 0}) {
  if (period <= 0) return 0;
  return _floorDiv(nowSec, period) + offset;
}

/// Seconds elapsed inside the current [period]-second window at [nowSec].
int safeCodeElapsedSeconds(int period, int nowSec) {
  if (period <= 0) return 0;
  return nowSec - _floorDiv(nowSec, period) * period;
}

/// Seconds remaining in the current [period]-second window at [nowSec]: 1 to [period].
int safeCodeSecondsRemaining(int period, int nowSec) {
  if (period <= 0) return 0;
  return period - safeCodeElapsedSeconds(period, nowSec);
}

/// Whether the UI should also show the previous window's code as a grace hint:
/// always true in 30-second compatibility mode, and true during the first
/// [safeCodeRolloverGraceSeconds] after a rollover for longer periods.
bool showPreviousSafeCode(SafeCode code, int nowSec) {
  if (code.period <= 0) return false;
  if (code.isCompatibilityMode) return true;
  return safeCodeElapsedSeconds(code.period, nowSec) < safeCodeRolloverGraceSeconds;
}

/// Standard RFC 6238 6-digit TOTP (HMAC-SHA1) for [code] at [nowSec], shifted
/// by [offset] windows. Returns `'------'` if the secret or period is invalid.
String safeCodeDigitsAt(SafeCode code, int nowSec, {int offset = 0}) {
  if (code.period <= 0 || !isValidSecret(code.secret)) return '------';
  final account = OtpAccount(
    id: code.id,
    type: OtpType.totp,
    issuer: '',
    label: code.name,
    secret: code.secret,
    algorithm: 'SHA1',
    digits: 6,
    period: code.period,
    addedAt: code.addedAt,
  );
  return codeAt(account, nowSec, offset);
}

/// Formats a 6-digit code as `"482 910"`.
String formatSafeCodeDigits(String digits) => formatCode(digits);

/// Derives two distinct, uniformly distributed word indices in `[0, wordlistLength)`
/// from [key] and [counter] using domain-separated HMAC-SHA256 with rejection
/// sampling.
///
/// Block 0 computes `HMAC-SHA256(key, "klavidor-safe-words-v1" || be64(counter))`.
/// If all eight big-endian uint32 draws in a block are rejected (probability < 10^-50),
/// subsequent blocks append a 1-byte block counter `0x01, 0x02, ...`.
(int, int) safeCodeWordIndices(List<int> key, int counter, int wordlistLength) {
  if (wordlistLength < 2) {
    throw ArgumentError.value(wordlistLength, 'wordlistLength', 'must be at least 2');
  }
  const maxUint32 = 0x100000000;
  final limitFirst = maxUint32 - (maxUint32 % wordlistLength);
  final secondRange = wordlistLength - 1;
  final limitSecond = maxUint32 - (maxUint32 % secondRange);

  int? first;
  for (var block = 0; block < 256; block++) {
    final mac = _wordsMac(key, counter, block);
    final view = ByteData.sublistView(mac);
    for (var offset = 0; offset < 32; offset += 4) {
      final draw = view.getUint32(offset, Endian.big);
      if (first == null) {
        if (draw < limitFirst) {
          first = draw % wordlistLength;
        }
      } else if (draw < limitSecond) {
        final raw = draw % secondRange;
        final second = raw >= first ? raw + 1 : raw;
        return (first, second);
      }
    }
  }
  throw StateError('Unable to derive Safe Code words after 256 HMAC blocks');
}

/// Derives the two spoken words for [code] at [nowSec], shifted by [offset]
/// windows, from [wordlist]. Returns null if the secret/period is invalid or
/// [wordlist] has fewer than 2 words.
(String, String)? safeCodeWordsAt(SafeCode code, int nowSec, List<String> wordlist, {int offset = 0}) {
  if (code.period <= 0 || wordlist.length < 2 || !isValidSecret(code.secret)) return null;
  final Uint8List key;
  try {
    key = base32Decode(code.secret);
  } on FormatException {
    return null;
  }
  if (key.isEmpty) return null;
  final counter = safeCodeCounter(code.period, nowSec, offset: offset);
  final (first, second) = safeCodeWordIndices(key, counter, wordlist.length);
  return (wordlist[first], wordlist[second]);
}

/// Formats a word pair for display: `"amber · falcon"`.
String formatSafeCodeWords((String, String) words) => '${words.$1} · ${words.$2}';

/// Snapshot of a Safe Code's live (and optional previous grace) values at [nowSec].
class SafeCodeSnapshot {
  const SafeCodeSnapshot({
    required this.digits,
    required this.words,
    required this.secondsRemaining,
    required this.period,
    this.previousDigits,
    this.previousWords,
  });

  final String digits;
  final (String, String)? words;
  final int secondsRemaining;
  final int period;
  final String? previousDigits;
  final (String, String)? previousWords;

  String get formattedDigits => formatSafeCodeDigits(digits);
  String? get formattedWords => words == null ? null : formatSafeCodeWords(words!);
  String? get formattedPreviousDigits => previousDigits == null ? null : formatSafeCodeDigits(previousDigits!);
  String? get formattedPreviousWords => previousWords == null ? null : formatSafeCodeWords(previousWords!);
}

/// Computes the complete live snapshot for [code] at [nowSec], including the
/// previous window when [showPreviousSafeCode] is true.
SafeCodeSnapshot safeCodeSnapshotAt(SafeCode code, int nowSec, List<String> wordlist) {
  final digits = safeCodeDigitsAt(code, nowSec);
  final words = safeCodeWordsAt(code, nowSec, wordlist);
  final includePrevious = showPreviousSafeCode(code, nowSec);
  return SafeCodeSnapshot(
    digits: digits,
    words: words,
    secondsRemaining: safeCodeSecondsRemaining(code.period, nowSec),
    period: code.period,
    previousDigits: includePrevious ? safeCodeDigitsAt(code, nowSec, offset: -1) : null,
    previousWords: includePrevious ? safeCodeWordsAt(code, nowSec, wordlist, offset: -1) : null,
  );
}

// ─── QR / otpauth:// URI interop ───────────────────────────────────────────

final _edgeSpace = RegExp(r'^\s+|\s+$');
final _totpScheme = RegExp(r'^[Oo][Tt][Pp][Aa][Uu][Tt][Hh]://[Tt][Oo][Tt][Pp]/([^?#]+)\?([^#]+)$');
final _secretPattern = RegExp(r'^[2-7A-Za-z]+=*$');
final _positiveInt = RegExp(r'^[1-9]\d{0,5}$');
final _queryKeyPattern = RegExp(r'^[A-Za-z0-9_-]{1,32}$');
final _unsafeNameChars = RegExp(r'[\x00-\x1F\x7F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]');

/// Query parameter keys allowed in a Klavidor Safe Code `otpauth://totp/` URI.
/// Restricting to this allowlist prevents parser differentials with other OTP
/// URI parameters such as `encoder=steam`.
const _allowedSafeCodeQueryKeys = <String>{'issuer', 'secret', 'algorithm', 'digits', 'period', 'kemlock', 'wordlist'};

String _asciiLower(String input) {
  final units = input.codeUnits;
  var hasUpper = false;
  for (var i = 0; i < units.length; i++) {
    final c = units[i];
    if (c >= 0x41 && c <= 0x5A) {
      hasUpper = true;
      break;
    }
  }
  if (!hasUpper) return input;
  return String.fromCharCodes([for (final c in units) (c >= 0x41 && c <= 0x5A) ? c + 0x20 : c]);
}

/// Wordlist identifiers currently supported by all Klavidor clients.
const supportedSafeCodeWordlists = <String>{safeCodeDefaultWordlist};

String _sanitizeSafeCodeName(String raw, {required String fallback}) {
  final cleaned = raw.replaceAll(_unsafeNameChars, '').trim();
  if (cleaned.isEmpty) return fallback;
  final runes = cleaned.runes;
  if (runes.length <= _maxSafeCodeNameLength) return cleaned;
  return String.fromCharCodes(runes.take(_maxSafeCodeNameLength)).trim();
}

/// Builds a standard `otpauth://totp/` link carrying optional Klavidor Safe Code
/// parameters (`klavidor=safe_code&wordlist=...`).
///
/// Third-party authenticators ignore the extra parameters and import the 6-digit
/// TOTP cleanly, while Klavidor recognizes the link as a [SafeCode].
String buildSafeCodeUri(SafeCode code, {String issuer = safeCodeDefaultIssuer}) {
  if (code.period < safeCodeMinPeriod || code.period > safeCodeMaxPeriod) {
    throw const FormatException('Safe Code period out of range');
  }
  final Uint8List decoded;
  try {
    decoded = base32Decode(code.secret);
  } on FormatException {
    // Never embed the raw secret in FormatException.source.
    throw const FormatException('Invalid Safe Code secret');
  }
  if (decoded.length < _minSafeCodeSecretBytes || decoded.length > _maxSafeCodeSecretBytes) {
    throw const FormatException('Invalid Safe Code secret length');
  }
  final secret = base32Encode(decoded);
  final label = _sanitizeSafeCodeName(code.name, fallback: 'Safe Code');
  final safeIssuer = _sanitizeSafeCodeName(issuer, fallback: safeCodeDefaultIssuer);
  final wordlist = supportedSafeCodeWordlists.contains(code.wordlist) ? code.wordlist : safeCodeDefaultWordlist;
  final e = Uri.encodeComponent;
  return 'otpauth://totp/${e(safeIssuer)}:${e(label)}'
      '?issuer=${e(safeIssuer)}'
      '&secret=${e(secret)}'
      '&algorithm=SHA1'
      '&digits=6'
      '&period=${code.period}'
      '&kemlock=safe_code'
      '&wordlist=${e(wordlist)}';
}

/// Whether [uri] is a valid Klavidor Safe Code `otpauth://totp/` link.
bool isSafeCodeUri(String uri) => parseSafeCodeUri(uri) != null;

/// Whether [uri] explicitly declares `klavidor=safe_code` in its query string
/// (even if malformed), so callers do not silently fall through to regular 2FA
/// account import.
bool isSafeCodeLinkCandidate(String uri) {
  final trimmed = uri.replaceAll(_edgeSpace, '');
  if (trimmed.isEmpty) return false;
  final hash = trimmed.indexOf('#');
  final raw = hash >= 0 ? trimmed.substring(0, hash) : trimmed;
  final q = raw.indexOf('?');
  if (q < 0) return false;
  final query = raw.substring(q + 1);
  for (final pair in query.split('&')) {
    final eq = pair.indexOf('=');
    if (eq <= 0) continue;
    final key = _asciiLower(pair.substring(0, eq));
    if (key != 'kemlock') continue;
    try {
      final value = _asciiLower(Uri.decodeComponent(pair.substring(eq + 1)));
      if (value == 'safe_code') return true;
    } on ArgumentError {
      continue;
    } on FormatException {
      continue;
    }
  }
  return false;
}

/// Parses a Klavidor Safe Code `otpauth://totp/` link into a new [SafeCode]
/// (with `id: ''` and `addedAt: 0`), or returns null if [uri] is not a valid
/// Safe Code link.
SafeCode? parseSafeCodeUri(String uri) {
  final trimmed = uri.replaceAll(_edgeSpace, '');
  if (trimmed.isEmpty || trimmed.length > _maxSafeCodeUriLength) return null;
  final hash = trimmed.indexOf('#');
  final raw = hash >= 0 ? trimmed.substring(0, hash) : trimmed;
  final match = _totpScheme.firstMatch(raw);
  if (match == null) return null;

  try {
    final path = match[1]!;
    final query = match[2]!;
    final params = <String, String>{};
    for (final pair in query.split('&')) {
      final eq = pair.indexOf('=');
      if (eq <= 0) return null;
      final rawKey = pair.substring(0, eq);
      // Reject percent-encoded or malformed query keys to prevent parser differentials.
      if (!_queryKeyPattern.hasMatch(rawKey)) return null;
      final key = _asciiLower(rawKey);
      if (!_allowedSafeCodeQueryKeys.contains(key)) return null;
      // Reject duplicate keys to prevent last-wins vs first-wins parser differentials.
      if (params.containsKey(key)) return null;
      final value = Uri.decodeComponent(pair.substring(eq + 1));
      params[key] = value;
    }

    final klavidorValue = params['kemlock'];
    if (klavidorValue == null || _asciiLower(klavidorValue) != 'safe_code') return null;

    final rawSecret = params['secret'];
    if (rawSecret == null || rawSecret.length > 256 || !_secretPattern.hasMatch(rawSecret)) return null;
    final decoded = base32Decode(rawSecret);
    if (decoded.length < _minSafeCodeSecretBytes || decoded.length > _maxSafeCodeSecretBytes) return null;
    final secret = base32Encode(decoded);

    final alg = params['algorithm'];
    if (alg != null && canonicalAlgorithm(alg) != 'SHA1') return null;

    final digitsText = params['digits'];
    if (digitsText != null && digitsText != '6') return null;

    var period = safeCodeDefaultPeriod;
    if (params['period'] case final periodText?) {
      if (!_positiveInt.hasMatch(periodText)) return null;
      period = int.parse(periodText);
      if (period < safeCodeMinPeriod || period > safeCodeMaxPeriod) return null;
    }

    final rawWordlist = params['wordlist']?.trim();
    final String wordlist;
    if (rawWordlist == null || rawWordlist.isEmpty) {
      wordlist = safeCodeDefaultWordlist;
    } else if (supportedSafeCodeWordlists.contains(rawWordlist)) {
      wordlist = rawWordlist;
    } else {
      return null;
    }

    final decodedPath = Uri.decodeComponent(path);
    final colon = decodedPath.indexOf(':');
    final String rawName;
    if (colon >= 0) {
      final label = decodedPath.substring(colon + 1).trim();
      final pathIssuer = decodedPath.substring(0, colon).trim();
      rawName = label.isNotEmpty ? label : pathIssuer;
    } else {
      rawName = decodedPath.trim();
    }
    final fallbackName = params['issuer']?.trim() ?? '';
    final chosenName = rawName.isNotEmpty ? rawName : fallbackName;
    final name = _sanitizeSafeCodeName(chosenName, fallback: 'Safe Code');

    return SafeCode(id: '', name: name, secret: secret, period: period, wordlist: wordlist, addedAt: 0);
  } on FormatException {
    return null;
  } on ArgumentError {
    return null;
  }
}

Uint8List _wordsMac(List<int> key, int counter, int block) {
  final domainLen = _safeCodeWordsDomainBytes.length;
  final message = Uint8List(domainLen + 8 + (block == 0 ? 0 : 1));
  message.setRange(0, domainLen, _safeCodeWordsDomainBytes);
  var rest = counter;
  for (var i = 7; i >= 0; i--) {
    message[domainLen + i] = rest & 0xff;
    rest >>= 8;
  }
  if (block != 0) {
    message[domainLen + 8] = block & 0xff;
  }
  return Uint8List.fromList(Hmac(sha256, key).convert(message).bytes);
}

int _floorDiv(int a, int b) {
  final q = a ~/ b;
  return (a % b != 0 && (a < 0) != (b < 0)) ? q - 1 : q;
}
