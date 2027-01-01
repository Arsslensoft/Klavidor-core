/// Free text read for what an item's form takes: a note's lines, and the shapes of a card number, an address, an otpauth link or a
/// secret. Every pattern here runs in linear time, since a note can be huge. Nothing here logs or throws with a value.
library;

import 'dart:math' show min;

import '../../core/websites.dart';
import '../../models/otp_account.dart';
import '../../models/payment_card.dart';
import '../accounts/otp.dart';
import '../accounts/otpauth.dart';
import '../import/formats/foreign_items.dart' show isRuleAddress;
import 'labels.dart';

/// The breaks between lines.
final lineBreak = RegExp(r'\r\n|\r|\n');

/// [text] without blank lines at its ends, and with one where there were several.
String tidyText(String text) {
  final out = <String>[];
  for (final line in text.split(lineBreak)) {
    if (line.trim().isNotEmpty) {
      out.add(line);
    } else if (out.isNotEmpty && out.last.isNotEmpty) {
      out.add('');
    }
  }
  while (out.isNotEmpty && out.last.isEmpty) {
    out.removeLast();
  }
  return out.join('\n');
}

final _marker = RegExp(r'\s*(?:\d{1,3}[.)](?=\s)|[-*](?=\s)|•|\[[ xX]?\])\s*');

/// [line] without its list marker (`1.`, `1)`, `-`, `*`, `•`, `[ ]`, `[x]`), trimmed; [used] when the marker was `[x]`.
({String text, bool used}) stripListMarker(String line) {
  var text = line;
  var used = false;
  for (var i = 0; i < 2; i++) {
    final match = _marker.matchAsPrefix(text);
    if (match == null) break;
    if (match[0]!.toLowerCase().contains('[x]')) used = true;
    text = text.substring(match.end);
  }
  return (text: text.trim(), used: used);
}

/// The `label: value` or `label = value` [line] says, or null when it says none.
({String name, String value})? labelledLine(String line) {
  final text = stripListMarker(line).text;
  final colon = text.indexOf(':');
  final equals = text.indexOf('=');
  final at = colon < 0 || equals < 0 ? (colon < 0 ? equals : colon) : min(colon, equals);
  if (at <= 0 || at > maxLabelLength) return null;
  return (name: text.substring(0, at).trim(), value: text.substring(at + 1).trim());
}

/// What a line says under a label: the label as [labelName] compares it, and the value.
typedef Said = ({String name, String value});

/// A note's text read line by line: what a reader takes out of it leaves, and the rest stays in its order.
class NoteText {
  NoteText(this.original) : _lines = original.isEmpty ? <String?>[] : <String?>[...original.split(lineBreak)];

  final String original;
  final List<String?> _lines;
  var _changed = false;

  /// What each line says under a label, read once: a note can be huge, and is asked about many labels.
  late final List<Said?> _said = [for (final line in _lines) _read(line)];

  static Said? _read(String? line) {
    final said = line == null ? null : labelledLine(line);
    return said == null ? null : (name: labelName(said.name), value: said.value);
  }

  int get length => _lines.length;

  /// What the line at [index] says under a label; null when it says nothing so, or was taken.
  Said? said(int index) => _said[index];

  /// The line at [index]; null once taken.
  String? operator [](int index) => _lines[index];

  void drop(int index) {
    _lines[index] = null;
    _said[index] = null;
    _changed = true;
  }

  void clear() {
    for (var i = 0; i < length; i++) {
      drop(i);
    }
  }

  /// Takes [spans], in their order in the line, out of the line at [index]. The line goes when nothing is left of it, or only one
  /// of [labels], the names of what was taken: any other words stay.
  void cut(int index, List<({int start, int end})> spans, Set<String> labels) {
    final line = _lines[index]!;
    var next = '';
    var from = 0;
    for (final (:start, :end) in [...spans, (start: line.length, end: line.length)]) {
      next = '${next.trimRight()} ${line.substring(from, start).trimLeft()}';
      from = end;
    }
    next = next.trim();
    final bare = stripListMarker(next).text;
    final label =
        bare.length <= maxLabelLength &&
        (bare.endsWith(':') || bare.endsWith('=')) &&
        labels.contains(labelName(bare.substring(0, bare.length - 1)));
    if (bare.isEmpty || label) {
      drop(index);
    } else {
      _lines[index] = next;
      _said[index] = _read(next);
      _changed = true;
    }
  }

  bool _says(int index, Set<String> names, bool Function(String value)? valid) {
    final said = _said[index];
    return said != null && said.value.isNotEmpty && names.contains(said.name) && (valid == null || valid(said.value));
  }

  /// The first line labelled with one of [names] whose value isn't [value], or [length] when there is none.
  int another(Set<String> names, String value) {
    for (var i = 0; i < length; i++) {
      if (_says(i, names, (said) => said != value)) return i;
    }
    return length;
  }

  /// The value of the first line labelled with one of [names] and that [valid] takes, among those before the line [before]; the
  /// line leaves the text.
  String? take(Set<String> names, {bool Function(String value)? valid, int? before}) {
    for (var i = 0; i < (before ?? length); i++) {
      if (!_says(i, names, valid)) continue;
      final value = _said[i]!.value;
      drop(i);
      return value;
    }
    return null;
  }

  /// The values of every line labelled with one of [names] that [valid] takes, in one pass; the lines leave the text.
  List<String> takeAll(Set<String> names, {bool Function(String value)? valid}) {
    final out = <String>[];
    for (var i = 0; i < length; i++) {
      if (!_says(i, names, valid)) continue;
      out.add(_said[i]!.value);
      drop(i);
    }
    return out;
  }

  /// Whether a line labelled with one of [names] has a value that [valid] takes.
  bool has(Set<String> names, {bool Function(String value)? valid}) {
    for (var i = 0; i < length; i++) {
      if (_says(i, names, valid)) return true;
    }
    return false;
  }

  /// What is left: the text exactly as it was when nothing was taken.
  String get rest => _changed ? tidyText(_lines.nonNulls.join('\n')) : original;
}

const _punctuation = '.,;:!?)]}>"\'';

/// [address] without the punctuation a sentence puts after it.
String trimAddress(String address) {
  var end = address.trimRight().length;
  while (end > 0 && _punctuation.contains(address[end - 1])) {
    end--;
  }
  return address.substring(0, end);
}

final _url = RegExp(r'https?://[^\s<>"]+', caseSensitive: false);

/// The http(s) addresses in [line], with where each is.
Iterable<({String url, int start, int end})> urlsIn(String line) sync* {
  for (final match in _url.allMatches(line)) {
    final url = trimAddress(match[0]!);
    if (isWebsite(url)) yield (url: url, start: match.start, end: match.start + url.length);
  }
}

/// Whether [value] is an address a login can be filled on.
bool isWebsite(String value) => value.length <= 2048 && !isEmail(value) && isRuleAddress(value) && normaliseWebsite(value) != null;

const _notInAddress = ' \t<>()[],;:"\\';

/// Whether [token] is an email address and nothing else.
bool isEmail(String token) {
  if (token.length > 254) return false;
  final at = token.indexOf('@');
  if (at <= 0 || at != token.lastIndexOf('@')) return false;
  for (var i = 0; i < token.length; i++) {
    if (_notInAddress.contains(token[i])) return false;
  }
  final domain = token.substring(at + 1);
  final dot = domain.lastIndexOf('.');
  return dot > 0 && !domain.startsWith('.') && dot < domain.length - 2;
}

final _spaces = RegExp(r'\s+');
const _around = '<>()[]{},;:."\'';

/// The first email address among the words of [line].
String? emailIn(String line) {
  for (var word in line.split(_spaces)) {
    if (!word.contains('@') || word.length > 300) continue;
    while (word.isNotEmpty && _around.contains(word[0])) {
      word = word.substring(1);
    }
    while (word.isNotEmpty && _around.contains(word[word.length - 1])) {
      word = word.substring(0, word.length - 1);
    }
    if (word.toLowerCase().startsWith('mailto:')) word = word.substring(7);
    if (isEmail(word)) return word;
  }
  return null;
}

/// The Luhn check of a string of digits.
bool passesLuhn(String digits) {
  var sum = 0;
  for (var i = 0; i < digits.length; i++) {
    var digit = digits.codeUnitAt(digits.length - 1 - i) - 0x30;
    if (i.isOdd) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
  }
  return sum % 10 == 0;
}

/// Whether [value] is a card number: 12 to 19 digits, grouped or not, that pass the Luhn check.
bool isCardNumber(String value) {
  if (value.length > 40 || !isCardNumberText(value.trim())) return false;
  final digits = cardDigits(value);
  return digits.length >= 12 && digits.length <= 19 && !digits.startsWith('0') && passesLuhn(digits);
}

final _digitRuns = RegExp(r'\d+(?:[ \-]\d+)*');
final _groups = RegExp(r'\d+');
final _joining = RegExp(r'[A-Za-z0-9+_]');

/// The lengths of card numbers, the commonest first: in `4111 1111 1111 1111 123` the first sixteen digits are the card.
const _cardLengths = [16, 15, 19, 14, 13, 18, 17, 12];

/// The first card number in a run of digit groups: one long group, or groups of three digits or more after one of four, so that
/// no telephone number, expiry or code beside it is taken into it.
({String digits, int start, int end})? _cardIn(String run) {
  final groups = _groups.allMatches(run).take(12).toList();
  for (final group in groups) {
    if (isCardNumber(group[0]!)) return (digits: group[0]!, start: group.start, end: group.end);
  }
  for (var i = 0; i < groups.length; i++) {
    if (groups[i][0]!.length != 4) continue;
    final found = <int, ({String digits, int start, int end})>{};
    final digits = StringBuffer();
    for (var j = i; j < groups.length && groups[j][0]!.length >= 3 && digits.length < 19; j++) {
      digits.write(groups[j][0]);
      if (digits.length >= 12 && digits.length <= 19 && isCardNumber('$digits')) {
        found[digits.length] = (digits: '$digits', start: groups[i].start, end: groups[j].end);
      }
    }
    for (final length in _cardLengths) {
      if (found[length] case final card?) return card;
    }
  }
  return null;
}

/// The first card number in [line], with where it is.
({String digits, int start, int end})? cardNumberIn(String line) {
  bool joins(int at) => at >= 0 && at < line.length && _joining.hasMatch(line[at]);
  for (final match in _digitRuns.allMatches(line)) {
    // A run too long to be a number with what follows it is no card
    if (match.end - match.start > 64 || joins(match.start - 1) || joins(match.end)) continue;
    if (_cardIn(match[0]!) case final card?) return (digits: card.digits, start: match.start + card.start, end: match.start + card.end);
  }
  return null;
}

final _expiryValue = RegExp(r'^(0?[1-9]|1[0-2])\s?[/.\-]\s?(\d{4}|\d{2})$');
final _expiryInLine = RegExp(r'(?<![\d/.\-])(0[1-9]|1[0-2])\s?/\s?(\d{4}|\d{2})(?![\d/\-])');

({int month, int year})? _expiry(RegExpMatch? match) {
  if (match == null) return null;
  final year = cardYear(int.parse(match[2]!));
  return year == null ? null : (month: int.parse(match[1]!), year: year);
}

/// The month and year of [value], `MM/YY` or `MM/YYYY`.
({int month, int year})? expiryOf(String value) => _expiry(_expiryValue.firstMatch(value.trim()));

final _afterLabel = RegExp(r'(?<![\s.:=])[\s.:=]+$');
final _wordUnit = RegExp(r'[a-z0-9]');

/// Where the name that stands just before [start] begins in [folded], a line in [foldText]'s form, when it is one of [names];
/// else [start].
int _nameStart(String folded, int start, Set<String> names) {
  final head = folded.substring(0, start).replaceFirst(_afterLabel, '');
  var from = start;
  for (final name in names) {
    final at = head.length - name.length;
    if (at >= 0 && at < from && head.endsWith(name) && (at == 0 || !_wordUnit.hasMatch(head[at - 1]))) from = at;
  }
  return from;
}

/// A `MM/YY` or `MM/YYYY` in a note: [key] is `expires` or `validFrom` when that name stands before it, so that `Exp 09/28` is
/// taken whole from [start] to [end], and null for a date alone.
typedef CardDate = ({int line, int month, int year, int start, int end, String? key});

/// The dates of a card in the lines of [text].
List<CardDate> cardDates(NoteText text, LabelNames names) {
  final out = <CardDate>[];
  for (var i = 0; i < text.length; i++) {
    final line = text[i];
    if (line == null) continue;
    String? folded;
    for (final match in _expiryInLine.allMatches(line).take(8)) {
      final date = _expiry(match);
      if (date == null) continue;
      folded ??= foldText(line);
      final expires = _nameStart(folded, match.start, names.of('expires'));
      final validFrom = _nameStart(folded, match.start, names.of('validFrom'));
      final start = min(expires, validFrom);
      final key = validFrom < expires
          ? 'validFrom'
          : expires < match.start
          ? 'expires'
          : null;
      out.add((line: i, month: date.month, year: date.year, start: start, end: match.end, key: key));
    }
  }
  return out;
}

final _isoDate = RegExp(r'^\d{4}-\d{2}-\d{2}$');

/// Whether [value] is a `yyyy-mm-dd` date.
bool isIsoDate(String value) => _isoDate.hasMatch(value) && DateTime.tryParse(value) != null;

final _otpScheme = RegExp(r'(?:otpauth|steam)://', caseSensitive: false);
final _space = RegExp(r'\s');

/// The first otpauth address in [text] that reads, with where it is.
({OtpAccount account, int start, int end})? otpUriIn(String text) {
  for (final match in _otpScheme.allMatches(text).take(10)) {
    var lineEnd = text.indexOf('\n', match.start);
    if (lineEnd < 0) lineEnd = text.length;
    final whole = text.substring(match.start, min(lineEnd, match.start + 4096));
    final space = whole.indexOf(_space);
    // A space with more parameters after it is inside the address, as an issuer written with its spaces; else the sentence goes on
    final candidates = space <= 0
        ? [whole]
        : whole.indexOf('&', space) >= 0
        ? [whole, whole.substring(0, space)]
        : [whole.substring(0, space), whole];
    for (final candidate in candidates) {
      final address = trimAddress(candidate);
      final account = parseOtpUri(address);
      if (account != null && account.secret.isNotEmpty) {
        return (account: account, start: match.start, end: match.start + address.length);
      }
    }
  }
  return null;
}

final _oneWord = RegExp(r'^[A-Za-z2-7]+=*$');
final _grouped = RegExp(r'^[A-Za-z2-7]{4}(?:[ \-][A-Za-z2-7]{4}){3,}(?:[ \-][A-Za-z2-7]{1,4})?$');
final _digit = RegExp(r'[0-9]');

/// The base32 secret [value] is, when it is nothing else: 16 characters or more, in one word or in groups of four (the last may
/// be shorter). Without a label saying so ([labelled]) it also has a digit or is all in capitals, so that no ordinary word or
/// sentence is taken for one.
String? secretIn(String value, {bool labelled = false}) {
  final text = value.trim();
  if (text.length > 200 || !(_oneWord.hasMatch(text) || _grouped.hasMatch(text))) return null;
  if (!labelled && !_digit.hasMatch(text) && text != text.toUpperCase()) return null;
  final secret = normalizeSecret(text);
  return secret.length >= 16 && isValidSecret(secret) ? secret.replaceAll('=', '') : null;
}
