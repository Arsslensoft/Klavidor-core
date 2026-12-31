/// Recovery codes read from a note's lines, and the service a title names.
library;

import 'dart:math' show min;

import '../../models/backup_service.dart';
import '../backup/backup_codes.dart';
import 'labels.dart';
import 'reading.dart';

/// Codes found in a text, and the lines they were on.
typedef FoundCodes = ({List<BackupCode> codes, Set<int> lines});

final _piece = RegExp(r'^[A-Za-z0-9_\-]+(?: [A-Za-z0-9_\-]+)?$');
final _letterOrDigit = RegExp(r'[A-Za-z0-9]');
final _digit = RegExp(r'[0-9]');
final _plainWord = RegExp(r'^[A-Z]?[a-z]+$');
final _date = RegExp(r'^(?:\d{4}-\d{2}-\d{2}|\d{2}-\d{2}-\d{4})$');

/// A card number as a card writes it: unbroken, or in groups of four set apart by single spaces or dashes. Codes set apart by two
/// spaces, a tab or a comma are never one.
final _cardForm = RegExp(r'^(?:\d{12,19}|\d{4}(?:[ \-]\d{4}){2,3}(?:[ \-]\d{1,3})?)$');
final _letter = RegExp(r'[A-Za-z]');

String _shape(String piece) => piece.replaceAll(_digit, '9').replaceAll(_letter, 'a');

bool _isPiece(String piece) => piece.length >= 4 && piece.length <= 64 && _piece.hasMatch(piece) && _letterOrDigit.hasMatch(piece);

/// Each group of a piece written in two (`1234 5678`) has a digit of its own, so `May 2024` is no code.
bool _hasDigit(String piece) => piece.split(' ').every(_digit.hasMatch);

void _add(Map<String, bool> codes, Iterable<String> pieces, bool used) {
  for (final piece in pieces) {
    codes[piece] = used || (codes[piece] ?? false);
  }
}

List<BackupCode> _codesOf(Map<String, bool> codes) => [
  for (final MapEntry(:key, :value) in codes.entries) BackupCode(code: key, used: value),
];

/// The lines of [text] that are recovery codes for certain: each piece has a digit, or at least three pieces of the text share
/// one length and none is an ordinary word. Lines of an armoured block are none.
FoundCodes sureCodes(NoteText text, LabelNames names) {
  final lines = <int, ({List<String> pieces, bool used, bool digits, bool card})>{};
  var armoured = false;
  for (var i = 0; i < text.length; i++) {
    final line = text[i];
    if (line == null) continue;
    if (line.contains('-----BEGIN ')) armoured = true;
    if (armoured) {
      if (line.contains('-----END ')) armoured = false;
      continue;
    }
    final stripped = stripListMarker(line);
    var bare = stripped.text;
    final said = text.said(i);
    if (said != null && names.of('codes').contains(said.name)) bare = said.value;
    if (bare.isEmpty || _date.hasMatch(bare)) continue;
    final pieces = parseCodes(bare);
    if (pieces.isEmpty || !pieces.every(_isPiece)) continue;
    final digits = pieces.every(_hasDigit);
    if (!digits && !pieces.every((piece) => _hasDigit(piece) || (!piece.contains(' ') && !_plainWord.hasMatch(piece)))) continue;
    lines[i] = (pieces: pieces, used: stripped.used, digits: digits, card: _cardForm.hasMatch(bare) && isCardNumber(bare));
  }
  // A line that reads as a card number is codes only when other lines are codes of the shape of its pieces
  final shapes = <String, Set<String>>{};
  for (final line in lines.values) {
    if (line.card) continue;
    for (final piece in line.pieces) {
      (shapes[_shape(piece)] ??= {}).add(piece);
    }
  }
  lines.removeWhere(
    (_, line) => line.card && !line.pieces.every((piece) => (shapes[_shape(piece)]?.length ?? 0) >= min(2, line.pieces.length)),
  );
  final lengths = <int, Set<String>>{};
  for (final line in lines.values) {
    for (final piece in line.pieces) {
      (lengths[piece.length] ??= {}).add(piece);
    }
  }
  final codes = <String, bool>{};
  final taken = <int>{};
  for (final MapEntry(key: index, value: line) in lines.entries) {
    if (!line.digits && !line.pieces.every((piece) => lengths[piece.length]!.length >= 3)) continue;
    _add(codes, line.pieces, line.used);
    taken.add(index);
  }
  return (codes: _codesOf(codes), lines: taken);
}

/// The longest line of a note taken as one code when no line is a code for certain.
const _maxCodeLine = 64;

/// Each short line of [text] as one code, as it is, for a note where no line is a code for certain. A longer line is none.
FoundCodes lineCodes(NoteText text) {
  final codes = <String, bool>{};
  final taken = <int>{};
  for (var i = 0; i < text.length; i++) {
    final code = text[i]?.trim() ?? '';
    if (code.isEmpty || code.length > _maxCodeLine) continue;
    _add(codes, [code], false);
    taken.add(i);
  }
  return (codes: _codesOf(codes), lines: taken);
}

final _separators = RegExp(r'[\r\n,]+');

/// Whether [piece] reads as a code by itself, not as a word of a longer one.
bool _isCode(String piece) => _isPiece(piece) && (_hasDigit(piece) || (!piece.contains(' ') && !_plainWord.hasMatch(piece)));

/// The codes of a custom field that keeps them, `[x] ` before a used one. A part between commas or line breaks is split at its
/// spaces only when every piece is a code; else it is one code as it is.
List<BackupCode> fieldCodes(String value) {
  final codes = <String, bool>{};
  for (final part in value.split(_separators)) {
    final (:text, :used) = stripListMarker(part);
    final pieces = parseCodes(text);
    _add(codes, pieces.every(_isCode) ? pieces : [text], used);
  }
  return _codesOf(codes);
}

/// [codes] one to a line, `[x] ` before a used one.
List<String> codeLines(List<BackupCode> codes) => [for (final code in codes) '${code.used ? '[x] ' : ''}${code.code}'];

/// The furthest time, either side of 1970 in ms, that has a date.
const _lastTime = 8640000000000000;

/// When each used code of [codes] was, one to a line: the code, then the time in UTC in the ISO 8601 form.
List<String> usedOnLines(List<BackupCode> codes) => [
  for (final code in codes)
    if (code.usedAt case final at?)
      '${code.code} ${at.abs() > _lastTime ? at : DateTime.fromMillisecondsSinceEpoch(at, isUtc: true).toIso8601String()}',
];

/// [codes] with the times [value] says ([usedOnLines]), or null when a line of it says none or names no code of them.
List<BackupCode>? datedCodes(List<BackupCode> codes, String value) {
  final held = {for (final code in codes) code.code};
  final times = <String, int>{};
  for (final line in value.split(lineBreak)) {
    final space = line.trim().lastIndexOf(' ');
    if (space < 0) return null;
    final code = line.trim().substring(0, space);
    final said = line.trim().substring(space + 1);
    final at = int.tryParse(said) ?? (said.endsWith('Z') ? DateTime.tryParse(said)?.millisecondsSinceEpoch : null);
    if (at == null || !held.contains(code)) return null;
    times[code] = at;
  }
  return [
    for (final code in codes) times.containsKey(code.code) ? code.copyWith(usedAt: times[code.code]) : code,
  ];
}

final _codesWords = RegExp(r'(?<![a-z0-9])(?:recovery codes?|backup codes?|codes? de recuperation|codes? de secours)(?![a-z0-9])');
final _serviceNoise = RegExp(r'(?<![a-z0-9])(?:recovery codes?|backup codes?|codes? de recuperation|codes? de secours|2fa)(?![a-z0-9])');
final _spaces = RegExp(r'\s+');
final _punctuationWord = RegExp(r'^[\-–—:|·,./_()\[\]+&]+$');
const _joiningWords = {'for', 'of', 'de', 'du', 'pour'};
const _joiningMarks = '-–—:|·,/_';

/// Whether [title] says it is of recovery codes.
bool saysRecoveryCodes(String title) => _codesWords.hasMatch(foldText(composed(title)));

/// The service [title] names: without the words for recovery codes and what joined them, or the whole title when nothing is left.
String serviceOfTitle(String title) {
  final text = composed(title);
  final folded = foldText(text);
  final out = StringBuffer();
  var from = 0;
  for (final match in _serviceNoise.allMatches(folded)) {
    out
      ..write(text.substring(from, match.start))
      ..write(' ');
    from = match.end;
  }
  if (from == 0) return title;
  out.write(text.substring(from));
  final words = out.toString().split(_spaces).where((word) => word.isNotEmpty).toList();
  bool joins(String word) => _punctuationWord.hasMatch(word) || _joiningWords.contains(word.toLowerCase());
  var start = 0;
  var end = words.length;
  while (start < end && joins(words[start])) {
    start++;
  }
  while (end > start && joins(words[end - 1])) {
    end--;
  }
  var service = words.sublist(start, end).join(' ');
  while (service.isNotEmpty && _joiningMarks.contains(service[0])) {
    service = service.substring(1).trimLeft();
  }
  while (service.isNotEmpty && _joiningMarks.contains(service[service.length - 1])) {
    service = service.substring(0, service.length - 1).trimRight();
  }
  if (service.length > 1 && service.startsWith('(') && service.endsWith(')')) service = service.substring(1, service.length - 1).trim();
  return service.isEmpty ? title : service;
}
