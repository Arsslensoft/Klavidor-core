/// A private key found in an item's text or custom fields, read with the key readers of `crypto/keys`. The work is bounded: a few
/// candidates of a bounded size, however long the text.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:collection/collection.dart';

import '../../crypto/keys/keys.dart' as crypto;
import '../../crypto/keys/openpgp/armor.dart' show readArmor;
import '../../crypto/keys/openssh.dart' show hasOpenSshMagic;
import '../../crypto/keys/pem.dart';
import '../../crypto/keys/x509.dart' show readCertificate;
import '../../models/custom_field.dart';
import 'kinds.dart';
import 'reading.dart';

/// The longest text a key is looked for in.
const _maxKeyText = 128 * 1024;
const _maxBlocks = 16;
const _maxRuns = 6;
const _maxFields = 8;

/// The shortest base64 of a private key: an Ed25519 key is 64 characters.
const _minBase64 = 40;

/// A key found: [text] is the note's text without it, [field] the index of a custom field that held it and nothing else, and
/// [certificate] the certificate that goes with it, as PEM, in [certificateField] when a field held that and nothing else.
class FoundKey {
  const FoundKey(this.key, {required this.text, this.field, this.certificate, this.certificateField});

  final crypto.ParsedKey key;
  final String text;
  final int? field;
  final String? certificate;
  final int? certificateField;

  /// Never the key.
  @override
  String toString() => 'FoundKey(${key.algorithm})';
}

final _begin = RegExp(r'-----BEGIN ([A-Z0-9 ]{1,64})-----');

/// The whole armoured blocks of [text].
List<({String label, String text})> _blocks(String text) {
  final out = <({String label, String text})>[];
  var from = 0;
  for (final match in _begin.allMatches(text).take(_maxBlocks)) {
    if (match.start < from) continue;
    final end = '-----END ${match[1]}-----';
    final at = text.indexOf(end, match.end);
    if (at < 0) continue;
    from = at + end.length;
    out.add((label: match[1]!, text: text.substring(match.start, from)));
  }
  return out;
}

/// [block] with its line breaks, when it is written on one line with `\n` for them, as `.env` and JSON files hold it.
String _unescaped(String block) =>
    block.contains('\n') || !block.contains(r'\n') ? block : block.replaceAll(r'\r', '').replaceAll(r'\n', '\n').replaceAll(r'\/', '/');

/// Where [block] is in [text], with the `\n` and the quotes around a block written on one line.
({int start, int end}) _spanOf(String text, String block) {
  var start = text.indexOf(block);
  var end = start + block.length;
  if (!block.contains('\n')) {
    while (text.startsWith(r'\r', end) || text.startsWith(r'\n', end)) {
      end += 2;
    }
    if (start > 0 && end < text.length && (text[start - 1] == '"' || text[start - 1] == "'") && text[end] == text[start - 1]) {
      start--;
      end++;
    }
  }
  return (start: start, end: end);
}

String _withoutBlock(String text, String block) {
  final span = _spanOf(text, block);
  return tidyText(text.replaceRange(span.start, span.end, ''));
}

/// Whether [value] is [block] and nothing else.
bool _isOnly(String value, String block) => _spanOf(value, block) == (start: 0, end: value.length);

final _base64 = RegExp(r'^[A-Za-z0-9+/]+={0,2}$');
final _tokens = RegExp(r'[\s:"]+');

/// The bytes of [text] when they can be a private key: DER, OpenSSH, a binary OpenPGP secret key, or an armoured text.
Uint8List? _keyBytes(String text) {
  if (text.length < _minBase64 || text.length > _maxKeyText || !_base64.hasMatch(text)) return null;
  final Uint8List bytes;
  try {
    bytes = decodeBase64(text);
  } on crypto.KeyFormatException {
    return null;
  }
  if (bytes.length <= 16) return null;
  final plausible =
      bytes[0] == 0x30 ||
      const [0x94, 0x95, 0xc5].contains(bytes[0]) ||
      hasOpenSshMagic(bytes) ||
      utf8.decode(bytes, allowMalformed: true).contains('-----BEGIN ');
  return plausible ? bytes : null;
}

typedef _Run = ({String base64, int size, int from, int to, String? word});

/// The runs of base64 in [text], whole lines joined or a long word of a line, the longest first, each with the text without it.
List<({String base64, String without})> _runs(String text) {
  final lines = text.split(lineBreak);
  final runs = <_Run>[];
  bool full(String line) => line.length >= 16 && _base64.hasMatch(line);
  var i = 0;
  while (i < lines.length) {
    var line = lines[i].trim();
    if (!full(line)) {
      for (final word in line.split(_tokens)) {
        if (word.length >= _minBase64 && _base64.hasMatch(word)) {
          runs.add((base64: word, size: word.length, from: i, to: i + 1, word: word));
        }
      }
      i++;
      continue;
    }
    final joined = StringBuffer();
    var j = i;
    var padded = false;
    while (j < lines.length && !padded && full(line = lines[j].trim())) {
      joined.write(line);
      padded = line.endsWith('=');
      j++;
    }
    final run = joined.toString();
    runs.add((base64: run, size: run.length, from: i, to: j, word: null));
    // The last line of wrapped base64 is short, and a word under it looks the same: the run is tried alone first, so that a word
    // of the text is never taken with a whole key
    if (!padded && j < lines.length) {
      final tail = lines[j].trim();
      if (tail.isNotEmpty && _base64.hasMatch(tail)) runs.add((base64: '$run$tail', size: run.length, from: i, to: j + 1, word: null));
    }
    i = j;
  }
  final sized = runs.where((run) => run.base64.length >= _minBase64 && run.base64.length <= _maxKeyText).toList();
  // Stable, so runs of one size keep their order
  mergeSort(sized, compare: (a, b) => b.size - a.size);
  // What is left of a line that had more than the word is worked out only for the runs that are tried
  String instead(_Run run) => switch (run.word) {
    final word? => lines[run.from].replaceFirst(word, '').trim(),
    null => '',
  };
  return [for (final run in sized.take(_maxRuns)) (base64: run.base64, without: _without(lines, run.from, run.to, instead(run)))];
}

/// [lines] joined with those from [from] to [to] replaced by [instead].
String _without(List<String> lines, int from, int to, String instead) =>
    tidyText([...lines.take(from), instead, ...lines.skip(to)].join('\n'));

typedef _Candidate = ({Object input, String text, int? field});

Iterable<_Candidate> _candidates(String text, List<CustomField> fields) sync* {
  if (text.length <= _maxKeyText) {
    final blocks = _blocks(text);
    for (final block in blocks) {
      if (block.label.contains('PRIVATE KEY')) {
        yield (input: _unescaped(block.text), text: _withoutBlock(text, block.text), field: null);
      }
    }
    // A key without markers: each run of base64, then the whole text when it is base64 and nothing else
    for (final run in _runs(text)) {
      final bytes = _keyBytes(run.base64);
      if (bytes != null) yield (input: bytes, text: run.without, field: null);
    }
    final lines = text.trim().split(lineBreak).map((line) => line.trim());
    if (text.trim().length >= _minBase64 && lines.every((line) => line.isEmpty || _base64.hasMatch(line))) {
      yield (input: text.trim(), text: '', field: null);
    }
  }
  var tried = 0;
  for (final (index, field) in fields.indexed) {
    if (!field.isEditable || field.isAdmin || field.kind == CustomFieldKind.boolean) continue;
    final value = field.value.trim();
    if (value.length < _minBase64 || value.length > _maxKeyText || tried >= _maxFields) continue;
    tried++;
    final blocks = _blocks(value);
    for (final block in blocks) {
      if (block.label.contains('PRIVATE KEY')) {
        yield (input: _unescaped(block.text), text: text, field: _isOnly(value, block.text) ? index : null);
      }
    }
    if (blocks.isEmpty) {
      final bytes = _keyBytes(value.replaceAll(RegExp(r'\s'), ''));
      if (bytes != null) yield (input: bytes, text: text, field: index);
    }
  }
}

/// Whether [key] is all that [input] holds. A PGP file can hold several secret keys and a text several blocks, of which only the
/// first is read.
bool _isWhole(Object input, crypto.ParsedKey key) {
  try {
    final bytes = input is List<int> ? input : null;
    final text = bytes == null ? input as String : utf8.decode(bytes, allowMalformed: true);
    if (!text.contains('-----BEGIN ')) return bytes == null || key.kind != crypto.KeyKind.pgp || bytes.length == key.private.length;
    final blocks = readPemBlocks(text);
    if (blocks.length != 1 || blocks.single.text != text.trim()) return false;
    return key.kind != crypto.KeyKind.pgp || readArmor(blocks.single).length == key.private.length;
  } on Object {
    return false;
  }
}

final _whitespace = RegExp(r'\s');

/// [input] as one run of characters, by which a candidate that is a part of another is known.
String _compact(Object input) => input is String ? input.replaceAll(_whitespace, '') : base64.encode(input as List<int>);

/// Whether [input] is opened by a passphrase.
Future<bool> _isLocked(Object input) async {
  try {
    await crypto.readPrivateKey(input);
    return false;
  } on crypto.KeyFormatException catch (error) {
    return error.problem == crypto.KeyProblem.passphraseNeeded;
  } on Object {
    return false;
  }
}

/// The first private key in [text] or else in [fields]; null when there is none (a public key alone is none). Throws a
/// [ConvertException] for an encrypted key without its [passphrase], or when the passphrase opens none of the keys.
Future<FoundKey?> findKey(String text, List<CustomField> fields, {String? passphrase}) async {
  final secret = passphrase == null || passphrase.isEmpty ? null : passphrase;
  // The candidates the passphrase didn't open
  final refused = <String>[];
  for (final candidate in _candidates(text, fields)) {
    final compact = refused.isEmpty ? '' : _compact(candidate.input);
    if (refused.any((tried) => tried.contains(compact))) continue;
    final crypto.ParsedKey key;
    try {
      key = await crypto.readPrivateKey(candidate.input, passphrase: secret);
    } on crypto.KeyFormatException catch (error) {
      if (error.problem == crypto.KeyProblem.passphraseNeeded) throw const ConvertException(ConvertProblem.passphraseNeeded);
      if (error.problem == crypto.KeyProblem.wrongPassphrase) refused.add(_compact(candidate.input));
      continue;
    } on Object {
      // Nothing of a key leaves in an error
      continue;
    }
    // A key that opens without the passphrase is not the one it was given for
    if (refused.isNotEmpty && !await _isLocked(candidate.input)) continue;
    // A key that is only a part of what held it takes nothing away from it
    final from = _isWhole(candidate.input, key) ? candidate : (input: candidate.input, text: text, field: null);
    return _withCertificate(key, from, fields);
  }
  if (refused.isNotEmpty) throw const ConvertException(ConvertProblem.wrongPassphrase);
  return null;
}

/// Whether the certificate in [block] is [key]'s: it holds the same public key.
bool _certifies(String block, crypto.ParsedKey key) {
  final public = key.public;
  if (public == null) return false;
  try {
    final certificate = readCertificate(readPemBlocks(_unescaped(block)).single.decode());
    return const ListEquality<int>().equals(certificate.publicKeyInfo, public);
  } on Object {
    return false;
  }
}

/// The first certificate of [key] in [text].
String? _certificateIn(String text, crypto.ParsedKey key) =>
    _blocks(text).firstWhereOrNull((block) => block.label.endsWith('CERTIFICATE') && _certifies(block.text, key))?.text;

/// The key found, with its certificate for the kinds that can have one. Another key's certificate stays where it is.
FoundKey _withCertificate(crypto.ParsedKey key, _Candidate candidate, List<CustomField> fields) {
  if (key.kind == crypto.KeyKind.ssh || key.kind == crypto.KeyKind.pgp) return FoundKey(key, text: candidate.text, field: candidate.field);
  if (_certificateIn(candidate.text, key) case final certificate?) {
    return FoundKey(key, text: _withoutBlock(candidate.text, certificate), field: candidate.field, certificate: _unescaped(certificate));
  }
  for (final (index, field) in fields.indexed) {
    if (index == candidate.field || !field.isEditable || field.isAdmin || field.value.length > _maxKeyText) continue;
    // Only a field that is a certificate and nothing else is taken
    final certificate = _certificateIn(field.value, key);
    if (certificate != null && _isOnly(field.value.trim(), certificate)) {
      return FoundKey(key, text: candidate.text, field: candidate.field, certificate: _unescaped(certificate), certificateField: index);
    }
  }
  return FoundKey(key, text: candidate.text, field: candidate.field);
}
