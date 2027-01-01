/// The device-approval phrase: five words a new device and the device that
/// approves it both show, so a person can see that the key about to receive
/// the account's root key is the one the new device made. It is `crypto.md`'s
/// "Device-approval phrase":
///
///     digest = SHA-256("kemlock approval v1" || the new device's one-time kx1 public key (1600))
///     bits   = the first 65 bits of digest, most significant first
///     word i = list[(bits[13i .. 13i+13] as a big-endian number) mod 7776],  i = 0 .. 4
///
/// over EFF's large word list. Each device computes the phrase itself, from
/// the public key it made (the new device) or the key it is about to seal to
/// (the approving device). The phrase the server sends along is only a
/// cross-check ([phrasesAgree]) and is never shown, or a server could swap a
/// key and send matching words to both screens.
///
/// This replaces the 12 groups of 5 digits the plan first had for approvals
/// (design 11): the server fixed five words.
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';

import 'package:crypto/crypto.dart' as hash;

import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/kx1.dart';

/// How many words EFF's large list has.
const effWordCount = 7776;

/// How many words a phrase has.
const approvalPhraseWords = 5;

const _label = 'kemlock approval v1';

/// The five words of [publicKey] (the one-time `kx1` public key, 1,600 bytes), lower case, joined by single
/// spaces. [words] is EFF's large list in its order, 7,776 words, as `wordListProvider` reads it from the
/// bundled file (its second column; the first holds the dice digits). A key or a list of another size is a
/// [MalformedException].
String approvalPhrase(List<int> publicKey, List<String> words) {
  requireLength(publicKey, Kx1.publicKeyLength, 'a kx1 public key');
  if (words.length != effWordCount) throw MalformedException('the word list has $effWordCount words, not ${words.length}');
  final digest = hash.sha256.convert([...utf8.encode(_label), ...publicKey]).bytes;
  return [for (var i = 0; i < approvalPhraseWords; i++) words[_bits(digest, 13 * i, 13) % effWordCount]].join(' ');
}

/// [count] bits of [bytes] from bit [start], most significant first, as a number.
int _bits(List<int> bytes, int start, int count) {
  var value = 0;
  for (var bit = start; bit < start + count; bit++) {
    value = (value << 1) | ((bytes[bit >> 3] >> (7 - (bit & 7))) & 1);
  }
  return value;
}

/// Whether the phrase the server sent is the one this device computed, ignoring case and spacing. A phrase
/// that differs stops the approval: the server holds another key than the one the words were made from.
bool phrasesAgree(String computed, String fromServer) => _normal(computed) == _normal(fromServer);

String _normal(String phrase) => phrase.trim().toLowerCase().split(RegExp(r'\s+')).join(' ');

/// How many wrong answers end a request: the third one denies it.
const approvalWordTries = 3;

/// How many letters of a word are typed before a screen offers to complete it.
const approvalCompletionLetters = 3;

/// Whether [typed] are all the words of [phrase], in order. Case, accents, spacing and hyphens don't matter. Only the
/// whole phrase is judged: nothing says which word is wrong.
bool approvalWordsMatch(String phrase, List<String> typed) {
  final words = phraseWords(phrase);
  if (typed.length != words.length) return false;
  return words.indexed.every((word) => _bare(word.$2) == _bare(typed[word.$1]));
}

/// The words of [words] (the public list, not a phrase) that start with what was [typed], once it has
/// [approvalCompletionLetters] letters; at most [limit]. It knows nothing of the request.
List<String> approvalWordCompletions(String typed, List<String> words, {int limit = 5}) {
  final start = _bare(typed);
  if (start.length < approvalCompletionLetters) return const [];
  return words.where((word) => _bare(word).startsWith(start)).take(limit).toList();
}

const _accents = {
  'a': 'àáâãäåāăą',
  'c': 'çćĉċč',
  'd': 'ďđ',
  'e': 'èéêëēĕėęě',
  'g': 'ĝğġģ',
  'h': 'ĥħ',
  'i': 'ìíîïĩīĭįı',
  'j': 'ĵ',
  'k': 'ķ',
  'l': 'ĺļľŀł',
  'n': 'ñńņň',
  'o': 'òóôõöøōŏő',
  'r': 'ŕŗř',
  's': 'śŝşš',
  't': 'ţťŧ',
  'u': 'ùúûüũūŭůűų',
  'w': 'ŵ',
  'y': 'ýÿŷ',
  'z': 'źżž',
};

final _letterOrDigit = RegExp('[a-z0-9]');

/// The letters and digits of [word], lower case, accented letters as their base letter.
String _bare(String word) {
  final out = StringBuffer();
  for (final rune in word.toLowerCase().runes) {
    var letter = String.fromCharCode(rune);
    if (rune > 127) {
      for (final MapEntry(key: base, value: accented) in _accents.entries) {
        if (accented.contains(letter)) letter = base;
      }
    }
    // A combining accent, and anything else that is neither, is left out
    if (_letterOrDigit.hasMatch(letter)) out.write(letter);
  }
  return out.toString();
}

/// Plain ASCII letters, digits, spaces and simple punctuation.
final _plainName = RegExp(r"^[A-Za-z0-9 .,:;_'()&+#!/\-]+$");

/// Characters that read as another one.
const _lookAlikes = {'0': 'o', '1': 'l', 'i': 'l', '2': 'z', '3': 'e', '4': 'a', '5': 's', '6': 'g', '7': 't', '8': 'b', '9': 'g'};

/// [bare] with each character that reads as another taken as that one.
String _asRead(String bare) => bare.split('').map((letter) => _lookAlikes[letter] ?? letter).join();

/// [read] with the pairs of letters that read as one.
String _joined(String read) => read.replaceAll('rn', 'm').replaceAll('vv', 'w');

/// The name an asking device gave, when the approving screen may show it beside the kind of app: null when it is not
/// plain ASCII, or reads as holding any word of [phrase], forwards or backwards, however it is spaced and with whatever
/// look-alikes.
String? approvalDeviceName(String name, String phrase) {
  final shown = name.trim();
  if (!_plainName.hasMatch(shown)) return null;
  // Signs that pass for a letter are read both as that letter and as nothing
  final signed = shown.replaceAll('!', 'i').replaceAll('+', 't').replaceAll('(', 'c');
  final readings = <String>{
    for (final spelt in [shown, signed]) ...[_asRead(_bare(spelt)), _joined(_asRead(_bare(spelt)))],
  };
  readings.addAll([for (final reading in readings) reading.split('').reversed.join()]);
  for (final word in phraseWords(phrase)) {
    final read = _asRead(_bare(word));
    if (read.isEmpty || readings.any((reading) => reading.contains(read) || reading.contains(_joined(read)))) return null;
  }
  return shown;
}

/// The kinds of app a server names.
const approvalDeviceKinds = {'kemlock-android', 'kemlock-ios', 'kemlock-web', 'kemlock-browser', 'kemlock-cli', 'amethystora', 'other'};

/// [kind] when it is one of [approvalDeviceKinds], else `other`: a screen shows no other text of a server's in its place.
String approvalDeviceKind(String kind) => approvalDeviceKinds.contains(kind) ? kind : 'other';

/// An IPv4 address cut to its /24, or an IPv6 address cut to its /48.
final _cutNetwork = RegExp(
  r'^(?:(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}0/24|(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,2})?::/48)$',
  caseSensitive: false,
);

/// [network] when it is one as the server cuts it, else empty.
String approvalNetwork(String network) => _cutNetwork.hasMatch(network) ? network : '';

/// The words of a phrase, in order, for the sheets to show one by one.
List<String> phraseWords(String phrase) => _normal(phrase).split(' ');
