/// What a new master password must be, everywhere one is set: registration, the first password of an account and a
/// password change. A password that is only typed again, to sign in or to prove who is asking, is never held to it.
///
/// The strength is the score of the client's own bundled estimator, 0 to 4; the core has no word lists of its own, so
/// the client passes its estimator in. The words about the person and the server are counted here, the same way in
/// every client (the web vault has this rule too).
///
/// Pure Dart, no Flutter.
library;

import 'dart:math' show min;

/// The fewest characters of a new master password.
const kmMasterPasswordMin = 12;

/// The lowest score of a new master password.
const kmMasterPasswordMinScore = 3;

/// The estimator's score of [password], 0 to 4. [userInputs] are words a guesser would try first: the address, the
/// name, the server.
typedef KmPasswordStrength = int Function(String password, List<String> userInputs);

final _betweenWords = RegExp(r'[^\p{L}\p{N}]+', unicode: true);

/// The words that make a password easier to guess here: [userInputs] (the address, the name, the server) and the
/// product's names, each whole and word by word, as a name written with another sign between its words is still the
/// name. A server's name is also taken part by part between its dots.
List<String> kmPasswordWords(List<String> userInputs) {
  final words = <String>{};
  for (final input in [...userInputs, 'klavidor', 'kemlock']) {
    final isHost = !input.contains('@') && !input.contains(' ');
    for (final text in [input, if (isHost) ...input.split('.')]) {
      words.addAll([text, ...text.split(_betweenWords)]);
    }
  }
  words.remove('');
  return words.toList();
}

/// [password] with each of [words] of three characters or more taken out, the longest first, in any case of letters.
String kmWithoutWords(String password, List<String> words) {
  final long = [
    for (final (at, word) in words.indexed)
      if (word.length >= 3) (at: at, word: word),
  ]..sort((a, b) => a.word.length == b.word.length ? a.at - b.at : b.word.length - a.word.length);
  return long.fold(password, (left, entry) => left.replaceAll(RegExp(RegExp.escape(entry.word), caseSensitive: false, unicode: true), ''));
}

/// The score, 0 to 4, a new password is held to, which a meter shows too. The estimator counts joined words as several
/// things to guess, however well known each is, so what is left without [kmPasswordWords] has to be hard to guess too.
int kmNewPasswordScore(String password, {required KmPasswordStrength strength, List<String> userInputs = const []}) {
  final words = kmPasswordWords(userInputs);
  return min(strength(password, words), strength(kmWithoutWords(password, words), words));
}

/// Whether [password] may be set.
bool kmNewPasswordAllowed(String password, {required KmPasswordStrength strength, List<String> userInputs = const []}) =>
    password.runes.length >= kmMasterPasswordMin &&
    kmNewPasswordScore(password, strength: strength, userInputs: userInputs) >= kmMasterPasswordMinScore;
