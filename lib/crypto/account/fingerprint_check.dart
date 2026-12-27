// Confirming a fingerprint that a person compares: they type groups of it that
// are picked at random once the keys have arrived, read from the other side.
//
// Pure Dart.

library;

import 'dart:math' show Random;

/// How many groups of the fingerprint's twelve are asked to be typed. Screens ask the person to compare all twelve.
const fingerprintAskedGroups = 4;

/// One comparison of a fingerprint.
class KmFingerprintCheck {
  /// [fingerprint] is `KeyBundle.fingerprintDigits`: 12 groups of 5 digits, separated by spaces.
  KmFingerprintCheck(this.fingerprint, {Random? random}) : asked = _pick(random ?? Random.secure()) {
    if (fingerprint.split(' ').length != 12) throw ArgumentError('a fingerprint is 12 groups');
  }

  final String fingerprint;

  /// The [fingerprintAskedGroups] groups to type, numbered from 1, distinct and in ascending order. A screen never
  /// shows these from this side: the person reads them from the other one.
  final List<int> asked;

  static List<int> _pick(Random random) {
    final groups = [for (var group = 1; group <= 12; group++) group]..shuffle(random);
    return List.unmodifiable(groups.take(fingerprintAskedGroups).toList()..sort());
  }

  /// Whether [typed] are the groups [asked] names, in that order.
  bool matches(List<String> typed) {
    if (typed.length != asked.length) return false;
    final own = fingerprint.split(' ');
    return asked.indexed.every((group) => own[group.$2 - 1] == typed[group.$1].trim());
  }
}
