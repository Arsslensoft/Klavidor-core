@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:klavidor_core/features/reports/strength/strength.dart';
import 'package:klavidor_core/features/sync/klavidor/km_password_rule.dart';
import 'package:test/test.dart';

void main() {
  final data = StrengthData.fromJson(jsonDecode(File('data/reports/strength_data.json').readAsStringSync()) as Map<String, Object?>);
  int strength(String password, List<String> userInputs) => estimateStrength(password, userInputs: userInputs, data: data).score;

  test('the words are those about the person, the server with each part of its name, and the product', () {
    expect(kmPasswordWords(['ada@example.org', '', 'vault.lantern-family.org']), [
      'ada@example.org',
      'ada',
      'example',
      'org',
      'vault.lantern-family.org',
      'vault',
      'lantern',
      'family',
      'lantern-family',
      'klavidor',
      'kemlock',
    ]);
  });

  test('a password made of the person\'s words is refused, whatever joins them', () {
    for (final password in ['Marigold-Quill', 'quill.marigold', 'Marigold_Quill_2024']) {
      expect(
        kmNewPasswordAllowed(password, strength: strength, userInputs: ['Marigold Quill']),
        isFalse,
        reason: password,
      );
    }
    // A name among other words costs a long passphrase nothing
    expect(kmNewPasswordAllowed('tarmac lantern pickle orbit', strength: strength, userInputs: ['Orbit']), isTrue);
  });

  test('the length is counted in characters', () {
    expect(kmNewPasswordAllowed('\u{1F600}' * 6, strength: (_, _) => 4), isFalse);
    expect(kmNewPasswordAllowed('\u{1F600}' * 12, strength: (_, _) => 4), isTrue);
  });
}
