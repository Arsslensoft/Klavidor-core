@Tags(['wasm'])
library;

import 'dart:convert';

import 'package:klavidor_core/features/accounts/otp.dart';
import 'package:klavidor_core/features/generator/generator.dart';
import 'package:klavidor_core/features/safe_codes/safe_code_otp.dart';
import 'package:klavidor_core/models/safe_code.dart';
import 'package:test/test.dart';

void main() {
  // RFC 6238 ASCII test secret "12345678901234567890" in canonical base32.
  final rfcKey = utf8.encode('12345678901234567890');
  final rfcSecret = base32Encode(rfcKey);

  // Small deterministic test wordlist (16 words) and EFF-shaped parse sample.
  final smallWords = [
    'abacus',
    'amber',
    'beacon',
    'cedar',
    'delta',
    'ember',
    'falcon',
    'glacier',
    'harbor',
    'ivory',
    'jasper',
    'kelp',
    'lantern',
    'mango',
    'nectar',
    'osprey',
  ];

  group('Safe Code OTP & word derivation', () {
    test('generateSafeCodeSecret produces 32 unpadded base32 chars (160 bits)', () {
      final bytes = FixedByteSource(List<int>.generate(20, (i) => i + 1));
      final secret = generateSafeCodeSecret(bytes);
      expect(secret, hasLength(32));
      expect(secret, isNot(contains('=')));
      expect(base32Decode(secret), List<int>.generate(20, (i) => i + 1));
    });

    test('matches RFC 6238 SHA-1 6-digit TOTP vectors at 30s period', () {
      final code = SafeCode(id: '1', name: 'Test', secret: rfcSecret, period: 30, addedAt: 0);
      // RFC 6238 Appendix B: SHA-1 8-digit vectors truncated to last 6 digits:
      // T=59 -> 94287082 -> 287082
      // T=1111111109 -> 07081804 -> 081804
      // T=1234567890 -> 89005924 -> 005924
      expect(safeCodeDigitsAt(code, 59), '287082');
      expect(safeCodeDigitsAt(code, 1111111109), '081804');
      expect(safeCodeDigitsAt(code, 1234567890), '005924');
      expect(formatSafeCodeDigits('287082'), '287 082');
    });

    test('computes deterministic 5-minute window digits and timing helpers', () {
      final code = SafeCode(id: '1', name: 'Family', secret: rfcSecret, period: 300, addedAt: 0);
      expect(safeCodeCounter(300, 1700000100), 5666667);
      expect(safeCodeElapsedSeconds(300, 1700000100), 0);
      expect(safeCodeSecondsRemaining(300, 1700000100), 300);
      expect(safeCodeSecondsRemaining(300, 1700000399), 1);

      // Same 300-second window returns identical digits and words
      final d1 = safeCodeDigitsAt(code, 1700000100);
      final d2 = safeCodeDigitsAt(code, 1700000399);
      expect(d1, d2);
      expect(safeCodeDigitsAt(code, 1700000400, offset: -1), d1);
    });

    test('derives two distinct unbiased words across 1,000 counters and matches fixed vectors', () {
      final seenFirst = <int>{};
      final seenSecond = <int>{};
      for (var c = 0; c < 1000; c++) {
        final (a, b) = safeCodeWordIndices(rfcKey, c, smallWords.length);
        expect(a, inInclusiveRange(0, smallWords.length - 1));
        expect(b, inInclusiveRange(0, smallWords.length - 1));
        expect(a, isNot(equals(b)), reason: 'two words must always be distinct at counter $c');
        seenFirst.add(a);
        seenSecond.add(b);
      }
      expect(seenFirst.length, smallWords.length);
      expect(seenSecond.length, smallWords.length);

      // Pin cross-platform vector values for Dart/Swift/Kotlin parity (7776 EFF wordlist size):
      expect(safeCodeWordIndices(rfcKey, 1, 7776), (2997, 5786));
      expect(safeCodeWordIndices(rfcKey, 5666667, 7776), (4413, 6530));
    });

    test('showPreviousSafeCode respects 45s grace for 5-min codes and always true for 30s', () {
      final fiveMin = SafeCode(id: '1', name: 'Family', secret: rfcSecret, period: 300, addedAt: 0);
      expect(showPreviousSafeCode(fiveMin, 300), isTrue);
      expect(showPreviousSafeCode(fiveMin, 344), isTrue);
      expect(showPreviousSafeCode(fiveMin, 345), isFalse);
      expect(showPreviousSafeCode(fiveMin, 599), isFalse);

      final compat = SafeCode(id: '2', name: 'Grandma', secret: rfcSecret, period: 30, addedAt: 0);
      expect(showPreviousSafeCode(compat, 30), isTrue);
      expect(showPreviousSafeCode(compat, 59), isTrue);

      final snapGrace = safeCodeSnapshotAt(fiveMin, 310, smallWords);
      expect(snapGrace.previousDigits, isNotNull);
      expect(snapGrace.previousWords, isNotNull);
      expect(snapGrace.formattedWords, contains(' · '));

      final snapMid = safeCodeSnapshotAt(fiveMin, 400, smallWords);
      expect(snapMid.previousDigits, isNull);
      expect(snapMid.previousWords, isNull);
    });

    test('parseEffWordlist reads numbered EFF format and bare lines', () {
      const sample = '11111\tabacus\n11112\tabdomen\n\n  bareword  \n';
      expect(parseEffWordlist(sample), ['abacus', 'abdomen', 'bareword']);
    });

    test('returns safe fallbacks on invalid secret or tiny wordlist', () {
      const bad = SafeCode(id: '1', name: 'Bad', secret: '!!!', period: 300, addedAt: 0);
      expect(safeCodeDigitsAt(bad, 1000), '------');
      expect(safeCodeWordsAt(bad, 1000, smallWords), isNull);

      final good = SafeCode(id: '2', name: 'Good', secret: rfcSecret, period: 300, addedAt: 0);
      expect(safeCodeWordsAt(good, 1000, ['onlyone']), isNull);
    });
  });

  group('Safe Code otpauth:// QR URI interop', () {
    test('builds and parses standard otpauth://totp/ URI with Kemlock params', () {
      final original = SafeCode(id: '1', name: 'Famille Été', secret: rfcSecret, period: 300, wordlist: 'eff_en', addedAt: 0);
      final uri = buildSafeCodeUri(original);
      expect(uri, startsWith('otpauth://totp/'));
      expect(uri, contains('algorithm=SHA1'));
      expect(uri, contains('digits=6'));
      expect(uri, contains('period=300'));
      expect(uri, contains('kemlock=safe_code'));
      expect(uri, contains('wordlist=eff_en'));
      expect(isSafeCodeUri(uri), isTrue);

      final parsed = parseSafeCodeUri(uri)!;
      expect(parsed.name, 'Famille Été');
      expect(parsed.secret, rfcSecret);
      expect(parsed.period, 300);
      expect(parsed.wordlist, 'eff_en');
    });

    test('rejects regular TOTP URIs without kemlock=safe_code and malformed URIs', () {
      expect(parseSafeCodeUri('otpauth://totp/GitHub:alice?secret=$rfcSecret&algorithm=SHA1&digits=6&period=30'), isNull);
      expect(parseSafeCodeUri('otpauth://totp/Test:Fam?secret=$rfcSecret&algorithm=SHA256&digits=6&period=300&kemlock=safe_code'), isNull);
      expect(parseSafeCodeUri('otpauth://totp/Test:Fam?secret=$rfcSecret&algorithm=SHA1&digits=8&period=300&kemlock=safe_code'), isNull);
      expect(parseSafeCodeUri('otpauth://totp/Test:Fam?secret=$rfcSecret&period=0&kemlock=safe_code'), isNull);
      expect(parseSafeCodeUri('otpauth://totp/Test:Fam?secret=$rfcSecret&period=999999&kemlock=safe_code'), isNull);
      expect(parseSafeCodeUri('otpauth://hotp/Test:Fam?secret=$rfcSecret&counter=1&kemlock=safe_code'), isNull);
      // Reject weak secrets (<10 bytes / 80 bits), too-short periods, and oversized URIs
      expect(parseSafeCodeUri('otpauth://totp/Test:Fam?secret=AA&period=300&kemlock=safe_code'), isNull);
      expect(parseSafeCodeUri('otpauth://totp/Test:Fam?secret=$rfcSecret&period=5&kemlock=safe_code'), isNull);
      expect(parseSafeCodeUri('otpauth://totp/Test:${'a' * 2100}?secret=$rfcSecret&period=300&kemlock=safe_code'), isNull);
      // Strips #fragment cleanly
      final withFrag = parseSafeCodeUri('otpauth://totp/Test:Fam?secret=$rfcSecret&period=300&kemlock=safe_code#frag');
      expect(withFrag?.name, 'Fam');
    });

    test('rejects duplicate parameters, percent-encoded keys, unsupported wordlists, and sanitizes BiDi/control characters', () {
      // Duplicate query keys (last-wins vs first-wins smuggling) must be rejected.
      expect(parseSafeCodeUri('otpauth://totp/Test:Mom?secret=$rfcSecret&secret=$rfcSecret&period=300&kemlock=safe_code'), isNull);
      expect(parseSafeCodeUri('otpauth://totp/Test:Mom?secret=$rfcSecret&period=30&period=300&kemlock=safe_code'), isNull);
      // Percent-encoded query keys (e.g. %73ecret or %70eriod) must also be rejected.
      expect(parseSafeCodeUri('otpauth://totp/Test:Mom?%73ecret=$rfcSecret&secret=$rfcSecret&period=300&kemlock=safe_code'), isNull);
      expect(parseSafeCodeUri('otpauth://totp/Test:Mom?secret=$rfcSecret&%70eriod=30&period=300&kemlock=safe_code'), isNull);
      expect(parseSafeCodeUri('otpauth://totp/Test:Mom?secret=$rfcSecret&period=300&kemlock=safe_code&wordlist=unknown_fr'), isNull);
      expect(isSafeCodeLinkCandidate('otpauth://totp/Test:Mom?secret=$rfcSecret&algorithm=SHA256&kemlock=safe_code'), isTrue);
      expect(isSafeCodeLinkCandidate('otpauth://totp/GitHub:alice?secret=$rfcSecret&period=30'), isFalse);

      // KC-N06: parser differentials between isSafeCodeLinkCandidate, parseSafeCodeUri, and parseOtpUri
      expect(isSafeCodeLinkCandidate('otpauth://totp/Test:Mom?secret=$rfcSecret&kemlock=safe%5Fcode'), isTrue);
      expect(isSafeCodeLinkCandidate('otpauth://totp/Test:Mom?secret=$rfcSecret&KEMLOCK=SAFE%5FCODE'), isTrue);
      expect(isSafeCodeLinkCandidate('otpauth://totp/Test:Mom?secret=$rfcSecret#kemlock=safe_code'), isFalse);
      expect(isSafeCodeLinkCandidate('otpauth://totp/Test:Mom?secret=$rfcSecret&\u212Aemlock=safe_code'), isFalse);
      expect(isSafeCodeLinkCandidate('otpauth://totp/Test:Mom?secret=$rfcSecret&kemlock=%ZZ'), isFalse);
      expect(parseSafeCodeUri('otpauth://totp/Test:Mom?secret=$rfcSecret&period=300&kemlock=safe_code&encoder=steam'), isNull);
      expect(parseSafeCodeUri('otpauth://totp/Test:Mom?secret=$rfcSecret&period=300&kemlock=safe_code&unknown=1'), isNull);
      expect(parseSafeCodeUri('otpauth://totp/Test:Mom?secret=$rfcSecret&period=300&\u212Aemlock=safe_code'), isNull);
      expect(parseSafeCodeUri('otpauth://totp/Test:Mom?secret=$rfcSecret&period=300&kemlock=safe%5Fcode')?.name, 'Mom');

      // Control and BiDi override/isolate characters are stripped; surrogate pairs stay intact on truncation.
      final spoofed = Uri.encodeComponent('Mom\u202E\r\n\u2066Alert');
      final parsed = parseSafeCodeUri('otpauth://totp/Klavidor:$spoofed?secret=$rfcSecret&period=300&kemlock=safe_code')!;
      expect(parsed.name, 'MomAlert');

      final emojis = Uri.encodeComponent('😀' * 140);
      final truncated = parseSafeCodeUri('otpauth://totp/Klavidor:$emojis?secret=$rfcSecret&period=300&kemlock=safe_code')!;
      expect(truncated.name.runes.length, 128);
      expect(truncated.name, '😀' * 128);
    });

    test('buildSafeCodeUri enforces bounds and never embeds raw secret in FormatException', () {
      const badSecret = 'SUPERSECRET!BAD';
      const invalidSecret = SafeCode(id: '1', name: 'Fam', secret: badSecret, period: 300, addedAt: 0);
      expect(
        () => buildSafeCodeUri(invalidSecret),
        throwsA(isA<FormatException>().having((e) => e.toString(), 'toString', isNot(contains(badSecret)))),
      );
      const shortSecret = SafeCode(id: '2', name: 'Fam', secret: 'AA', period: 300, addedAt: 0);
      expect(() => buildSafeCodeUri(shortSecret), throwsFormatException);
      final badPeriod = SafeCode(id: '3', name: 'Fam', secret: rfcSecret, period: 5, addedAt: 0);
      expect(() => buildSafeCodeUri(badPeriod), throwsFormatException);
    });
  });
}
