@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/fingerprint_check.dart';
import 'package:klavidor_core/crypto/account/keys.dart';
import 'package:klavidor_core/crypto/account/prf_wrap.dart';
import 'package:klavidor_core/crypto/account/secret_key.dart';
import 'package:klavidor_core/crypto/account/secret_key_copy.dart';
import 'package:test/test.dart';

const _userId = '00000000-0000-4000-8000-000000000001';
const _otherId = '00000000-0000-4000-8000-000000000002';

final _root = Uint8List.fromList(List.generate(rootKeyLength, (i) => i));
final _key = KmSecretKeyV2.fromBytes(List.generate(32, (i) => 200 - i));
final _prf = Uint8List.fromList(List.generate(prfOutputLength, (i) => 7 * i % 251));
final _credential = Uint8List.fromList([1, 2, 3, 4]);

void main() {
  group('the sealed copy of the Secret Key', () {
    Future<Uint8List> seal() => sealSecretKey(rootKey: _root, accountId: uuidBytes(_userId), keyVersion: 2, secretKey: _key);

    test('is 60 bytes and opens under the same root key, account and key version', () async {
      final sealed = await seal();

      expect(sealed, hasLength(sealedSecretKeyLength));
      expect(sealedSecretKeyLength, 60);
      final opened = await openSecretKey(rootKey: _root, accountId: uuidBytes(_userId), keyVersion: 2, sealed: sealed);
      expect(opened, _key);
    });

    test('does not open for another root key, account or version, or once changed', () async {
      final sealed = await seal();
      final otherRoot = Uint8List.fromList(_root)..[0] ^= 1;
      final changed = Uint8List.fromList(sealed)..[20] ^= 1;

      for (final (root, account, version, bytes) in [
        (otherRoot, _userId, 2, sealed),
        (_root, _otherId, 2, sealed),
        (_root, _userId, 3, sealed),
        (_root, _userId, 2, changed),
      ]) {
        await expectLater(
          openSecretKey(rootKey: root, accountId: uuidBytes(account), keyVersion: version, sealed: bytes),
          throwsA(isA<CorruptedException>()),
        );
      }
      await expectLater(
        openSecretKey(rootKey: _root, accountId: uuidBytes(_userId), keyVersion: 2, sealed: sealed.sublist(1)),
        throwsA(isA<MalformedException>()),
      );
    });
  });

  group('the passkey copy of the root key, version 2', () {
    Future<Uint8List> wrap() => wrapRootWithPrfV2(
      prfOutput: _prf,
      secretKey: _key.bytes,
      credentialId: _credential,
      accountId: uuidBytes(_userId),
      keyVersion: 1,
      rootKey: _root,
    );

    test('opens with the PRF output and the Secret Key together', () async {
      final wrapped = await wrap();

      expect(wrapped, hasLength(prfWrappedRootLength));
      final root = await unwrapRootWithPrfV2(
        prfOutput: _prf,
        secretKey: _key.bytes,
        credentialId: _credential,
        accountId: uuidBytes(_userId),
        keyVersion: 1,
        wrapped: wrapped,
      );
      expect(root, _root);
    });

    test('does not open with another Secret Key, and not as version 1 with the PRF output alone', () async {
      final wrapped = await wrap();

      await expectLater(
        unwrapRootWithPrfV2(
          prfOutput: _prf,
          secretKey: KmSecretKeyV2.generate().bytes,
          credentialId: _credential,
          accountId: uuidBytes(_userId),
          keyVersion: 1,
          wrapped: wrapped,
        ),
        throwsA(isA<CorruptedException>()),
      );
      await expectLater(
        unwrapRootWithPrf(prfOutput: _prf, credentialId: _credential, accountId: uuidBytes(_userId), keyVersion: 1, wrapped: wrapped),
        throwsA(isA<CorruptedException>()),
      );
    });
  });

  group('the last group of a Secret Key', () {
    test('is the end of its text, typed in any case and spacing', () {
      final last = _key.format().split('-').last;

      expect(_key.lastGroup, last);
      expect(_key.matchesLastGroup(' ${last.toLowerCase()} '), isTrue);
      expect(_key.matchesLastGroup('${last.substring(0, 2)}-${last.substring(2)}'), isTrue);
      expect(_key.matchesLastGroup(last.substring(1)), isFalse);
      expect(_key.matchesLastGroup(''), isFalse);
    });
  });

  group('a fingerprint comparison', () {
    final fingerprint = List.generate(12, (i) => '${10000 + i}').join(' ');

    test('asks four distinct groups in order and takes only those', () {
      final check = KmFingerprintCheck(fingerprint);
      final groups = fingerprint.split(' ');
      final typed = [for (final group in check.asked) groups[group - 1]];

      expect(check.asked, hasLength(fingerprintAskedGroups));
      expect(check.asked, [...check.asked.toSet()]..sort());
      expect(check.asked, everyElement(inInclusiveRange(1, 12)));
      expect(check.matches(typed), isTrue);
      expect(check.matches([for (final group in typed) ' $group ']), isTrue);
      expect(check.matches(typed.sublist(1)), isFalse);
      expect(check.matches([...typed.sublist(0, 3), '99999']), isFalse);
    });

    test('picks anew each time', () {
      final seen = {for (var i = 0; i < 16; i++) KmFingerprintCheck(fingerprint).asked.join(',')};

      expect(seen.length, greaterThan(1));
    });
  });
}
