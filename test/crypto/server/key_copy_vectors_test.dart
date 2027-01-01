@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:klavidor_core/crypto/account/prf_wrap.dart';
import 'package:klavidor_core/crypto/account/secret_key.dart';
import 'package:klavidor_core/crypto/account/secret_key_copy.dart';
import 'package:test/test.dart';

import '../account/server_vectors.dart';
import '../vectors.dart';

// The server's secret-key-copy.json and prf-wrap-v2.json (crypto.md "The Secret Key" and "The passkey PRF wrap of the
// root key"): the same bytes from the same inputs, and each opens. Skipped until the files are copied here.
void main() {
  const copy = 'secret-key-copy.json';
  const wrap = 'prf-wrap-v2.json';

  group("the server's secret-key-copy vectors", () {
    final skip = serverVectorSkip(copy);
    if (skip != null) {
      test(copy, () {}, skip: skip);
      return;
    }
    for (final c in readServerCases(copy)) {
      test(c['name']! as String, () async {
        Uint8List bytes(String field) => fromHex(c[field]! as String);
        final keyVersion = c['key_version']! as int;
        final sealed = bytes('sealed_secret_key');
        final secretKey = KmSecretKeyV2.fromBytes(bytes('secret_key'));
        expect(secretKey.format(), c['secret_key_text']);

        final again = await sealSecretKey(
          rootKey: bytes('root_key'),
          accountId: bytes('account_id'),
          keyVersion: keyVersion,
          secretKey: secretKey,
          nonce: Uint8List.sublistView(sealed, 0, 12),
        );
        expect(toHex(again), c['sealed_secret_key']);

        final opened = await openSecretKey(
          rootKey: bytes('root_key'),
          accountId: bytes('account_id'),
          keyVersion: keyVersion,
          sealed: sealed,
        );
        expect(opened, secretKey);
      });
    }
  });

  group("the server's prf-wrap-v2 vectors", () {
    final skip = serverVectorSkip(wrap);
    if (skip != null) {
      test(wrap, () {}, skip: skip);
      return;
    }
    for (final c in readServerCases(wrap)) {
      test(c['name']! as String, () async {
        Uint8List bytes(String field) => fromHex(c[field]! as String);
        final keyVersion = c['key_version']! as int;
        final wrapped = bytes('wrapped');
        expect(toHex(prfEvalInput), c['prf_salt']);

        final again = await wrapRootWithPrfV2(
          prfOutput: bytes('prf_output'),
          secretKey: bytes('secret_key'),
          credentialId: bytes('credential_id'),
          accountId: bytes('account_id'),
          keyVersion: keyVersion,
          rootKey: bytes('root_key'),
          nonce: Uint8List.sublistView(wrapped, 0, 12),
        );
        expect(toHex(again), c['wrapped']);

        final root = await unwrapRootWithPrfV2(
          prfOutput: bytes('prf_output'),
          secretKey: bytes('secret_key'),
          credentialId: bytes('credential_id'),
          accountId: bytes('account_id'),
          keyVersion: keyVersion,
          wrapped: wrapped,
        );
        expect(toHex(root), c['root_key']);
      });
    }
  });
}
