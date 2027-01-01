@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:klavidor_core/crypto/account/send.dart';
import 'package:klavidor_core/features/sends/send_link.dart';
import 'package:test/test.dart';

import '../../crypto/vectors.dart';

/// The server's `test-vectors/send-v2.json`, byte for byte.
const _path = 'test/fixtures/account/send-v2.json';

void main() {
  test("a format 2 Send's proof, keys, seals and link are the server's", () async {
    final cases = ((jsonDecode(File(_path).readAsStringSync()) as Map<String, Object?>)['cases']! as List<Object?>)
        .cast<Map<String, Object?>>();
    for (final c in cases) {
      Uint8List hex(String name) => fromHex(c[name]! as String);
      final sendId = hex('send_id');
      final linkKey = hex('link_key');
      final kind = c['kind']! as String;

      final passwordKey = await sendProof(c['password']! as String, linkKey, sendId);
      expect(passwordKey, hex('password_key'));
      expect(sendProofV2(passwordKey), hex('proof'));
      final payloadKey = sendPayloadKeyV2(linkKey, passwordKey);
      expect(payloadKey, hex('payload_key'));
      expect(sendAad(SendLabel.payloadV2, sendId, kind), hex('payload_aad'));
      final plain = await openSendPart(sealLabel: SendLabel.payloadV2, key: payloadKey, sendId: sendId, kind: kind, sealed: hex('payload'));
      expect(utf8.decode(plain), c['payload_json']);
      expect(sendLink(Uri.parse('https://example.org'), sendId, linkKey, format: sendFormatSealed), c['link']);
      if (c['file'] != null) {
        final filePlain = hex('file_plain');
        expect(await openSendFile(hex('file'), linkKey, filePlain.length, passwordKey: passwordKey), filePlain);
      }
    }
  });
}
