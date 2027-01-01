@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/opaque/sign_in_macs.dart';
import 'package:test/test.dart';

import '../account/server_vectors.dart';
import '../vectors.dart';

/// The server's values of `docs/opaque2-pq-spec.md`, 4.6 and 4.10, which every client is held to.
void main() {
  final skip = serverVectorSkip('sign-in.json');

  test('the values of a sign-in and of a move are the server\'s', () {
    final cases = readServerCases('sign-in.json');
    expect(cases, isNotEmpty);
    for (final vector in cases) {
      final name = vector['name']! as String;
      Uint8List bytes(String member) => fromHex(vector[member]! as String);
      final sessionKey = bytes('session_key');
      final identity = bytes('identity_public_key');
      expect(kmDeviceMac(sessionKey, vector['jkt']! as String), bytes('device_mac'), reason: name);
      expect(kmIdentityMac(1, sessionKey, identity), bytes('identity_mac_opaque1'), reason: name);
      expect(kmIdentityMac(2, sessionKey, identity), bytes('identity_mac_opaque2'), reason: name);
      expect(verifyKmServerIdentity(1, sessionKey, identity, bytes('identity_mac_opaque1')), isTrue, reason: name);
      expect(verifyKmServerIdentity(2, sessionKey, identity, bytes('identity_mac_opaque2')), isTrue, reason: name);
      final moveKey = kmMoveKey(sessionKey);
      expect(moveKey, bytes('move_key'), reason: name);
      expect(
        kmRecordMac(
          moveKey: moveKey,
          epoch: vector['epoch']! as int,
          keyVersion: vector['key_version']! as int,
          upload: bytes('upload'),
          wrappedRootKey: bytes('wrapped_root_key'),
        ),
        bytes('record_mac'),
        reason: name,
      );
    }
  }, skip: skip);

  test('an identity proof of the other protocol, another key or another length is refused', () {
    final sessionKey = Uint8List(kmSignInMacLength)..fillRange(0, kmSignInMacLength, 7);
    final identity = Uint8List(kmIdentityKeyLength)..fillRange(0, kmIdentityKeyLength, 9);
    final mac = kmIdentityMac(2, sessionKey, identity);
    expect(verifyKmServerIdentity(2, sessionKey, identity, mac), isTrue);
    expect(verifyKmServerIdentity(1, sessionKey, identity, mac), isFalse);
    expect(verifyKmServerIdentity(2, sessionKey, copyBytes(identity)..[0] ^= 1, mac), isFalse);
    expect(verifyKmServerIdentity(2, sessionKey, identity, copyBytes(mac)..[0] ^= 1), isFalse);
    expect(verifyKmServerIdentity(2, sessionKey, identity.sublist(1), mac), isFalse);
    expect(verifyKmServerIdentity(2, sessionKey, identity, mac.sublist(1)), isFalse);
    expect(() => kmDeviceMac(sessionKey.sublist(1), 'jkt'), throwsA(isA<MalformedException>()));
  });
}
