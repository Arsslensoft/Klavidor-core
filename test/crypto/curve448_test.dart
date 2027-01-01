@TestOn('vm')
library;

import 'dart:convert';

import 'package:klavidor_core/crypto/curve448.dart';
import 'package:test/test.dart';

import 'vectors.dart';

// X448: RFC 7748, sections 5.2 and 6.2. Ed448: RFC 8032, section 7.4.

void main() {
  test('X448 gives the known answers of RFC 7748', () {
    expect(
      x448Shared(
        fromHex(
          '3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b'
          '29259a4f1c600ad3',
        ),
        fromHex(
          '06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada1'
          '8aa7a7fb4ef8a086',
        ),
      ),
      fromHex(
        'ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21'
        '766282f73dd96b6f',
      ),
    );
    expect(
      x448Shared(
        fromHex(
          '203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c538345dd77c3e4806e25f46d3315c44e0a5b43712'
          '82dd2c8d5be3095f',
        ),
        fromHex(
          '0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b165d015894e56c4d3570bee52fe205e28a78b91c'
          'dfbde71ce8d157db',
        ),
      ),
      fromHex(
        '884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7ad1b3ee3a5700df34321d62077e63633c575c1c9'
        '54514e99da7c179d',
      ),
    );
  });

  test("X448 agrees on the keys and the secret of RFC 7748's exchange", () {
    final alice = fromHex(
      '9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d'
      '9ac2d8c0a598726b',
    );
    final bob = fromHex(
      '1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0'
      '366f10b65173992d',
    );
    final alicePublic = fromHex(
      '9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53'
      '177f80e532c41fa0',
    );
    final bobPublic = fromHex(
      '3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae'
      '07bdc1c67bf33609',
    );
    final secret = fromHex(
      '07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a'
      '449a5037514a879d',
    );
    expect(x448Public(alice), alicePublic);
    expect(x448Public(bob), bobPublic);
    expect(x448Shared(alice, bobPublic), secret);
    expect(x448Shared(bob, alicePublic), secret);
  });

  group('Ed448 gives the known answers of RFC 8032', () {
    void check(
      String name, {
      required String seed,
      required String publicKey,
      required String signature,
      String message = '',
      String context = '',
    }) {
      test(name, () {
        final key = fromHex(publicKey);
        final data = fromHex(message);
        final ctx = utf8.encode(context);
        expect(ed448Public(fromHex(seed)), key);
        expect(ed448Sign(fromHex(seed), data, context: ctx), fromHex(signature));
        expect(ed448Verify(key, data, fromHex(signature), context: ctx), isTrue);
        expect(ed448Verify(key, [...data, 0], fromHex(signature), context: ctx), isFalse);
      });
    }

    check(
      'blank',
      seed:
          '6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f'
          '032e7549a20098f95b',
      publicKey:
          '5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6c'
          'd1fa1abeafe8256180',
      signature:
          '533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d78'
          '28c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db'
          'b61149f05a7363268c71d95808ff2e652600',
    );
    const seed =
        'c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949e'
        'f8021e954e0a12274e';
    const publicKey =
        '43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c'
        '235160627b4c3a9480';
    check(
      '1 octet',
      seed: seed,
      publicKey: publicKey,
      message: '03',
      signature:
          '26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633'
          'fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f'
          'f3348ab21aa4adafd1d234441cf807c03a00',
    );
    check(
      '1 octet with a context',
      seed: seed,
      publicKey: publicKey,
      message: '03',
      context: 'foo',
      signature:
          'd4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2151f7647f11d8ca2ae279fb842d60721'
          '7fce6e042f6815ea000c85741de5c8da1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d'
          '5428407e85dcbc98a49155c13764e66c3c00',
    );
  });
}
