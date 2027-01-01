@TestOn('vm')
library;

import 'dart:convert';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:klavidor_core/crypto/account/item_write.dart';
import 'package:klavidor_core/crypto/account/sig1.dart';
import 'package:klavidor_core/crypto/account/sig2.dart';
import 'package:klavidor_core/crypto/agent1_worker.dart';
import 'package:klavidor_core/crypto/background.dart';
import 'package:klavidor_core/crypto/ml_dsa.dart';
import 'package:klavidor_core/crypto/ml_dsa_provider.dart';
import 'package:test/test.dart';

import 'keys/fixtures.dart';
import 'vectors.dart';

// acvp/ml-dsa-<set>.json holds NIST's ACVP key generation cases, and -sigGen.json and -sigVer.json signing and
// verification cases of the external, pure interface. The signing cases give an expanded secret key, not a seed, so they
// run through the classes of ml_dsa.dart; the provider signs from the seed, and is held to those classes.

final _levels = [
  (level: MlDsaLevel.l44, keygen: MlDsa44.keygen, sign: MlDsa44.sign),
  (level: MlDsaLevel.l65, keygen: MlDsa65.keygen, sign: MlDsa65.sign),
  (level: MlDsaLevel.l87, keygen: MlDsa87.keygen, sign: MlDsa87.sign),
];

Map<String, Object?> _acvp(String name) => jsonDecode(keyFixtureText('acvp/$name')) as Map<String, Object?>;

List<Map<String, Object?>> _keyGen(MlDsaLevel level) => objects(_acvp('ml-dsa-${level.parameterSet}.json')['keyGen']);

/// The cases of an ACVP signing or verification file, each with its group.
List<(Map<String, Object?>, Map<String, Object?>)> _cases(MlDsaLevel level, String kind) => [
  for (final group in objects(_acvp('ml-dsa-${level.parameterSet}-$kind.json')['testGroups']))
    for (final v in objects(group['tests'])) (group, v),
];

Uint8List _hex(Map<String, Object?> v, String field) => fromHex(v[field]! as String);

const _mark = 0x5a;

Uint8List _marked(int length) => Uint8List(length)..fillRange(0, length, _mark);

/// A provider whose signatures are all one byte, so a test sees which provider signed.
final class _MarkingMlDsa implements MlDsaProvider {
  const _MarkingMlDsa();

  @override
  Uint8List publicKeyFromSeed(MlDsaLevel level, Uint8List seed) => const DartMlDsa().publicKeyFromSeed(level, seed);

  @override
  Uint8List sign(MlDsaLevel level, Uint8List seed, Uint8List message, {Uint8List? context, Uint8List? randomness}) =>
      _marked(level.signatureLength);

  @override
  bool verify(MlDsaLevel level, Uint8List publicKey, Uint8List message, Uint8List signature, {Uint8List? context}) =>
      signature.every((byte) => byte == _mark);

  @override
  MlDsaExpandedKey expand(MlDsaLevel level, Uint8List seed) => _MarkingKey(level, const DartMlDsa().expand(level, seed));
}

final class _MarkingKey implements MlDsaExpandedKey {
  _MarkingKey(this._level, this._real);

  final MlDsaLevel _level;
  final MlDsaExpandedKey _real;

  @override
  Uint8List get publicKey => _real.publicKey;

  @override
  Uint8List sign(Uint8List message, {Uint8List? context, Uint8List? randomness}) => _marked(_level.signatureLength);

  @override
  void dispose() => _real.dispose();
}

MlDsaProvider _markingMlDsa() => const _MarkingMlDsa();

final _message = utf8.encode('a message');

// Top level, so the closures that go to an isolate capture only these values.
Future<Uint8List> _signInBackground(Uint8List key) => runInBackground(() => Sig2.sign(key, _message, context: SignContext.bundle));

Future<Uint8List?> _signInJob(Uint8List key) => startBackgroundJob(() => Sig2.sign(key, _message, context: SignContext.bundle)).result;

Future<bool> _isDartInAPlainIsolate() => Isolate.run(() => mlDsa is DartMlDsa);

Future<bool> _isMarkingWithTheProvider() => Isolate.run(withMlDsa(() => mlDsa is _MarkingMlDsa));

Matcher get _isMarked => everyElement(_mark);

void main() {
  for (final (:level, :keygen, :sign) in _levels) {
    group('ML-DSA-${level.parameterSet}', () {
      test("gives NIST's known answers for key generation", () {
        for (final v in _keyGen(level)) {
          final pair = keygen(_hex(v, 'seed'));
          expect(pair.publicKey, _hex(v, 'pk'), reason: 'tcId ${v['tcId']}');
          expect(pair.secretKey, _hex(v, 'sk'), reason: 'tcId ${v['tcId']}');
          expect(mlDsa.publicKeyFromSeed(level, _hex(v, 'seed')), _hex(v, 'pk'), reason: 'tcId ${v['tcId']}');
        }
      });

      test("gives NIST's known signatures", () {
        final cases = _cases(level, 'sigGen');
        expect(cases, hasLength(12));
        for (final (group, v) in cases) {
          // The deterministic variant signs with 32 zero bytes of randomness.
          final rnd = group['deterministic']! as bool ? Uint8List(32) : _hex(v, 'rnd');
          final signature = sign(_hex(v, 'sk'), _hex(v, 'message'), context: _hex(v, 'context'), randomness: rnd);
          expect(signature, _hex(v, 'signature'), reason: 'tcId ${v['tcId']}');
        }
      });

      test("gives NIST's verdicts", () {
        final cases = _cases(level, 'sigVer');
        expect(cases.where((c) => c.$2['testPassed'] == true), isNotEmpty);
        expect(cases.where((c) => c.$2['testPassed'] == false), isNotEmpty);
        for (final (_, v) in cases) {
          expect(
            mlDsa.verify(level, _hex(v, 'pk'), _hex(v, 'message'), _hex(v, 'signature'), context: _hex(v, 'context')),
            v['testPassed'],
            reason: 'tcId ${v['tcId']}: ${v['reason']}',
          );
        }
      });

      test('the provider signs from a seed what the expanded secret key signs', () {
        final seed = _hex(_keyGen(level).first, 'seed');
        final secretKey = keygen(seed).secretKey;
        final context = utf8.encode('a context');
        final expected = sign(secretKey, _message, context: context, randomness: Uint8List(32));

        expect(mlDsa.sign(level, seed, _message, context: context, randomness: Uint8List(32)), expected);
        final key = mlDsa.expand(level, seed);
        expect(key.publicKey, mlDsa.publicKeyFromSeed(level, seed));
        expect(key.sign(_message, context: context, randomness: Uint8List(32)), expected);
        key.dispose();
        key.dispose();
        expect(() => key.sign(_message), throwsStateError);
      });

      test('signs hedged when no randomness is given', () {
        final seed = _hex(_keyGen(level).first, 'seed');
        final publicKey = mlDsa.publicKeyFromSeed(level, seed);
        final a = mlDsa.sign(level, seed, _message);
        final b = mlDsa.sign(level, seed, _message);
        expect(a, isNot(b));
        expect(mlDsa.verify(level, publicKey, _message, a), isTrue);
        expect(mlDsa.verify(level, publicKey, _message, b), isTrue);
      });

      test('refuses a seed, randomness or context of the wrong length', () {
        expect(() => mlDsa.publicKeyFromSeed(level, Uint8List(31)), throwsArgumentError);
        expect(() => mlDsa.sign(level, Uint8List(33), _message), throwsArgumentError);
        expect(() => mlDsa.sign(level, Uint8List(32), _message, randomness: Uint8List(31)), throwsArgumentError);
        expect(() => mlDsa.sign(level, Uint8List(32), _message, context: Uint8List(256)), throwsArgumentError);
        expect(() => mlDsa.expand(level, Uint8List(31)), throwsArgumentError);
      });
    });
  }

  group('the provider that was set', () {
    final key = Uint8List(64)..fillRange(0, 64, 7);

    setUp(() => mlDsaFactory = _markingMlDsa);
    tearDown(() => mlDsaFactory = dartMlDsa);

    test('signs and verifies sig1 and sig2', () async {
      final sig1 = await Sig1.sign(key, _message, context: SignContext.bundle);
      expect(sig1.sublist(0, MlDsa65.signatureLength), _isMarked);
      expect(await Sig1.verify(await Sig1.publicKeyOf(key), _message, sig1, context: SignContext.bundle), isTrue);

      final sig2 = await Sig2.sign(key, _message, context: SignContext.bundle);
      expect(sig2.sublist(0, MlDsa87.signatureLength), _isMarked);
      expect(await Sig2.verify(await Sig2.publicKeyOf(key), _message, sig2, context: SignContext.bundle), isTrue);
    });

    test('signs with an expanded sig1 or sig2 key', () async {
      for (final suite in SigSuite.values) {
        final expanded = await ExpandedSigPrivateKey.expand(key, suite: suite);
        final signature = await expanded.sign(_message, context: SignContext.bundle);
        expect(signature.sublist(0, signature.length - 64), _isMarked, reason: suite.name);
        expanded.dispose();
      }
    });

    test('signs in the background', () async {
      expect((await _signInBackground(key)).sublist(0, MlDsa87.signatureLength), _isMarked);
      expect((await _signInJob(key))!.sublist(0, MlDsa87.signatureLength), _isMarked);
      final writes = await signItemWrites([_message, _message], key, suite: SigSuite.sig2);
      for (final signature in writes) {
        expect(signature.sublist(0, MlDsa87.signatureLength), _isMarked);
      }
    });

    test('signs in the agent worker', () async {
      final worker = Agent1CryptoWorker();
      addTearDown(worker.dispose);
      await worker.unlockSigningKey(keyId: 'approver', privateKey: key);
      final signature = await worker.sign(keyId: 'approver', context: SignContext.agentRelease, message: _message);
      expect(signature.sublist(0, MlDsa87.signatureLength), _isMarked);
    });

    test('reaches another isolate only when it is handed over', () async {
      expect(await _isDartInAPlainIsolate(), isTrue);
      expect(await _isMarkingWithTheProvider(), isTrue);
    });
  });
}
