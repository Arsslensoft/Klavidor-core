// `sig2`, the Post-Quantum Category 5 hybrid signing key (`docs/sig2-pq-spec.md`):
// ML-DSA-87 and Ed25519, both of which must verify.
//
//   public key   ML-DSA-87 public key (2592) || Ed25519 public key (32)    2624 bytes
//   private key  ML-DSA-87 seed xi (32) || Ed25519 seed (32)                 64 bytes
//   signed       m' = "kemlock/v2/sig2" || lp(context) || lp(message)
//   signature    ML-DSA-87.Sign(sk_m, m', ctx = empty) (4627) || Ed25519.Sign(sk_e, m') (64)
//                                                                          4691 bytes

library;

import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;

import '../bytes.dart';
import '../ml_dsa.dart';
import 'ed25519_scalar.dart';
import 'encoding.dart';
import 'sig1.dart';

/// Signing suite of an account or server identity key.
enum SigSuite {
  sig1(version: 1, publicKeyLength: Sig1.publicKeyLength, signatureLength: Sig1.signatureLength),
  sig2(version: 2, publicKeyLength: Sig2.publicKeyLength, signatureLength: Sig2.signatureLength);

  const SigSuite({required this.version, required this.publicKeyLength, required this.signatureLength});

  final int version;
  final int publicKeyLength;
  final int signatureLength;

  static SigSuite fromPublicKeyLength(int length) => switch (length) {
    Sig1.publicKeyLength => SigSuite.sig1,
    Sig2.publicKeyLength => SigSuite.sig2,
    _ => throw MalformedException('unknown signing public key length $length'),
  };

  static SigSuite fromVersion(int version) => switch (version) {
    1 => SigSuite.sig1,
    2 => SigSuite.sig2,
    _ => throw MalformedException('unknown signing key version $version'),
  };

  /// Canonical wire discriminant byte (`0x01` = `sig1`, `0x02` = `sig2`).
  int toWireByte() => version;

  /// Parses a canonical wire discriminant byte (`0x01` = `sig1`, `0x02` = `sig2`).
  static SigSuite fromWireByte(int byte) => switch (byte) {
    0x01 => SigSuite.sig1,
    0x02 => SigSuite.sig2,
    _ => throw MalformedException('unknown signing suite wire byte $byte'),
  };
}

abstract final class Sig2 {
  static const publicKeyLength = 2624;
  static const privateKeyLength = 64;
  static const signatureLength = 4691;

  static const _mlDsaPublic = MlDsa87.publicKeyLength; // 2592
  static const _mlDsaSignature = MlDsa87.signatureLength; // 4627

  /// A key pair from the 64-byte [privateKey], or from 64 fresh random bytes.
  static Future<({Uint8List publicKey, Uint8List privateKey})> generate([Uint8List? privateKey]) async {
    final sk = copyBytes(requireLength(privateKey ?? randomBytes(privateKeyLength), privateKeyLength, 'a sig2 private key'));
    return (publicKey: await publicKeyOf(sk), privateKey: sk);
  }

  /// The 2624-byte public key of the 64-byte [privateKey].
  static Future<Uint8List> publicKeyOf(Uint8List privateKey) async {
    requireLength(privateKey, privateKeyLength, 'a sig2 private key');
    final mlDsa = MlDsa87.keygen(Uint8List.fromList(privateKey.sublist(0, 32)));
    wipe(mlDsa.secretKey);
    final ed = await c.Ed25519().newKeyPairFromSeed(privateKey.sublist(32, 64));
    return concatBytes([mlDsa.publicKey, (await ed.extractPublicKey()).bytes]);
  }

  /// The 4691-byte signature of [message] under [privateKey] in [context].
  static Future<Uint8List> sign(Uint8List privateKey, List<int> message, {required String context, Uint8List? randomness}) async =>
      (await signAll(privateKey, [message], context: context, randomness: randomness)).single;

  /// [sign] for several messages under one key, which the key pair is expanded from once.
  static Future<List<Uint8List>> signAll(
    Uint8List privateKey,
    List<List<int>> messages, {
    required String context,
    Uint8List? randomness,
  }) async {
    requireLength(privateKey, privateKeyLength, 'a sig2 private key');
    final mlDsa = MlDsa87.keygen(Uint8List.fromList(privateKey.sublist(0, 32)));
    try {
      final ed = c.Ed25519();
      final pair = await ed.newKeyPairFromSeed(privateKey.sublist(32, 64));
      final signatures = <Uint8List>[];
      for (final message in messages) {
        final signed = _signedMessage(context, message);
        final mlDsaSignature = MlDsa87.sign(mlDsa.secretKey, signed, randomness: randomness);
        final edSignature = (await ed.sign(signed, keyPair: pair)).bytes;
        signatures.add(concatBytes([mlDsaSignature, edSignature]));
      }
      return signatures;
    } finally {
      wipe(mlDsa.secretKey);
    }
  }

  /// Verifies both the ML-DSA-87 half and the canonical Ed25519 half over `m'`.
  static Future<bool> verify(Uint8List publicKey, List<int> message, Uint8List signature, {required String context}) async {
    requireLength(publicKey, publicKeyLength, 'a sig2 public key');
    requireLength(signature, signatureLength, 'a sig2 signature');
    final edSig = Uint8List.sublistView(signature, _mlDsaSignature);
    if (!passesEd25519Rule(Uint8List.sublistView(publicKey, _mlDsaPublic), edSig)) {
      return false;
    }
    final signed = _signedMessage(context, message);
    final mlDsaOk = MlDsa87.verify(
      Uint8List.sublistView(publicKey, 0, _mlDsaPublic),
      signed,
      Uint8List.sublistView(signature, 0, _mlDsaSignature),
    );
    final edOk = await c.Ed25519().verify(
      signed,
      signature: c.Signature(edSig, publicKey: c.SimplePublicKey(publicKey.sublist(_mlDsaPublic), type: c.KeyPairType.ed25519)),
    );
    return mlDsaOk & edOk;
  }
}

/// Dual-suite signing and verification helper: verifies strictly against the suite of [publicKey].
abstract final class DualSig {
  static Future<Uint8List> publicKeyOf(Uint8List privateKey, SigSuite suite) => switch (suite) {
    SigSuite.sig1 => Sig1.publicKeyOf(privateKey),
    SigSuite.sig2 => Sig2.publicKeyOf(privateKey),
  };

  static Future<Uint8List> sign(
    Uint8List privateKey,
    List<int> message, {
    required String context,
    required SigSuite suite,
    Uint8List? randomness,
  }) => switch (suite) {
    SigSuite.sig1 => Sig1.sign(privateKey, message, context: context, randomness: randomness),
    SigSuite.sig2 => Sig2.sign(privateKey, message, context: context, randomness: randomness),
  };

  static Future<List<Uint8List>> signAll(
    Uint8List privateKey,
    List<List<int>> messages, {
    required String context,
    required SigSuite suite,
  }) => switch (suite) {
    SigSuite.sig1 => Sig1.signAll(privateKey, messages, context: context),
    SigSuite.sig2 => Sig2.signAll(privateKey, messages, context: context),
  };

  static Future<bool> verify(Uint8List publicKey, List<int> message, Uint8List signature, {required String context}) =>
      switch (SigSuite.fromPublicKeyLength(publicKey.length)) {
        SigSuite.sig1 => Sig1.verify(publicKey, message, signature, context: context),
        SigSuite.sig2 => Sig2.verify(publicKey, message, signature, context: context),
      };
}

/// `m' = "kemlock/v2/sig2" || lp(context) || lp(message)`.
Uint8List _signedMessage(String context, List<int> message) {
  if (context.isEmpty) throw ArgumentError.value(context, 'context', 'must not be empty');
  return concatBytes([label('kemlock/v2/sig2'), lp(label(context)), lp(message)]);
}

/// `m' = "kemlock/v1/sig1" || lp(context) || lp(message)` (for cached `sig1` signing).
Uint8List _signedMessageSig1(String context, List<int> message) {
  if (context.isEmpty) throw ArgumentError.value(context, 'context', 'must not be empty');
  return concatBytes([label('kemlock/v1/sig1'), lp(label(context)), lp(message)]);
}

/// An expanded `sig1` or `sig2` private key kept in memory across an unlocked
/// session window so repeated signatures skip ML-DSA keygen, matrix `A_hat`
/// expansion, and secret-vector NTTs. Call [dispose] when locking the session
/// to zeroize the expanded NTT secret polynomials and Ed25519 key pair.
final class ExpandedSigPrivateKey {
  ExpandedSigPrivateKey._(this.suite, this.publicKey, this._mlDsaKey, this._edKeyPair);

  final SigSuite suite;
  final Uint8List publicKey;
  final ExpandedMlDsaSecretKey _mlDsaKey;
  final c.SimpleKeyPair _edKeyPair;
  bool _disposed = false;

  bool get isDisposed => _disposed;

  /// Expands a 64-byte [privateKey] seed once for [suite], precomputing `A_hat`
  /// and the NTT secret vectors.
  static Future<ExpandedSigPrivateKey> expand(Uint8List privateKey, {SigSuite suite = SigSuite.sig2}) async {
    requireLength(privateKey, Sig2.privateKeyLength, 'a signing private key');
    final seed = Uint8List.fromList(privateKey.sublist(0, 32));
    final ExpandedMlDsaSecretKey mlDsaKey;
    try {
      mlDsaKey = switch (suite) {
        SigSuite.sig1 => MlDsa65.expandSeed(seed),
        SigSuite.sig2 => MlDsa87.expandSeed(seed),
      };
    } finally {
      wipe(seed);
    }
    final edSeed = Uint8List.fromList(privateKey.sublist(32, 64));
    final c.SimpleKeyPair edPair;
    final List<int> edPk;
    try {
      edPair = await c.Ed25519().newKeyPairFromSeed(edSeed);
      edPk = (await edPair.extractPublicKey()).bytes;
    } catch (_) {
      mlDsaKey.dispose();
      rethrow;
    } finally {
      wipe(edSeed);
    }
    return ExpandedSigPrivateKey._(suite, concatBytes([mlDsaKey.publicKey, edPk]), mlDsaKey, edPair);
  }

  /// Signs [message] under [context] using the cached pre-expanded NTT key material.
  Future<Uint8List> sign(List<int> message, {required String context, Uint8List? randomness}) async {
    if (_disposed) throw StateError('ExpandedSigPrivateKey has been disposed');
    final signed = switch (suite) {
      SigSuite.sig1 => _signedMessageSig1(context, message),
      SigSuite.sig2 => _signedMessage(context, message),
    };
    final mlDsaSignature = switch (suite) {
      SigSuite.sig1 => MlDsa65.signExpanded(_mlDsaKey, signed, randomness: randomness),
      SigSuite.sig2 => MlDsa87.signExpanded(_mlDsaKey, signed, randomness: randomness),
    };
    final edSignature = (await c.Ed25519().sign(signed, keyPair: _edKeyPair)).bytes;
    return concatBytes([mlDsaSignature, edSignature]);
  }

  /// Zeroizes the pre-expanded ML-DSA secret NTT vectors and drops the Ed25519 key pair, whose bytes the
  /// cryptography package leaves to the garbage collector instead of overwriting them.
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _mlDsaKey.dispose();
    _edKeyPair.destroy();
  }
}
