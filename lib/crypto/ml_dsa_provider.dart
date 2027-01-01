// The ML-DSA that `sig1` and `sig2` sign and verify with. By default it is the
// Dart code of `ml_dsa.dart`, which is not constant-time. A platform with a
// better one (the phone app has `mldsa-native`) names a factory for it once,
// at start:
//
//   mlDsaFactory = phoneMlDsa; // a top-level or static function
//
// A global belongs to the isolate that set it: a new isolate starts with the
// Dart code. So whatever starts an isolate that signs hands it the factory,
// which [withMlDsa] does for a computation.

library;

import 'dart:async';
import 'dart:typed_data';

import 'ml_dsa.dart';

/// The ML-DSA parameter sets of FIPS 204.
enum MlDsaLevel {
  l44(44, MlDsa44.publicKeyLength, MlDsa44.secretKeyLength, MlDsa44.signatureLength),
  l65(65, MlDsa65.publicKeyLength, MlDsa65.secretKeyLength, MlDsa65.signatureLength),
  l87(87, MlDsa87.publicKeyLength, MlDsa87.secretKeyLength, MlDsa87.signatureLength);

  const MlDsaLevel(this.parameterSet, this.publicKeyLength, this.secretKeyLength, this.signatureLength);

  /// FIPS 204's name of the set: 44, 65 or 87.
  final int parameterSet;
  final int publicKeyLength;
  final int secretKeyLength;
  final int signatureLength;
}

/// An ML-DSA implementation. A seed is the 32 bytes xi of FIPS 204 and belongs
/// to the caller: an implementation wipes the copies it makes and keeps none
/// after the call returns.
///
/// Signing is pure ML-DSA with a context of at most 255 bytes (none when
/// null). It is hedged with 32 fresh random bytes when `randomness` is null,
/// and takes the 32 bytes given otherwise: all zeros for FIPS 204's
/// deterministic variant. A wrong length is an [ArgumentError].
abstract interface class MlDsaProvider {
  Uint8List publicKeyFromSeed(MlDsaLevel level, Uint8List seed);

  Uint8List sign(MlDsaLevel level, Uint8List seed, Uint8List message, {Uint8List? context, Uint8List? randomness});

  /// False for a signature that does not verify.
  bool verify(MlDsaLevel level, Uint8List publicKey, Uint8List message, Uint8List signature, {Uint8List? context});

  /// The key of [seed], expanded once for several signatures. The caller disposes it.
  MlDsaExpandedKey expand(MlDsaLevel level, Uint8List seed);
}

/// An expanded ML-DSA signing key.
abstract interface class MlDsaExpandedKey {
  Uint8List get publicKey;

  /// As [MlDsaProvider.sign]. A [StateError] after [dispose].
  Uint8List sign(Uint8List message, {Uint8List? context, Uint8List? randomness});

  /// Wipes the key. Safe to call again.
  void dispose();
}

/// Makes a platform's [MlDsaProvider]. A top-level or static function, so it
/// can be sent to another isolate.
typedef MlDsaProviderFactory = MlDsaProvider Function();

/// The Dart code, the default.
MlDsaProvider dartMlDsa() => const DartMlDsa();

MlDsaProviderFactory _factory = dartMlDsa;
MlDsaProvider? _provider;

/// The provider of this isolate.
MlDsaProvider get mlDsa => _provider ??= _factory();

/// The factory [mlDsa] comes from, to hand to another isolate.
MlDsaProviderFactory get mlDsaFactory => _factory;

/// Set once, at app start, and in each new isolate that signs.
set mlDsaFactory(MlDsaProviderFactory factory) {
  _factory = factory;
  _provider = null;
}

/// [computation], to run in another isolate with this isolate's provider.
FutureOr<T> Function() withMlDsa<T>(FutureOr<T> Function() computation) {
  final factory = _factory;
  return () {
    mlDsaFactory = factory;
    return computation();
  };
}

/// [MlDsaProvider] on `ml_dsa.dart`.
final class DartMlDsa implements MlDsaProvider {
  const DartMlDsa();

  @override
  Uint8List publicKeyFromSeed(MlDsaLevel level, Uint8List seed) {
    final pair = _keygen(level, seed);
    pair.secretKey.fillRange(0, pair.secretKey.length, 0);
    return pair.publicKey;
  }

  @override
  Uint8List sign(MlDsaLevel level, Uint8List seed, Uint8List message, {Uint8List? context, Uint8List? randomness}) {
    final secretKey = _keygen(level, seed).secretKey;
    final ctx = context ?? const <int>[];
    try {
      return switch (level) {
        MlDsaLevel.l44 => MlDsa44.sign(secretKey, message, context: ctx, randomness: randomness),
        MlDsaLevel.l65 => MlDsa65.sign(secretKey, message, context: ctx, randomness: randomness),
        MlDsaLevel.l87 => MlDsa87.sign(secretKey, message, context: ctx, randomness: randomness),
      };
    } finally {
      secretKey.fillRange(0, secretKey.length, 0);
    }
  }

  @override
  bool verify(MlDsaLevel level, Uint8List publicKey, Uint8List message, Uint8List signature, {Uint8List? context}) {
    final ctx = context ?? const <int>[];
    return switch (level) {
      MlDsaLevel.l44 => MlDsa44.verify(publicKey, message, signature, context: ctx),
      MlDsaLevel.l65 => MlDsa65.verify(publicKey, message, signature, context: ctx),
      MlDsaLevel.l87 => MlDsa87.verify(publicKey, message, signature, context: ctx),
    };
  }

  @override
  MlDsaExpandedKey expand(MlDsaLevel level, Uint8List seed) => _DartExpandedKey(level, switch (level) {
    MlDsaLevel.l44 => MlDsa44.expandSeed(seed),
    MlDsaLevel.l65 => MlDsa65.expandSeed(seed),
    MlDsaLevel.l87 => MlDsa87.expandSeed(seed),
  });

  ({Uint8List publicKey, Uint8List secretKey}) _keygen(MlDsaLevel level, Uint8List seed) => switch (level) {
    MlDsaLevel.l44 => MlDsa44.keygen(seed),
    MlDsaLevel.l65 => MlDsa65.keygen(seed),
    MlDsaLevel.l87 => MlDsa87.keygen(seed),
  };
}

/// The NTT form of a key, which repeated signatures of the Dart code save time with.
final class _DartExpandedKey implements MlDsaExpandedKey {
  _DartExpandedKey(this._level, this._key);

  final MlDsaLevel _level;
  final ExpandedMlDsaSecretKey _key;

  @override
  Uint8List get publicKey => _key.publicKey;

  @override
  Uint8List sign(Uint8List message, {Uint8List? context, Uint8List? randomness}) {
    final ctx = context ?? const <int>[];
    return switch (_level) {
      MlDsaLevel.l44 => MlDsa44.signExpanded(_key, message, context: ctx, randomness: randomness),
      MlDsaLevel.l65 => MlDsa65.signExpanded(_key, message, context: ctx, randomness: randomness),
      MlDsaLevel.l87 => MlDsa87.signExpanded(_key, message, context: ctx, randomness: randomness),
    };
  }

  @override
  void dispose() => _key.dispose();
}
