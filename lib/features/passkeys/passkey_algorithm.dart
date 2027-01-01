/// The kinds of passkey Klavidor signs with and their keys: ML-DSA-87, -65 and -44 (FIPS 204; RFC 9964 for COSE, RFC 9881
/// for PKCS#8 and SPKI) and ES256.
///
/// - A private key is PKCS#8. An ML-DSA one holds the 32-byte seed alone, 54 bytes in all.
/// - An ML-DSA public key is the COSE key `{1: 7, 3: alg, -1: public key}`.
/// - An ML-DSA signature is pure ML-DSA with an empty context over the authenticator data and the client data's hash, as raw
///   bytes. ES256 signatures are DER, as they always were.
library;

import 'dart:typed_data';

import '../../crypto/bytes.dart';
import '../../crypto/keys/algorithms.dart';
import '../../crypto/keys/der.dart';
import '../../crypto/keys/key_error.dart';
import '../../crypto/keys/pkcs8.dart';
import '../../crypto/ml_dsa.dart';
import '../../crypto/ml_dsa_provider.dart';
import '../../crypto/p256.dart';
import '../../models/passkey.dart';
import 'passkey_bytes.dart';

/// A kind of passkey, the one Klavidor prefers first.
enum PasskeyAlgorithm {
  mlDsa87(coseMlDsa87),
  mlDsa65(coseMlDsa65),
  mlDsa44(coseMlDsa44),
  es256(coseEs256);

  const PasskeyAlgorithm(this.cose);

  /// COSE's number for it.
  final int cose;

  /// The kind COSE numbers [cose], or null for one Klavidor doesn't know.
  static PasskeyAlgorithm? of(int cose) => values.where((algorithm) => algorithm.cose == cose).firstOrNull;
}

/// The ML-DSA parameter set and object identifier of [algorithm], or null for ES256.
({MlDsaLevel level, String oid})? _mlDsaOf(PasskeyAlgorithm algorithm) => switch (algorithm) {
  PasskeyAlgorithm.mlDsa87 => (level: MlDsaLevel.l87, oid: oidMlDsa87),
  PasskeyAlgorithm.mlDsa65 => (level: MlDsaLevel.l65, oid: oidMlDsa65),
  PasskeyAlgorithm.mlDsa44 => (level: MlDsaLevel.l44, oid: _oidMlDsa44),
  PasskeyAlgorithm.es256 => null,
};

/// The vault's own keys have no ML-DSA-44, so `keys/algorithms.dart` names only the other two.
const _oidMlDsa44 = '2.16.840.1.101.3.4.3.17';

const _seedLength = 32;

/// The kind of passkey to make for a site that offers the COSE algorithms [offered]: Klavidor's own order, whatever the site's,
/// with ML-DSA only when [mlDsa] allows it. An empty list is WebAuthn's defaults, ES256 among them. Null when the site takes
/// none Klavidor makes.
PasskeyAlgorithm? choosePasskeyAlgorithm(List<int> offered, {required bool mlDsa}) {
  if (offered.isEmpty) return PasskeyAlgorithm.es256;
  for (final algorithm in PasskeyAlgorithm.values) {
    if ((mlDsa || algorithm == PasskeyAlgorithm.es256) && offered.contains(algorithm.cose)) return algorithm;
  }
  return null;
}

/// A passkey's private key. [wipe] it when done.
class PasskeyKey {
  PasskeyKey._(this.algorithm, this._secret, this._public);

  /// The ES256 key of [pair], which is copied.
  factory PasskeyKey.fromP256(P256KeyPair pair) =>
      PasskeyKey._(PasskeyAlgorithm.es256, Uint8List.fromList(pair.d), Uint8List.fromList(pair.point));

  /// The ML-DSA key of [seed], 32 bytes, which is copied.
  factory PasskeyKey.fromSeed(PasskeyAlgorithm algorithm, Uint8List seed) {
    if (_mlDsaOf(algorithm) == null) throw ArgumentError.value(algorithm, 'algorithm', 'is not ML-DSA');
    if (seed.length != _seedLength) throw ArgumentError.value(seed.length, 'seed', 'is not $_seedLength bytes');
    return PasskeyKey._(algorithm, Uint8List.fromList(seed), null);
  }

  final PasskeyAlgorithm algorithm;

  /// ES256's scalar, or ML-DSA's seed.
  final Uint8List _secret;

  /// ES256's point, or ML-DSA's public key, which is worked out when first asked for.
  Uint8List? _public;

  bool _wiped = false;

  Uint8List _key() {
    if (_wiped) throw StateError('the passkey’s key was wiped');
    return _secret;
  }

  Uint8List get _publicKey {
    final held = _public;
    if (held != null) return held;
    return _public = mlDsa.publicKeyFromSeed(_mlDsaOf(algorithm)!.level, _key());
  }

  /// The key as the vault keeps it: PKCS#8, of ML-DSA's seed alone.
  Uint8List toPkcs8() {
    final parameters = _mlDsaOf(algorithm);
    if (parameters == null) return P256KeyPair(_key(), _publicKey).toPkcs8();
    return derSequence([
      derSmallInteger(0),
      derSequence([derOid(parameters.oid)]),
      derOctetString(derTlv(0x80, _key())),
    ]);
  }

  /// The public key as the COSE key a registration's authenticator data holds.
  Uint8List coseKey() => algorithm == PasskeyAlgorithm.es256 ? coseEs256Key(_publicKey) : coseMlDsaKey(algorithm.cose, _publicKey);

  /// The public key as SubjectPublicKeyInfo DER, as `getPublicKey()` hands it to a site.
  Uint8List spki() {
    final parameters = _mlDsaOf(algorithm);
    if (parameters == null) return p256Spki(_publicKey);
    return derSequence([
      derSequence([derOid(parameters.oid)]),
      derBitString(_publicKey),
    ]);
  }

  /// The signature of [data], as WebAuthn wants it. ES256 is deterministic (RFC 6979). ML-DSA is hedged with fresh random
  /// bytes; [randomness] is for tests alone, which give 32 zero bytes to get a vector's signature.
  Future<Uint8List> sign(Uint8List data, {Uint8List? randomness}) async {
    final parameters = _mlDsaOf(algorithm);
    if (parameters == null) return es256Sign(P256KeyPair(_key(), _publicKey), data);
    return mlDsa.sign(parameters.level, _key(), data, randomness: randomness);
  }

  /// Overwrites the private key. It can't be used after this.
  void wipe() {
    _secret.fillRange(0, _secret.length, 0);
    _wiped = true;
  }
}

/// A new key of [algorithm], from the platform's secure random source.
PasskeyKey newPasskeyKey(PasskeyAlgorithm algorithm) {
  if (algorithm == PasskeyAlgorithm.es256) {
    final pair = newP256KeyPair();
    final key = PasskeyKey.fromP256(pair);
    pair.d.fillRange(0, pair.d.length, 0);
    return key;
  }
  final seed = randomBytes(_seedLength);
  final key = PasskeyKey.fromSeed(algorithm, seed);
  seed.fillRange(0, seed.length, 0);
  return key;
}

/// The key a passkey record holds: [pkcs8] as the vault keeps it, for the COSE algorithm [cose] the record names. Throws a
/// [FormatException] when the two disagree, or the file isn't such a key. An ML-DSA file must be the 54 bytes [PasskeyKey.toPkcs8]
/// writes, to the byte.
Future<PasskeyKey> readPasskeyKey(Uint8List pkcs8, int cose) async {
  final algorithm = PasskeyAlgorithm.of(cose);
  if (algorithm == null) throw FormatException('no passkey algorithm $cose');
  try {
    if (algorithm == PasskeyAlgorithm.es256) {
      final material = await readPkcs8(pkcs8);
      if (material is! EcMaterial || material.curve != EcCurve.p256) throw const FormatException('not a P-256 key');
      return PasskeyKey._(PasskeyAlgorithm.es256, material.d, material.point);
    }
    final seed = _mlDsaParts(pkcs8)?.seed;
    if (seed == null) throw const FormatException('not the passkey’s ML-DSA key');
    final key = PasskeyKey.fromSeed(algorithm, seed);
    // The vault's one form, of this algorithm: no expanded key, attributes or public key beside the seed
    if (!constantTimeEquals(key.toPkcs8(), pkcs8)) {
      key.wipe();
      throw const FormatException('not the passkey’s ML-DSA key');
    }
    return key;
  } on KeyFormatException catch (error) {
    throw FormatException('not a key: ${error.problem.name}');
  }
}

/// An ML-DSA key with its expanded form alone: the seed, which is all Klavidor keeps, can't be worked back from it.
class ExpandedMlDsaKey extends FormatException {
  const ExpandedMlDsaKey() : super('an ML-DSA key without its seed');
}

/// The ML-DSA key an imported PKCS#8 file holds, or null when it is a key of another kind, which the caller reads. A file with
/// the seed and the expanded key is checked for agreement; the seed alone is kept. Throws [ExpandedMlDsaKey] for the expanded
/// key alone, and another [FormatException] for a file that can't be read or whose parts don't belong together.
PasskeyKey? importMlDsaPasskeyKey(Uint8List pkcs8) {
  try {
    final parts = _mlDsaParts(pkcs8);
    if (parts == null) return null;
    final seed = parts.seed;
    if (seed == null) throw const ExpandedMlDsaKey();
    final expanded = parts.expanded;
    final publicKey = parts.publicKey;
    final level = _mlDsaOf(parts.algorithm)!.level;
    var agrees = publicKey == null || constantTimeEquals(mlDsa.publicKeyFromSeed(level, seed), publicKey);
    if (expanded != null) {
      // A provider gives no expanded key, so this comparison is the Dart code's alone
      final pair = switch (level) {
        MlDsaLevel.l44 => MlDsa44.keygen(seed),
        MlDsaLevel.l65 => MlDsa65.keygen(seed),
        MlDsaLevel.l87 => MlDsa87.keygen(seed),
      };
      agrees = agrees && constantTimeEquals(pair.secretKey, expanded);
      pair.secretKey.fillRange(0, pair.secretKey.length, 0);
    }
    if (!agrees) throw const FormatException('an ML-DSA key whose parts don’t belong together');
    return PasskeyKey.fromSeed(parts.algorithm, seed);
  } on KeyFormatException catch (error) {
    throw FormatException('not a key: ${error.problem.name}');
  }
}

/// The parts of an ML-DSA PKCS#8 file, in any of the forms OpenSSL writes (`pkcs8.dart`), or null when its algorithm isn't
/// ML-DSA. Throws a [KeyFormatException] for bytes that don't form a key. `readPkcs8` has no ML-DSA-44, which this reads too.
({PasskeyAlgorithm algorithm, Uint8List? seed, Uint8List? expanded, Uint8List? publicKey})? _mlDsaParts(Uint8List der) {
  checkSize(der.length);
  final r = readSequence(der);
  final version = r.smallInteger();
  final identifier = r.sequence();
  final oid = identifier.oid();
  final algorithm = PasskeyAlgorithm.values.where((a) => _mlDsaOf(a)?.oid == oid).firstOrNull;
  if (algorithm == null) return null;
  identifier.done();
  check(version == 0 || version == 1, 'PKCS#8: version $version');
  final privateKey = r.octetString();
  r.optional(contextTag(0));
  Uint8List? publicKey;
  if (version == 1) {
    final bits = r.optionalContent(contextTag(1, constructed: false));
    if (bits != null) {
      check(bits.isNotEmpty && bits[0] == 0, 'PKCS#8: public key with unused bits');
      publicKey = Uint8List.sublistView(bits, 1);
    }
  }
  r.done();

  final expandedLength = _mlDsaOf(algorithm)!.level.secretKeyLength;
  Uint8List? seed;
  Uint8List? expanded;
  if (privateKey.length == _seedLength) {
    seed = privateKey;
  } else if (privateKey.length == expandedLength) {
    expanded = privateKey;
  } else {
    final inner = DerReader(privateKey);
    final element = inner.read();
    inner.done();
    switch (element.tag) {
      case 0x80: // seed [0]
        seed = element.content;
      case tagOctetString:
        expanded = element.content;
      case tagSequence:
        final both = DerReader(element.content);
        seed = both.octetString();
        expanded = both.octetString();
        both.done();
      default:
        throw const KeyFormatException(KeyProblem.damaged, 'ML-DSA: private key form');
    }
  }
  check(seed == null || seed.length == _seedLength, 'ML-DSA: seed length');
  check(expanded == null || expanded.length == expandedLength, 'ML-DSA: expanded key length');
  return (algorithm: algorithm, seed: seed, expanded: expanded, publicKey: publicKey);
}
