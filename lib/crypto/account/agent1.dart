// Klavidor Agent Access cryptographic wire formats (`agent1`, `docs/agent-access.md` v2).
//
// Built strictly on `kx1` (`ML-KEM-1024 + X25519`), `sig2`/`sig1` (`ML-DSA-87`/`65 + Ed25519`),
// and `AES-256-GCM` with domain-separated labels and constant-size padded envelopes.
//
// Pure Dart, no Flutter, wasm-safe: isolate execution is accessed only via the conditional
// export `../agent1_worker.dart`.

library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;

import '../aes_gcm.dart';
import '../bytes.dart';
import '../hkdf.dart';
import 'ed25519_scalar.dart';
import 'encoding.dart';
import 'kem1.dart' show isValidKind;
import 'kx1.dart';
import 'sealed_box.dart' as sb;
import 'sig1.dart';
import 'sig2.dart';

export '../agent1_worker.dart';
export 'sealed_box.dart' show SealContext;
export 'sig1.dart' show SignContext;
export 'sig2.dart' show SigSuite;

part 'agent1_approver.dart';
part 'agent1_exec.dart';
part 'agent1_pairing.dart';

/// Alias for [SignContext] matching `docs/agent-access.md` naming.
typedef SigContext = SignContext;

/// Current protocol version byte for all `agent1` binary structures.
const agent1ProtocolVersion = 1;

/// AES-256-GCM overhead (`nonce(12) + tag(16)`).
const agent1AeadOverhead = 28;

/// `kx1` sealed-box overhead (`u8(1) + ct(1600) + nonce(12) + tag(16)`).
const agent1SealedBoxOverhead = sb.sealedBoxMinimumLength; // 1629

/// Fixed padded plaintext size for `AgentRequest` (16 KiB).
const agent1RequestBucketSize = 16384;

/// Exact AES-256-GCM ciphertext length of a sealed `AgentRequest` body (`16,384 + 28`).
const agent1RequestBodyCtLength = agent1RequestBucketSize + agent1AeadOverhead; // 16412

/// Exact `kx1` sealed-box length wrapping a 32-byte symmetric key (`1,629 + 32`).
const agent1KeyBoxLength = agent1SealedBoxOverhead + 32; // 1661

/// Fixed padded plaintext size for `AgentRelease` (32 KiB).
const agent1ReleaseBucketSize = 32768;

/// Exact `kx1` sealed-box length of `AgentRelease` (`32,768 + 1,629`), identical across
/// Approve (Classes A/B/C), Deny, and Deny+Pause.
const agent1ReleaseBoxLength = agent1ReleaseBucketSize + agent1SealedBoxOverhead; // 34397

/// Fixed padded plaintext size for `AgentNotice` (`Cancel` / `Result` / `HumanRequired`, 16 KiB).
const agent1NoticeBucketSize = 16384;

/// Exact AES-256-GCM ciphertext length of a sealed `AgentNotice` body (`16,384 + 28`).
const agent1NoticeBodyCtLength = agent1NoticeBucketSize + agent1AeadOverhead; // 16412

/// Fixed padded plaintext size for `RunnerControl` (`AgentStop` / `LeaseRefresh` / `AgentUnpause`, 8 KiB).
const agent1ControlBucketSize = 8192;

/// Exact `kx1` sealed-box length of `RunnerControl` (`8,192 + 1,629`).
const agent1ControlBoxLength = agent1ControlBucketSize + agent1SealedBoxOverhead; // 9821

/// Maximum wire size of a `kx1`-sealed `ApproverSetBox` (64 KiB).
const agent1MaxApproverSetBoxLength = 65536;

/// Maximum wire size of a `kx1`-sealed `CapabilityManifestBox` (128 KiB).
const agent1MaxManifestBoxLength = 131072;

/// Maximum active enrolled phones per account.
const agent1MaxApprovers = 8;

/// Maximum permanent revoked approver tombstones stored in `ApproverSet`.
const agent1MaxTombstones = 256;

/// Maximum runner-verified `SummaryField` pairs per request.
const agent1MaxSummaryFields = 8;

/// Maximum total serialized bytes of `vec(SummaryField)` per request.
const agent1MaxSummaryBytes = 960;

/// Maximum UTF-8 byte length of untrusted `agent_reason`.
const agent1MaxReasonBytes = 120;

/// Maximum byte length of `action_payload_bytes` inside `AgentRequestBody`.
const agent1MaxActionPayloadBytes = 8000;

/// Maximum byte length of `narrowed_policy_json_utf8` inside `AgentReleaseBody`.
const agent1MaxNarrowedPolicyBytes = 8192;

/// Maximum byte length of `payload_bytes` inside `AgentReleaseBody`.
const agent1MaxReleasePayloadBytes = 19000;

/// Maximum byte length of `extra_payload_bytes` inside `AgentNoticeBody`.
const agent1MaxNoticeExtraBytes = 4096;

/// `AES-256-GCM` AAD prefix for `AgentRequest` bodies.
const agent1AadRequestBody = 'klavidor/v1/agent-request-body';

/// `AES-256-GCM` AAD prefix for `AgentNotice` bodies.
const agent1AadNoticeBody = 'klavidor/v1/agent-notice-body';

/// Canonical key-exchange suite wire discriminant (`docs/agent-access.md` §2.1).
enum KxSuite {
  /// `kx1` (`ML-KEM-1024 + X25519`).
  kx1(0x01);

  const KxSuite(this.wireByte);

  final int wireByte;

  int toWireByte() => wireByte;

  static KxSuite fromWireByte(int byte) => switch (byte) {
    0x01 => KxSuite.kx1,
    _ => throw MalformedException('unknown key exchange suite wire byte $byte'),
  };
}

/// Pads [payload] into an exact [bucketSize] buffer:
/// `u32be(len(payload)) || payload || zero_bytes(bucketSize - 4 - len(payload))`.
///
/// Throws [MalformedException] if [payload] is empty, exceeds `bucketSize - 4`,
/// or [bucketSize] is smaller than 5.
Uint8List agent1Pad(List<int> payload, int bucketSize) {
  if (bucketSize < 5 || payload.isEmpty || payload.length > bucketSize - 4) {
    throw MalformedException('invalid agent1 pad length ${payload.length} for bucket $bucketSize');
  }
  final out = Uint8List(bucketSize);
  out.buffer.asByteData().setUint32(0, payload.length);
  out.setRange(4, 4 + payload.length, payload);
  return out;
}

/// Unpads a fixed-size [bucketSize] buffer, verifying in constant time that every
/// trailing padding byte in `buf[4 + n .. bucketSize]` is `0x00`.
Uint8List agent1Unpad(List<int> buf, int bucketSize) {
  if (bucketSize < 5 || buf.length != bucketSize) {
    throw MalformedException('padded buffer is ${buf.length} bytes, expected $bucketSize');
  }
  final bytes = buf is Uint8List ? buf : Uint8List.fromList(buf);
  final n = ByteData.sublistView(bytes, 0, 4).getUint32(0);
  if (n == 0 || n > bucketSize - 4) {
    throw MalformedException('invalid agent1 padded payload length $n for bucket $bucketSize');
  }
  // Constant-time zero-byte verification across all trailing padding bytes.
  var nonZero = 0;
  for (var i = 4 + n; i < bucketSize; i++) {
    nonZero |= bytes[i];
  }
  if (nonZero != 0) {
    throw const MalformedException('non-zero trailing padding byte');
  }
  return Uint8List.fromList(Uint8List.sublistView(bytes, 4, 4 + n));
}

/// Validates printable UTF-8 with no ASCII/Unicode control characters (`Cc`) and
/// no Unicode BiDi override/isolate/mark control characters (preventing
/// approval-screen spoofing).
String validatePrintableUtf8(List<int> bytes, int maxBytes) {
  if (bytes.length > maxBytes) {
    throw MalformedException('UTF-8 field is ${bytes.length} bytes, max $maxBytes');
  }
  final String text;
  try {
    text = utf8.decode(bytes, allowMalformed: false);
  } on FormatException {
    throw const MalformedException('invalid UTF-8');
  }
  for (final cp in text.runes) {
    if (_isDisallowedDisplayCodePoint(cp)) {
      throw MalformedException('disallowed control or BiDi code point U+${cp.toRadixString(16).toUpperCase().padLeft(4, '0')}');
    }
  }
  return text;
}

bool _isDisallowedDisplayCodePoint(int cp) {
  // Unicode General Category Cc (C0 controls, DEL, C1 controls) matching Rust `char::is_control()`.
  if ((cp >= 0x0000 && cp <= 0x001F) || (cp >= 0x007F && cp <= 0x009F)) return true;
  // BiDi overrides, isolates, and directional marks.
  if (cp >= 0x202A && cp <= 0x202E) return true;
  if (cp >= 0x2066 && cp <= 0x2069) return true;
  if (cp == 0x200E || cp == 0x200F || cp == 0x061C) return true;
  return false;
}

/// A per-recipient `kx1` sealed symmetric key wrap inside a hybrid-wrapped envelope.
final class RecipientKeyBox {
  RecipientKeyBox({required List<int> approverId, required List<int> keyBox})
    : approverId = _copyExact(approverId, 16, 'approverId'),
      keyBox = _copyExact(keyBox, agent1KeyBoxLength, 'keyBox');

  final Uint8List approverId;

  /// Exact `1,661 B` `kx1` sealed box wrapping the 32-byte symmetric key.
  final Uint8List keyBox;

  @override
  bool operator ==(Object other) =>
      other is RecipientKeyBox && constantTimeEquals(approverId, other.approverId) && constantTimeEquals(keyBox, other.keyBox);

  @override
  int get hashCode => Object.hash(Object.hashAll(approverId), Object.hashAll(keyBox));
}

/// A single-ciphertext hybrid-wrapped envelope: one AES-256-GCM body plus one
/// `kx1` key wrap per enrolled phone, guaranteeing every phone receives the exact
/// same ciphertext.
final class HybridEnvelope {
  HybridEnvelope({required List<int> bodyCt, required List<RecipientKeyBox> keyBoxes})
    : bodyCt = Uint8List.fromList(bodyCt),
      keyBoxes = List.unmodifiable(keyBoxes);

  final Uint8List bodyCt;
  final List<RecipientKeyBox> keyBoxes;

  @override
  bool operator ==(Object other) {
    if (other is! HybridEnvelope) return false;
    if (!constantTimeEquals(bodyCt, other.bodyCt) || keyBoxes.length != other.keyBoxes.length) return false;
    for (var i = 0; i < keyBoxes.length; i++) {
      if (keyBoxes[i] != other.keyBoxes[i]) return false;
    }
    return true;
  }

  @override
  int get hashCode => Object.hash(Object.hashAll(bodyCt), Object.hashAll(keyBoxes));
}

/// In-memory cache of expanded `sig1`/`sig2` and `kx1` private keys kept during
/// an unlocked session window so pure-Dart ML-DSA-87 / ML-KEM-1024 operations
/// skip repeated polynomial matrix expansion and NTT transforms.
///
/// Enforces a bounded [maxEntries] LRU capacity (default [defaultMaxEntries] = 32)
/// and an optional [idleTtl]: entries idle for longer are zeroized and evicted the
/// next time the cache is used, not by a timer. Call [lock] when locking the app or ending a biometric window
/// to zeroize every cached key immediately.
final class Agent1ExpandedKeyCache {
  Agent1ExpandedKeyCache({this.maxEntries = defaultMaxEntries, this.idleTtl, this.clock = DateTime.now}) {
    if (maxEntries < 1) throw ArgumentError.value(maxEntries, 'maxEntries', 'must be >= 1');
    if (idleTtl != null && idleTtl!.isNegative) {
      throw ArgumentError.value(idleTtl, 'idleTtl', 'must not be negative');
    }
  }

  /// Default upper bound on cached expanded PQ keys held in memory simultaneously.
  static const defaultMaxEntries = 32;

  final int maxEntries;
  final Duration? idleTtl;
  final DateTime Function() clock;
  final _entries = <({String kind, String id}), _CachedKeyEntry>{};
  int _lockGeneration = 0;

  /// Number of currently cached (non-expired) expanded keys.
  int get length {
    purgeExpired();
    return _entries.length;
  }

  bool hasSigningKey(String keyId) {
    purgeExpired();
    return _entries.containsKey((kind: 'sig', id: keyId));
  }

  bool hasKxKey(String keyId) {
    purgeExpired();
    return _entries.containsKey((kind: 'kx', id: keyId));
  }

  /// Zeroizes and evicts all entries whose idle age exceeds [idleTtl].
  void purgeExpired() {
    final ttl = idleTtl;
    if (ttl == null || _entries.isEmpty) return;
    final now = clock();
    final expired = <({String kind, String id})>[];
    for (final entry in _entries.entries) {
      if (now.difference(entry.value.lastUsed) > ttl) {
        expired.add(entry.key);
      }
    }
    for (final key in expired) {
      _entries.remove(key)?.dispose();
    }
  }

  void _evictIfFull() {
    while (_entries.length >= maxEntries) {
      final oldestKey = _entries.keys.first;
      _entries.remove(oldestKey)?.dispose();
    }
  }

  /// Expands and caches a 64-byte signing private key under [keyId], returning its public key.
  Future<Uint8List> unlockSigningKey({required String keyId, required SigSuite suite, required Uint8List privateKey}) async {
    purgeExpired();
    final gen = _lockGeneration;
    final expanded = await ExpandedSigPrivateKey.expand(privateKey, suite: suite);
    if (_lockGeneration != gen) {
      expanded.dispose();
      throw StateError('signing key "$keyId" unlock aborted because cache was locked');
    }
    final k = (kind: 'sig', id: keyId);
    _entries.remove(k)?.dispose();
    _evictIfFull();
    _entries[k] = _CachedKeyEntry(sigKey: expanded, lastUsed: clock());
    return Uint8List.fromList(expanded.publicKey);
  }

  /// Expands and caches a 96-byte `kx1` private key under [keyId], returning its public key.
  Future<Uint8List> unlockKxKey({required String keyId, required Uint8List privateKey}) async {
    purgeExpired();
    final gen = _lockGeneration;
    final expanded = await ExpandedKx1PrivateKey.expand(privateKey);
    if (_lockGeneration != gen) {
      expanded.dispose();
      throw StateError('kx1 key "$keyId" unlock aborted because cache was locked');
    }
    final k = (kind: 'kx', id: keyId);
    _entries.remove(k)?.dispose();
    _evictIfFull();
    _entries[k] = _CachedKeyEntry(kxKey: expanded, lastUsed: clock());
    return Uint8List.fromList(expanded.publicKey);
  }

  /// Returns the cached expanded signing key for [keyId], or throws [StateError] if locked/absent/expired.
  ExpandedSigPrivateKey requireSigningKey(String keyId) {
    purgeExpired();
    final k = (kind: 'sig', id: keyId);
    final entry = _entries.remove(k);
    final key = entry?.sigKey;
    if (key == null || key.isDisposed) throw StateError('signing key "$keyId" is not unlocked in cache');
    entry!.lastUsed = clock();
    _entries[k] = entry;
    return key;
  }

  /// Returns the cached expanded `kx1` key for [keyId], or throws [StateError] if locked/absent/expired.
  ExpandedKx1PrivateKey requireKxKey(String keyId) {
    purgeExpired();
    final k = (kind: 'kx', id: keyId);
    final entry = _entries.remove(k);
    final key = entry?.kxKey;
    if (key == null || key.isDisposed) throw StateError('kx1 key "$keyId" is not unlocked in cache');
    entry!.lastUsed = clock();
    _entries[k] = entry;
    return key;
  }

  /// Evicts and zeroizes a single cached key (signing and/or `kx1`) by [keyId].
  void evictKey(String keyId) {
    _entries.remove((kind: 'sig', id: keyId))?.dispose();
    _entries.remove((kind: 'kx', id: keyId))?.dispose();
  }

  /// Zeroizes and clears every cached expanded key.
  void lock() {
    _lockGeneration++;
    for (final entry in _entries.values) {
      entry.dispose();
    }
    _entries.clear();
  }
}

final class _CachedKeyEntry {
  _CachedKeyEntry({this.sigKey, this.kxKey, required this.lastUsed});

  final ExpandedSigPrivateKey? sigKey;
  final ExpandedKx1PrivateKey? kxKey;
  DateTime lastUsed;

  void dispose() {
    sigKey?.dispose();
    kxKey?.dispose();
  }
}

/// Decodes a `SignedEnvelope` (`u8(sig_suite) || lp(signature) || lp(body)`)
/// strictly without verifying the signature yet.
({SigSuite suite, Uint8List signature, Uint8List body}) decodeSignedEnvelope(List<int> bytes) {
  final r = ByteReader(bytes);
  final suite = SigSuite.fromWireByte(r.readU8('sig_suite'));
  final sig = _readLp(r, suite.signatureLength, 'signature');
  if (sig.length != suite.signatureLength) {
    throw MalformedException('signature is ${sig.length} bytes, expected ${suite.signatureLength}');
  }
  final body = _readLp(r, bytes.length, 'body');
  r.finish();
  return (suite: suite, signature: sig, body: body);
}

/// Signs [body] under [context] with [signingKey] ([suite]) and encodes
/// `u8(sig_suite) || lp(signature) || lp(body)`.
Future<Uint8List> encodeSignedEnvelope({
  required Uint8List signingKey,
  required SigSuite suite,
  required String context,
  required List<int> body,
  Uint8List? randomness,
}) async {
  final sig = await DualSig.sign(signingKey, body, context: context, suite: suite, randomness: randomness);
  return _frameSignedEnvelope(suite, sig, body);
}

/// Signs [body] under [context] with an already-expanded [ExpandedSigPrivateKey].
Future<Uint8List> encodeSignedEnvelopeExpanded({
  required ExpandedSigPrivateKey signingKey,
  required String context,
  required List<int> body,
  Uint8List? randomness,
}) async {
  final sig = await signingKey.sign(body, context: context, randomness: randomness);
  return _frameSignedEnvelope(signingKey.suite, sig, body);
}

Uint8List _frameSignedEnvelope(SigSuite suite, Uint8List sig, List<int> body) => concatBytes([u8(suite.toWireByte()), lp(sig), lp(body)]);

/// Verifies [envelope] under [publicKey] and [context], enforcing exact suite
/// equality and returning `(suite, body)`.
Future<({SigSuite suite, Uint8List body})> verifySignedEnvelope({
  required Uint8List publicKey,
  required String context,
  required List<int> envelope,
}) async {
  final (:suite, :signature, :body) = decodeSignedEnvelope(envelope);
  await _verifyDecodedEnvelope(publicKey: publicKey, suite: suite, signature: signature, body: body, context: context);
  return (suite: suite, body: body);
}

/// Verifies an already-decoded `SignedEnvelope` without decoding it a second time.
Future<void> _verifyDecodedEnvelope({
  required Uint8List publicKey,
  required SigSuite suite,
  required Uint8List signature,
  required Uint8List body,
  required String context,
}) async {
  if (SigSuite.fromPublicKeyLength(publicKey.length) != suite) {
    throw const MalformedException('public key suite does not match envelope sig_suite');
  }
  final ok = await DualSig.verify(publicKey, body, signature, context: context);
  if (!ok) throw const CorruptedException('signature verification failed');
}

// ─── Internal encoding, hashing & hybrid-wrap helpers ──────────────────────

Uint8List _sha256(List<int> data) => Uint8List.fromList(hash.sha256.convert(data).bytes);

Uint8List _sha512(List<int> data) => Uint8List.fromList(hash.sha512.convert(data).bytes);

Uint8List _hmacSha256(List<int> key, List<int> data) => Uint8List.fromList(hash.Hmac(hash.sha256, key).convert(data).bytes);

Uint8List _copyExact(List<int> bytes, int length, String what) => copyBytes(requireLength(bytes, length, what));

Uint8List _requireSigPublicKey(SigSuite suite, List<int> bytes, String what) {
  final pk = _copyExact(bytes, suite.publicKeyLength, what);
  if (!isStrictEd25519Point(Uint8List.sublistView(pk, pk.length - 32))) {
    throw MalformedException('$what: Ed25519 public key fails strict point rule');
  }
  return pk;
}

Uint8List _readLp(ByteReader r, int maxLen, String what) {
  final n = r.readU32('$what length');
  if (n > maxLen) throw MalformedException('$what is $n bytes, max $maxLen');
  return r.read(n, what);
}

Uint8List _readLp16(ByteReader r, int maxLen, String what) {
  final n = r.readU16('$what length');
  if (n > maxLen) throw MalformedException('$what is $n bytes, max $maxLen');
  return r.read(n, what);
}

Uint8List _asciiBytes(String text, int maxBytes, String what, {bool allowEmpty = false}) {
  if (!allowEmpty && text.isEmpty) throw MalformedException('$what must not be empty');
  if (text.length > maxBytes) throw MalformedException('$what is ${text.length} bytes, max $maxBytes');
  final out = Uint8List(text.length);
  for (var i = 0; i < text.length; i++) {
    final c = text.codeUnitAt(i);
    if (c > 0x7f) throw MalformedException('$what must be ASCII');
    out[i] = c;
  }
  return out;
}

String _decodeAscii(List<int> bytes, int maxBytes, String what, {bool allowEmpty = false}) {
  if (!allowEmpty && bytes.isEmpty) throw MalformedException('$what must not be empty');
  if (bytes.length > maxBytes) throw MalformedException('$what is ${bytes.length} bytes, max $maxBytes');
  for (final b in bytes) {
    if (b > 0x7f) throw MalformedException('$what must be ASCII');
  }
  return String.fromCharCodes(bytes);
}

/// Validates an exact `https://host[:port]` server origin: printable ASCII only
/// (no control characters or whitespace), `https://` scheme, non-empty host,
/// no userinfo, no non-root path, no query, and no fragment.
Uint8List _validateServerOrigin(String origin, String what) {
  final bytes = _asciiBytes(origin, 255, what);
  for (final b in bytes) {
    if (b <= 0x20 || b == 0x7f) {
      throw MalformedException('$what contains control or whitespace character');
    }
  }
  if (!origin.startsWith('https://')) {
    throw MalformedException('$what must start with https://');
  }
  final uri = Uri.tryParse(origin);
  if (uri == null ||
      uri.scheme != 'https' ||
      uri.host.isEmpty ||
      uri.userInfo.isNotEmpty ||
      (uri.path.isNotEmpty && uri.path != '/') ||
      uri.hasQuery ||
      uri.hasFragment) {
    throw MalformedException('$what must be an exact https://host[:port] origin');
  }
  return bytes;
}

bool _isAllZero(List<int> bytes) {
  var acc = 0;
  for (final b in bytes) {
    acc |= b;
  }
  return acc == 0;
}

int _compareBytes(List<int> a, List<int> b) {
  final minLen = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < minLen; i++) {
    final diff = a[i] - b[i];
    if (diff != 0) return diff;
  }
  return a.length - b.length;
}

Uint8List _hybridKeyAad(List<int> accountId, List<int> runnerId, List<int> requestId, List<int> approverId, List<int> bodyHash) =>
    concatBytes([accountId, runnerId, requestId, approverId, bodyHash]);

Uint8List _bodyAad(String prefix, List<int> accountId, List<int> runnerId, List<int> requestId) =>
    concatBytes([label(prefix), accountId, runnerId, requestId]);

Future<HybridEnvelope> _sealHybrid({
  required String bodyAadPrefix,
  required String keyBoxContext,
  required List<int> accountId,
  required List<int> runnerId,
  required List<int> requestId,
  required Uint8List paddedPlaintext,
  required List<({Uint8List approverId, Uint8List kxPk})> recipients,
}) async {
  if (recipients.isEmpty || recipients.length > agent1MaxApprovers) {
    throw MalformedException('invalid hybrid recipient count ${recipients.length}');
  }
  final symKey = randomBytes(32);
  try {
    final aadBody = _bodyAad(bodyAadPrefix, accountId, runnerId, requestId);
    final sealed = await aesGcmEncrypt(symKey, paddedPlaintext, aad: aadBody);
    final bodyCt = concatBytes([sealed.nonce, sealed.ct]);
    final bodyHash = _sha256(bodyCt);
    final keyBoxes = <RecipientKeyBox>[];
    for (final r in recipients) {
      final aadKey = _hybridKeyAad(accountId, runnerId, requestId, r.approverId, bodyHash);
      final keyBox = await sb.sealBox(r.kxPk, symKey, context: keyBoxContext, aad: aadKey);
      keyBoxes.add(RecipientKeyBox(approverId: r.approverId, keyBox: keyBox));
    }
    return HybridEnvelope(bodyCt: bodyCt, keyBoxes: keyBoxes);
  } finally {
    wipe(symKey);
  }
}

Future<Uint8List> _openHybrid({
  required String bodyAadPrefix,
  required String keyBoxContext,
  required int expectedBodyCtLength,
  required List<int> accountId,
  required List<int> runnerId,
  required List<int> requestId,
  required List<int> approverId,
  required List<int> bodyCt,
  required List<int> keyBox,
  Uint8List? approverKxSk,
  ExpandedKx1PrivateKey? expandedKxSk,
}) async {
  if (bodyCt.length != expectedBodyCtLength || keyBox.length != agent1KeyBoxLength) {
    throw MalformedException(
      'hybrid envelope lengths (${bodyCt.length}, ${keyBox.length}) do not match ($expectedBodyCtLength, $agent1KeyBoxLength)',
    );
  }
  requireLength(accountId, 16, 'accountId');
  requireLength(runnerId, 16, 'runnerId');
  requireLength(requestId, 16, 'requestId');
  requireLength(approverId, 16, 'approverId');
  final bodyBytes = bodyCt is Uint8List ? bodyCt : Uint8List.fromList(bodyCt);
  final keyBoxBytes = keyBox is Uint8List ? keyBox : Uint8List.fromList(keyBox);
  final bodyHash = _sha256(bodyBytes);
  final aadKey = _hybridKeyAad(accountId, runnerId, requestId, approverId, bodyHash);
  final Uint8List symKey;
  if (expandedKxSk != null) {
    symKey = await sb.openBoxExpanded(keyBoxBytes, expandedKxSk, context: keyBoxContext, aad: aadKey);
  } else {
    symKey = await sb.openBox(keyBoxBytes, approverKxSk!, context: keyBoxContext, aad: aadKey);
  }
  try {
    requireLength(symKey, 32, 'unwrapped symmetric key');
    final aadBody = _bodyAad(bodyAadPrefix, accountId, runnerId, requestId);
    try {
      return await aesGcmDecrypt(symKey, Uint8List.sublistView(bodyBytes, 0, 12), Uint8List.sublistView(bodyBytes, 12), aad: aadBody);
    } on AesGcmAuthError {
      throw const CorruptedException('AES-256-GCM authentication failed');
    }
  } finally {
    wipe(symKey);
  }
}
