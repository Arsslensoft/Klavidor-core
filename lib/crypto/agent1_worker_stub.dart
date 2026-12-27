// Inline fallback for platforms without `dart:isolate` (dart2wasm). Still caches
// pre-expanded ML-DSA / ML-KEM NTT keys during the unlocked session window and
// zeroizes them on [lock] or [dispose].

library;

import 'dart:typed_data';

import 'account/agent1.dart' as a1;
import 'account/agent1.dart';
import 'account/kx1.dart';
import 'account/sealed_box.dart' as sb;
import 'account/sig1.dart';
import 'account/sig2.dart';

/// Persistent worker executing `agent1` PQ crypto with an in-memory expanded key
/// cache. On platforms without isolates (dart2wasm) this runs inline.
final class Agent1CryptoWorker {
  Agent1CryptoWorker({
    int maxEntries = Agent1ExpandedKeyCache.defaultMaxEntries,
    Duration? idleTtl,
  }) : _cache = Agent1ExpandedKeyCache(maxEntries: maxEntries, idleTtl: idleTtl);

  final Agent1ExpandedKeyCache _cache;
  bool _disposed = false;

  void _checkAlive() {
    if (_disposed) throw StateError('Agent1CryptoWorker has been disposed');
  }

  /// No-op on platforms without isolates; validates that the worker is not disposed.
  Future<void> warmUp() async {
    _checkAlive();
  }

  /// Expands and caches a 64-byte signing private key under [keyId], returning its public key.
  Future<Uint8List> unlockSigningKey({
    required String keyId,
    SigSuite suite = SigSuite.sig2,
    required Uint8List privateKey,
  }) async {
    _checkAlive();
    return _cache.unlockSigningKey(keyId: keyId, suite: suite, privateKey: privateKey);
  }

  /// Expands and caches a 96-byte `kx1` private key under [keyId], returning its public key.
  Future<Uint8List> unlockKxKey({required String keyId, required Uint8List privateKey}) async {
    _checkAlive();
    return _cache.unlockKxKey(keyId: keyId, privateKey: privateKey);
  }

  /// Evicts and zeroizes one cached key by [keyId].
  Future<void> evictKey(String keyId) async {
    _checkAlive();
    _cache.evictKey(keyId);
  }

  /// Zeroizes and clears every cached expanded key (e.g. on app lock or biometric timeout).
  Future<void> lock() async {
    _cache.lock();
  }

  /// Zeroizes every cached key and releases worker resources.
  Future<void> dispose() async {
    _disposed = true;
    _cache.lock();
  }

  /// Signs [message] under [context] using the cached expanded signing key [keyId].
  Future<Uint8List> sign({
    required String keyId,
    required String context,
    required List<int> message,
    Uint8List? randomness,
  }) async {
    _checkAlive();
    return _cache.requireSigningKey(keyId).sign(message, context: context, randomness: randomness);
  }

  /// Verifies a `sig1`/`sig2` signature over [message] under [context].
  Future<bool> verify({
    required Uint8List publicKey,
    required String context,
    required List<int> message,
    required Uint8List signature,
  }) async {
    _checkAlive();
    return DualSig.verify(publicKey, message, signature, context: context);
  }

  /// Seals [plaintext] to [publicKey] under [context] and [aad].
  Future<Uint8List> sealBox({
    required Uint8List publicKey,
    required String context,
    List<int> aad = const [],
    required List<int> plaintext,
  }) async {
    _checkAlive();
    return sb.sealBox(publicKey, plaintext, context: context, aad: aad);
  }

  /// Opens [box] using the cached expanded `kx1` private key [keyId].
  Future<Uint8List> openBox({
    required String keyId,
    required String context,
    List<int> aad = const [],
    required Uint8List box,
  }) async {
    _checkAlive();
    return sb.openBoxExpanded(box, _cache.requireKxKey(keyId), context: context, aad: aad);
  }

  /// Opens and verifies an `AgentRequest` using the cached expanded approver `kx1` key.
  Future<({AgentRequestBody body, Uint8List bodyHash})> openRequest({
    required String approverKxKeyId,
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> requestId,
    required List<int> approverId,
    required Uint8List runnerSigPk,
    required List<int> bodyCt,
    required List<int> keyBox,
  }) async {
    _checkAlive();
    return AgentRequestBody.openExpanded(
      accountId: accountId,
      runnerId: runnerId,
      requestId: requestId,
      approverId: approverId,
      approverKxSk: _cache.requireKxKey(approverKxKeyId),
      runnerSigPk: runnerSigPk,
      bodyCt: bodyCt,
      keyBox: keyBox,
    );
  }

  /// Signs and seals an [AgentReleaseBody] (`34,397 B`) using the cached expanded approver key.
  Future<Uint8List> sealRelease({
    required String approverSigKeyId,
    required AgentReleaseBody release,
    required Uint8List oneTimeKx1PublicKey,
    Uint8List? sigRandomness,
  }) async {
    _checkAlive();
    return release.sealExpanded(
      approverSigKey: _cache.requireSigningKey(approverSigKeyId),
      oneTimeKx1PublicKey: oneTimeKx1PublicKey,
      sigRandomness: sigRandomness,
    );
  }

  /// Signs and seals a [RunnerControlBody] (`9,821 B`) using the cached expanded signing key.
  Future<Uint8List> sealControl({
    required String signingKeyId,
    required RunnerControlBody control,
    required Uint8List runnerKxPk,
    Uint8List? sigRandomness,
  }) async {
    _checkAlive();
    return control.sealExpanded(
      signingKey: _cache.requireSigningKey(signingKeyId),
      runnerKxPk: runnerKxPk,
      sigRandomness: sigRandomness,
    );
  }

  /// Opens and verifies an `AgentNotice` using the cached expanded approver `kx1` key.
  Future<AgentNoticeBody> openNotice({
    required String approverKxKeyId,
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> requestId,
    required List<int> approverId,
    required Uint8List runnerSigPk,
    required List<int> bodyCt,
    required List<int> keyBox,
  }) async {
    _checkAlive();
    return AgentNoticeBody.openExpanded(
      accountId: accountId,
      runnerId: runnerId,
      requestId: requestId,
      approverId: approverId,
      approverKxSk: _cache.requireKxKey(approverKxKeyId),
      runnerSigPk: runnerSigPk,
      bodyCt: bodyCt,
      keyBox: keyBox,
    );
  }

  /// Signs an [AgentVaultEnvelope] under `"agent-vault-state"` using the cached expanded key.
  Future<Uint8List> signVaultEnvelope({
    required String approverSigKeyId,
    required AgentVaultEnvelope envelope,
    Uint8List? randomness,
  }) async {
    _checkAlive();
    return envelope.signExpanded(_cache.requireSigningKey(approverSigKeyId), randomness: randomness);
  }

  /// Signs and seals a [CapabilityManifestBody] using the cached expanded key.
  Future<Uint8List> sealCapabilityManifest({
    required String approverSigKeyId,
    required CapabilityManifestBody manifest,
    required Uint8List runnerKxPk,
    Uint8List? sigRandomness,
  }) async {
    _checkAlive();
    return manifest.sealBoxExpanded(
      approverSigKey: _cache.requireSigningKey(approverSigKeyId),
      runnerKxPk: runnerKxPk,
      sigRandomness: sigRandomness,
    );
  }

  /// Checkpoint-signs a hash-chained batch of [AuditReceiptBody] records using the cached expanded key.
  Future<Uint8List> signReceiptBatch({
    required String approverSigKeyId,
    required List<AuditReceiptBody> receipts,
    Uint8List? randomness,
  }) async {
    _checkAlive();
    return signReceiptBatchExpanded(
      approverSigKey: _cache.requireSigningKey(approverSigKeyId),
      receipts: receipts,
      randomness: randomness,
    );
  }

  /// Generates a complete split approver key bundle (`approver_sig`, `lease_sig`, `approver_kx`).
  Future<
    ({
      Uint8List approverSigSk,
      Uint8List approverSigPk,
      Uint8List leaseSigSk,
      Uint8List leaseSigPk,
      Uint8List approverKxSk,
      Uint8List approverKxPk,
    })
  >
  generateApproverKeys({SigSuite sigSuite = SigSuite.sig2}) async {
    _checkAlive();
    final approverSig = sigSuite == SigSuite.sig2 ? await Sig2.generate() : await Sig1.generate();
    final leaseSig = sigSuite == SigSuite.sig2 ? await Sig2.generate() : await Sig1.generate();
    final approverKx = await Kx1.generate();
    return (
      approverSigSk: approverSig.privateKey,
      approverSigPk: approverSig.publicKey,
      leaseSigSk: leaseSig.privateKey,
      leaseSigPk: leaseSig.publicKey,
      approverKxSk: approverKx.privateKey,
      approverKxPk: approverKx.publicKey,
    );
  }

  /// Verifies a genesis or QR-paired `ApproverSetSigned` envelope.
  Future<({ApproverSetBody body, Uint8List bodyHash})> verifyInitialApproverSet(List<int> signed) async {
    _checkAlive();
    return a1.verifyInitialApproverSet(signed);
  }

  /// Verifies a hash-chained `ApproverSetSigned` update against [current].
  Future<({ApproverSetBody body, Uint8List bodyHash})> verifyNextApproverSet({
    required ApproverSetBody current,
    required List<int> currentHash,
    required List<int> nextSigned,
  }) async {
    _checkAlive();
    return a1.verifyNextApproverSet(current: current, currentHash: currentHash, nextSigned: nextSigned);
  }

  /// Candidate Phone 2 signs and MACs its [ApproverEntry] (`agent1/enroll-phone`).
  Future<({Uint8List entryBytes, Uint8List signature, Uint8List mac})> signEnrollCandidate({
    required ApproverEntry entry,
    required Uint8List candidateApproverSk,
    required List<int> kEnroll,
    Uint8List? randomness,
  }) async {
    _checkAlive();
    return a1.signEnrollCandidate(
      entry: entry,
      candidateApproverSk: candidateApproverSk,
      kEnroll: kEnroll,
      randomness: randomness,
    );
  }

  /// Phone 1 verifies Phone 2's enrollment blob (`agent1/enroll-phone`).
  Future<ApproverEntry> verifyEnrollCandidate({
    required List<int> entryBytes,
    required List<int> signature,
    required List<int> mac,
    required List<int> kEnroll,
    required List<int> expectedPkHash,
  }) async {
    _checkAlive();
    return a1.verifyEnrollCandidate(
      entryBytes: entryBytes,
      signature: signature,
      mac: mac,
      kEnroll: kEnroll,
      expectedPkHash: expectedPkHash,
    );
  }

  /// Verifies a runner's `RunnerPairCommit` MAC and `sig2` signature (`agent1/pair`).
  Future<RunnerPairCommitBody> verifyRunnerPairCommit({
    required List<int> bodyBytes,
    required List<int> runnerSig,
    required List<int> runnerMac,
    required List<int> kPairRunner,
  }) async {
    _checkAlive();
    return RunnerPairCommitBody.verifyWithMac(
      bodyBytes: bodyBytes,
      runnerSig: runnerSig,
      runnerMac: runnerMac,
      kPairRunner: kPairRunner,
    );
  }
}
