// `agent1` approver lifecycle, phone-signed vault envelopes (`"agent-vault-state"`),
// `AgentStateManifest` anti-spoofing helper, and zero-secret `CapabilityManifest`
// sync containers (`docs/agent-access.md` §§3, 7.1–7.2).

part of 'agent1.dart';

/// One enrolled mobile phone inside [ApproverSetBody] (§3.2).
final class ApproverEntry {
  ApproverEntry({
    required List<int> approverId,
    required List<int> deviceId,
    required this.sigSuite,
    required List<int> approverSigPk,
    required List<int> leaseSigPk,
    this.kxSuite = KxSuite.kx1,
    required List<int> approverKxPk,
    required this.deviceLabel,
    required this.enrolledAt,
  }) : approverId = _copyExact(approverId, 16, 'approverId'),
       deviceId = _copyExact(deviceId, 16, 'deviceId'),
       approverSigPk = _requireSigPublicKey(sigSuite, approverSigPk, 'approverSigPk'),
       leaseSigPk = _requireSigPublicKey(sigSuite, leaseSigPk, 'leaseSigPk'),
       approverKxPk = _copyExact(approverKxPk, Kx1.publicKeyLength, 'approverKxPk') {
    if (constantTimeEquals(this.approverSigPk, this.leaseSigPk)) {
      throw const MalformedException('approverSigPk and leaseSigPk must be distinct keys');
    }
    final labelBytes = utf8.encode(deviceLabel);
    if (labelBytes.isEmpty) throw const MalformedException('deviceLabel must not be empty');
    validatePrintableUtf8(labelBytes, 64);
  }

  final Uint8List approverId;
  final Uint8List deviceId;
  final SigSuite sigSuite;

  /// Biometric-gated hardware signing public key.
  final Uint8List approverSigPk;

  /// App-unlock-gated (non-biometric) signing public key authorized ONLY for lease/stop.
  final Uint8List leaseSigPk;

  final KxSuite kxSuite;
  final Uint8List approverKxPk;
  final String deviceLabel;
  final int enrolledAt;

  Uint8List encode() {
    final out = BytesBuilder(copy: false);
    encodeInto(out);
    return out.takeBytes();
  }

  void encodeInto(BytesBuilder out) {
    final labelBytes = utf8.encode(deviceLabel);
    if (labelBytes.isEmpty) throw const MalformedException('deviceLabel must not be empty');
    validatePrintableUtf8(labelBytes, 64);
    out
      ..add(approverId)
      ..add(deviceId)
      ..addByte(sigSuite.toWireByte())
      ..add(lp(approverSigPk))
      ..add(lp(leaseSigPk))
      ..addByte(kxSuite.toWireByte())
      ..add(lp(approverKxPk))
      ..add(lp16(labelBytes))
      ..add(i64be(enrolledAt));
  }

  static ApproverEntry fromBytes(List<int> bytes) {
    final r = ByteReader(bytes);
    final entry = decodeFrom(r);
    r.finish();
    return entry;
  }

  static ApproverEntry decodeFrom(ByteReader r) {
    final approverId = r.read(16, 'approver_id');
    final deviceId = r.read(16, 'device_id');
    final sigSuite = SigSuite.fromWireByte(r.readU8('sig_suite'));
    final approverSigPk = _requireSigPublicKey(sigSuite, _readLp(r, sigSuite.publicKeyLength, 'approver_sig_pk'), 'approver_sig_pk');
    final leaseSigPk = _requireSigPublicKey(sigSuite, _readLp(r, sigSuite.publicKeyLength, 'lease_sig_pk'), 'lease_sig_pk');
    final kxSuite = KxSuite.fromWireByte(r.readU8('kx_suite'));
    final approverKxPk = _copyExact(_readLp(r, Kx1.publicKeyLength, 'approver_kx_pk'), Kx1.publicKeyLength, 'approver_kx_pk');
    final labelBytes = _readLp16(r, 64, 'device_label');
    if (labelBytes.isEmpty) throw const MalformedException('device_label must not be empty');
    final deviceLabel = validatePrintableUtf8(labelBytes, 64);
    final enrolledAt = r.readI64('enrolled_at');
    return ApproverEntry(
      approverId: approverId,
      deviceId: deviceId,
      sigSuite: sigSuite,
      approverSigPk: approverSigPk,
      leaseSigPk: leaseSigPk,
      kxSuite: kxSuite,
      approverKxPk: approverKxPk,
      deviceLabel: deviceLabel,
      enrolledAt: enrolledAt,
    );
  }

  @override
  bool operator ==(Object other) =>
      other is ApproverEntry &&
      constantTimeEquals(approverId, other.approverId) &&
      constantTimeEquals(deviceId, other.deviceId) &&
      sigSuite == other.sigSuite &&
      constantTimeEquals(approverSigPk, other.approverSigPk) &&
      constantTimeEquals(leaseSigPk, other.leaseSigPk) &&
      kxSuite == other.kxSuite &&
      constantTimeEquals(approverKxPk, other.approverKxPk) &&
      deviceLabel == other.deviceLabel &&
      enrolledAt == other.enrolledAt;

  @override
  int get hashCode => Object.hash(
    Object.hashAll(approverId),
    Object.hashAll(deviceId),
    sigSuite,
    Object.hashAll(approverSigPk),
    Object.hashAll(leaseSigPk),
    kxSuite,
    Object.hashAll(approverKxPk),
    deviceLabel,
    enrolledAt,
  );
}

/// Hash-chained, epoch-monotone set of active enrolled phones + permanent revoked tombstones (§3.2).
final class ApproverSetBody {
  ApproverSetBody({
    required this.sigSuite,
    required List<int> accountId,
    required this.accountKeyVersion,
    required this.approverEpoch,
    required List<int> prevApproverSetHash,
    required List<int> signerApproverId,
    required List<ApproverEntry> active,
    required List<List<int>> revoked,
    required this.issuedAt,
  }) : accountId = _copyExact(accountId, 16, 'accountId'),
       prevApproverSetHash = _copyExact(prevApproverSetHash, 32, 'prevApproverSetHash'),
       signerApproverId = _copyExact(signerApproverId, 16, 'signerApproverId'),
       active = List.unmodifiable(active),
       revoked = List.unmodifiable([for (final id in revoked) _copyExact(id, 16, 'revokedApproverId')]);

  final SigSuite sigSuite;
  final Uint8List accountId;
  final int accountKeyVersion;
  final int approverEpoch;
  final Uint8List prevApproverSetHash;
  final Uint8List signerApproverId;
  final List<ApproverEntry> active;
  final List<Uint8List> revoked;
  final int issuedAt;

  /// Checks structural invariants (sorting, uniqueness, disjointness, epoch-1 genesis hash).
  void validate() {
    if (accountKeyVersion < 0 || accountKeyVersion > 0xffffffff) {
      throw MalformedException('invalid accountKeyVersion $accountKeyVersion');
    }
    if (approverEpoch < 1 || active.isEmpty || active.length > agent1MaxApprovers || revoked.length > agent1MaxTombstones) {
      throw const MalformedException('invalid approver set epoch or counts');
    }
    final prevZero = _isAllZero(prevApproverSetHash);
    if (approverEpoch == 1 && !prevZero) {
      throw const MalformedException('epoch 1 prevApproverSetHash must be all zeros');
    }
    if (approverEpoch > 1 && prevZero) {
      throw const MalformedException('epoch > 1 prevApproverSetHash must be non-zero');
    }
    // Active entries sorted strictly ascending by approverId.
    for (var i = 1; i < active.length; i++) {
      if (_compareBytes(active[i - 1].approverId, active[i].approverId) >= 0) {
        throw const MalformedException('active approvers must be strictly sorted ascending by approverId');
      }
    }
    // Revoked tombstones sorted strictly ascending and disjoint from active approvers.
    for (var i = 1; i < revoked.length; i++) {
      if (_compareBytes(revoked[i - 1], revoked[i]) >= 0) {
        throw const MalformedException('revoked tombstones must be strictly sorted ascending');
      }
    }
    for (final revId in revoked) {
      if (findActive(revId) != null) {
        throw const MalformedException('revoked approver cannot also be active');
      }
    }
    if (approverEpoch == 1 && findActive(signerApproverId) == null) {
      throw const MalformedException('epoch 1 signerApproverId must be active');
    }
  }

  Uint8List encode() {
    validate();
    final out = BytesBuilder(copy: false)
      ..addByte(agent1ProtocolVersion)
      ..addByte(sigSuite.toWireByte())
      ..add(accountId)
      ..add(u32be(accountKeyVersion))
      ..add(u64be(approverEpoch))
      ..add(prevApproverSetHash)
      ..add(signerApproverId)
      ..add(u16be(active.length));
    for (final entry in active) {
      entry.encodeInto(out);
    }
    out.add(u16be(revoked.length));
    for (final id in revoked) {
      out.add(id);
    }
    out.add(i64be(issuedAt));
    return out.takeBytes();
  }

  static ApproverSetBody decode(List<int> bytes) {
    final r = ByteReader(bytes);
    if (r.readU8('version') != agent1ProtocolVersion) {
      throw const MalformedException('unsupported ApproverSetBody version');
    }
    final sigSuite = SigSuite.fromWireByte(r.readU8('sig_suite'));
    final accountId = r.read(16, 'account_id');
    final accountKeyVersion = r.readU32('account_key_version');
    final approverEpoch = r.readU64('approver_epoch');
    final prevApproverSetHash = r.read(32, 'prev_approver_set_hash');
    final signerApproverId = r.read(16, 'signer_approver_id');
    final activeCount = r.readU16('active_count');
    if (activeCount == 0 || activeCount > agent1MaxApprovers) {
      throw MalformedException('invalid active approver count $activeCount');
    }
    final active = <ApproverEntry>[for (var i = 0; i < activeCount; i++) ApproverEntry.decodeFrom(r)];
    final revokedCount = r.readU16('revoked_count');
    if (revokedCount > agent1MaxTombstones) {
      throw MalformedException('invalid revoked tombstone count $revokedCount');
    }
    final revoked = <Uint8List>[for (var i = 0; i < revokedCount; i++) r.read(16, 'revoked_approver_id')];
    final issuedAt = r.readI64('issued_at');
    r.finish();
    final body = ApproverSetBody(
      sigSuite: sigSuite,
      accountId: accountId,
      accountKeyVersion: accountKeyVersion,
      approverEpoch: approverEpoch,
      prevApproverSetHash: prevApproverSetHash,
      signerApproverId: signerApproverId,
      active: active,
      revoked: revoked,
      issuedAt: issuedAt,
    );
    body.validate();
    return body;
  }

  /// SHA-256 of the canonical [ApproverSetBody] bytes (used as `prev_approver_set_hash`).
  Uint8List bodyHash() => _sha256(encode());

  /// Looks up an active approver by [approverId].
  ApproverEntry? findActive(List<int> approverId) {
    if (approverId.length != 16) return null;
    for (final entry in active) {
      if (constantTimeEquals(entry.approverId, approverId)) return entry;
    }
    return null;
  }

  /// Signs this [ApproverSetBody] with [signerKey] (`approver_sig`, context `"agent-approver-set"`).
  Future<Uint8List> sign(Uint8List signerKey, {Uint8List? randomness}) => encodeSignedEnvelope(
    signingKey: signerKey,
    suite: sigSuite,
    context: SignContext.agentApproverSet,
    body: encode(),
    randomness: randomness,
  );

  /// Signs this [ApproverSetBody] with an already-expanded [ExpandedSigPrivateKey].
  Future<Uint8List> signExpanded(ExpandedSigPrivateKey signerKey, {Uint8List? randomness}) {
    if (signerKey.suite != sigSuite) throw const MalformedException('signing key suite mismatch');
    return encodeSignedEnvelopeExpanded(
      signingKey: signerKey,
      context: SignContext.agentApproverSet,
      body: encode(),
      randomness: randomness,
    );
  }

  @override
  bool operator ==(Object other) {
    if (other is! ApproverSetBody) return false;
    if (sigSuite != other.sigSuite ||
        !constantTimeEquals(accountId, other.accountId) ||
        accountKeyVersion != other.accountKeyVersion ||
        approverEpoch != other.approverEpoch ||
        !constantTimeEquals(prevApproverSetHash, other.prevApproverSetHash) ||
        !constantTimeEquals(signerApproverId, other.signerApproverId) ||
        issuedAt != other.issuedAt ||
        active.length != other.active.length ||
        revoked.length != other.revoked.length) {
      return false;
    }
    for (var i = 0; i < active.length; i++) {
      if (active[i] != other.active[i]) return false;
    }
    for (var i = 0; i < revoked.length; i++) {
      if (!constantTimeEquals(revoked[i], other.revoked[i])) return false;
    }
    return true;
  }

  @override
  int get hashCode => Object.hash(
    sigSuite,
    Object.hashAll(accountId),
    accountKeyVersion,
    approverEpoch,
    Object.hashAll(prevApproverSetHash),
    Object.hashAll(signerApproverId),
    Object.hashAll(active),
    Object.hashAll([for (final r in revoked) Object.hashAll(r)]),
    issuedAt,
  );
}

/// Verifies a genesis (`approver_epoch == 1`) or QR-paired `ApproverSetSigned` envelope
/// against the signer's own key inside the active set, returning `(body, bodyHash)`.
Future<({ApproverSetBody body, Uint8List bodyHash})> verifyInitialApproverSet(List<int> signed) async {
  final (suite: outerSuite, :signature, body: bodyBytes) = decodeSignedEnvelope(signed);
  final body = ApproverSetBody.decode(bodyBytes);
  if (outerSuite != body.sigSuite) {
    throw const MalformedException('outer sig_suite does not match ApproverSetBody sig_suite');
  }
  final signer = body.findActive(body.signerApproverId);
  if (signer == null) {
    throw const CorruptedException('signer_approver_id not active in ApproverSet');
  }
  await _verifyDecodedEnvelope(
    publicKey: signer.approverSigPk,
    suite: outerSuite,
    signature: signature,
    body: bodyBytes,
    context: SignContext.agentApproverSet,
  );
  return (body: body, bodyHash: _sha256(bodyBytes));
}

/// Verifies a hash-chained `ApproverSetSigned` update against a runner's currently pinned
/// `(current, currentHash)`, enforcing:
/// - same `accountId` and `accountKeyVersion`,
/// - strictly consecutive `approverEpoch == current.approverEpoch + 1`,
/// - `prevApproverSetHash == currentHash`,
/// - `signerApproverId` active in [current] with valid `approver_sig` signature,
/// - monotonic tombstone superset (`current.revoked ⊆ next.revoked`) disjoint from `next.active`.
Future<({ApproverSetBody body, Uint8List bodyHash})> verifyNextApproverSet({
  required ApproverSetBody current,
  required List<int> currentHash,
  required List<int> nextSigned,
}) async {
  requireLength(currentHash, 32, 'currentHash');
  final (suite: outerSuite, :signature, body: bodyBytes) = decodeSignedEnvelope(nextSigned);
  final next = ApproverSetBody.decode(bodyBytes);
  if (outerSuite != next.sigSuite) {
    throw const MalformedException('outer sig_suite does not match ApproverSetBody sig_suite');
  }
  if (!constantTimeEquals(next.accountId, current.accountId) ||
      next.accountKeyVersion != current.accountKeyVersion ||
      next.approverEpoch != current.approverEpoch + 1 ||
      !constantTimeEquals(next.prevApproverSetHash, currentHash)) {
    throw const CorruptedException('ApproverSet chain mismatch or non-consecutive epoch');
  }
  final signer = current.findActive(next.signerApproverId);
  if (signer == null) {
    throw const CorruptedException('next ApproverSet signer is not active in current set');
  }
  await _verifyDecodedEnvelope(
    publicKey: signer.approverSigPk,
    suite: outerSuite,
    signature: signature,
    body: bodyBytes,
    context: SignContext.agentApproverSet,
  );

  // Tombstones are permanent: every previously revoked approver must remain revoked,
  // and every active approver removed from `current.active` must appear in `next.revoked`.
  for (final oldRevoked in current.revoked) {
    final stillRevoked = next.revoked.any((r) => constantTimeEquals(r, oldRevoked));
    if (!stillRevoked) {
      throw const CorruptedException('ApproverSet attempts to resurrect a revoked approver tombstone');
    }
  }
  for (final oldActive in current.active) {
    final stillActive = next.active.any((e) => constantTimeEquals(e.approverId, oldActive.approverId));
    if (!stillActive) {
      final tombstoned = next.revoked.any((r) => constantTimeEquals(r, oldActive.approverId));
      if (!tombstoned) {
        throw const CorruptedException('ApproverSet dropped an active approver without adding a permanent tombstone');
      }
    }
  }
  return (body: next, bodyHash: _sha256(bodyBytes));
}

Uint8List _approverBoxAad(List<int> accountId, List<int> runnerId, int approverEpoch) {
  requireLength(accountId, 16, 'accountId');
  requireLength(runnerId, 16, 'runnerId');
  return concatBytes([accountId, runnerId, u64be(approverEpoch)]);
}

/// Seals an `ApproverSetSigned` to a runner's static `kx1` public key (`ApproverSetBox`, §2.3).
Future<Uint8List> sealApproverSetBox({
  required Uint8List runnerKxPk,
  required List<int> accountId,
  required List<int> runnerId,
  required int approverEpoch,
  required List<int> approverSetSigned,
  Uint8List? mlKemMessage,
  Uint8List? ephemeralSecret,
  Uint8List? nonce,
}) async {
  if (approverSetSigned.length + agent1SealedBoxOverhead > agent1MaxApproverSetBoxLength) {
    throw const MalformedException('ApproverSetSigned exceeds max box length');
  }
  final aad = _approverBoxAad(accountId, runnerId, approverEpoch);
  return sb.sealBox(
    runnerKxPk,
    approverSetSigned,
    context: sb.SealContext.agentApproverBox,
    aad: aad,
    mlKemMessage: mlKemMessage,
    ephemeralSecret: ephemeralSecret,
    nonce: nonce,
  );
}

/// Opens an `ApproverSetBox` with the runner's static `kx1` private key.
Future<Uint8List> openApproverSetBox({
  required Uint8List runnerKxSk,
  required List<int> accountId,
  required List<int> runnerId,
  required int approverEpoch,
  required List<int> boxBytes,
}) async {
  if (boxBytes.length > agent1MaxApproverSetBoxLength) {
    throw const MalformedException('ApproverSetBox exceeds max box length');
  }
  final aad = _approverBoxAad(accountId, runnerId, approverEpoch);
  final raw = boxBytes is Uint8List ? boxBytes : Uint8List.fromList(boxBytes);
  return sb.openBox(raw, runnerKxSk, context: sb.SealContext.agentApproverBox, aad: aad);
}

/// Inner phone-authenticated envelope required inside every `agent-*` `kem1` vault item (§7.1).
/// Defeats spoofing by compromised browser extensions or the web vault.
final class AgentVaultEnvelope {
  AgentVaultEnvelope({
    required this.sigSuite,
    required List<int> accountId,
    required List<int> itemId,
    required this.itemRevision,
    required this.kind,
    required this.deletedTombstone,
    required List<int> approverId,
    required this.approverEpoch,
    required List<int> innerJson,
  }) : accountId = _copyExact(accountId, 16, 'accountId'),
       itemId = _copyExact(itemId, 16, 'itemId'),
       approverId = _copyExact(approverId, 16, 'approverId'),
       innerJson = Uint8List.fromList(innerJson);

  final SigSuite sigSuite;
  final Uint8List accountId;
  final Uint8List itemId;
  final int itemRevision;
  final String kind;
  final bool deletedTombstone;
  final Uint8List approverId;
  final int approverEpoch;
  final Uint8List innerJson;

  Uint8List encode() {
    if (!isValidKind(kind)) throw MalformedException('invalid vault item kind "$kind"');
    if (itemRevision < 1) throw MalformedException('itemRevision must be >= 1, got $itemRevision');
    if (approverEpoch < 1) throw MalformedException('approverEpoch must be >= 1, got $approverEpoch');
    if (innerJson.length > 1048576) throw MalformedException('innerJson exceeds 1 MiB (${innerJson.length})');
    final out = BytesBuilder(copy: false)
      ..addByte(agent1ProtocolVersion)
      ..addByte(sigSuite.toWireByte())
      ..add(accountId)
      ..add(itemId)
      ..add(u64be(itemRevision))
      ..add(lp16(label(kind)))
      ..addByte(deletedTombstone ? 1 : 0)
      ..add(approverId)
      ..add(u64be(approverEpoch))
      ..add(lp(innerJson));
    return out.takeBytes();
  }

  static AgentVaultEnvelope decode(List<int> bytes) {
    final r = ByteReader(bytes);
    if (r.readU8('version') != agent1ProtocolVersion) {
      throw const MalformedException('unsupported AgentVaultEnvelope version');
    }
    final sigSuite = SigSuite.fromWireByte(r.readU8('sig_suite'));
    final accountId = r.read(16, 'account_id');
    final itemId = r.read(16, 'item_id');
    final itemRevision = r.readU64('item_revision');
    if (itemRevision < 1) throw MalformedException('item_revision must be >= 1, got $itemRevision');
    final kind = _decodeAscii(_readLp16(r, 64, 'kind'), 64, 'kind');
    if (!isValidKind(kind)) throw MalformedException('invalid vault item kind "$kind"');
    final deletedByte = r.readU8('deleted_tombstone');
    final bool deletedTombstone;
    if (deletedByte == 0) {
      deletedTombstone = false;
    } else if (deletedByte == 1) {
      deletedTombstone = true;
    } else {
      throw MalformedException('invalid deleted_tombstone byte $deletedByte');
    }
    final approverId = r.read(16, 'approver_id');
    final approverEpoch = r.readU64('approver_epoch');
    if (approverEpoch < 1) throw MalformedException('approver_epoch must be >= 1, got $approverEpoch');
    final innerJson = _readLp(r, 1048576, 'inner_json');
    r.finish();
    return AgentVaultEnvelope(
      sigSuite: sigSuite,
      accountId: accountId,
      itemId: itemId,
      itemRevision: itemRevision,
      kind: kind,
      deletedTombstone: deletedTombstone,
      approverId: approverId,
      approverEpoch: approverEpoch,
      innerJson: innerJson,
    );
  }

  /// Signs this envelope with biometric `approver_sig` under `"agent-vault-state"`.
  Future<Uint8List> sign(Uint8List approverSigKey, {Uint8List? randomness}) => encodeSignedEnvelope(
    signingKey: approverSigKey,
    suite: sigSuite,
    context: SignContext.agentVaultState,
    body: encode(),
    randomness: randomness,
  );

  /// Signs this envelope using an already-expanded [ExpandedSigPrivateKey].
  Future<Uint8List> signExpanded(ExpandedSigPrivateKey approverSigKey, {Uint8List? randomness}) {
    if (approverSigKey.suite != sigSuite) throw const MalformedException('signing key suite mismatch');
    return encodeSignedEnvelopeExpanded(
      signingKey: approverSigKey,
      context: SignContext.agentVaultState,
      body: encode(),
      randomness: randomness,
    );
  }

  /// Verifies an `"agent-vault-state"` signed envelope against an active enrolled
  /// phone in [approvers], binding it to the outer `kem1` item metadata
  /// ([expectedItemId], [expectedKind], and [expectedRevision]).
  static Future<AgentVaultEnvelope> verify({
    required ApproverSetBody approvers,
    required List<int> signed,
    required List<int> expectedItemId,
    required String expectedKind,
    required int expectedRevision,
  }) async {
    requireLength(expectedItemId, 16, 'expectedItemId');
    final (suite: outerSuite, :signature, body: bodyBytes) = decodeSignedEnvelope(signed);
    final env = AgentVaultEnvelope.decode(bodyBytes);
    if (outerSuite != env.sigSuite ||
        env.approverEpoch < 1 ||
        env.itemRevision < 1 ||
        !constantTimeEquals(env.accountId, approvers.accountId) ||
        !constantTimeEquals(env.itemId, expectedItemId) ||
        env.kind != expectedKind ||
        env.itemRevision != expectedRevision) {
      throw const CorruptedException('vault envelope suite, epoch, revision, account, itemId, or kind mismatch');
    }
    final signer = approvers.findActive(env.approverId);
    if (signer == null) {
      throw const CorruptedException('vault envelope signer is not an active enrolled phone');
    }
    await _verifyDecodedEnvelope(
      publicKey: signer.approverSigPk,
      suite: outerSuite,
      signature: signature,
      body: bodyBytes,
      context: SignContext.agentVaultState,
    );
    return env;
  }

  /// Encodes a signed binary envelope as the `{envelopeB64u, sigB64u}` JSON wrapper
  /// carried inside a `kem1` vault item plaintext (§7.1).
  static Map<String, Object?> toKem1Json(List<int> signedEnvelope) {
    final (suite: _, :signature, :body) = decodeSignedEnvelope(signedEnvelope);
    return {'envelopeB64u': b64urlEncode(body), 'sigB64u': b64urlEncode(signature)};
  }

  /// Reconstructs the canonical signed binary envelope from `{envelopeB64u, sigB64u}`
  /// JSON stored inside a `kem1` item plaintext (§7.1).
  static Uint8List fromKem1Json(Object? json) {
    final fields = strictObject(json, required: {'envelopeB64u', 'sigB64u'});
    final envB64 = fields['envelopeB64u'];
    final sigB64 = fields['sigB64u'];
    if (envB64 is! String || sigB64 is! String) {
      throw const MalformedException('envelopeB64u and sigB64u must be strings');
    }
    final body = b64urlDecode(envB64);
    final sig = b64urlDecode(sigB64);
    final env = AgentVaultEnvelope.decode(body);
    return _frameSignedEnvelope(env.sigSuite, sig, body);
  }

  @override
  bool operator ==(Object other) =>
      other is AgentVaultEnvelope &&
      sigSuite == other.sigSuite &&
      constantTimeEquals(accountId, other.accountId) &&
      constantTimeEquals(itemId, other.itemId) &&
      itemRevision == other.itemRevision &&
      kind == other.kind &&
      deletedTombstone == other.deletedTombstone &&
      constantTimeEquals(approverId, other.approverId) &&
      approverEpoch == other.approverEpoch &&
      constantTimeEquals(innerJson, other.innerJson);

  @override
  int get hashCode => Object.hash(
    sigSuite,
    Object.hashAll(accountId),
    Object.hashAll(itemId),
    itemRevision,
    kind,
    deletedTombstone,
    Object.hashAll(approverId),
    approverEpoch,
    Object.hashAll(innerJson),
  );
}

/// Per-item integrity digest inside [AgentStateManifest] (§7.1).
final class AgentStateItemDigest {
  AgentStateItemDigest({required this.minRevision, required List<int> innerJsonSha256})
    : innerJsonSha256 = _copyExact(innerJsonSha256, 32, 'innerJsonSha256') {
    if (minRevision < 1) throw MalformedException('minRevision must be >= 1, got $minRevision');
  }

  factory AgentStateItemDigest.fromJson(Object? json) {
    final m = strictObject(json, required: {'minRevision', 'sha256'});
    final rev = m['minRevision'];
    final digest = m['sha256'];
    if (rev is! int || digest is! String) throw const MalformedException('invalid AgentStateItemDigest');
    return AgentStateItemDigest(minRevision: rev, innerJsonSha256: b64urlDecode(digest));
  }

  final int minRevision;
  final Uint8List innerJsonSha256;

  Map<String, Object?> toJson() => {'minRevision': minRevision, 'sha256': b64urlEncode(innerJsonSha256)};

  @override
  bool operator ==(Object other) =>
      other is AgentStateItemDigest && minRevision == other.minRevision && constantTimeEquals(innerJsonSha256, other.innerJsonSha256);

  @override
  int get hashCode => Object.hash(minRevision, Object.hashAll(innerJsonSha256));
}

/// Phone-signed `agent-state-manifest` helper (§7.1) pinned locally on each enrolled
/// phone to detect rolled-back `state_seq`, resurrected runner/approver tombstones,
/// rolled-back `"First time"` counters, or extension-forged `agent-*` items.
final class AgentStateManifest {
  AgentStateManifest({
    required this.stateSeq,
    required Set<String> revokedRunnerIds,
    required Set<String> revokedApproverIds,
    required Map<String, AgentStateItemDigest> items,
    Map<String, int> historyCounters = const {},
  }) : revokedRunnerIds = Set.unmodifiable(revokedRunnerIds),
       revokedApproverIds = Set.unmodifiable(revokedApproverIds),
       items = Map.unmodifiable(items),
       historyCounters = Map.unmodifiable(historyCounters) {
    if (stateSeq < 1) throw MalformedException('stateSeq must be >= 1, got $stateSeq');
    for (final id in this.revokedRunnerIds) {
      uuidBytes(id);
    }
    for (final id in this.revokedApproverIds) {
      uuidBytes(id);
    }
    for (final id in this.items.keys) {
      uuidBytes(id);
    }
    for (final entry in this.historyCounters.entries) {
      if (entry.value < 0) throw MalformedException('negative history counter for ${entry.key}');
    }
  }

  factory AgentStateManifest.fromJson(Object? json) {
    final m = strictObject(
      json,
      required: {'schema', 'version', 'stateSeq', 'revokedRunnerIds', 'revokedApproverIds', 'items'},
      optional: {'historyCounters'},
    );
    if (m['schema'] != 'agent-state-manifest' || m['version'] != agent1ProtocolVersion) {
      throw const MalformedException('invalid AgentStateManifest schema or version');
    }
    final stateSeq = m['stateSeq'];
    final runners = m['revokedRunnerIds'];
    final approvers = m['revokedApproverIds'];
    final rawItems = m['items'];
    if (stateSeq is! int || runners is! List<Object?> || approvers is! List<Object?> || rawItems is! Map<String, Object?>) {
      throw const MalformedException('malformed AgentStateManifest fields');
    }
    final revokedRunners = <String>{};
    for (final r in runners) {
      if (r is! String) throw const MalformedException('revokedRunnerIds must be strings');
      revokedRunners.add(r);
    }
    final revokedApprovers = <String>{};
    for (final a in approvers) {
      if (a is! String) throw const MalformedException('revokedApproverIds must be strings');
      revokedApprovers.add(a);
    }
    final items = <String, AgentStateItemDigest>{for (final e in rawItems.entries) e.key: AgentStateItemDigest.fromJson(e.value)};
    final counters = <String, int>{};
    if (m['historyCounters'] case final rawCounters?) {
      if (rawCounters is! Map<String, Object?>) throw const MalformedException('historyCounters must be an object');
      for (final e in rawCounters.entries) {
        if (e.value is! int) throw const MalformedException('historyCounter value must be int');
        counters[e.key] = e.value! as int;
      }
    }
    return AgentStateManifest(
      stateSeq: stateSeq,
      revokedRunnerIds: revokedRunners,
      revokedApproverIds: revokedApprovers,
      items: items,
      historyCounters: counters,
    );
  }

  /// Parses an [AgentStateManifest] from an already-verified [AgentVaultEnvelope].
  factory AgentStateManifest.fromVerifiedEnvelope(AgentVaultEnvelope envelope) {
    if (envelope.kind != 'agent-state-manifest' || envelope.deletedTombstone) {
      throw const MalformedException('envelope is not a live agent-state-manifest');
    }
    final Object? decoded;
    try {
      decoded = jsonDecode(utf8.decode(envelope.innerJson, allowMalformed: false));
    } on FormatException {
      throw const MalformedException('agent-state-manifest innerJson is not valid JSON');
    }
    return AgentStateManifest.fromJson(decoded);
  }

  final int stateSeq;
  final Set<String> revokedRunnerIds;
  final Set<String> revokedApproverIds;
  final Map<String, AgentStateItemDigest> items;
  final Map<String, int> historyCounters;

  Map<String, Object?> toJson() {
    final sortedRunners = revokedRunnerIds.toList()..sort();
    final sortedApprovers = revokedApproverIds.toList()..sort();
    final sortedItemKeys = items.keys.toList()..sort();
    final sortedCounterKeys = historyCounters.keys.toList()..sort();
    return {
      'schema': 'agent-state-manifest',
      'version': agent1ProtocolVersion,
      'stateSeq': stateSeq,
      'revokedRunnerIds': sortedRunners,
      'revokedApproverIds': sortedApprovers,
      'items': {for (final k in sortedItemKeys) k: items[k]!.toJson()},
      if (historyCounters.isNotEmpty) 'historyCounters': {for (final k in sortedCounterKeys) k: historyCounters[k]!},
    };
  }

  Uint8List encodeJsonBytes() => Uint8List.fromList(utf8.encode(jsonEncode(toJson())));

  /// Wraps this manifest in an [AgentVaultEnvelope] ready to sign under `"agent-vault-state"`.
  AgentVaultEnvelope toEnvelope({
    required SigSuite sigSuite,
    required List<int> accountId,
    required List<int> itemId,
    required int itemRevision,
    required List<int> approverId,
    required int approverEpoch,
  }) => AgentVaultEnvelope(
    sigSuite: sigSuite,
    accountId: accountId,
    itemId: itemId,
    itemRevision: itemRevision,
    kind: 'agent-state-manifest',
    deletedTombstone: false,
    approverId: approverId,
    approverEpoch: approverEpoch,
    innerJson: encodeJsonBytes(),
  );

  /// Verifies that `this` is a valid monotonic successor to a locally [pinned] manifest:
  /// rejects rolled-back `stateSeq`, dropped runner/approver tombstones, decreased
  /// item `minRevision`, or rolled-back `"First time"` history counters.
  void verifyTransitionFrom(AgentStateManifest pinned) {
    if (stateSeq < pinned.stateSeq) {
      throw const CorruptedException('agent-state-manifest state_seq rolled back');
    }
    if (stateSeq == pinned.stateSeq && !constantTimeEquals(encodeJsonBytes(), pinned.encodeJsonBytes())) {
      throw const CorruptedException('agent-state-manifest equivocation at identical state_seq');
    }
    for (final runnerId in pinned.revokedRunnerIds) {
      if (!revokedRunnerIds.contains(runnerId)) {
        throw CorruptedException('revoked runner tombstone $runnerId was resurrected');
      }
    }
    for (final approverId in pinned.revokedApproverIds) {
      if (!revokedApproverIds.contains(approverId)) {
        throw CorruptedException('revoked approver tombstone $approverId was resurrected');
      }
    }
    for (final entry in pinned.items.entries) {
      final nextItem = items[entry.key];
      if (nextItem == null || nextItem.minRevision < entry.value.minRevision) {
        throw CorruptedException('item ${entry.key} rolled back below minRevision ${entry.value.minRevision}');
      }
      if (nextItem.minRevision == entry.value.minRevision && !constantTimeEquals(nextItem.innerJsonSha256, entry.value.innerJsonSha256)) {
        throw CorruptedException('item ${entry.key} digest tampered at revision ${entry.value.minRevision}');
      }
    }
    for (final entry in pinned.historyCounters.entries) {
      final nextCount = historyCounters[entry.key];
      if (nextCount == null || nextCount < entry.value) {
        throw CorruptedException('monotonic history counter "${entry.key}" rolled back');
      }
    }
  }

  /// Checks a phone-verified [AgentVaultEnvelope] against this manifest's pinned
  /// item revisions, digests, and permanent tombstones.
  void verifyItem(AgentVaultEnvelope envelope, {String? activeRunnerId}) {
    final signerId = uuidText(envelope.approverId);
    if (revokedApproverIds.contains(signerId)) {
      throw CorruptedException('vault item signed by tombstoned approver $signerId');
    }
    if (activeRunnerId != null && revokedRunnerIds.contains(activeRunnerId)) {
      throw CorruptedException('vault item resurrects tombstoned runner $activeRunnerId');
    }
    final itemIdText = uuidText(envelope.itemId);
    final pinned = items[itemIdText];
    if (pinned != null) {
      if (envelope.itemRevision < pinned.minRevision) {
        throw CorruptedException('vault item $itemIdText revision ${envelope.itemRevision} < pinned ${pinned.minRevision}');
      }
      if (envelope.itemRevision == pinned.minRevision) {
        final actualHash = _sha256(envelope.innerJson);
        if (!constantTimeEquals(actualHash, pinned.innerJsonSha256)) {
          throw CorruptedException('vault item $itemIdText innerJson hash does not match pinned manifest');
        }
      }
    }
  }

  /// Helper computing `SHA-256(innerJson)` for building [AgentStateItemDigest] entries.
  static Uint8List digestInnerJson(List<int> innerJson) => _sha256(innerJson);
}

/// Phone-signed zero-secret `CapabilityManifest` pushed to a runner for
/// `hello`/`list_allowed` (§7.2).
final class CapabilityManifestBody {
  CapabilityManifestBody({
    required this.sigSuite,
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> approverId,
    required this.approverEpoch,
    required this.manifestSeq,
    required this.issuedAt,
    required List<int> manifestJson,
  }) : accountId = _copyExact(accountId, 16, 'accountId'),
       runnerId = _copyExact(runnerId, 16, 'runnerId'),
       approverId = _copyExact(approverId, 16, 'approverId'),
       manifestJson = Uint8List.fromList(manifestJson);

  final SigSuite sigSuite;
  final Uint8List accountId;
  final Uint8List runnerId;
  final Uint8List approverId;
  final int approverEpoch;
  final int manifestSeq;
  final int issuedAt;

  /// Canonical JSON containing agent slugs, granted handles, sanitized policy summaries & argSchemas.
  final Uint8List manifestJson;

  Uint8List encode() {
    if (approverEpoch < 1 || manifestSeq < 1 || manifestJson.length > 120000) {
      throw MalformedException('invalid CapabilityManifestBody epoch $approverEpoch, seq $manifestSeq, or length ${manifestJson.length}');
    }
    final out = BytesBuilder(copy: false)
      ..addByte(agent1ProtocolVersion)
      ..addByte(sigSuite.toWireByte())
      ..add(accountId)
      ..add(runnerId)
      ..add(approverId)
      ..add(u64be(approverEpoch))
      ..add(u64be(manifestSeq))
      ..add(i64be(issuedAt))
      ..add(lp(manifestJson));
    return out.takeBytes();
  }

  static CapabilityManifestBody decode(List<int> bytes) {
    final r = ByteReader(bytes);
    if (r.readU8('version') != agent1ProtocolVersion) {
      throw const MalformedException('unsupported CapabilityManifestBody version');
    }
    final sigSuite = SigSuite.fromWireByte(r.readU8('sig_suite'));
    final accountId = r.read(16, 'account_id');
    final runnerId = r.read(16, 'runner_id');
    final approverId = r.read(16, 'approver_id');
    final approverEpoch = r.readU64('approver_epoch');
    if (approverEpoch == 0) throw const MalformedException('approver_epoch must be >= 1');
    final manifestSeq = r.readU64('manifest_seq');
    if (manifestSeq == 0) throw const MalformedException('manifest_seq must be >= 1');
    final issuedAt = r.readI64('issued_at');
    final manifestJson = _readLp(r, 120000, 'manifest_json');
    r.finish();
    return CapabilityManifestBody(
      sigSuite: sigSuite,
      accountId: accountId,
      runnerId: runnerId,
      approverId: approverId,
      approverEpoch: approverEpoch,
      manifestSeq: manifestSeq,
      issuedAt: issuedAt,
      manifestJson: manifestJson,
    );
  }

  /// Signs and seals this [CapabilityManifestBody] into a `CapabilityManifestBox`.
  Future<Uint8List> sealBox({
    required Uint8List approverSigKey,
    required Uint8List runnerKxPk,
    Uint8List? sigRandomness,
    Uint8List? mlKemMessage,
    Uint8List? ephemeralSecret,
    Uint8List? nonce,
  }) async {
    final signed = await encodeSignedEnvelope(
      signingKey: approverSigKey,
      suite: sigSuite,
      context: SignContext.agentManifest,
      body: encode(),
      randomness: sigRandomness,
    );
    return _sealManifestSigned(signed, runnerKxPk, mlKemMessage: mlKemMessage, ephemeralSecret: ephemeralSecret, nonce: nonce);
  }

  /// Signs (with an already-expanded key) and seals this [CapabilityManifestBody].
  Future<Uint8List> sealBoxExpanded({
    required ExpandedSigPrivateKey approverSigKey,
    required Uint8List runnerKxPk,
    Uint8List? sigRandomness,
  }) async {
    if (approverSigKey.suite != sigSuite) throw const MalformedException('signing key suite mismatch');
    final signed = await encodeSignedEnvelopeExpanded(
      signingKey: approverSigKey,
      context: SignContext.agentManifest,
      body: encode(),
      randomness: sigRandomness,
    );
    return _sealManifestSigned(signed, runnerKxPk);
  }

  Future<Uint8List> _sealManifestSigned(
    Uint8List signed,
    Uint8List runnerKxPk, {
    Uint8List? mlKemMessage,
    Uint8List? ephemeralSecret,
    Uint8List? nonce,
  }) async {
    if (signed.length + agent1SealedBoxOverhead > agent1MaxManifestBoxLength) {
      throw const MalformedException('CapabilityManifestBox exceeds max length');
    }
    final aad = _manifestBoxAad(accountId, runnerId, manifestSeq);
    return sb.sealBox(
      runnerKxPk,
      signed,
      context: sb.SealContext.agentManifestBox,
      aad: aad,
      mlKemMessage: mlKemMessage,
      ephemeralSecret: ephemeralSecret,
      nonce: nonce,
    );
  }

  /// Opens and verifies a `CapabilityManifestBox` on the runner.
  static Future<CapabilityManifestBody> openBox({
    required Uint8List runnerKxSk,
    required ApproverSetBody approvers,
    required List<int> runnerId,
    required int expectedSeq,
    required List<int> boxBytes,
  }) async {
    if (boxBytes.length > agent1MaxManifestBoxLength) {
      throw const MalformedException('CapabilityManifestBox exceeds max length');
    }
    requireLength(runnerId, 16, 'runnerId');
    final aad = _manifestBoxAad(approvers.accountId, runnerId, expectedSeq);
    final raw = boxBytes is Uint8List ? boxBytes : Uint8List.fromList(boxBytes);
    final signed = await sb.openBox(raw, runnerKxSk, context: sb.SealContext.agentManifestBox, aad: aad);
    return _verifyOpenedManifest(signed: signed, approvers: approvers, runnerId: runnerId, expectedSeq: expectedSeq);
  }

  static Future<CapabilityManifestBody> _verifyOpenedManifest({
    required Uint8List signed,
    required ApproverSetBody approvers,
    required List<int> runnerId,
    required int expectedSeq,
  }) async {
    final (suite: outerSuite, :signature, body: bodyBytes) = decodeSignedEnvelope(signed);
    final body = CapabilityManifestBody.decode(bodyBytes);
    if (outerSuite != body.sigSuite ||
        body.approverEpoch < 1 ||
        !constantTimeEquals(body.accountId, approvers.accountId) ||
        !constantTimeEquals(body.runnerId, runnerId) ||
        body.manifestSeq != expectedSeq) {
      throw const CorruptedException('CapabilityManifest metadata mismatch');
    }
    final signer = approvers.findActive(body.approverId);
    if (signer == null) {
      throw const CorruptedException('CapabilityManifest signer not active in ApproverSet');
    }
    await _verifyDecodedEnvelope(
      publicKey: signer.approverSigPk,
      suite: outerSuite,
      signature: signature,
      body: bodyBytes,
      context: SignContext.agentManifest,
    );
    return body;
  }

  @override
  bool operator ==(Object other) =>
      other is CapabilityManifestBody &&
      sigSuite == other.sigSuite &&
      constantTimeEquals(accountId, other.accountId) &&
      constantTimeEquals(runnerId, other.runnerId) &&
      constantTimeEquals(approverId, other.approverId) &&
      approverEpoch == other.approverEpoch &&
      manifestSeq == other.manifestSeq &&
      issuedAt == other.issuedAt &&
      constantTimeEquals(manifestJson, other.manifestJson);

  @override
  int get hashCode => Object.hash(
    sigSuite,
    Object.hashAll(accountId),
    Object.hashAll(runnerId),
    Object.hashAll(approverId),
    approverEpoch,
    manifestSeq,
    issuedAt,
    Object.hashAll(manifestJson),
  );
}

Uint8List _manifestBoxAad(List<int> accountId, List<int> runnerId, int manifestSeq) {
  requireLength(accountId, 16, 'accountId');
  requireLength(runnerId, 16, 'runnerId');
  return concatBytes([accountId, runnerId, u64be(manifestSeq)]);
}
