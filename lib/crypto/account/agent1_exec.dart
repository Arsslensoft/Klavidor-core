// `agent1/exec`: WYSIWYS canonicalization, constant-size `AgentRequest` (16 KiB),
// `AgentRelease` (32 KiB), `AgentNotice` (16 KiB), `RunnerControl` (8 KiB), and
// hash-chained `AuditReceipt` batches (`docs/agent-access.md` §§5, 7.5).

part of 'agent1.dart';

const _labelWysiwys = 'klavidor/v1/agent-wysiwys';
const _labelReceiptChain = 'klavidor/v1/agent-receipt-chain';

bool _spanOutOfRange(int start, int end, int maxSpan) {
  if (end <= start) return true;
  return (BigInt.from(end) - BigInt.from(start)) > BigInt.from(maxSpan);
}

bool _absDiffExceeds(int a, int b, int maxDiff) {
  final diff = (BigInt.from(a) - BigInt.from(b)).abs();
  return diff > BigInt.from(maxDiff);
}

/// Request flags bitmask (`AgentRequestBody.flags`, §5.3).
abstract final class Agent1RequestFlags {
  static const sandboxVerified = 1 << 0;
  static const rawCdpRequested = 1 << 1;
  static const wysiwysPresent = 1 << 2;
  static const parentRequestPresent = 1 << 3;
  static const inlineWysiwysStepup = 1 << 4;
  static const knownMask = sandboxVerified | rawCdpRequested | wysiwysPresent | parentRequestPresent | inlineWysiwysStepup;
}

/// Release narrowed flags bitmask (`AgentReleaseBody.narrowedFlags`, §5.4).
abstract final class Agent1ReleaseFlags {
  static const downgradedToOnce = 1 << 0;
  static const rawCdpGranted = 1 << 1;
  static const wipeOnLock = 1 << 2;
  static const pinnedLocalAllowed = 1 << 3;
  static const downgradedToReadOnly = 1 << 4;
  static const knownMask = downgradedToOnce | rawCdpGranted | wipeOnLock | pinnedLocalAllowed | downgradedToReadOnly;
}

/// Action kind byte (§5.1).
enum ActionKind {
  httpTask(0x01),
  httpOnce(0x02),
  profileRun(0x03),
  browserSignIn(0x04),
  totpCode(0x05),
  passkeyAssert(0x06),
  browserCreateLogin(0x07),
  sshLogin(0x08),
  gitSign(0x09),
  mtlsHandshake(0x0A),
  profilePin(0x0B);

  const ActionKind(this.wireByte);

  final int wireByte;

  /// Whether this action kind requires a WYSIWYS `action_digest` (§5.1).
  bool get requiresWysiwys => switch (this) {
    ActionKind.httpOnce ||
    ActionKind.profileRun ||
    ActionKind.totpCode ||
    ActionKind.passkeyAssert ||
    ActionKind.sshLogin ||
    ActionKind.gitSign ||
    ActionKind.mtlsHandshake ||
    ActionKind.profilePin => true,
    ActionKind.httpTask || ActionKind.browserSignIn || ActionKind.browserCreateLogin => false,
  };

  static ActionKind fromByte(int b) => switch (b) {
    0x01 => ActionKind.httpTask,
    0x02 => ActionKind.httpOnce,
    0x03 => ActionKind.profileRun,
    0x04 => ActionKind.browserSignIn,
    0x05 => ActionKind.totpCode,
    0x06 => ActionKind.passkeyAssert,
    0x07 => ActionKind.browserCreateLogin,
    0x08 => ActionKind.sshLogin,
    0x09 => ActionKind.gitSign,
    0x0A => ActionKind.mtlsHandshake,
    0x0B => ActionKind.profilePin,
    _ => throw MalformedException('unknown ActionKind byte $b'),
  };
}

/// Security class byte (§1.3).
enum SecurityClass {
  none(0x00),
  classA(0x01),
  classB(0x02),
  classC(0x03);

  const SecurityClass(this.wireByte);

  final int wireByte;

  static SecurityClass fromByte(int b) => switch (b) {
    0x00 => SecurityClass.none,
    0x01 => SecurityClass.classA,
    0x02 => SecurityClass.classB,
    0x03 => SecurityClass.classC,
    _ => throw MalformedException('unknown SecurityClass byte $b'),
  };
}

/// Decision byte inside [AgentReleaseBody] (§5.4).
enum Decision {
  deny(0x00),
  approve(0x01),
  denyAndPause10m(0x02);

  const Decision(this.wireByte);

  final int wireByte;

  static Decision fromByte(int b) => switch (b) {
    0x00 => Decision.deny,
    0x01 => Decision.approve,
    0x02 => Decision.denyAndPause10m,
    _ => throw MalformedException('unknown Decision byte $b'),
  };
}

/// Release payload kind byte (§5.4).
enum PayloadKind {
  emptyDeny(0x00),
  httpSecret(0x01),
  browserLogin(0x02),
  totpCode(0x03),
  passkeyAssertion(0x04),
  sshSignature(0x05),
  gitSignature(0x06),
  mtlsCertVerify(0x07),
  profileSecrets(0x08),
  profilePinAck(0x09);

  const PayloadKind(this.wireByte);

  final int wireByte;

  static PayloadKind fromByte(int b) => switch (b) {
    0x00 => PayloadKind.emptyDeny,
    0x01 => PayloadKind.httpSecret,
    0x02 => PayloadKind.browserLogin,
    0x03 => PayloadKind.totpCode,
    0x04 => PayloadKind.passkeyAssertion,
    0x05 => PayloadKind.sshSignature,
    0x06 => PayloadKind.gitSignature,
    0x07 => PayloadKind.mtlsCertVerify,
    0x08 => PayloadKind.profileSecrets,
    0x09 => PayloadKind.profilePinAck,
    _ => throw MalformedException('unknown PayloadKind byte $b'),
  };
}

/// Notice kind byte inside [AgentNoticeBody] (§5.5).
enum NoticeKind {
  cancel(0x01),
  result(0x02),
  humanRequired(0x03);

  const NoticeKind(this.wireByte);

  final int wireByte;

  static NoticeKind fromByte(int b) => switch (b) {
    0x01 => NoticeKind.cancel,
    0x02 => NoticeKind.result,
    0x03 => NoticeKind.humanRequired,
    _ => throw MalformedException('unknown NoticeKind byte $b'),
  };
}

/// Control kind byte inside [RunnerControlBody] (§5.5).
enum ControlKind {
  agentStop(0x01),
  leaseRefresh(0x02),
  agentUnpause(0x03);

  const ControlKind(this.wireByte);

  final int wireByte;

  static ControlKind fromByte(int b) => switch (b) {
    0x01 => ControlKind.agentStop,
    0x02 => ControlKind.leaseRefresh,
    0x03 => ControlKind.agentUnpause,
    _ => throw MalformedException('unknown ControlKind byte $b'),
  };
}

/// Signer key kind inside [RunnerControlBody] (§5.5).
enum ControlSignerKey {
  approverSig(0x01),
  leaseSig(0x02);

  const ControlSignerKey(this.wireByte);

  final int wireByte;

  static ControlSignerKey fromByte(int b) => switch (b) {
    0x01 => ControlSignerKey.approverSig,
    0x02 => ControlSignerKey.leaseSig,
    _ => throw MalformedException('unknown ControlSignerKey byte $b'),
  };
}

/// Runner-verified summary key/value field displayed separately from untrusted agent reason (§5.2).
final class SummaryField {
  const SummaryField({required this.key, required this.value});

  final String key;
  final String value;

  @override
  bool operator ==(Object other) => other is SummaryField && key == other.key && value == other.value;

  @override
  int get hashCode => Object.hash(key, value);
}

const _wysiwysExcludedHeaders = <String>{
  'host',
  'authorization',
  'proxy-authorization',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'accept-encoding',
  'content-length',
};

String _asciiUpper(String s) {
  final units = s.codeUnits;
  final out = List<int>.filled(units.length, 0);
  for (var i = 0; i < units.length; i++) {
    final c = units[i];
    out[i] = (c >= 0x61 && c <= 0x7A) ? c - 32 : c;
  }
  return String.fromCharCodes(out);
}

String _asciiLower(String s) {
  final units = s.codeUnits;
  final out = List<int>.filled(units.length, 0);
  for (var i = 0; i < units.length; i++) {
    final c = units[i];
    out[i] = (c >= 0x41 && c <= 0x5A) ? c + 32 : c;
  }
  return String.fromCharCodes(out);
}

String _trimAsciiOws(String s) {
  var start = 0;
  var end = s.length;
  while (start < end && (s.codeUnitAt(start) == 0x20 || s.codeUnitAt(start) == 0x09)) {
    start++;
  }
  while (end > start && (s.codeUnitAt(end - 1) == 0x20 || s.codeUnitAt(end - 1) == 0x09)) {
    end--;
  }
  return s.substring(start, end);
}

/// Computes canonical `action_digest` for `0x02 http_once` (§5.2).
Uint8List wysiwysHttpDigest({
  required String method,
  required String host,
  required int port,
  required String normalizedPathAndQuery,
  required List<(String, String)> headers,
  String? authInjectionHeaderLower,
  required List<int> canonicalBodyBytes,
}) {
  if (port < 0 || port > 0xffff) throw ArgumentError.value(port, 'port', 'must fit u16');
  final methodUpper = _asciiUpper(method);
  final hostLower = _asciiLower(host);
  final authLower = authInjectionHeaderLower == null ? null : _asciiLower(authInjectionHeaderLower);

  final filtered = <(Uint8List, Uint8List)>[];
  for (final (k, v) in headers) {
    final kl = _asciiLower(k);
    if (_wysiwysExcludedHeaders.contains(kl) || (authLower != null && kl == authLower)) {
      continue;
    }
    filtered.add((Uint8List.fromList(utf8.encode(kl)), Uint8List.fromList(utf8.encode(_trimAsciiOws(v)))));
  }
  filtered.sort((a, b) {
    final cmp = _compareBytes(a.$1, b.$1);
    return cmp != 0 ? cmp : _compareBytes(a.$2, b.$2);
  });
  if (filtered.length > 0xffff) throw const MalformedException('too many headers for wysiwysHttpDigest');

  final bodyHash = _sha256(canonicalBodyBytes);
  final out = BytesBuilder(copy: false)
    ..add(label(_labelWysiwys))
    ..addByte(ActionKind.httpOnce.wireByte)
    ..add(lp(utf8.encode(methodUpper)))
    ..add(lp(label('https')))
    ..add(lp(utf8.encode(hostLower)))
    ..add(u16be(port))
    ..add(lp(utf8.encode(normalizedPathAndQuery)))
    ..add(u16be(filtered.length));
  for (final (kb, vb) in filtered) {
    out
      ..add(lp(kb))
      ..add(lp(vb));
  }
  out
    ..add(bodyHash)
    ..add(u64be(canonicalBodyBytes.length));
  return _sha256(out.takeBytes());
}

/// Computes canonical `action_digest` for `0x03 profile_run` (§5.2).
Uint8List wysiwysProfileRunDigest({
  required List<int> profileManifestHash,
  required List<int> canonicalArgsJson,
  required String resolvedCwdUtf8,
  required List<int> workspaceTreeHash,
}) {
  requireLength(profileManifestHash, 32, 'profileManifestHash');
  requireLength(workspaceTreeHash, 32, 'workspaceTreeHash');
  return _sha256(
    concatBytes([
      label(_labelWysiwys),
      u8(ActionKind.profileRun.wireByte),
      profileManifestHash,
      lp(canonicalArgsJson),
      lp(utf8.encode(resolvedCwdUtf8)),
      workspaceTreeHash,
    ]),
  );
}

/// Computes canonical `action_digest` for `0x05 totp_code` (§5.2).
Uint8List wysiwysTotpDigest({required List<int> parentRequestId, required String signInHost}) {
  requireLength(parentRequestId, 16, 'parentRequestId');
  return _sha256(
    concatBytes([
      label(_labelWysiwys),
      u8(ActionKind.totpCode.wireByte),
      parentRequestId,
      lp(utf8.encode(_asciiLower(signInHost))),
    ]),
  );
}

/// Computes canonical `action_digest` for `0x06 passkey_assert` (§5.2).
Uint8List wysiwysPasskeyDigest({required String originExact, required String rpId, required List<int> challenge}) => _sha256(
  concatBytes([
    label(_labelWysiwys),
    u8(ActionKind.passkeyAssert.wireByte),
    lp(utf8.encode(originExact)),
    lp(utf8.encode(rpId)),
    lp(challenge),
  ]),
);

/// Computes canonical `action_digest` for `0x08 ssh_login` (§5.2).
Uint8List wysiwysSshDigest({
  required List<int> hostKeyBlob,
  required List<int> sshSessionId,
  required String username,
  required String sshSigAlg,
}) => _sha256(
  concatBytes([
    label(_labelWysiwys),
    u8(ActionKind.sshLogin.wireByte),
    lp(hostKeyBlob),
    lp(sshSessionId),
    lp(utf8.encode(username)),
    lp(utf8.encode(sshSigAlg)),
  ]),
);

/// Computes canonical `action_digest` for `0x09 git_sign` (`SSHSIG` namespace `"git"`, SHA-512, §5.2).
Uint8List wysiwysGitSignDigest({required String objectType, required List<int> gitObjectBytes}) {
  if (objectType != 'commit' && objectType != 'tag') {
    throw MalformedException('git_sign objectType must be "commit" or "tag", got "$objectType"');
  }
  final digest512 = _sha512(gitObjectBytes);
  return _sha256(
    concatBytes([
      label(_labelWysiwys),
      u8(ActionKind.gitSign.wireByte),
      lp(label(objectType)),
      lp(label('git')),
      digest512,
    ]),
  );
}

/// Computes canonical `action_digest` for `0x0A mtls_handshake` (§5.2).
Uint8List wysiwysMtlsDigest({
  required String peerHost,
  required List<int> peerLeafCertDer,
  required int tlsSigScheme,
  required List<int> tls13TranscriptHash,
}) {
  if (tlsSigScheme < 0 || tlsSigScheme > 0xffff) throw ArgumentError.value(tlsSigScheme, 'tlsSigScheme', 'must fit u16');
  final certHash = _sha256(peerLeafCertDer);
  return _sha256(
    concatBytes([
      label(_labelWysiwys),
      u8(ActionKind.mtlsHandshake.wireByte),
      lp(utf8.encode(_asciiLower(peerHost))),
      certHash,
      u16be(tlsSigScheme),
      lp(tls13TranscriptHash),
    ]),
  );
}

/// Computes canonical `action_digest` for `0x0B profile_pin` (§5.2).
Uint8List wysiwysProfilePinDigest({
  required List<int> profileManifestHash,
  required List<int> prevProfileManifestHash,
}) {
  requireLength(profileManifestHash, 32, 'profileManifestHash');
  requireLength(prevProfileManifestHash, 32, 'prevProfileManifestHash');
  return _sha256(
    concatBytes([
      label(_labelWysiwys),
      u8(ActionKind.profilePin.wireByte),
      profileManifestHash,
      prevProfileManifestHash,
    ]),
  );
}

/// Unpadded `AgentRequestBody` (§5.3).
final class AgentRequestBody {
  AgentRequestBody({
    required this.sigSuite,
    required this.serverOrigin,
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> agentId,
    required List<int> connectionId,
    required List<int> requestId,
    required this.runnerApproverEpoch,
    required this.actionKind,
    required this.flags,
    required List<int> parentRequestId,
    required this.grantHandle,
    required this.verifiedTarget,
    required List<int> profileOrPolicyHash,
    required List<int> actionDigest,
    required List<SummaryField> summaryFields,
    required this.requestedDurationSec,
    this.oneTimeKxSuite = KxSuite.kx1,
    required List<int> oneTimeKx1PublicKey,
    required this.createdAt,
    required this.expiresAt,
    required this.agentReason,
    required this.selfReportedRunId,
    required this.actionPayloadKind,
    required List<int> actionPayloadBytes,
  }) : accountId = _copyExact(accountId, 16, 'accountId'),
       runnerId = _copyExact(runnerId, 16, 'runnerId'),
       agentId = _copyExact(agentId, 16, 'agentId'),
       connectionId = _copyExact(connectionId, 16, 'connectionId'),
       requestId = _copyExact(requestId, 16, 'requestId'),
       parentRequestId = _copyExact(parentRequestId, 16, 'parentRequestId'),
       profileOrPolicyHash = _copyExact(profileOrPolicyHash, 32, 'profileOrPolicyHash'),
       actionDigest = _copyExact(actionDigest, 32, 'actionDigest'),
       summaryFields = List.unmodifiable(summaryFields),
       oneTimeKx1PublicKey = _copyExact(oneTimeKx1PublicKey, Kx1.publicKeyLength, 'oneTimeKx1PublicKey'),
       actionPayloadBytes = Uint8List.fromList(actionPayloadBytes);

  final SigSuite sigSuite;
  final String serverOrigin;
  final Uint8List accountId;
  final Uint8List runnerId;
  final Uint8List agentId;
  final Uint8List connectionId;
  final Uint8List requestId;
  final int runnerApproverEpoch;
  final ActionKind actionKind;
  final int flags;
  final Uint8List parentRequestId;
  final String grantHandle;
  final String verifiedTarget;
  final Uint8List profileOrPolicyHash;
  final Uint8List actionDigest;
  final List<SummaryField> summaryFields;
  final int requestedDurationSec;
  final KxSuite oneTimeKxSuite;
  final Uint8List oneTimeKx1PublicKey;
  final int createdAt;
  final int expiresAt;
  final String agentReason;
  final String selfReportedRunId;
  final int actionPayloadKind;
  final Uint8List actionPayloadBytes;

  Uint8List encode() {
    final originBytes = _validateServerOrigin(serverOrigin, 'serverOrigin');
    if (runnerApproverEpoch < 1 ||
        (flags & ~Agent1RequestFlags.knownMask) != 0 ||
        grantHandle.isEmpty ||
        verifiedTarget.isEmpty ||
        requestedDurationSec < 0 ||
        requestedDurationSec > 3600 ||
        _spanOutOfRange(createdAt, expiresAt, 900) ||
        summaryFields.length > agent1MaxSummaryFields ||
        actionPayloadKind < 0 ||
        actionPayloadKind > 0xff ||
        actionPayloadBytes.length > agent1MaxActionPayloadBytes) {
      throw const MalformedException('AgentRequestBody violates bounds, epoch, or flags');
    }
    if (actionKind.requiresWysiwys && (flags & Agent1RequestFlags.wysiwysPresent) == 0) {
      throw MalformedException('${actionKind.name} requires wysiwysPresent flag');
    }
    if ((flags & Agent1RequestFlags.parentRequestPresent) == 0 && !_isAllZero(parentRequestId)) {
      throw const MalformedException('parentRequestId must be all zeros when parentRequestPresent flag is unset');
    }
    if ((flags & Agent1RequestFlags.wysiwysPresent) == 0 && !_isAllZero(actionDigest)) {
      throw const MalformedException('actionDigest must be all zeros when wysiwysPresent flag is unset');
    }
    final grantBytes = utf8.encode(grantHandle);
    final targetBytes = utf8.encode(verifiedTarget);
    final reasonBytes = utf8.encode(agentReason);
    final runIdBytes = utf8.encode(selfReportedRunId);
    validatePrintableUtf8(grantBytes, 128);
    validatePrintableUtf8(targetBytes, 255);
    validatePrintableUtf8(reasonBytes, agent1MaxReasonBytes);
    validatePrintableUtf8(runIdBytes, 64);

    final summaryBuf = BytesBuilder(copy: false)..add(u16be(summaryFields.length));
    for (final sf in summaryFields) {
      final kb = utf8.encode(sf.key);
      final vb = utf8.encode(sf.value);
      if (kb.isEmpty) throw const MalformedException('SummaryField key must not be empty');
      validatePrintableUtf8(kb, 64);
      validatePrintableUtf8(vb, 128);
      summaryBuf
        ..add(lp16(kb))
        ..add(lp16(vb));
    }
    final summaryBytes = summaryBuf.takeBytes();
    if (summaryBytes.length > agent1MaxSummaryBytes) {
      throw MalformedException('SummaryField section is ${summaryBytes.length} bytes, max $agent1MaxSummaryBytes');
    }

    final out = BytesBuilder(copy: false)
      ..addByte(agent1ProtocolVersion)
      ..addByte(sigSuite.toWireByte())
      ..add(lp16(originBytes))
      ..add(accountId)
      ..add(runnerId)
      ..add(agentId)
      ..add(connectionId)
      ..add(requestId)
      ..add(u64be(runnerApproverEpoch))
      ..addByte(actionKind.wireByte)
      ..addByte(flags)
      ..add(parentRequestId)
      ..add(lp16(grantBytes))
      ..add(lp16(targetBytes))
      ..add(profileOrPolicyHash)
      ..add(actionDigest)
      ..add(summaryBytes)
      ..add(u32be(requestedDurationSec))
      ..addByte(oneTimeKxSuite.toWireByte())
      ..add(lp(oneTimeKx1PublicKey))
      ..add(i64be(createdAt))
      ..add(i64be(expiresAt))
      ..add(lp16(reasonBytes))
      ..add(lp16(runIdBytes))
      ..addByte(actionPayloadKind)
      ..add(lp(actionPayloadBytes));
    return out.takeBytes();
  }

  static AgentRequestBody decode(List<int> bytes) {
    final r = ByteReader(bytes);
    if (r.readU8('version') != agent1ProtocolVersion) {
      throw const MalformedException('unsupported AgentRequestBody version');
    }
    final sigSuite = SigSuite.fromWireByte(r.readU8('sig_suite'));
    final serverOrigin = _decodeAscii(_readLp16(r, 255, 'server_origin'), 255, 'server_origin');
    _validateServerOrigin(serverOrigin, 'server_origin');
    final accountId = r.read(16, 'account_id');
    final runnerId = r.read(16, 'runner_id');
    final agentId = r.read(16, 'agent_id');
    final connectionId = r.read(16, 'connection_id');
    final requestId = r.read(16, 'request_id');
    final runnerApproverEpoch = r.readU64('runner_approver_epoch');
    final actionKind = ActionKind.fromByte(r.readU8('action_kind'));
    final flags = r.readU8('flags');
    if ((flags & ~Agent1RequestFlags.knownMask) != 0) {
      throw MalformedException('unknown request flags 0x${flags.toRadixString(16)}');
    }
    final parentRequestId = r.read(16, 'parent_request_id');
    final grantHandle = validatePrintableUtf8(_readLp16(r, 128, 'grant_handle'), 128);
    final verifiedTarget = validatePrintableUtf8(_readLp16(r, 255, 'verified_target'), 255);
    final profileOrPolicyHash = r.read(32, 'profile_or_policy_hash');
    final actionDigest = r.read(32, 'action_digest');

    final sfCount = r.readU16('summary_fields_count');
    if (sfCount > agent1MaxSummaryFields) {
      throw MalformedException('too many summary fields: $sfCount');
    }
    var summaryBytesUsed = 2;
    final summaryFields = <SummaryField>[];
    for (var i = 0; i < sfCount; i++) {
      final kb = _readLp16(r, 64, 'summary_field.key');
      final vb = _readLp16(r, 128, 'summary_field.value');
      summaryBytesUsed += 4 + kb.length + vb.length;
      if (summaryBytesUsed > agent1MaxSummaryBytes || kb.isEmpty) {
        throw const MalformedException('SummaryField section exceeds 960 bytes or has empty key');
      }
      summaryFields.add(SummaryField(key: validatePrintableUtf8(kb, 64), value: validatePrintableUtf8(vb, 128)));
    }

    final requestedDurationSec = r.readU32('requested_duration_sec');
    final oneTimeKxSuite = KxSuite.fromWireByte(r.readU8('one_time_kx_suite'));
    final oneTimeKx1PublicKey = _copyExact(
      _readLp(r, Kx1.publicKeyLength, 'one_time_kx1_public_key'),
      Kx1.publicKeyLength,
      'one_time_kx1_public_key',
    );
    final createdAt = r.readI64('created_at');
    final expiresAt = r.readI64('expires_at');
    final agentReason = validatePrintableUtf8(_readLp16(r, agent1MaxReasonBytes, 'agent_reason'), agent1MaxReasonBytes);
    final selfReportedRunId = validatePrintableUtf8(_readLp16(r, 64, 'self_reported_run_id'), 64);
    final actionPayloadKind = r.readU8('action_payload_kind');
    final actionPayloadBytes = _readLp(r, agent1MaxActionPayloadBytes, 'action_payload_bytes');
    r.finish();

    if (runnerApproverEpoch < 1 ||
        grantHandle.isEmpty ||
        verifiedTarget.isEmpty ||
        requestedDurationSec > 3600 ||
        _spanOutOfRange(createdAt, expiresAt, 900) ||
        (actionKind.requiresWysiwys && (flags & Agent1RequestFlags.wysiwysPresent) == 0) ||
        ((flags & Agent1RequestFlags.parentRequestPresent) == 0 && !_isAllZero(parentRequestId)) ||
        ((flags & Agent1RequestFlags.wysiwysPresent) == 0 && !_isAllZero(actionDigest))) {
      throw const MalformedException('AgentRequestBody failed cross-field validation');
    }

    return AgentRequestBody(
      sigSuite: sigSuite,
      serverOrigin: serverOrigin,
      accountId: accountId,
      runnerId: runnerId,
      agentId: agentId,
      connectionId: connectionId,
      requestId: requestId,
      runnerApproverEpoch: runnerApproverEpoch,
      actionKind: actionKind,
      flags: flags,
      parentRequestId: parentRequestId,
      grantHandle: grantHandle,
      verifiedTarget: verifiedTarget,
      profileOrPolicyHash: profileOrPolicyHash,
      actionDigest: actionDigest,
      summaryFields: summaryFields,
      requestedDurationSec: requestedDurationSec,
      oneTimeKxSuite: oneTimeKxSuite,
      oneTimeKx1PublicKey: oneTimeKx1PublicKey,
      createdAt: createdAt,
      expiresAt: expiresAt,
      agentReason: agentReason,
      selfReportedRunId: selfReportedRunId,
      actionPayloadKind: actionPayloadKind,
      actionPayloadBytes: actionPayloadBytes,
    );
  }

  /// Signs, pads to 16,384 B, and hybrid-seals this request to every active phone in [approvers].
  /// Returns `(envelope, bodyHash)` where `envelope.bodyCt` is exact `16,412 B` and each
  /// `keyBox` is exact `1,661 B`.
  Future<({HybridEnvelope envelope, Uint8List bodyHash})> seal({
    required Uint8List runnerSigKey,
    required ApproverSetBody approvers,
    Uint8List? sigRandomness,
  }) async {
    if (!constantTimeEquals(approvers.accountId, accountId)) {
      throw const MalformedException('approvers accountId does not match request accountId');
    }
    final bodyBytes = encode();
    final bodyHash = _sha256(bodyBytes);
    final signed = await encodeSignedEnvelope(
      signingKey: runnerSigKey,
      suite: sigSuite,
      context: SignContext.agentRequest,
      body: bodyBytes,
      randomness: sigRandomness,
    );
    final padded = agent1Pad(signed, agent1RequestBucketSize);
    final recipients = [for (final e in approvers.active) (approverId: e.approverId, kxPk: e.approverKxPk)];
    final envelope = await _sealHybrid(
      bodyAadPrefix: agent1AadRequestBody,
      keyBoxContext: sb.SealContext.agentRequestKey,
      accountId: accountId,
      runnerId: runnerId,
      requestId: requestId,
      paddedPlaintext: padded,
      recipients: recipients,
    );
    return (envelope: envelope, bodyHash: bodyHash);
  }

  /// Opens and verifies an `AgentRequest` on an enrolled phone, returning `(body, bodyHash)`.
  static Future<({AgentRequestBody body, Uint8List bodyHash})> open({
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> requestId,
    required List<int> approverId,
    required Uint8List approverKxSk,
    required Uint8List runnerSigPk,
    required List<int> bodyCt,
    required List<int> keyBox,
  }) => _openInternal(
    accountId: accountId,
    runnerId: runnerId,
    requestId: requestId,
    approverId: approverId,
    approverKxSk: approverKxSk,
    runnerSigPk: runnerSigPk,
    bodyCt: bodyCt,
    keyBox: keyBox,
  );

  /// Opens and verifies an `AgentRequest` using an already-expanded [ExpandedKx1PrivateKey].
  static Future<({AgentRequestBody body, Uint8List bodyHash})> openExpanded({
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> requestId,
    required List<int> approverId,
    required ExpandedKx1PrivateKey approverKxSk,
    required Uint8List runnerSigPk,
    required List<int> bodyCt,
    required List<int> keyBox,
  }) => _openInternal(
    accountId: accountId,
    runnerId: runnerId,
    requestId: requestId,
    approverId: approverId,
    expandedKxSk: approverKxSk,
    runnerSigPk: runnerSigPk,
    bodyCt: bodyCt,
    keyBox: keyBox,
  );

  static Future<({AgentRequestBody body, Uint8List bodyHash})> _openInternal({
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> requestId,
    required List<int> approverId,
    Uint8List? approverKxSk,
    ExpandedKx1PrivateKey? expandedKxSk,
    required Uint8List runnerSigPk,
    required List<int> bodyCt,
    required List<int> keyBox,
  }) async {
    final padded = await _openHybrid(
      bodyAadPrefix: agent1AadRequestBody,
      keyBoxContext: sb.SealContext.agentRequestKey,
      expectedBodyCtLength: agent1RequestBodyCtLength,
      accountId: accountId,
      runnerId: runnerId,
      requestId: requestId,
      approverId: approverId,
      bodyCt: bodyCt,
      keyBox: keyBox,
      approverKxSk: approverKxSk,
      expandedKxSk: expandedKxSk,
    );
    final signed = agent1Unpad(padded, agent1RequestBucketSize);
    final (suite: outerSuite, body: bodyBytes) = await verifySignedEnvelope(
      publicKey: runnerSigPk,
      context: SignContext.agentRequest,
      envelope: signed,
    );
    final body = AgentRequestBody.decode(bodyBytes);
    if (outerSuite != body.sigSuite ||
        !constantTimeEquals(body.accountId, accountId) ||
        !constantTimeEquals(body.runnerId, runnerId) ||
        !constantTimeEquals(body.requestId, requestId)) {
      throw const CorruptedException('AgentRequest envelope metadata mismatch');
    }
    return (body: body, bodyHash: _sha256(bodyBytes));
  }

  @override
  bool operator ==(Object other) {
    if (other is! AgentRequestBody) return false;
    if (sigSuite != other.sigSuite ||
        serverOrigin != other.serverOrigin ||
        !constantTimeEquals(accountId, other.accountId) ||
        !constantTimeEquals(runnerId, other.runnerId) ||
        !constantTimeEquals(agentId, other.agentId) ||
        !constantTimeEquals(connectionId, other.connectionId) ||
        !constantTimeEquals(requestId, other.requestId) ||
        runnerApproverEpoch != other.runnerApproverEpoch ||
        actionKind != other.actionKind ||
        flags != other.flags ||
        !constantTimeEquals(parentRequestId, other.parentRequestId) ||
        grantHandle != other.grantHandle ||
        verifiedTarget != other.verifiedTarget ||
        !constantTimeEquals(profileOrPolicyHash, other.profileOrPolicyHash) ||
        !constantTimeEquals(actionDigest, other.actionDigest) ||
        summaryFields.length != other.summaryFields.length ||
        requestedDurationSec != other.requestedDurationSec ||
        oneTimeKxSuite != other.oneTimeKxSuite ||
        !constantTimeEquals(oneTimeKx1PublicKey, other.oneTimeKx1PublicKey) ||
        createdAt != other.createdAt ||
        expiresAt != other.expiresAt ||
        agentReason != other.agentReason ||
        selfReportedRunId != other.selfReportedRunId ||
        actionPayloadKind != other.actionPayloadKind ||
        !constantTimeEquals(actionPayloadBytes, other.actionPayloadBytes)) {
      return false;
    }
    for (var i = 0; i < summaryFields.length; i++) {
      if (summaryFields[i] != other.summaryFields[i]) return false;
    }
    return true;
  }

  @override
  int get hashCode => Object.hash(
    sigSuite,
    serverOrigin,
    Object.hashAll(accountId),
    Object.hashAll(runnerId),
    Object.hashAll(requestId),
    actionKind,
    flags,
    grantHandle,
    verifiedTarget,
    Object.hashAll(actionDigest),
    createdAt,
    expiresAt,
  );
}

Uint8List _releaseAad(List<int> accountId, List<int> runnerId, List<int> requestId) => concatBytes([accountId, runnerId, requestId]);

/// Unpadded `AgentReleaseBody` (§5.4). Call [dispose] when done to zeroize [payloadBytes].
final class AgentReleaseBody {
  AgentReleaseBody({
    required this.sigSuite,
    required List<int> requestBodyHash,
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> requestId,
    required List<int> approverId,
    required this.approverEpoch,
    required this.decision,
    required this.securityClass,
    required List<int> itemId,
    required List<int> actionDigestBound,
    required this.narrowedFlags,
    required this.issuedAt,
    required this.expiresAt,
    required List<int> narrowedPolicyJson,
    required this.payloadKind,
    required List<int> payloadBytes,
  }) : requestBodyHash = _copyExact(requestBodyHash, 32, 'requestBodyHash'),
       accountId = _copyExact(accountId, 16, 'accountId'),
       runnerId = _copyExact(runnerId, 16, 'runnerId'),
       requestId = _copyExact(requestId, 16, 'requestId'),
       approverId = _copyExact(approverId, 16, 'approverId'),
       itemId = _copyExact(itemId, 16, 'itemId'),
       actionDigestBound = _copyExact(actionDigestBound, 32, 'actionDigestBound'),
       narrowedPolicyJson = Uint8List.fromList(narrowedPolicyJson),
       payloadBytes = Uint8List.fromList(payloadBytes);

  final SigSuite sigSuite;
  final Uint8List requestBodyHash;
  final Uint8List accountId;
  final Uint8List runnerId;
  final Uint8List requestId;
  final Uint8List approverId;
  final int approverEpoch;
  final Decision decision;
  final SecurityClass securityClass;
  final Uint8List itemId;
  final Uint8List actionDigestBound;
  final int narrowedFlags;
  final int issuedAt;
  final int expiresAt;
  final Uint8List narrowedPolicyJson;
  final PayloadKind payloadKind;

  /// Released secret or Class A signature (redacted in [toString]; call [dispose] to wipe).
  final Uint8List payloadBytes;

  void validateInternal() {
    if ((narrowedFlags & ~Agent1ReleaseFlags.knownMask) != 0 ||
        narrowedPolicyJson.length > agent1MaxNarrowedPolicyBytes ||
        payloadBytes.length > agent1MaxReleasePayloadBytes) {
      throw const MalformedException('AgentReleaseBody flags or payload lengths out of range');
    }
    switch (decision) {
      case Decision.deny:
      case Decision.denyAndPause10m:
        if (securityClass != SecurityClass.none ||
            expiresAt != 0 ||
            narrowedFlags != 0 ||
            !_isAllZero(actionDigestBound) ||
            !_isAllZero(itemId) ||
            payloadKind != PayloadKind.emptyDeny ||
            payloadBytes.isNotEmpty ||
            narrowedPolicyJson.isNotEmpty) {
          throw const MalformedException(
            'Deny release must carry empty payload/policy, none class, zero itemId/actionDigestBound/flags, and expiresAt == 0',
          );
        }
      case Decision.approve:
        switch (securityClass) {
          case SecurityClass.none:
            if (payloadKind != PayloadKind.profilePinAck || expiresAt != 0) {
              throw const MalformedException('SecurityClass.none approval requires profilePinAck and expiresAt == 0');
            }
          case SecurityClass.classA:
            if (expiresAt != 0 || narrowedPolicyJson.isNotEmpty) {
              throw const MalformedException('Class A approval must have expiresAt == 0 and empty narrowedPolicyJson');
            }
          case SecurityClass.classB:
          case SecurityClass.classC:
            if (_spanOutOfRange(issuedAt, expiresAt, 3600)) {
              throw const MalformedException('Class B/C approval must have 0 < expiresAt - issuedAt <= 3600');
            }
        }
    }
  }

  Uint8List encode() {
    validateInternal();
    final out = BytesBuilder(copy: false)
      ..addByte(agent1ProtocolVersion)
      ..addByte(sigSuite.toWireByte())
      ..add(requestBodyHash)
      ..add(accountId)
      ..add(runnerId)
      ..add(requestId)
      ..add(approverId)
      ..add(u64be(approverEpoch))
      ..addByte(decision.wireByte)
      ..addByte(securityClass.wireByte)
      ..add(itemId)
      ..add(actionDigestBound)
      ..addByte(narrowedFlags)
      ..add(i64be(issuedAt))
      ..add(i64be(expiresAt))
      ..add(lp(narrowedPolicyJson))
      ..addByte(payloadKind.wireByte)
      ..add(lp(payloadBytes));
    return out.takeBytes();
  }

  static AgentReleaseBody decode(List<int> bytes) {
    final r = ByteReader(bytes);
    if (r.readU8('version') != agent1ProtocolVersion) {
      throw const MalformedException('unsupported AgentReleaseBody version');
    }
    final sigSuite = SigSuite.fromWireByte(r.readU8('sig_suite'));
    final requestBodyHash = r.read(32, 'request_body_hash');
    final accountId = r.read(16, 'account_id');
    final runnerId = r.read(16, 'runner_id');
    final requestId = r.read(16, 'request_id');
    final approverId = r.read(16, 'approver_id');
    final approverEpoch = r.readU64('approver_epoch');
    final decision = Decision.fromByte(r.readU8('decision'));
    final securityClass = SecurityClass.fromByte(r.readU8('security_class'));
    final itemId = r.read(16, 'item_id');
    final actionDigestBound = r.read(32, 'action_digest_bound');
    final narrowedFlags = r.readU8('narrowed_flags');
    final issuedAt = r.readI64('issued_at');
    final expiresAt = r.readI64('expires_at');
    final narrowedPolicyJson = _readLp(r, agent1MaxNarrowedPolicyBytes, 'narrowed_policy_json');
    final payloadKind = PayloadKind.fromByte(r.readU8('payload_kind'));
    final rawPayloadBytes = _readLp(r, agent1MaxReleasePayloadBytes, 'payload_bytes');
    AgentReleaseBody? body;
    var ok = false;
    try {
      r.finish();
      body = AgentReleaseBody(
        sigSuite: sigSuite,
        requestBodyHash: requestBodyHash,
        accountId: accountId,
        runnerId: runnerId,
        requestId: requestId,
        approverId: approverId,
        approverEpoch: approverEpoch,
        decision: decision,
        securityClass: securityClass,
        itemId: itemId,
        actionDigestBound: actionDigestBound,
        narrowedFlags: narrowedFlags,
        issuedAt: issuedAt,
        expiresAt: expiresAt,
        narrowedPolicyJson: narrowedPolicyJson,
        payloadKind: payloadKind,
        payloadBytes: rawPayloadBytes,
      );
      body.validateInternal();
      ok = true;
      return body;
    } finally {
      // Wipe the intermediate slice returned by ByteReader; also dispose body on failure.
      wipe(rawPayloadBytes);
      if (!ok) body?.dispose();
    }
  }

  /// Signs with biometric `approver_sig`, pads to 32,768 B, and seals to the request's
  /// ephemeral `oneTimeKx1PublicKey`, producing an exact **34,397 B** `release_box`.
  Future<Uint8List> seal({
    required Uint8List approverSigKey,
    required Uint8List oneTimeKx1PublicKey,
    Uint8List? sigRandomness,
    Uint8List? mlKemMessage,
    Uint8List? ephemeralSecret,
    Uint8List? nonce,
  }) async {
    final bodyBytes = encode();
    Uint8List? signed;
    Uint8List? padded;
    try {
      signed = await encodeSignedEnvelope(
        signingKey: approverSigKey,
        suite: sigSuite,
        context: SignContext.agentRelease,
        body: bodyBytes,
        randomness: sigRandomness,
      );
      padded = agent1Pad(signed, agent1ReleaseBucketSize);
      final aad = _releaseAad(accountId, runnerId, requestId);
      final boxed = await sb.sealBox(
        oneTimeKx1PublicKey,
        padded,
        context: sb.SealContext.agentReleaseBox,
        aad: aad,
        mlKemMessage: mlKemMessage,
        ephemeralSecret: ephemeralSecret,
        nonce: nonce,
      );
      assert(boxed.length == agent1ReleaseBoxLength);
      return boxed;
    } finally {
      wipe(bodyBytes);
      if (signed != null) wipe(signed);
      if (padded != null) wipe(padded);
    }
  }

  /// Signs (with an already-expanded key), pads to 32,768 B, and seals to [oneTimeKx1PublicKey].
  Future<Uint8List> sealExpanded({
    required ExpandedSigPrivateKey approverSigKey,
    required Uint8List oneTimeKx1PublicKey,
    Uint8List? sigRandomness,
  }) async {
    if (approverSigKey.suite != sigSuite) throw const MalformedException('signing key suite mismatch');
    final bodyBytes = encode();
    Uint8List? signed;
    Uint8List? padded;
    try {
      signed = await encodeSignedEnvelopeExpanded(
        signingKey: approverSigKey,
        context: SignContext.agentRelease,
        body: bodyBytes,
        randomness: sigRandomness,
      );
      padded = agent1Pad(signed, agent1ReleaseBucketSize);
      final aad = _releaseAad(accountId, runnerId, requestId);
      return await sb.sealBox(oneTimeKx1PublicKey, padded, context: sb.SealContext.agentReleaseBox, aad: aad);
    } finally {
      wipe(bodyBytes);
      if (signed != null) wipe(signed);
      if (padded != null) wipe(padded);
    }
  }

  /// Opens and fully verifies a `34,397 B` [releaseBox] against [request], [requestBodyHash],
  /// pinned [approvers], and wall-clock [now] (Unix seconds).
  ///
  /// **Security invariant (§5.4 step 1):** [oneTimeKx1PrivateKey] is zeroized in place
  /// immediately upon unsealing (or on any error), guaranteeing single-use forward secrecy.
  static Future<AgentReleaseBody> openAndVerify({
    required Uint8List oneTimeKx1PrivateKey,
    required AgentRequestBody request,
    required List<int> requestBodyHash,
    required ApproverSetBody approvers,
    required int now,
    required List<int> releaseBox,
  }) async {
    Uint8List? padded;
    Uint8List? signed;
    try {
      requireLength(requestBodyHash, 32, 'requestBodyHash');
      if (releaseBox.length != agent1ReleaseBoxLength) {
        throw MalformedException('releaseBox is ${releaseBox.length} bytes, expected $agent1ReleaseBoxLength');
      }
      final aad = _releaseAad(request.accountId, request.runnerId, request.requestId);
      final rawBox = releaseBox is Uint8List ? releaseBox : Uint8List.fromList(releaseBox);
      padded = await sb.openBox(rawBox, oneTimeKx1PrivateKey, context: sb.SealContext.agentReleaseBox, aad: aad);
    } finally {
      // Immediately zeroize the ephemeral key regardless of outcome.
      wipe(oneTimeKx1PrivateKey);
    }

    Uint8List? bodyBytes;
    AgentReleaseBody? body;
    var succeeded = false;
    try {
      signed = agent1Unpad(padded, agent1ReleaseBucketSize);
      final (suite: outerSuite, :signature, body: decodedBodyBytes) = decodeSignedEnvelope(signed);
      bodyBytes = decodedBodyBytes;
      body = AgentReleaseBody.decode(bodyBytes);
      if (outerSuite != body.sigSuite) {
        throw const MalformedException('outer sig_suite does not match AgentReleaseBody sig_suite');
      }
      // Must be signed by an active phone's biometric `approver_sig_pk` (NEVER `lease_sig_pk`).
      final signer = approvers.findActive(body.approverId);
      if (signer == null) {
        throw const CorruptedException('AgentRelease signer not active in pinned ApproverSet');
      }
      await _verifyDecodedEnvelope(
        publicKey: signer.approverSigPk,
        suite: outerSuite,
        signature: signature,
        body: bodyBytes,
        context: SignContext.agentRelease,
      );

      // Binding & epoch checks.
      if (!constantTimeEquals(body.requestBodyHash, requestBodyHash) ||
          !constantTimeEquals(body.accountId, request.accountId) ||
          !constantTimeEquals(body.runnerId, request.runnerId) ||
          !constantTimeEquals(body.requestId, request.requestId) ||
          body.approverEpoch != approvers.approverEpoch) {
        throw const CorruptedException('AgentRelease binding or epoch mismatch');
      }

      // Branched timestamp & 15s transit-grace checks (§5.4 step 4) — overflow-safe!
      final issuedBig = BigInt.from(body.issuedAt);
      final reqCreatedBig = BigInt.from(request.createdAt);
      final reqExpiresBig = BigInt.from(request.expiresAt);
      final nowBig = BigInt.from(now);
      if (issuedBig < reqCreatedBig - BigInt.from(60) ||
          issuedBig > reqExpiresBig + BigInt.from(60) ||
          nowBig > reqExpiresBig + BigInt.from(15)) {
        throw const CorruptedException('AgentRelease timestamp outside validity window or transit grace');
      }

      if (body.decision == Decision.approve) {
        // WYSIWYS digest binding.
        if ((request.flags & Agent1RequestFlags.wysiwysPresent) != 0 &&
            !constantTimeEquals(body.actionDigestBound, request.actionDigest)) {
          throw const CorruptedException('AgentRelease action_digest_bound does not match request');
        }
        // Cross-field consistency matrix (§5.4 step 5).
        if ((body.narrowedFlags & Agent1ReleaseFlags.rawCdpGranted) != 0 &&
            ((request.flags & Agent1RequestFlags.rawCdpRequested) == 0 || request.actionKind != ActionKind.browserSignIn)) {
          throw const CorruptedException('raw_cdp_granted without raw_cdp_requested on browser_sign_in');
        }
        if (body.securityClass == SecurityClass.classB || body.securityClass == SecurityClass.classC) {
          if (now >= body.expiresAt) {
            throw const CorruptedException('AgentRelease approval is already expired');
          }
          if (request.requestedDurationSec > 0 &&
              _spanOutOfRange(body.issuedAt, body.expiresAt, request.requestedDurationSec)) {
            throw const CorruptedException('AgentRelease duration exceeds requested_duration_sec');
          }
        }
        if (!_validReleaseCombo(request.actionKind, body.securityClass, body.payloadKind)) {
          throw const CorruptedException('invalid (actionKind, securityClass, payloadKind) combination');
        }
      }
      succeeded = true;
      return body;
    } finally {
      wipe(padded);
      if (signed != null) wipe(signed);
      if (bodyBytes != null) wipe(bodyBytes);
      if (!succeeded) body?.dispose();
    }
  }

  /// Zeroizes [payloadBytes] in place.
  void dispose() {
    wipe(payloadBytes);
  }

  @override
  String toString() =>
      'AgentReleaseBody(requestId: ${uuidText(requestId)}, decision: ${decision.name}, '
      'class: ${securityClass.name}, payloadKind: ${payloadKind.name}, payloadLen: ${payloadBytes.length})';

  @override
  bool operator ==(Object other) =>
      other is AgentReleaseBody &&
      sigSuite == other.sigSuite &&
      constantTimeEquals(requestBodyHash, other.requestBodyHash) &&
      constantTimeEquals(accountId, other.accountId) &&
      constantTimeEquals(runnerId, other.runnerId) &&
      constantTimeEquals(requestId, other.requestId) &&
      constantTimeEquals(approverId, other.approverId) &&
      approverEpoch == other.approverEpoch &&
      decision == other.decision &&
      securityClass == other.securityClass &&
      constantTimeEquals(itemId, other.itemId) &&
      constantTimeEquals(actionDigestBound, other.actionDigestBound) &&
      narrowedFlags == other.narrowedFlags &&
      issuedAt == other.issuedAt &&
      expiresAt == other.expiresAt &&
      constantTimeEquals(narrowedPolicyJson, other.narrowedPolicyJson) &&
      payloadKind == other.payloadKind &&
      constantTimeEquals(payloadBytes, other.payloadBytes);

  @override
  int get hashCode => Object.hash(
    sigSuite,
    Object.hashAll(requestBodyHash),
    Object.hashAll(requestId),
    decision,
    securityClass,
    payloadKind,
    issuedAt,
    expiresAt,
  );
}

bool _validReleaseCombo(ActionKind action, SecurityClass cls, PayloadKind payload) => switch ((action, cls, payload)) {
  (ActionKind.httpTask || ActionKind.httpOnce, SecurityClass.classB, PayloadKind.httpSecret) => true,
  (ActionKind.profileRun, SecurityClass.classB || SecurityClass.classC, PayloadKind.profileSecrets) => true,
  (ActionKind.browserSignIn || ActionKind.browserCreateLogin, SecurityClass.classB, PayloadKind.browserLogin) => true,
  (ActionKind.totpCode, SecurityClass.classB, PayloadKind.totpCode) => true,
  (ActionKind.passkeyAssert, SecurityClass.classA, PayloadKind.passkeyAssertion) => true,
  (ActionKind.sshLogin, SecurityClass.classA, PayloadKind.sshSignature) => true,
  (ActionKind.gitSign, SecurityClass.classA, PayloadKind.gitSignature) => true,
  (ActionKind.mtlsHandshake, SecurityClass.classA, PayloadKind.mtlsCertVerify) => true,
  (ActionKind.profilePin, SecurityClass.none, PayloadKind.profilePinAck) => true,
  _ => false,
};

/// Compact ~254 B hash-chained `AuditReceiptBody` (§7.5) — NO per-receipt `sig2`.
final class AuditReceiptBody {
  AuditReceiptBody({
    required this.sigSuite,
    required this.signerRole,
    required List<int> receiptId,
    required List<int> prevReceiptHash,
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> agentId,
    required List<int> requestId,
    required List<int> approverId,
    required this.actionKind,
    required this.securityClass,
    required this.outcomeCode,
    required this.callsMade,
    required this.writesMade,
    required this.bytesUploaded,
    required this.bytesDownloaded,
    required this.startedAt,
    required this.endedAt,
    required this.verifiedTarget,
    required this.selfReportedRunId,
    required List<int> actionDigest,
  }) : receiptId = _copyExact(receiptId, 16, 'receiptId'),
       prevReceiptHash = _copyExact(prevReceiptHash, 32, 'prevReceiptHash'),
       accountId = _copyExact(accountId, 16, 'accountId'),
       runnerId = _copyExact(runnerId, 16, 'runnerId'),
       agentId = _copyExact(agentId, 16, 'agentId'),
       requestId = _copyExact(requestId, 16, 'requestId'),
       approverId = _copyExact(approverId, 16, 'approverId'),
       actionDigest = _copyExact(actionDigest, 32, 'actionDigest');

  final SigSuite sigSuite;

  /// `0x01` = runner, `0x02` = phone.
  final int signerRole;
  final Uint8List receiptId;
  final Uint8List prevReceiptHash;
  final Uint8List accountId;
  final Uint8List runnerId;
  final Uint8List agentId;
  final Uint8List requestId;
  final Uint8List approverId;
  final ActionKind actionKind;
  final SecurityClass securityClass;
  final int outcomeCode;
  final int callsMade;
  final int writesMade;
  final int bytesUploaded;
  final int bytesDownloaded;
  final int startedAt;
  final int endedAt;
  final String verifiedTarget;
  final String selfReportedRunId;
  final Uint8List actionDigest;

  Uint8List encode() {
    if ((signerRole != 0x01 && signerRole != 0x02) ||
        outcomeCode < 0 ||
        outcomeCode > 0xff ||
        callsMade < 0 ||
        callsMade > 0xffffffff ||
        writesMade < 0 ||
        writesMade > 0xffffffff ||
        bytesUploaded < 0 ||
        bytesDownloaded < 0 ||
        endedAt < startedAt) {
      throw const MalformedException('AuditReceiptBody violates field constraints');
    }
    final targetBytes = utf8.encode(verifiedTarget);
    final runIdBytes = utf8.encode(selfReportedRunId);
    validatePrintableUtf8(targetBytes, 255);
    validatePrintableUtf8(runIdBytes, 64);
    final out = BytesBuilder(copy: false)
      ..addByte(agent1ProtocolVersion)
      ..addByte(sigSuite.toWireByte())
      ..addByte(signerRole)
      ..add(receiptId)
      ..add(prevReceiptHash)
      ..add(accountId)
      ..add(runnerId)
      ..add(agentId)
      ..add(requestId)
      ..add(approverId)
      ..addByte(actionKind.wireByte)
      ..addByte(securityClass.wireByte)
      ..addByte(outcomeCode)
      ..add(u32be(callsMade))
      ..add(u32be(writesMade))
      ..add(u64be(bytesUploaded))
      ..add(u64be(bytesDownloaded))
      ..add(i64be(startedAt))
      ..add(i64be(endedAt))
      ..add(lp16(targetBytes))
      ..add(lp16(runIdBytes))
      ..add(actionDigest);
    return out.takeBytes();
  }

  static AuditReceiptBody decode(List<int> bytes) {
    final r = ByteReader(bytes);
    if (r.readU8('version') != agent1ProtocolVersion) {
      throw const MalformedException('unsupported AuditReceiptBody version');
    }
    final sigSuite = SigSuite.fromWireByte(r.readU8('sig_suite'));
    final signerRole = r.readU8('signer_role');
    if (signerRole != 0x01 && signerRole != 0x02) {
      throw MalformedException('invalid AuditReceiptBody signer_role $signerRole');
    }
    final receiptId = r.read(16, 'receipt_id');
    final prevReceiptHash = r.read(32, 'prev_receipt_hash');
    final accountId = r.read(16, 'account_id');
    final runnerId = r.read(16, 'runner_id');
    final agentId = r.read(16, 'agent_id');
    final requestId = r.read(16, 'request_id');
    final approverId = r.read(16, 'approver_id');
    final actionKind = ActionKind.fromByte(r.readU8('action_kind'));
    final securityClass = SecurityClass.fromByte(r.readU8('security_class'));
    final outcomeCode = r.readU8('outcome_code');
    final callsMade = r.readU32('calls_made');
    final writesMade = r.readU32('writes_made');
    final bytesUploaded = r.readU64('bytes_uploaded');
    final bytesDownloaded = r.readU64('bytes_downloaded');
    final startedAt = r.readI64('started_at');
    final endedAt = r.readI64('ended_at');
    if (endedAt < startedAt) throw const MalformedException('AuditReceiptBody ended_at < started_at');
    final verifiedTarget = validatePrintableUtf8(_readLp16(r, 255, 'verified_target'), 255);
    final selfReportedRunId = validatePrintableUtf8(_readLp16(r, 64, 'self_reported_run_id'), 64);
    final actionDigest = r.read(32, 'action_digest');
    r.finish();
    return AuditReceiptBody(
      sigSuite: sigSuite,
      signerRole: signerRole,
      receiptId: receiptId,
      prevReceiptHash: prevReceiptHash,
      accountId: accountId,
      runnerId: runnerId,
      agentId: agentId,
      requestId: requestId,
      approverId: approverId,
      actionKind: actionKind,
      securityClass: securityClass,
      outcomeCode: outcomeCode,
      callsMade: callsMade,
      writesMade: writesMade,
      bytesUploaded: bytesUploaded,
      bytesDownloaded: bytesDownloaded,
      startedAt: startedAt,
      endedAt: endedAt,
      verifiedTarget: verifiedTarget,
      selfReportedRunId: selfReportedRunId,
      actionDigest: actionDigest,
    );
  }

  /// Hash-chain link digest: `SHA-256("klavidor/v1/agent-receipt-chain" || AuditReceiptBody)`.
  Uint8List receiptHash() => _sha256(concatBytes([label(_labelReceiptChain), encode()]));

  @override
  bool operator ==(Object other) =>
      other is AuditReceiptBody &&
      sigSuite == other.sigSuite &&
      signerRole == other.signerRole &&
      constantTimeEquals(receiptId, other.receiptId) &&
      constantTimeEquals(prevReceiptHash, other.prevReceiptHash) &&
      constantTimeEquals(accountId, other.accountId) &&
      constantTimeEquals(runnerId, other.runnerId) &&
      constantTimeEquals(agentId, other.agentId) &&
      constantTimeEquals(requestId, other.requestId) &&
      constantTimeEquals(approverId, other.approverId) &&
      actionKind == other.actionKind &&
      securityClass == other.securityClass &&
      outcomeCode == other.outcomeCode &&
      callsMade == other.callsMade &&
      writesMade == other.writesMade &&
      bytesUploaded == other.bytesUploaded &&
      bytesDownloaded == other.bytesDownloaded &&
      startedAt == other.startedAt &&
      endedAt == other.endedAt &&
      verifiedTarget == other.verifiedTarget &&
      selfReportedRunId == other.selfReportedRunId &&
      constantTimeEquals(actionDigest, other.actionDigest);

  @override
  int get hashCode => Object.hash(
    sigSuite,
    signerRole,
    Object.hashAll(receiptId),
    Object.hashAll(prevReceiptHash),
    Object.hashAll(requestId),
    actionKind,
    outcomeCode,
    startedAt,
    endedAt,
  );
}

/// Checkpoint-signs a batch of hash-chained receipts with ONE `approver_sig`
/// (`"agent-receipt-batch"`, §7.5).
Future<Uint8List> signReceiptBatch({
  required Uint8List approverSigKey,
  SigSuite sigSuite = SigSuite.sig2,
  required List<AuditReceiptBody> receipts,
  Uint8List? randomness,
}) async {
  final batchBytes = _encodeReceiptBatchBody(receipts);
  return encodeSignedEnvelope(
    signingKey: approverSigKey,
    suite: sigSuite,
    context: SignContext.agentReceiptBatch,
    body: batchBytes,
    randomness: randomness,
  );
}

/// Checkpoint-signs a batch of hash-chained receipts with an already-expanded key.
Future<Uint8List> signReceiptBatchExpanded({
  required ExpandedSigPrivateKey approverSigKey,
  required List<AuditReceiptBody> receipts,
  Uint8List? randomness,
}) async {
  final batchBytes = _encodeReceiptBatchBody(receipts);
  return encodeSignedEnvelopeExpanded(
    signingKey: approverSigKey,
    context: SignContext.agentReceiptBatch,
    body: batchBytes,
    randomness: randomness,
  );
}

Uint8List _encodeReceiptBatchBody(List<AuditReceiptBody> receipts) {
  if (receipts.isEmpty || receipts.length > 0xffff) {
    throw MalformedException('invalid receipt batch count ${receipts.length}');
  }
  final out = BytesBuilder(copy: false)
    ..addByte(agent1ProtocolVersion)
    ..add(u16be(receipts.length));
  Uint8List? prevHash;
  for (final r in receipts) {
    if (prevHash != null && !constantTimeEquals(r.prevReceiptHash, prevHash)) {
      throw const MalformedException('AuditReceiptBody hash chain is broken');
    }
    final enc = r.encode();
    out.add(lp(enc));
    prevHash = _sha256(concatBytes([label(_labelReceiptChain), enc]));
  }
  return out.takeBytes();
}

/// Verifies a checkpoint-signed `agent-receipt-batch` and its internal hash chain.
Future<List<AuditReceiptBody>> verifyReceiptBatch({
  required Uint8List approverSigPk,
  required List<int> signedBatch,
}) async {
  final (suite: _, body: bodyBytes) = await verifySignedEnvelope(
    publicKey: approverSigPk,
    context: SignContext.agentReceiptBatch,
    envelope: signedBatch,
  );
  final r = ByteReader(bodyBytes);
  if (r.readU8('version') != agent1ProtocolVersion) {
    throw const MalformedException('unsupported receipt batch version');
  }
  final count = r.readU16('receipt_count');
  if (count == 0) throw const MalformedException('receipt batch cannot be empty');
  final out = <AuditReceiptBody>[];
  Uint8List? prevHash;
  for (var i = 0; i < count; i++) {
    final itemBytes = _readLp(r, 4096, 'receipt');
    final item = AuditReceiptBody.decode(itemBytes);
    if (prevHash != null && !constantTimeEquals(item.prevReceiptHash, prevHash)) {
      throw const CorruptedException('receipt batch hash chain mismatch');
    }
    prevHash = item.receiptHash();
    out.add(item);
  }
  r.finish();
  return out;
}

/// Runner -> Phone `AgentNoticeBody` (`Cancel`, `Result` + single-sig receipt, `HumanRequired`, §5.5).
final class AgentNoticeBody {
  AgentNoticeBody({
    required this.sigSuite,
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> agentId,
    required List<int> requestId,
    required this.noticeKind,
    required this.issuedAt,
    required List<int> auditReceiptBytes,
    required List<int> extraPayloadBytes,
  }) : accountId = _copyExact(accountId, 16, 'accountId'),
       runnerId = _copyExact(runnerId, 16, 'runnerId'),
       agentId = _copyExact(agentId, 16, 'agentId'),
       requestId = _copyExact(requestId, 16, 'requestId'),
       auditReceiptBytes = Uint8List.fromList(auditReceiptBytes),
       extraPayloadBytes = Uint8List.fromList(extraPayloadBytes);

  final SigSuite sigSuite;
  final Uint8List accountId;
  final Uint8List runnerId;
  final Uint8List agentId;
  final Uint8List requestId;
  final NoticeKind noticeKind;
  final int issuedAt;
  final Uint8List auditReceiptBytes;
  final Uint8List extraPayloadBytes;

  Uint8List encode() {
    if (auditReceiptBytes.length > 2048 || extraPayloadBytes.length > agent1MaxNoticeExtraBytes) {
      throw const MalformedException('AgentNoticeBody payload exceeds limits');
    }
    final out = BytesBuilder(copy: false)
      ..addByte(agent1ProtocolVersion)
      ..addByte(sigSuite.toWireByte())
      ..add(accountId)
      ..add(runnerId)
      ..add(agentId)
      ..add(requestId)
      ..addByte(noticeKind.wireByte)
      ..add(i64be(issuedAt))
      ..add(lp(auditReceiptBytes))
      ..add(lp(extraPayloadBytes));
    return out.takeBytes();
  }

  static AgentNoticeBody decode(List<int> bytes) {
    final r = ByteReader(bytes);
    if (r.readU8('version') != agent1ProtocolVersion) {
      throw const MalformedException('unsupported AgentNoticeBody version');
    }
    final sigSuite = SigSuite.fromWireByte(r.readU8('sig_suite'));
    final accountId = r.read(16, 'account_id');
    final runnerId = r.read(16, 'runner_id');
    final agentId = r.read(16, 'agent_id');
    final requestId = r.read(16, 'request_id');
    final noticeKind = NoticeKind.fromByte(r.readU8('notice_kind'));
    final issuedAt = r.readI64('issued_at');
    final auditReceiptBytes = _readLp(r, 2048, 'audit_receipt_bytes');
    final extraPayloadBytes = _readLp(r, agent1MaxNoticeExtraBytes, 'extra_payload_bytes');
    r.finish();
    return AgentNoticeBody(
      sigSuite: sigSuite,
      accountId: accountId,
      runnerId: runnerId,
      agentId: agentId,
      requestId: requestId,
      noticeKind: noticeKind,
      issuedAt: issuedAt,
      auditReceiptBytes: auditReceiptBytes,
      extraPayloadBytes: extraPayloadBytes,
    );
  }

  /// Signs once by `runner_sig`, pads to 16,384 B, and hybrid-seals to all active enrolled phones.
  Future<HybridEnvelope> seal({
    required Uint8List runnerSigKey,
    required ApproverSetBody approvers,
    Uint8List? sigRandomness,
  }) async {
    if (!constantTimeEquals(approvers.accountId, accountId)) {
      throw const MalformedException('approvers accountId does not match notice accountId');
    }
    final signed = await encodeSignedEnvelope(
      signingKey: runnerSigKey,
      suite: sigSuite,
      context: SignContext.agentNotice,
      body: encode(),
      randomness: sigRandomness,
    );
    final padded = agent1Pad(signed, agent1NoticeBucketSize);
    final recipients = [for (final e in approvers.active) (approverId: e.approverId, kxPk: e.approverKxPk)];
    return _sealHybrid(
      bodyAadPrefix: agent1AadNoticeBody,
      keyBoxContext: sb.SealContext.agentNoticeKey,
      accountId: accountId,
      runnerId: runnerId,
      requestId: requestId,
      paddedPlaintext: padded,
      recipients: recipients,
    );
  }

  /// Opens and verifies a `16,412 B` `AgentNotice` on an enrolled phone.
  static Future<AgentNoticeBody> open({
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> requestId,
    required List<int> approverId,
    required Uint8List approverKxSk,
    required Uint8List runnerSigPk,
    required List<int> bodyCt,
    required List<int> keyBox,
  }) => _openInternal(
    accountId: accountId,
    runnerId: runnerId,
    requestId: requestId,
    approverId: approverId,
    approverKxSk: approverKxSk,
    runnerSigPk: runnerSigPk,
    bodyCt: bodyCt,
    keyBox: keyBox,
  );

  /// Opens and verifies a `16,412 B` `AgentNotice` using an already-expanded [ExpandedKx1PrivateKey].
  static Future<AgentNoticeBody> openExpanded({
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> requestId,
    required List<int> approverId,
    required ExpandedKx1PrivateKey approverKxSk,
    required Uint8List runnerSigPk,
    required List<int> bodyCt,
    required List<int> keyBox,
  }) => _openInternal(
    accountId: accountId,
    runnerId: runnerId,
    requestId: requestId,
    approverId: approverId,
    expandedKxSk: approverKxSk,
    runnerSigPk: runnerSigPk,
    bodyCt: bodyCt,
    keyBox: keyBox,
  );

  static Future<AgentNoticeBody> _openInternal({
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> requestId,
    required List<int> approverId,
    Uint8List? approverKxSk,
    ExpandedKx1PrivateKey? expandedKxSk,
    required Uint8List runnerSigPk,
    required List<int> bodyCt,
    required List<int> keyBox,
  }) async {
    final padded = await _openHybrid(
      bodyAadPrefix: agent1AadNoticeBody,
      keyBoxContext: sb.SealContext.agentNoticeKey,
      expectedBodyCtLength: agent1NoticeBodyCtLength,
      accountId: accountId,
      runnerId: runnerId,
      requestId: requestId,
      approverId: approverId,
      bodyCt: bodyCt,
      keyBox: keyBox,
      approverKxSk: approverKxSk,
      expandedKxSk: expandedKxSk,
    );
    final signed = agent1Unpad(padded, agent1NoticeBucketSize);
    final (suite: outerSuite, body: bodyBytes) = await verifySignedEnvelope(
      publicKey: runnerSigPk,
      context: SignContext.agentNotice,
      envelope: signed,
    );
    final body = AgentNoticeBody.decode(bodyBytes);
    if (outerSuite != body.sigSuite ||
        !constantTimeEquals(body.accountId, accountId) ||
        !constantTimeEquals(body.runnerId, runnerId) ||
        !constantTimeEquals(body.requestId, requestId)) {
      throw const CorruptedException('AgentNotice envelope metadata mismatch');
    }
    return body;
  }

  @override
  bool operator ==(Object other) =>
      other is AgentNoticeBody &&
      sigSuite == other.sigSuite &&
      constantTimeEquals(accountId, other.accountId) &&
      constantTimeEquals(runnerId, other.runnerId) &&
      constantTimeEquals(agentId, other.agentId) &&
      constantTimeEquals(requestId, other.requestId) &&
      noticeKind == other.noticeKind &&
      issuedAt == other.issuedAt &&
      constantTimeEquals(auditReceiptBytes, other.auditReceiptBytes) &&
      constantTimeEquals(extraPayloadBytes, other.extraPayloadBytes);

  @override
  int get hashCode => Object.hash(
    sigSuite,
    Object.hashAll(accountId),
    Object.hashAll(runnerId),
    Object.hashAll(requestId),
    noticeKind,
    issuedAt,
  );
}

Uint8List _controlAad(List<int> accountId, List<int> runnerId, List<int> controlId) => concatBytes([accountId, runnerId, controlId]);

/// Phone -> Runner `RunnerControlBody` (`AgentStop`, `LeaseRefresh`, `AgentUnpause`, §5.5).
final class RunnerControlBody {
  RunnerControlBody({
    required this.sigSuite,
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> approverId,
    required this.approverEpoch,
    required List<int> controlId,
    required this.controlKind,
    required this.signerKeyKind,
    required this.targetScope,
    required List<int> targetId,
    required this.reasonCode,
    required this.issuedAt,
  }) : accountId = _copyExact(accountId, 16, 'accountId'),
       runnerId = _copyExact(runnerId, 16, 'runnerId'),
       approverId = _copyExact(approverId, 16, 'approverId'),
       controlId = _copyExact(controlId, 16, 'controlId'),
       targetId = _copyExact(targetId, 16, 'targetId');

  final SigSuite sigSuite;
  final Uint8List accountId;
  final Uint8List runnerId;
  final Uint8List approverId;
  final int approverEpoch;
  final Uint8List controlId;
  final ControlKind controlKind;
  final ControlSignerKey signerKeyKind;

  /// `0x00` all_runner, `0x01` specific_agent, `0x02` specific_request.
  final int targetScope;
  final Uint8List targetId;

  /// `0x00` normal, `0x01` user_stop, `0x02` account_key_rotated, `0x03` runner_revoked.
  final int reasonCode;
  final int issuedAt;

  /// Enforces key-role separation: `lease_sig` is ONLY valid for `AgentStop` and
  /// `LeaseRefresh`, NEVER `AgentUnpause`!
  String signingContext() => switch ((controlKind, signerKeyKind)) {
    (ControlKind.agentStop || ControlKind.leaseRefresh, ControlSignerKey.leaseSig || ControlSignerKey.approverSig) =>
      SignContext.agentControlLease,
    (ControlKind.agentUnpause, ControlSignerKey.approverSig) => SignContext.agentControlAdmin,
    (ControlKind.agentUnpause, ControlSignerKey.leaseSig) => throw const MalformedException(
      'lease_sig is forbidden for AgentUnpause; biometric approver_sig is required',
    ),
  };

  Uint8List encode() {
    signingContext();
    if (approverEpoch < 1 ||
        targetScope < 0 ||
        targetScope > 0x02 ||
        reasonCode < 0 ||
        reasonCode > 0x03 ||
        (targetScope == 0x00 && !_isAllZero(targetId))) {
      throw const MalformedException('RunnerControlBody epoch, targetScope, or reasonCode out of range');
    }
    final out = BytesBuilder(copy: false)
      ..addByte(agent1ProtocolVersion)
      ..addByte(sigSuite.toWireByte())
      ..add(accountId)
      ..add(runnerId)
      ..add(approverId)
      ..add(u64be(approverEpoch))
      ..add(controlId)
      ..addByte(controlKind.wireByte)
      ..addByte(signerKeyKind.wireByte)
      ..addByte(targetScope)
      ..add(targetId)
      ..addByte(reasonCode)
      ..add(i64be(issuedAt));
    return out.takeBytes();
  }

  static RunnerControlBody decode(List<int> bytes) {
    final r = ByteReader(bytes);
    if (r.readU8('version') != agent1ProtocolVersion) {
      throw const MalformedException('unsupported RunnerControlBody version');
    }
    final sigSuite = SigSuite.fromWireByte(r.readU8('sig_suite'));
    final accountId = r.read(16, 'account_id');
    final runnerId = r.read(16, 'runner_id');
    final approverId = r.read(16, 'approver_id');
    final approverEpoch = r.readU64('approver_epoch');
    final controlId = r.read(16, 'control_id');
    final controlKind = ControlKind.fromByte(r.readU8('control_kind'));
    final signerKeyKind = ControlSignerKey.fromByte(r.readU8('signer_key_kind'));
    final targetScope = r.readU8('target_scope');
    final targetId = r.read(16, 'target_id');
    final reasonCode = r.readU8('reason_code');
    final issuedAt = r.readI64('issued_at');
    r.finish();
    final body = RunnerControlBody(
      sigSuite: sigSuite,
      accountId: accountId,
      runnerId: runnerId,
      approverId: approverId,
      approverEpoch: approverEpoch,
      controlId: controlId,
      controlKind: controlKind,
      signerKeyKind: signerKeyKind,
      targetScope: targetScope,
      targetId: targetId,
      reasonCode: reasonCode,
      issuedAt: issuedAt,
    );
    body.signingContext();
    if (body.approverEpoch < 1 ||
        body.targetScope > 0x02 ||
        body.reasonCode > 0x03 ||
        (body.targetScope == 0x00 && !_isAllZero(body.targetId))) {
      throw const MalformedException('RunnerControlBody epoch, targetScope, or reasonCode out of range');
    }
    return body;
  }

  /// Signs, pads to 8,192 B, and seals to [runnerKxPk] -> exact **9,821 B** box.
  Future<Uint8List> seal({
    required Uint8List signingKey,
    required Uint8List runnerKxPk,
    Uint8List? sigRandomness,
    Uint8List? mlKemMessage,
    Uint8List? ephemeralSecret,
    Uint8List? nonce,
  }) async {
    final ctx = signingContext();
    final signed = await encodeSignedEnvelope(
      signingKey: signingKey,
      suite: sigSuite,
      context: ctx,
      body: encode(),
      randomness: sigRandomness,
    );
    final padded = agent1Pad(signed, agent1ControlBucketSize);
    final aad = _controlAad(accountId, runnerId, controlId);
    final boxed = await sb.sealBox(
      runnerKxPk,
      padded,
      context: sb.SealContext.agentControlBox,
      aad: aad,
      mlKemMessage: mlKemMessage,
      ephemeralSecret: ephemeralSecret,
      nonce: nonce,
    );
    assert(boxed.length == agent1ControlBoxLength);
    return boxed;
  }

  /// Signs (with an already-expanded key), pads to 8,192 B, and seals to [runnerKxPk].
  Future<Uint8List> sealExpanded({
    required ExpandedSigPrivateKey signingKey,
    required Uint8List runnerKxPk,
    Uint8List? sigRandomness,
  }) async {
    if (signingKey.suite != sigSuite) throw const MalformedException('signing key suite mismatch');
    final ctx = signingContext();
    final signed = await encodeSignedEnvelopeExpanded(
      signingKey: signingKey,
      context: ctx,
      body: encode(),
      randomness: sigRandomness,
    );
    final padded = agent1Pad(signed, agent1ControlBucketSize);
    final aad = _controlAad(accountId, runnerId, controlId);
    return sb.sealBox(runnerKxPk, padded, context: sb.SealContext.agentControlBox, aad: aad);
  }

  /// Opens and verifies a `9,821 B` `RunnerControl` box, enforcing key-role separation,
  /// `±300s` clock window, and monotonic `issuedAt >= lastControlTs`.
  static Future<RunnerControlBody> openAndVerify({
    required Uint8List runnerKxSk,
    required ApproverSetBody approvers,
    required List<int> runnerId,
    required List<int> controlId,
    required int now,
    int? lastControlTs,
    required List<int> controlBox,
  }) async {
    if (controlBox.length != agent1ControlBoxLength) {
      throw MalformedException('controlBox is ${controlBox.length} bytes, expected $agent1ControlBoxLength');
    }
    requireLength(runnerId, 16, 'runnerId');
    requireLength(controlId, 16, 'controlId');
    final aad = _controlAad(approvers.accountId, runnerId, controlId);
    final raw = controlBox is Uint8List ? controlBox : Uint8List.fromList(controlBox);
    final padded = await sb.openBox(raw, runnerKxSk, context: sb.SealContext.agentControlBox, aad: aad);
    final signed = agent1Unpad(padded, agent1ControlBucketSize);
    final (suite: outerSuite, :signature, body: bodyBytes) = decodeSignedEnvelope(signed);
    final body = RunnerControlBody.decode(bodyBytes);
    if (outerSuite != body.sigSuite ||
        !constantTimeEquals(body.accountId, approvers.accountId) ||
        !constantTimeEquals(body.runnerId, runnerId) ||
        !constantTimeEquals(body.controlId, controlId) ||
        body.approverEpoch != approvers.approverEpoch) {
      throw const CorruptedException('RunnerControl metadata or epoch mismatch');
    }
    if (_absDiffExceeds(body.issuedAt, now, 300)) {
      throw const CorruptedException('RunnerControl issued_at outside ±300s window');
    }
    if (lastControlTs != null && body.issuedAt < lastControlTs) {
      throw const CorruptedException('RunnerControl issued_at rolled back');
    }
    final signer = approvers.findActive(body.approverId);
    if (signer == null) {
      throw const CorruptedException('RunnerControl signer not active in ApproverSet');
    }
    final ctx = body.signingContext();
    final pk = switch (body.signerKeyKind) {
      ControlSignerKey.approverSig => signer.approverSigPk,
      ControlSignerKey.leaseSig => signer.leaseSigPk,
    };
    await _verifyDecodedEnvelope(publicKey: pk, suite: outerSuite, signature: signature, body: bodyBytes, context: ctx);
    return body;
  }

  @override
  bool operator ==(Object other) =>
      other is RunnerControlBody &&
      sigSuite == other.sigSuite &&
      constantTimeEquals(accountId, other.accountId) &&
      constantTimeEquals(runnerId, other.runnerId) &&
      constantTimeEquals(approverId, other.approverId) &&
      approverEpoch == other.approverEpoch &&
      constantTimeEquals(controlId, other.controlId) &&
      controlKind == other.controlKind &&
      signerKeyKind == other.signerKeyKind &&
      targetScope == other.targetScope &&
      constantTimeEquals(targetId, other.targetId) &&
      reasonCode == other.reasonCode &&
      issuedAt == other.issuedAt;

  @override
  int get hashCode => Object.hash(
    sigSuite,
    Object.hashAll(accountId),
    Object.hashAll(runnerId),
    Object.hashAll(controlId),
    controlKind,
    signerKeyKind,
    targetScope,
    reasonCode,
    issuedAt,
  );
}
