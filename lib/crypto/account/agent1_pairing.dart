// `agent1/pair` (QR + sequential 7-word Vaudenay SAS) and `agent1/enroll-phone`
// (`docs/agent-access.md` §4).

part of 'agent1.dart';

const _labelPairId = 'klavidor/v1/agent-pair-id';
const _labelPairKeys = 'klavidor/v1/agent-pair-keys';
const _labelPairPoll = 'klavidor/v1/agent-pair-poll';
const _labelPairCheck = 'klavidor/v1/agent-pair-check';
const _labelPairCommit = 'klavidor/v1/agent-pair-commit';
const _labelPairWords = 'klavidor/v1/agent-pair-words';
const _labelRunnerHash = 'klavidor/v1/agent-runner-hash';
const _labelEnrollId = 'klavidor/v1/agent-enroll-id';
const _labelEnrollKeys = 'klavidor/v1/agent-enroll-keys';
const _labelApproverHash = 'klavidor/v1/agent-approver-hash';

/// Keys derived from a 32-byte `pairing_secret` (§4.1). Call [dispose] when pairing ends.
final class PairingKeys {
  PairingKeys._({
    required this.pairingId,
    required this.kPairPhone,
    required this.kPairRunner,
    required this.kPairPoll,
    required this.pollVerifier,
  });

  final Uint8List pairingId;
  final Uint8List kPairPhone;
  final Uint8List kPairRunner;
  final Uint8List kPairPoll;
  final Uint8List pollVerifier;

  static PairingKeys derive(List<int> pairingSecret) {
    final secret = requireLength(pairingSecret, 32, 'pairingSecret');
    final pairingId = _sha256(concatBytes([label(_labelPairId), secret]));
    final kPairPhone = hkdfSha256(secret, salt: const [], info: label('${_labelPairKeys}phone'), length: 32);
    final kPairRunner = hkdfSha256(secret, salt: const [], info: label('${_labelPairKeys}runner'), length: 32);
    final kPairPoll = hkdfSha256(secret, salt: const [], info: label('${_labelPairKeys}poll'), length: 32);
    final verifier = pollVerifierOf(kPairPoll);
    return PairingKeys._(
      pairingId: pairingId,
      kPairPhone: kPairPhone,
      kPairRunner: kPairRunner,
      kPairPoll: kPairPoll,
      pollVerifier: verifier,
    );
  }

  /// Zeroizes all derived pairing secret keys in memory.
  void dispose() {
    wipe(kPairPhone);
    wipe(kPairRunner);
    wipe(kPairPoll);
  }

  @override
  String toString() => 'PairingKeys(pairingId: ${b64urlEncode(pairingId)})';
}

/// Computes `SHA-256("klavidor/v1/agent-pair-poll" || k_pair_poll)`.
Uint8List pollVerifier(List<int> kPairPoll) => pollVerifierOf(kPairPoll);

/// Internal alias avoiding field-name shadowing inside [PairingKeys].
Uint8List pollVerifierOf(List<int> kPairPoll) {
  final key = requireLength(kPairPoll, 32, 'kPairPoll');
  return _sha256(concatBytes([label(_labelPairPoll), key]));
}

/// Commits runner public keys and DPoP JWK thumbprint into a 32-byte digest for QR pairing (§4.1).
Uint8List runnerPkHash({
  required List<int> runnerId,
  required SigSuite sigSuite,
  required List<int> runnerSigPk,
  KxSuite kxSuite = KxSuite.kx1,
  required List<int> runnerKxPk,
  required String dpopJktAscii,
}) {
  final id = requireLength(runnerId, 16, 'runnerId');
  final sigPk = _requireSigPublicKey(sigSuite, runnerSigPk, 'runnerSigPk');
  final kxPk = requireLength(runnerKxPk, Kx1.publicKeyLength, 'runnerKxPk');
  final jkt = _asciiBytes(dpopJktAscii, 255, 'dpopJktAscii');
  return _sha256(
    concatBytes([
      label(_labelRunnerHash),
      id,
      u8(sigSuite.toWireByte()),
      lp(sigPk),
      u8(kxSuite.toWireByte()),
      lp(kxPk),
      lp(jkt),
    ]),
  );
}

/// Parsed `klavidor-agent://pair/v1` QR payload (§4.2).
final class PairingQrUri {
  PairingQrUri({
    required this.serverOrigin,
    required List<int> pairingId,
    required List<int> runnerPkHash,
    required List<int> pairingSecret,
  }) : pairingId = _copyExact(pairingId, 32, 'pairingId'),
       runnerPkHash = _copyExact(runnerPkHash, 32, 'runnerPkHash'),
       pairingSecret = _copyExact(pairingSecret, 32, 'pairingSecret') {
    _validateServerOrigin(serverOrigin, 'serverOrigin');
  }

  final String serverOrigin;
  final Uint8List pairingId;
  final Uint8List runnerPkHash;
  final Uint8List pairingSecret;

  String toUriString() => Uri(
    scheme: 'klavidor-agent',
    host: 'pair',
    path: '/v1',
    queryParameters: {
      's': serverOrigin,
      'i': b64urlEncode(pairingId),
      'h': b64urlEncode(runnerPkHash),
      'k': b64urlEncode(pairingSecret),
    },
  ).toString();

  /// Parses and verifies `klavidor-agent://pair/v1?s=...&i=...&h=...&k=...`, checking
  /// `SHA-256("klavidor/v1/agent-pair-id" || k) == i` in constant time.
  static PairingQrUri parse(String raw) {
    final Uri uri;
    try {
      uri = Uri.parse(raw);
    } on FormatException {
      throw const MalformedException('invalid pairing QR URI');
    }
    if (uri.scheme != 'klavidor-agent' || uri.host != 'pair' || uri.path != '/v1') {
      throw const MalformedException('unexpected pairing QR URI scheme/path');
    }
    final s = uri.queryParameters['s'];
    final i = uri.queryParameters['i'];
    final h = uri.queryParameters['h'];
    final k = uri.queryParameters['k'];
    if (s == null || i == null || h == null || k == null) {
      throw const MalformedException('missing pairing QR URI parameters');
    }
    _validateServerOrigin(s, 'pairing QR server origin');
    final pairingId = _copyExact(b64urlDecode(i), 32, 'pairingId');
    final pkHash = _copyExact(b64urlDecode(h), 32, 'runnerPkHash');
    final secret = _copyExact(b64urlDecode(k), 32, 'pairingSecret');
    final expectedId = _sha256(concatBytes([label(_labelPairId), secret]));
    if (!constantTimeEquals(expectedId, pairingId)) {
      throw const CorruptedException('pairing QR pairing_id does not match pairing_secret');
    }
    return PairingQrUri(serverOrigin: s, pairingId: pairingId, runnerPkHash: pkHash, pairingSecret: secret);
  }
}

/// Phone's signed + MACed pairing initialization message (§4.3 step 3).
final class PhonePairInitBody {
  PhonePairInitBody({
    required this.sigSuite,
    required this.serverOrigin,
    required List<int> pairingId,
    required List<int> accountId,
    required this.accountKeyVersion,
    required List<int> accountBundleFingerprint,
    required List<int> enrollingApproverId,
    required List<int> runnerPkHash,
    required List<int> approverSetSigned,
    required this.accountDisplayName,
    required this.phoneDisplayName,
    required this.issuedAt,
    required this.expiresAt,
  }) : pairingId = _copyExact(pairingId, 32, 'pairingId'),
       accountId = _copyExact(accountId, 16, 'accountId'),
       accountBundleFingerprint = _copyExact(accountBundleFingerprint, 64, 'accountBundleFingerprint'),
       enrollingApproverId = _copyExact(enrollingApproverId, 16, 'enrollingApproverId'),
       runnerPkHash = _copyExact(runnerPkHash, 32, 'runnerPkHash'),
       approverSetSigned = Uint8List.fromList(approverSetSigned);

  final SigSuite sigSuite;
  final String serverOrigin;
  final Uint8List pairingId;
  final Uint8List accountId;
  final int accountKeyVersion;
  final Uint8List accountBundleFingerprint;
  final Uint8List enrollingApproverId;
  final Uint8List runnerPkHash;
  final Uint8List approverSetSigned;
  final String accountDisplayName;
  final String phoneDisplayName;
  final int issuedAt;
  final int expiresAt;

  Uint8List encode() {
    final originBytes = _validateServerOrigin(serverOrigin, 'serverOrigin');
    if (expiresAt <= issuedAt) throw const MalformedException('expiresAt must be > issuedAt');
    if (approverSetSigned.length > agent1MaxApproverSetBoxLength) {
      throw const MalformedException('approverSetSigned exceeds 64 KiB');
    }
    final acctNameBytes = utf8.encode(accountDisplayName);
    final phoneNameBytes = utf8.encode(phoneDisplayName);
    validatePrintableUtf8(acctNameBytes, 128);
    validatePrintableUtf8(phoneNameBytes, 64);
    final out = BytesBuilder(copy: false)
      ..addByte(agent1ProtocolVersion)
      ..addByte(sigSuite.toWireByte())
      ..add(lp16(originBytes))
      ..add(pairingId)
      ..add(accountId)
      ..add(u32be(accountKeyVersion))
      ..add(accountBundleFingerprint)
      ..add(enrollingApproverId)
      ..add(runnerPkHash)
      ..add(lp(approverSetSigned))
      ..add(lp16(acctNameBytes))
      ..add(lp16(phoneNameBytes))
      ..add(i64be(issuedAt))
      ..add(i64be(expiresAt));
    return out.takeBytes();
  }

  static PhonePairInitBody decode(List<int> bytes) {
    final r = ByteReader(bytes);
    if (r.readU8('version') != agent1ProtocolVersion) {
      throw const MalformedException('unsupported PhonePairInitBody version');
    }
    final sigSuite = SigSuite.fromWireByte(r.readU8('sig_suite'));
    final serverOrigin = _decodeAscii(_readLp16(r, 255, 'server_origin'), 255, 'server_origin');
    _validateServerOrigin(serverOrigin, 'server_origin');
    final pairingId = r.read(32, 'pairing_id');
    final accountId = r.read(16, 'account_id');
    final accountKeyVersion = r.readU32('account_key_version');
    final accountBundleFingerprint = r.read(64, 'account_bundle_fingerprint');
    final enrollingApproverId = r.read(16, 'enrolling_approver_id');
    final runnerPkHash = r.read(32, 'runner_pk_hash');
    final approverSetSigned = _readLp(r, agent1MaxApproverSetBoxLength, 'approver_set_signed');
    final accountDisplayName = validatePrintableUtf8(_readLp16(r, 128, 'account_display_name'), 128);
    final phoneDisplayName = validatePrintableUtf8(_readLp16(r, 64, 'phone_display_name'), 64);
    final issuedAt = r.readI64('issued_at');
    final expiresAt = r.readI64('expires_at');
    if (expiresAt <= issuedAt) throw const MalformedException('expires_at must be > issued_at');
    r.finish();
    return PhonePairInitBody(
      sigSuite: sigSuite,
      serverOrigin: serverOrigin,
      pairingId: pairingId,
      accountId: accountId,
      accountKeyVersion: accountKeyVersion,
      accountBundleFingerprint: accountBundleFingerprint,
      enrollingApproverId: enrollingApproverId,
      runnerPkHash: runnerPkHash,
      approverSetSigned: approverSetSigned,
      accountDisplayName: accountDisplayName,
      phoneDisplayName: phoneDisplayName,
      issuedAt: issuedAt,
      expiresAt: expiresAt,
    );
  }

  /// Signs and MACs [PhonePairInitBody] using `approver_sig` and `k_pair_phone` (QR mode).
  Future<({Uint8List bodyBytes, Uint8List signature, Uint8List mac})> signAndMac({
    required Uint8List approverSigKey,
    required List<int> kPairPhone,
    Uint8List? randomness,
  }) async {
    final macKey = requireLength(kPairPhone, 32, 'kPairPhone');
    final body = encode();
    final sig = await DualSig.sign(approverSigKey, body, context: SignContext.agentPairPhone, suite: sigSuite, randomness: randomness);
    final mac = _framedPairMac(macKey, body, sig);
    return (bodyBytes: body, signature: sig, mac: mac);
  }

  /// Verifies `phone_mac`, embedded `ApproverSetSigned`, and `phone_sig`.
  static Future<({PhonePairInitBody body, ApproverSetBody approverSet, Uint8List approverSetHash})> verifyWithMac({
    required List<int> bodyBytes,
    required List<int> phoneSig,
    required List<int> phoneMac,
    required List<int> kPairPhone,
  }) async {
    final macKey = requireLength(kPairPhone, 32, 'kPairPhone');
    requireLength(phoneMac, 32, 'phoneMac');
    final expectedMac = _framedPairMac(macKey, bodyBytes, phoneSig);
    if (!constantTimeEquals(expectedMac, phoneMac)) {
      throw const CorruptedException('PhonePairInit MAC mismatch');
    }
    final body = PhonePairInitBody.decode(bodyBytes);
    final (body: approverSet, bodyHash: setHash) = await verifyInitialApproverSet(body.approverSetSigned);
    if (!constantTimeEquals(approverSet.accountId, body.accountId) || approverSet.accountKeyVersion != body.accountKeyVersion) {
      throw const CorruptedException('PhonePairInit ApproverSet account mismatch');
    }
    final signer = approverSet.findActive(body.enrollingApproverId);
    if (signer == null || signer.sigSuite != body.sigSuite) {
      throw const CorruptedException('PhonePairInit enrolling_approver_id invalid');
    }
    final sigBytes = phoneSig is Uint8List ? phoneSig : Uint8List.fromList(phoneSig);
    if (sigBytes.length != body.sigSuite.signatureLength) {
      throw const MalformedException('PhonePairInit signature length mismatch');
    }
    final ok = await DualSig.verify(signer.approverSigPk, bodyBytes, sigBytes, context: SignContext.agentPairPhone);
    if (!ok) throw const CorruptedException('PhonePairInit signature verification failed');
    return (body: body, approverSet: approverSet, approverSetHash: setHash);
  }

  @override
  bool operator ==(Object other) =>
      other is PhonePairInitBody &&
      sigSuite == other.sigSuite &&
      serverOrigin == other.serverOrigin &&
      constantTimeEquals(pairingId, other.pairingId) &&
      constantTimeEquals(accountId, other.accountId) &&
      accountKeyVersion == other.accountKeyVersion &&
      constantTimeEquals(accountBundleFingerprint, other.accountBundleFingerprint) &&
      constantTimeEquals(enrollingApproverId, other.enrollingApproverId) &&
      constantTimeEquals(runnerPkHash, other.runnerPkHash) &&
      constantTimeEquals(approverSetSigned, other.approverSetSigned) &&
      accountDisplayName == other.accountDisplayName &&
      phoneDisplayName == other.phoneDisplayName &&
      issuedAt == other.issuedAt &&
      expiresAt == other.expiresAt;

  @override
  int get hashCode => Object.hash(
    sigSuite,
    serverOrigin,
    Object.hashAll(pairingId),
    Object.hashAll(accountId),
    accountKeyVersion,
    Object.hashAll(accountBundleFingerprint),
    Object.hashAll(enrollingApproverId),
    Object.hashAll(runnerPkHash),
    Object.hashAll(approverSetSigned),
    accountDisplayName,
    phoneDisplayName,
    issuedAt,
    expiresAt,
  );
}

/// Runner's signed + MACed pairing commit message (§4.3 step 4).
final class RunnerPairCommitBody {
  RunnerPairCommitBody({
    required this.sigSuite,
    required this.serverOrigin,
    required List<int> pairingId,
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> runnerSigPk,
    this.kxSuite = KxSuite.kx1,
    required List<int> runnerKxPk,
    required this.dpopJwkJson,
    required this.runnerHostname,
    required this.osSummary,
    required List<int> phoneBindingHash,
    required this.issuedAt,
  }) : pairingId = _copyExact(pairingId, 32, 'pairingId'),
       accountId = _copyExact(accountId, 16, 'accountId'),
       runnerId = _copyExact(runnerId, 16, 'runnerId'),
       runnerSigPk = _requireSigPublicKey(sigSuite, runnerSigPk, 'runnerSigPk'),
       runnerKxPk = _copyExact(runnerKxPk, Kx1.publicKeyLength, 'runnerKxPk'),
       phoneBindingHash = _copyExact(phoneBindingHash, 32, 'phoneBindingHash');

  final SigSuite sigSuite;
  final String serverOrigin;
  final Uint8List pairingId;
  final Uint8List accountId;
  final Uint8List runnerId;
  final Uint8List runnerSigPk;
  final KxSuite kxSuite;
  final Uint8List runnerKxPk;
  final String dpopJwkJson;
  final String runnerHostname;
  final String osSummary;

  /// `sha256(PhonePairInitBody)` in QR mode, or `C_phone` in sequential Vaudenay SAS mode.
  final Uint8List phoneBindingHash;
  final int issuedAt;

  Uint8List encode() {
    final originBytes = _validateServerOrigin(serverOrigin, 'serverOrigin');
    final jwkBytes = utf8.encode(dpopJwkJson);
    if (jwkBytes.isEmpty || jwkBytes.length > 2048) {
      throw MalformedException('dpopJwkJson length ${jwkBytes.length} out of bounds (1..2048)');
    }
    final hostBytes = utf8.encode(runnerHostname);
    final osBytes = utf8.encode(osSummary);
    validatePrintableUtf8(hostBytes, 128);
    validatePrintableUtf8(osBytes, 128);
    final out = BytesBuilder(copy: false)
      ..addByte(agent1ProtocolVersion)
      ..addByte(sigSuite.toWireByte())
      ..add(lp16(originBytes))
      ..add(pairingId)
      ..add(accountId)
      ..add(runnerId)
      ..addByte(sigSuite.toWireByte())
      ..add(lp(runnerSigPk))
      ..addByte(kxSuite.toWireByte())
      ..add(lp(runnerKxPk))
      ..add(lp(jwkBytes))
      ..add(lp16(hostBytes))
      ..add(lp16(osBytes))
      ..add(phoneBindingHash)
      ..add(i64be(issuedAt));
    return out.takeBytes();
  }

  static RunnerPairCommitBody decode(List<int> bytes) {
    final r = ByteReader(bytes);
    if (r.readU8('version') != agent1ProtocolVersion) {
      throw const MalformedException('unsupported RunnerPairCommitBody version');
    }
    final sigSuite = SigSuite.fromWireByte(r.readU8('sig_suite'));
    final serverOrigin = _decodeAscii(_readLp16(r, 255, 'server_origin'), 255, 'server_origin');
    _validateServerOrigin(serverOrigin, 'server_origin');
    final pairingId = r.read(32, 'pairing_id');
    final accountId = r.read(16, 'account_id');
    final runnerId = r.read(16, 'runner_id');
    final keySuite = SigSuite.fromWireByte(r.readU8('key_sig_suite'));
    if (keySuite != sigSuite) throw const MalformedException('runner key sig_suite mismatch');
    final runnerSigPk = _requireSigPublicKey(sigSuite, _readLp(r, sigSuite.publicKeyLength, 'runner_sig_pk'), 'runner_sig_pk');
    final kxSuite = KxSuite.fromWireByte(r.readU8('kx_suite'));
    final runnerKxPk = _copyExact(_readLp(r, Kx1.publicKeyLength, 'runner_kx_pk'), Kx1.publicKeyLength, 'runner_kx_pk');
    final jwkBytes = _readLp(r, 2048, 'dpop_jwk_json');
    if (jwkBytes.isEmpty) throw const MalformedException('dpop_jwk_json must not be empty');
    final String dpopJwkJson;
    try {
      dpopJwkJson = utf8.decode(jwkBytes, allowMalformed: false);
    } on FormatException {
      throw const MalformedException('dpop_jwk_json invalid UTF-8');
    }
    final runnerHostname = validatePrintableUtf8(_readLp16(r, 128, 'runner_hostname'), 128);
    final osSummary = validatePrintableUtf8(_readLp16(r, 128, 'os_summary'), 128);
    final phoneBindingHash = r.read(32, 'phone_binding_hash');
    final issuedAt = r.readI64('issued_at');
    r.finish();
    return RunnerPairCommitBody(
      sigSuite: sigSuite,
      serverOrigin: serverOrigin,
      pairingId: pairingId,
      accountId: accountId,
      runnerId: runnerId,
      runnerSigPk: runnerSigPk,
      kxSuite: kxSuite,
      runnerKxPk: runnerKxPk,
      dpopJwkJson: dpopJwkJson,
      runnerHostname: runnerHostname,
      osSummary: osSummary,
      phoneBindingHash: phoneBindingHash,
      issuedAt: issuedAt,
    );
  }

  /// Signs and MACs [RunnerPairCommitBody] using `runner_sig` and `k_pair_runner`.
  Future<({Uint8List bodyBytes, Uint8List signature, Uint8List mac})> signAndMac({
    required Uint8List runnerSigKey,
    required List<int> kPairRunner,
    Uint8List? randomness,
  }) async {
    final macKey = requireLength(kPairRunner, 32, 'kPairRunner');
    final body = encode();
    final sig = await DualSig.sign(runnerSigKey, body, context: SignContext.agentPairRunner, suite: sigSuite, randomness: randomness);
    final mac = _framedPairMac(macKey, body, sig);
    return (bodyBytes: body, signature: sig, mac: mac);
  }

  /// Verifies `runner_mac` and `runner_sig` over [bodyBytes].
  static Future<RunnerPairCommitBody> verifyWithMac({
    required List<int> bodyBytes,
    required List<int> runnerSig,
    required List<int> runnerMac,
    required List<int> kPairRunner,
  }) async {
    final macKey = requireLength(kPairRunner, 32, 'kPairRunner');
    requireLength(runnerMac, 32, 'runnerMac');
    final expectedMac = _framedPairMac(macKey, bodyBytes, runnerSig);
    if (!constantTimeEquals(expectedMac, runnerMac)) {
      throw const CorruptedException('RunnerPairCommit MAC mismatch');
    }
    final body = RunnerPairCommitBody.decode(bodyBytes);
    final sigBytes = runnerSig is Uint8List ? runnerSig : Uint8List.fromList(runnerSig);
    if (sigBytes.length != body.sigSuite.signatureLength) {
      throw const MalformedException('RunnerPairCommit signature length mismatch');
    }
    final ok = await DualSig.verify(body.runnerSigPk, bodyBytes, sigBytes, context: SignContext.agentPairRunner);
    if (!ok) throw const CorruptedException('RunnerPairCommit signature verification failed');
    return body;
  }

  @override
  bool operator ==(Object other) =>
      other is RunnerPairCommitBody &&
      sigSuite == other.sigSuite &&
      serverOrigin == other.serverOrigin &&
      constantTimeEquals(pairingId, other.pairingId) &&
      constantTimeEquals(accountId, other.accountId) &&
      constantTimeEquals(runnerId, other.runnerId) &&
      constantTimeEquals(runnerSigPk, other.runnerSigPk) &&
      kxSuite == other.kxSuite &&
      constantTimeEquals(runnerKxPk, other.runnerKxPk) &&
      dpopJwkJson == other.dpopJwkJson &&
      runnerHostname == other.runnerHostname &&
      osSummary == other.osSummary &&
      constantTimeEquals(phoneBindingHash, other.phoneBindingHash) &&
      issuedAt == other.issuedAt;

  @override
  int get hashCode => Object.hash(
    sigSuite,
    serverOrigin,
    Object.hashAll(pairingId),
    Object.hashAll(accountId),
    Object.hashAll(runnerId),
    Object.hashAll(runnerSigPk),
    kxSuite,
    Object.hashAll(runnerKxPk),
    dpopJwkJson,
    runnerHostname,
    osSummary,
    Object.hashAll(phoneBindingHash),
    issuedAt,
  );
}

Uint8List _framedPairMac(List<int> key, List<int> body, List<int> sig) => _hmacSha256(key, concatBytes([lp(body), lp(sig)]));

/// Exact 10-digit mutual confirmation code (§4.3 step 5):
/// `h = SHA-256("klavidor/v1/agent-pair-check" || lp(phoneInitBody) || lp(runnerCommitBody))`,
/// `u64be(h[0..8]) % 10_000_000_000` zero-padded to 10 ASCII digits.
String pairingCheckCode(List<int> phoneInitBody, List<int> runnerCommitBody) {
  final h = _sha256(concatBytes([label(_labelPairCheck), lp(phoneInitBody), lp(runnerCommitBody)]));
  var unsigned64 = BigInt.zero;
  for (var i = 0; i < 8; i++) {
    unsigned64 = (unsigned64 << 8) | BigInt.from(h[i]);
  }
  final code = (unsigned64 % BigInt.from(10000000000)).toInt();
  return code.toString().padLeft(10, '0');
}

/// Sequential Vaudenay SAS commitment `C_phone` for camera-less pairing (§4.4 Step A).
Uint8List sasPhoneCommit({
  required List<int> phoneInitBody,
  required List<int> phoneSig,
  required List<int> rPhone,
}) {
  final r = requireLength(rPhone, 32, 'rPhone');
  return _sha256(concatBytes([label(_labelPairCommit), lp(phoneInitBody), lp(phoneSig), r]));
}

/// Computes the 7 EFF wordlist indexes (`0..7775`, ~90.4 bits) directly from the first 91 bits
/// of `sas_hash` without re-hashing `"kemlock approval v1"` (§4.4 Step D).
List<int> sasWordIndexes({
  required List<int> cPhone,
  required List<int> rPhone,
  required List<int> rRunner,
  required List<int> phoneInitBody,
  required List<int> runnerCommitBody,
}) {
  final c = requireLength(cPhone, 32, 'cPhone');
  final rp = requireLength(rPhone, 32, 'rPhone');
  final rr = requireLength(rRunner, 32, 'rRunner');
  final digest = _sha256(concatBytes([label(_labelPairWords), c, rp, rr, lp(phoneInitBody), lp(runnerCommitBody)]));
  return extractSeven13BitIndexes(digest);
}

/// Extracts seven 13-bit big-endian groups from the first 91 bits of a 32-byte [digest],
/// reduced modulo `7776`.
List<int> extractSeven13BitIndexes(List<int> digest) {
  requireLength(digest, 32, 'digest');
  final out = List<int>.filled(7, 0);
  for (var i = 0; i < 7; i++) {
    final bitOffset = i * 13;
    var group = 0;
    for (var b = 0; b < 13; b++) {
      final pos = bitOffset + b;
      final byte = digest[pos >> 3];
      final bit = (byte >> (7 - (pos & 7))) & 1;
      group = (group << 1) | bit;
    }
    out[i] = group % 7776;
  }
  return out;
}

/// Phone-to-phone approver enrollment keys (`agent1/enroll-phone`, §4.5).
final class EnrollPhoneKeys {
  EnrollPhoneKeys._({required this.enrollId, required this.kEnroll});

  final Uint8List enrollId;
  final Uint8List kEnroll;

  static EnrollPhoneKeys derive(List<int> enrollSecret) {
    final secret = requireLength(enrollSecret, 32, 'enrollSecret');
    final enrollId = _sha256(concatBytes([label(_labelEnrollId), secret]));
    final kEnroll = hkdfSha256(secret, salt: const [], info: label(_labelEnrollKeys), length: 32);
    return EnrollPhoneKeys._(enrollId: enrollId, kEnroll: kEnroll);
  }

  void dispose() {
    wipe(kEnroll);
  }

  @override
  String toString() => 'EnrollPhoneKeys(enrollId: ${b64urlEncode(enrollId)})';
}

/// Computes `pk_hash_2` committing a candidate phone's keys for `agent1/enroll-phone` QR (§4.5).
Uint8List approverPkHash(ApproverEntry entry) => _sha256(
  concatBytes([
    label(_labelApproverHash),
    entry.approverId,
    entry.deviceId,
    u8(entry.sigSuite.toWireByte()),
    lp(entry.approverSigPk),
    lp(entry.leaseSigPk),
    u8(entry.kxSuite.toWireByte()),
    lp(entry.approverKxPk),
  ]),
);

/// Parsed `klavidor-agent://enroll/v1` QR payload (§4.5).
final class EnrollQrUri {
  EnrollQrUri({
    required List<int> enrollId,
    required List<int> approverPkHash,
    required List<int> enrollSecret,
  }) : enrollId = _copyExact(enrollId, 32, 'enrollId'),
       approverPkHash = _copyExact(approverPkHash, 32, 'approverPkHash'),
       enrollSecret = _copyExact(enrollSecret, 32, 'enrollSecret');

  final Uint8List enrollId;
  final Uint8List approverPkHash;
  final Uint8List enrollSecret;

  String toUriString() => Uri(
    scheme: 'klavidor-agent',
    host: 'enroll',
    path: '/v1',
    queryParameters: {
      'i': b64urlEncode(enrollId),
      'h': b64urlEncode(approverPkHash),
      'k': b64urlEncode(enrollSecret),
    },
  ).toString();

  static EnrollQrUri parse(String raw) {
    final Uri uri;
    try {
      uri = Uri.parse(raw);
    } on FormatException {
      throw const MalformedException('invalid enroll QR URI');
    }
    if (uri.scheme != 'klavidor-agent' || uri.host != 'enroll' || uri.path != '/v1') {
      throw const MalformedException('unexpected enroll QR URI scheme/path');
    }
    final i = uri.queryParameters['i'];
    final h = uri.queryParameters['h'];
    final k = uri.queryParameters['k'];
    if (i == null || h == null || k == null) {
      throw const MalformedException('missing enroll QR URI parameters');
    }
    final enrollId = _copyExact(b64urlDecode(i), 32, 'enrollId');
    final pkHash = _copyExact(b64urlDecode(h), 32, 'approverPkHash');
    final secret = _copyExact(b64urlDecode(k), 32, 'enrollSecret');
    final expectedId = _sha256(concatBytes([label(_labelEnrollId), secret]));
    if (!constantTimeEquals(expectedId, enrollId)) {
      throw const CorruptedException('enroll QR enroll_id does not match enroll_secret');
    }
    return EnrollQrUri(enrollId: enrollId, approverPkHash: pkHash, enrollSecret: secret);
  }
}

/// Candidate Phone 2 signs and MACs its encoded [ApproverEntry] for Phone 1 to verify (§4.5).
Future<({Uint8List entryBytes, Uint8List signature, Uint8List mac})> signEnrollCandidate({
  required ApproverEntry entry,
  required Uint8List candidateApproverSk,
  required List<int> kEnroll,
  Uint8List? randomness,
}) async {
  final macKey = requireLength(kEnroll, 32, 'kEnroll');
  final entryBytes = entry.encode();
  final sig = await DualSig.sign(
    candidateApproverSk,
    entryBytes,
    context: SignContext.agentEnrollPhone,
    suite: entry.sigSuite,
    randomness: randomness,
  );
  final mac = _framedPairMac(macKey, entryBytes, sig);
  return (entryBytes: entryBytes, signature: sig, mac: mac);
}

/// Phone 1 verifies Phone 2's enrollment blob against QR's [kEnroll] and [expectedPkHash].
Future<ApproverEntry> verifyEnrollCandidate({
  required List<int> entryBytes,
  required List<int> signature,
  required List<int> mac,
  required List<int> kEnroll,
  required List<int> expectedPkHash,
}) async {
  final macKey = requireLength(kEnroll, 32, 'kEnroll');
  requireLength(mac, 32, 'mac');
  requireLength(expectedPkHash, 32, 'expectedPkHash');
  final expectedMac = _framedPairMac(macKey, entryBytes, signature);
  if (!constantTimeEquals(expectedMac, mac)) {
    throw const CorruptedException('enroll candidate MAC mismatch');
  }
  final entry = ApproverEntry.fromBytes(entryBytes);
  final actualHash = approverPkHash(entry);
  if (!constantTimeEquals(actualHash, expectedPkHash)) {
    throw const CorruptedException('enroll candidate approver_pk_hash mismatch');
  }
  final sigBytes = signature is Uint8List ? signature : Uint8List.fromList(signature);
  if (sigBytes.length != entry.sigSuite.signatureLength) {
    throw const MalformedException('enroll candidate signature length mismatch');
  }
  final ok = await DualSig.verify(entry.approverSigPk, entryBytes, sigBytes, context: SignContext.agentEnrollPhone);
  if (!ok) throw const CorruptedException('enroll candidate signature verification failed');
  return entry;
}
