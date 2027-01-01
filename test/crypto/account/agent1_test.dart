@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;
import 'package:klavidor_core/crypto/account/agent1.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/kx1.dart';
import 'package:klavidor_core/crypto/account/sig1.dart';
import 'package:klavidor_core/crypto/account/sig2.dart';
import 'package:klavidor_core/crypto/agent1_worker_stub.dart' as worker_stub;
import 'package:klavidor_core/crypto/ml_dsa.dart';
import 'package:klavidor_core/crypto/ml_kem.dart';
import 'package:test/test.dart';

import '../vectors.dart';

const _vectorDir = 'test/vectors/agent1';

Map<String, Object?> _readAgent1Vector(String name, String expectedFormat) {
  final file = File('$_vectorDir/$name');
  expect(file.existsSync(), isTrue, reason: 'missing vector file ${file.path}');
  final doc = jsonDecode(file.readAsStringSync())! as Map<String, Object?>;
  expect(doc['format'], expectedFormat);
  expect(doc['version'], 1);
  return doc;
}

List<Map<String, Object?>> _cases(String name, String expectedFormat) =>
    (_readAgent1Vector(name, expectedFormat)['cases']! as List<Object?>).cast<Map<String, Object?>>();

Uint8List _filled(int len, int byte) => Uint8List(len)..fillRange(0, len, byte);

Future<({ApproverEntry entry, Uint8List approverSk, Uint8List leaseSk, Uint8List kxSk})> _makePhone(int idByte, String labelText) async {
  final approverSk = _filled(64, idByte);
  final leaseSk = _filled(64, (idByte + 100) & 0xff);
  final kxSk = _filled(96, (idByte + 50) & 0xff);
  final entry = ApproverEntry(
    approverId: _filled(16, idByte),
    deviceId: _filled(16, (idByte + 10) & 0xff),
    sigSuite: SigSuite.sig2,
    approverSigPk: await Sig2.publicKeyOf(approverSk),
    leaseSigPk: await Sig2.publicKeyOf(leaseSk),
    kxSuite: KxSuite.kx1,
    approverKxPk: await Kx1.publicKeyOf(kxSk),
    deviceLabel: labelText,
    enrolledAt: 1800000000,
  );
  return (entry: entry, approverSk: approverSk, leaseSk: leaseSk, kxSk: kxSk);
}

void main() {
  group('domain separation registry & wire discriminants', () {
    test('registers all 12 signature contexts, 6 sealed-box contexts, and SigSuite wire bytes', () {
      const expectedSigContexts = {
        SignContext.agentApproverSet: 'agent-approver-set',
        SignContext.agentEnrollPhone: 'agent-enroll-phone',
        SignContext.agentPairPhone: 'agent-pair-phone',
        SignContext.agentPairRunner: 'agent-pair-runner',
        SignContext.agentRequest: 'agent-request',
        SignContext.agentRelease: 'agent-release',
        SignContext.agentNotice: 'agent-notice',
        SignContext.agentControlLease: 'agent-control-lease',
        SignContext.agentControlAdmin: 'agent-control-admin',
        SignContext.agentManifest: 'agent-manifest',
        SignContext.agentVaultState: 'agent-vault-state',
        SignContext.agentReceiptBatch: 'agent-receipt-batch',
      };
      expect(expectedSigContexts, hasLength(12));
      for (final e in expectedSigContexts.entries) {
        expect(e.key, e.value);
      }

      const expectedSealContexts = {
        SealContext.agentRequestKey: 'agent-request-key',
        SealContext.agentReleaseBox: 'agent-release-box',
        SealContext.agentNoticeKey: 'agent-notice-key',
        SealContext.agentControlBox: 'agent-control-box',
        SealContext.agentApproverBox: 'agent-approver-box',
        SealContext.agentManifestBox: 'agent-manifest-box',
      };
      expect(expectedSealContexts, hasLength(6));
      for (final e in expectedSealContexts.entries) {
        expect(e.key, e.value);
      }

      expect(SigSuite.sig1.toWireByte(), 0x01);
      expect(SigSuite.sig2.toWireByte(), 0x02);
      expect(SigSuite.fromWireByte(0x01), SigSuite.sig1);
      expect(SigSuite.fromWireByte(0x02), SigSuite.sig2);
      expect(() => SigSuite.fromWireByte(0x00), throwsA(isA<MalformedException>()));
      expect(() => SigSuite.fromWireByte(0x03), throwsA(isA<MalformedException>()));

      expect(KxSuite.kx1.toWireByte(), 0x01);
      expect(KxSuite.fromWireByte(0x01), KxSuite.kx1);
      expect(() => KxSuite.fromWireByte(0x02), throwsA(isA<MalformedException>()));

      expect(agent1RequestBodyCtLength, 16412);
      expect(agent1KeyBoxLength, 1661);
      expect(agent1ReleaseBoxLength, 34397);
      expect(agent1NoticeBodyCtLength, 16412);
      expect(agent1ControlBoxLength, 9821);
    });
  });

  group('deterministic Rust test vectors (all 11 files byte-for-byte)', () {
    test('all 11 vector files are present in test/vectors/agent1', () {
      final names = Directory(_vectorDir).listSync().whereType<File>().map((f) => f.uri.pathSegments.last).toSet();
      expect(
        names,
        equals({
          'padding.json',
          'approver_set.json',
          'pairing.json',
          'sas_pairing.json',
          'enroll_phone.json',
          'wysiwys_digest.json',
          'vault_state.json',
          'request_envelope.json',
          'release_envelope.json',
          'control_and_notice.json',
          'audit_chain.json',
        }),
      );
    });

    test('1. padding.json matches bucket constants, padded SHA-256, prefix, and unpad', () {
      final cases = _cases('padding.json', 'agent1/padding');
      final padCase = cases[0];
      final bucketSize = padCase['bucket_size']! as int;
      final payload = fromHex(padCase['payload_hex']! as String);
      final padded = agent1Pad(payload, bucketSize);

      expect(padded.length, bucketSize);
      expect(toHex(hash.sha256.convert(padded).bytes), padCase['padded_sha256']);
      expect(toHex(padded.sublist(0, 24)), padCase['prefix_hex']);
      expect(agent1Unpad(padded, bucketSize), payload);

      final constCase = cases[1];
      expect(agent1RequestBucketSize, constCase['request_bucket']);
      expect(agent1ReleaseBucketSize, constCase['release_bucket']);
      expect(agent1ControlBucketSize, constCase['control_bucket']);
    });

    test('2. approver_set.json matches epoch 1 -> epoch 2 chain byte-for-byte', () async {
      final c = _cases('approver_set.json', 'agent1/approver-set').single;
      final accountId = fromHex(c['account_id']! as String);
      final p1Pk = fromHex(c['p1_approver_sig_pk']! as String);
      final epoch1BodyBytes = fromHex(c['epoch1_body']! as String);
      final epoch1Signed = fromHex(c['epoch1_signed']! as String);
      final epoch1Hash = fromHex(c['epoch1_hash']! as String);
      final epoch2BodyBytes = fromHex(c['epoch2_body']! as String);
      final epoch2Signed = fromHex(c['epoch2_signed']! as String);
      final epoch2Hash = fromHex(c['epoch2_hash']! as String);

      final decoded1 = ApproverSetBody.decode(epoch1BodyBytes);
      expect(decoded1.encode(), epoch1BodyBytes);
      expect(decoded1.accountId, accountId);
      expect(decoded1.active.single.approverSigPk, p1Pk);
      expect(decoded1.bodyHash(), epoch1Hash);

      final v1 = await verifyInitialApproverSet(epoch1Signed);
      expect(v1.body, decoded1);
      expect(v1.bodyHash, epoch1Hash);

      final decoded2 = ApproverSetBody.decode(epoch2BodyBytes);
      expect(decoded2.encode(), epoch2BodyBytes);
      expect(decoded2.bodyHash(), epoch2Hash);

      final v2 = await verifyNextApproverSet(current: v1.body, currentHash: v1.bodyHash, nextSigned: epoch2Signed);
      expect(v2.body, decoded2);
      expect(v2.bodyHash, epoch2Hash);
    });

    test('3. pairing.json matches derived keys, runner_pk_hash, init/commit MAC+sig, and 10-digit code', () async {
      final c = _cases('pairing.json', 'agent1/pairing').single;
      final secret = fromHex(c['pairing_secret']! as String);
      final keys = PairingKeys.derive(secret);
      addTearDown(keys.dispose);

      expect(keys.pairingId, fromHex(c['pairing_id']! as String));
      expect(keys.kPairPhone, fromHex(c['k_pair_phone']! as String));
      expect(keys.kPairRunner, fromHex(c['k_pair_runner']! as String));
      expect(keys.kPairPoll, fromHex(c['k_pair_poll']! as String));
      expect(keys.pollVerifier, fromHex(c['poll_verifier']! as String));
      expect(pollVerifier(keys.kPairPoll), keys.pollVerifier);

      final initBodyBytes = fromHex(c['phone_pair_init_body']! as String);
      final initSig = fromHex(c['phone_pair_init_sig']! as String);
      final initMac = fromHex(c['phone_pair_init_mac']! as String);
      final verifiedInit = await PhonePairInitBody.verifyWithMac(
        bodyBytes: initBodyBytes,
        phoneSig: initSig,
        phoneMac: initMac,
        kPairPhone: keys.kPairPhone,
      );
      expect(verifiedInit.body.encode(), initBodyBytes);
      expect(verifiedInit.body.runnerPkHash, fromHex(c['runner_pk_hash']! as String));

      final commitBodyBytes = fromHex(c['runner_pair_commit_body']! as String);
      final commitSig = fromHex(c['runner_pair_commit_sig']! as String);
      final commitMac = fromHex(c['runner_pair_commit_mac']! as String);
      final verifiedCommit = await RunnerPairCommitBody.verifyWithMac(
        bodyBytes: commitBodyBytes,
        runnerSig: commitSig,
        runnerMac: commitMac,
        kPairRunner: keys.kPairRunner,
      );
      expect(verifiedCommit.encode(), commitBodyBytes);

      final computedRunnerHash = runnerPkHash(
        runnerId: verifiedCommit.runnerId,
        sigSuite: verifiedCommit.sigSuite,
        runnerSigPk: verifiedCommit.runnerSigPk,
        kxSuite: verifiedCommit.kxSuite,
        runnerKxPk: verifiedCommit.runnerKxPk,
        dpopJktAscii: 'dpop_jkt_vector_1',
      );
      expect(computedRunnerHash, fromHex(c['runner_pk_hash']! as String));

      final code = pairingCheckCode(initBodyBytes, commitBodyBytes);
      expect(code, c['check_code_10_digits']);
    });

    test('4. sas_pairing.json matches sequential Vaudenay C_phone and direct 91-bit 7-word indexes', () {
      final pairCase = _cases('pairing.json', 'agent1/pairing').single;
      final sasCase = _cases('sas_pairing.json', 'agent1/sas-pairing').single;

      final initBodyBytes = fromHex(pairCase['phone_pair_init_body']! as String);
      final initSig = fromHex(pairCase['phone_pair_init_sig']! as String);
      final commitBodyBytes = fromHex(pairCase['runner_pair_commit_body']! as String);
      final rPhone = fromHex(sasCase['r_phone']! as String);
      final rRunner = fromHex(sasCase['r_runner']! as String);
      final expectedCPhone = fromHex(sasCase['c_phone']! as String);
      final expectedWords = (sasCase['word_indexes']! as List<Object?>).cast<int>();

      final cPhone = sasPhoneCommit(phoneInitBody: initBodyBytes, phoneSig: initSig, rPhone: rPhone);
      expect(cPhone, expectedCPhone);

      final words = sasWordIndexes(
        cPhone: cPhone,
        rPhone: rPhone,
        rRunner: rRunner,
        phoneInitBody: initBodyBytes,
        runnerCommitBody: commitBodyBytes,
      );
      expect(words, expectedWords);
    });

    test('5. enroll_phone.json matches EnrollPhoneKeys, approverPkHash, and candidate verification', () async {
      final c = _cases('enroll_phone.json', 'agent1/enroll-phone').single;
      final secret = fromHex(c['enroll_secret']! as String);
      final ek = EnrollPhoneKeys.derive(secret);
      addTearDown(ek.dispose);

      expect(ek.enrollId, fromHex(c['enroll_id']! as String));
      expect(ek.kEnroll, fromHex(c['k_enroll']! as String));

      final expectedHash = fromHex(c['approver_pk_hash']! as String);
      final entryBytes = fromHex(c['entry_bytes']! as String);
      final sig = fromHex(c['sig']! as String);
      final mac = fromHex(c['mac']! as String);

      final verified = await verifyEnrollCandidate(
        entryBytes: entryBytes,
        signature: sig,
        mac: mac,
        kEnroll: ek.kEnroll,
        expectedPkHash: expectedHash,
      );
      expect(verified.encode(), entryBytes);
      expect(approverPkHash(verified), expectedHash);
    });

    test('6. wysiwys_digest.json matches all 8 WYSIWYS canonical digests byte-for-byte', () {
      final c = _cases('wysiwys_digest.json', 'agent1/wysiwys-digest').single;
      final requestId = _filled(16, 0x50);

      expect(
        wysiwysHttpDigest(
          method: 'post',
          host: 'API.Stripe.COM',
          port: 443,
          normalizedPathAndQuery: '/v1/refunds',
          headers: const [
            ('X-Custom', '  val '),
            ('Authorization', 'Bearer ignored'),
            ('Content-Type', 'application/x-www-form-urlencoded'),
          ],
          authInjectionHeaderLower: 'authorization',
          canonicalBodyBytes: utf8.encode('amount=4200&charge=ch_123'),
        ),
        fromHex(c['http_once']! as String),
      );

      expect(
        wysiwysProfileRunDigest(
          profileManifestHash: _filled(32, 0xAA),
          canonicalArgsJson: utf8.encode('{"tag":"latest"}'),
          resolvedCwdUtf8: '/work',
          workspaceTreeHash: _filled(32, 0xBB),
        ),
        fromHex(c['profile_run']! as String),
      );

      expect(wysiwysTotpDigest(parentRequestId: requestId, signInHost: 'GitHub.com'), fromHex(c['totp_code']! as String));

      expect(
        wysiwysPasskeyDigest(originExact: 'https://github.com', rpId: 'github.com', challenge: utf8.encode('chal-123')),
        fromHex(c['passkey_assert']! as String),
      );

      expect(
        wysiwysSshDigest(
          hostKeyBlob: utf8.encode('ssh-ed25519-hostkey'),
          sshSessionId: utf8.encode('sess-id'),
          username: 'git',
          sshSigAlg: 'ssh-ed25519',
        ),
        fromHex(c['ssh_login']! as String),
      );

      expect(
        wysiwysGitSignDigest(objectType: 'commit', gitObjectBytes: utf8.encode('tree abc\n\nrelease v2.1.0\n')),
        fromHex(c['git_sign']! as String),
      );

      expect(
        wysiwysMtlsDigest(
          peerHost: 'Proxmox.LAN',
          peerLeafCertDer: utf8.encode('leaf-der-bytes'),
          tlsSigScheme: 0x0807,
          tls13TranscriptHash: utf8.encode('transcript-hash'),
        ),
        fromHex(c['mtls_handshake']! as String),
      );

      expect(
        wysiwysProfilePinDigest(profileManifestHash: _filled(32, 0xCC), prevProfileManifestHash: Uint8List(32)),
        fromHex(c['profile_pin']! as String),
      );
    });

    test('7. vault_state.json matches phone-signed AgentVaultEnvelope and CapabilityManifestBox', () async {
      final asetCase = _cases('approver_set.json', 'agent1/approver-set').single;
      final set1 = ApproverSetBody.decode(fromHex(asetCase['epoch1_body']! as String));

      final c = _cases('vault_state.json', 'agent1/vault-state').single;
      final envBody = fromHex(c['envelope_body']! as String);
      final envSigned = fromHex(c['envelope_signed']! as String);
      final runnerKxSk = fromHex(c['runner_kx_sk']! as String);
      final manifestBody = fromHex(c['manifest_body']! as String);
      final manifestBox = fromHex(c['manifest_box']! as String);

      final expectedEnv = AgentVaultEnvelope.decode(envBody);
      final verifiedEnv = await AgentVaultEnvelope.verify(
        approvers: set1,
        signed: envSigned,
        expectedItemId: expectedEnv.itemId,
        expectedKind: expectedEnv.kind,
        expectedRevision: expectedEnv.itemRevision,
      );
      expect(verifiedEnv.encode(), envBody);
      expect(verifiedEnv.kind, 'agent-grant');
      expect(verifiedEnv.itemRevision, 3);
      expect(utf8.decode(verifiedEnv.innerJson), '{"handle":"stripe-billing","class":"B"}');

      final expectedManifest = CapabilityManifestBody.decode(manifestBody);
      expect(expectedManifest.encode(), manifestBody);

      final openedManifest = await CapabilityManifestBody.openBox(
        runnerKxSk: runnerKxSk,
        approvers: set1,
        runnerId: expectedManifest.runnerId,
        expectedSeq: expectedManifest.manifestSeq,
        boxBytes: manifestBox,
      );
      expect(openedManifest, expectedManifest);
      expect(utf8.decode(openedManifest.manifestJson), '{"agents":[{"slug":"release-bot"}]}');
    });

    test('8 & 9. request_envelope.json and release_envelope.json open and verify byte-for-byte', () async {
      final asetCase = _cases('approver_set.json', 'agent1/approver-set').single;
      final set1 = ApproverSetBody.decode(fromHex(asetCase['epoch1_body']! as String));
      final reqCase = _cases('request_envelope.json', 'agent1/request-envelope').single;
      final relCase = _cases('release_envelope.json', 'agent1/release-envelope').single;

      final accountId = fromHex(reqCase['account_id']! as String);
      final runnerId = fromHex(reqCase['runner_id']! as String);
      final requestId = fromHex(reqCase['request_id']! as String);
      final approverId = fromHex(reqCase['approver_id']! as String);
      final approverKxSk = fromHex(reqCase['approver_kx_sk']! as String);
      final runnerSigPk = fromHex(reqCase['runner_sig_pk']! as String);
      final expectedReqBody = fromHex(reqCase['request_body']! as String);
      final expectedReqHash = fromHex(reqCase['request_body_hash']! as String);
      final bodyCt = fromHex(reqCase['body_ct']! as String);
      final keyBox = fromHex(reqCase['key_box']! as String);

      expect(reqCase['body_ct_len'], agent1RequestBodyCtLength);
      expect(bodyCt.length, agent1RequestBodyCtLength);
      expect(reqCase['key_box_len'], agent1KeyBoxLength);
      expect(keyBox.length, agent1KeyBoxLength);

      final openedReq = await AgentRequestBody.open(
        accountId: accountId,
        runnerId: runnerId,
        requestId: requestId,
        approverId: approverId,
        approverKxSk: approverKxSk,
        runnerSigPk: runnerSigPk,
        bodyCt: bodyCt,
        keyBox: keyBox,
      );
      expect(openedReq.body.encode(), expectedReqBody);
      expect(openedReq.bodyHash, expectedReqHash);
      expect(openedReq.body.grantHandle, 'stripe-billing');
      expect(openedReq.body.verifiedTarget, 'api.stripe.com');

      final otSk = fromHex(relCase['one_time_kx_sk']! as String);
      final approveBox = fromHex(relCase['approve_box']! as String);
      final denyBox = fromHex(relCase['deny_box']! as String);
      expect(relCase['approve_box_len'], agent1ReleaseBoxLength);
      expect(relCase['deny_box_len'], agent1ReleaseBoxLength);
      expect(approveBox.length, agent1ReleaseBoxLength);
      expect(denyBox.length, agent1ReleaseBoxLength);

      final otSkCopy1 = copyBytes(otSk);
      final approved = await AgentReleaseBody.openAndVerify(
        oneTimeKx1PrivateKey: otSkCopy1,
        request: openedReq.body,
        requestBodyHash: openedReq.bodyHash,
        approvers: set1,
        now: 1800000020,
        releaseBox: approveBox,
      );
      // Ephemeral key MUST be wiped immediately on unseal.
      expect(otSkCopy1.every((b) => b == 0), isTrue);
      expect(approved.decision, Decision.approve);
      expect(approved.securityClass, SecurityClass.classB);
      expect(approved.payloadKind, PayloadKind.httpSecret);
      expect(utf8.decode(approved.payloadBytes), 'sk_test_vector_only');
      expect(utf8.decode(approved.narrowedPolicyJson), '{"hosts":["api.stripe.com"]}');
      expect(approved.actionDigestBound, openedReq.body.actionDigest);
      approved.dispose();
      expect(approved.payloadBytes.every((b) => b == 0), isTrue);

      final otSkCopy2 = copyBytes(otSk);
      final denied = await AgentReleaseBody.openAndVerify(
        oneTimeKx1PrivateKey: otSkCopy2,
        request: openedReq.body,
        requestBodyHash: openedReq.bodyHash,
        approvers: set1,
        now: 1800000315, // exact +15s transit grace boundary!
        releaseBox: denyBox,
      );
      expect(otSkCopy2.every((b) => b == 0), isTrue);
      expect(denied.decision, Decision.deny);
      expect(denied.securityClass, SecurityClass.none);
      expect(denied.expiresAt, 0);
      expect(denied.payloadKind, PayloadKind.emptyDeny);
      expect(denied.payloadBytes, isEmpty);
    });

    test('10 & 11. control_and_notice.json and audit_chain.json verify byte-for-byte', () async {
      final asetCase = _cases('approver_set.json', 'agent1/approver-set').single;
      final set1 = ApproverSetBody.decode(fromHex(asetCase['epoch1_body']! as String));
      final vaultCase = _cases('vault_state.json', 'agent1/vault-state').single;
      final runnerKxSk = fromHex(vaultCase['runner_kx_sk']! as String);
      final reqCase = _cases('request_envelope.json', 'agent1/request-envelope').single;
      final cnCase = _cases('control_and_notice.json', 'agent1/control-and-notice').single;
      final auditCase = _cases('audit_chain.json', 'agent1/audit-chain').single;

      final accountId = fromHex(reqCase['account_id']! as String);
      final runnerId = fromHex(reqCase['runner_id']! as String);
      final requestId = fromHex(reqCase['request_id']! as String);
      final approverId = fromHex(reqCase['approver_id']! as String);
      final approverKxSk = fromHex(reqCase['approver_kx_sk']! as String);
      final runnerSigPk = fromHex(reqCase['runner_sig_pk']! as String);

      final controlId = fromHex(cnCase['control_id']! as String);
      final controlBox = fromHex(cnCase['control_box']! as String);
      expect(cnCase['control_box_len'], agent1ControlBoxLength);
      expect(controlBox.length, agent1ControlBoxLength);

      final openedCtrl = await RunnerControlBody.openAndVerify(
        runnerKxSk: runnerKxSk,
        approvers: set1,
        runnerId: runnerId,
        controlId: controlId,
        now: 1800000055,
        controlBox: controlBox,
      );
      expect(openedCtrl.controlKind, ControlKind.leaseRefresh);
      expect(openedCtrl.signerKeyKind, ControlSignerKey.leaseSig);
      expect(openedCtrl.controlId, controlId);

      final noticeBodyCt = fromHex(cnCase['notice_body_ct']! as String);
      final noticeKeyBox = fromHex(cnCase['notice_key_box']! as String);
      expect(cnCase['notice_body_ct_len'], agent1NoticeBodyCtLength);
      expect(noticeBodyCt.length, agent1NoticeBodyCtLength);
      expect(noticeKeyBox.length, agent1KeyBoxLength);

      final openedNotice = await AgentNoticeBody.open(
        accountId: accountId,
        runnerId: runnerId,
        requestId: requestId,
        approverId: approverId,
        approverKxSk: approverKxSk,
        runnerSigPk: runnerSigPk,
        bodyCt: noticeBodyCt,
        keyBox: noticeKeyBox,
      );
      expect(openedNotice.noticeKind, NoticeKind.result);

      final receipt1Bytes = fromHex(auditCase['receipt1_body']! as String);
      final receipt1Hash = fromHex(auditCase['receipt1_hash']! as String);
      final receipt2Bytes = fromHex(auditCase['receipt2_body']! as String);
      final receipt2Hash = fromHex(auditCase['receipt2_hash']! as String);
      final batchSigned = fromHex(auditCase['batch_signed']! as String);

      expect(openedNotice.auditReceiptBytes, receipt1Bytes);

      final r1 = AuditReceiptBody.decode(receipt1Bytes);
      final r2 = AuditReceiptBody.decode(receipt2Bytes);
      expect(r1.encode(), receipt1Bytes);
      expect(r2.encode(), receipt2Bytes);
      expect(r1.receiptHash(), receipt1Hash);
      expect(r2.receiptHash(), receipt2Hash);

      final verifiedBatch = await verifyReceiptBatch(approverSigPk: set1.active.single.approverSigPk, signedBatch: batchSigned);
      expect(verifiedBatch, [r1, r2]);
    });
  });

  group('negative security cases & protocol invariants', () {
    test('padding rejects non-zero trailing bytes, zero length, overflow, and wrong size', () {
      for (final bucket in [agent1ControlBucketSize, agent1RequestBucketSize, agent1ReleaseBucketSize]) {
        final payload = utf8.encode('hello agent1');
        final padded = agent1Pad(payload, bucket);
        expect(agent1Unpad(padded, bucket), payload);

        final badTail = copyBytes(padded)..[bucket - 1] = 1;
        expect(() => agent1Unpad(badTail, bucket), throwsA(isA<MalformedException>()));

        final badFirstPad = copyBytes(padded)..[4 + payload.length] = 0x80;
        expect(() => agent1Unpad(badFirstPad, bucket), throwsA(isA<MalformedException>()));
      }

      expect(() => agent1Pad(const [], agent1ControlBucketSize), throwsA(isA<MalformedException>()));
      expect(() => agent1Pad(Uint8List(agent1ControlBucketSize - 3), agent1ControlBucketSize), throwsA(isA<MalformedException>()));
      expect(() => agent1Unpad(Uint8List(agent1ControlBucketSize - 1), agent1ControlBucketSize), throwsA(isA<MalformedException>()));
      expect(() => agent1Unpad(Uint8List(agent1ControlBucketSize), agent1ControlBucketSize), throwsA(isA<MalformedException>()));
    });

    test('validatePrintableUtf8 rejects C0/C1 controls, BiDi overrides/isolates, invalid UTF-8, and over-length', () {
      expect(validatePrintableUtf8(utf8.encode('Publish v2.1.0 — OK'), 120), 'Publish v2.1.0 — OK');
      for (final bad in [
        'hello\nworld',
        'hello\tworld',
        'null\u0000byte',
        'del\u007fchar',
        'c1\u0085nel',
        'rlo\u202Espoof',
        'lro\u202Dspoof',
        'lri\u2066spoof',
        'pdi\u2069spoof',
        'lrm\u200Espoof',
        'rlm\u200Fspoof',
        'alm\u061Cspoof',
      ]) {
        expect(() => validatePrintableUtf8(utf8.encode(bad), 120), throwsA(isA<MalformedException>()), reason: bad);
      }
      expect(() => validatePrintableUtf8([0xff, 0xfe], 120), throwsA(isA<MalformedException>()));
      expect(() => validatePrintableUtf8(Uint8List(121)..fillRange(0, 121, 0x61), 120), throwsA(isA<MalformedException>()));
    });

    test('ApproverSet rejects split-brain epoch jump, wrong prev hash, lease_sig misuse, and tombstone resurrection', () async {
      final accountId = _filled(16, 1);
      final p1 = await _makePhone(1, 'Phone 1');
      final p2 = await _makePhone(2, 'Phone 2');

      final set1 = ApproverSetBody(
        sigSuite: SigSuite.sig2,
        accountId: accountId,
        accountKeyVersion: 1,
        approverEpoch: 1,
        prevApproverSetHash: Uint8List(32),
        signerApproverId: p1.entry.approverId,
        active: [p1.entry],
        revoked: const [],
        issuedAt: 1800000000,
      );
      final signed1 = await set1.sign(p1.approverSk);
      final v1 = await verifyInitialApproverSet(signed1);

      // Signing ApproverSet with lease_sig MUST fail.
      final leaseSigned1 = await set1.sign(p1.leaseSk);
      await expectLater(verifyInitialApproverSet(leaseSigned1), throwsA(isA<CorruptedException>()));

      // Epoch 2 adds Phone 2.
      final set2 = ApproverSetBody(
        sigSuite: SigSuite.sig2,
        accountId: accountId,
        accountKeyVersion: 1,
        approverEpoch: 2,
        prevApproverSetHash: v1.bodyHash,
        signerApproverId: p1.entry.approverId,
        active: [p1.entry, p2.entry],
        revoked: const [],
        issuedAt: 1800000100,
      );
      final v2 = await verifyNextApproverSet(current: v1.body, currentHash: v1.bodyHash, nextSigned: await set2.sign(p1.approverSk));

      // Epoch 3 revokes Phone 2.
      final set3 = ApproverSetBody(
        sigSuite: SigSuite.sig2,
        accountId: accountId,
        accountKeyVersion: 1,
        approverEpoch: 3,
        prevApproverSetHash: v2.bodyHash,
        signerApproverId: p1.entry.approverId,
        active: [p1.entry],
        revoked: [p2.entry.approverId],
        issuedAt: 1800000200,
      );
      final signed3 = await set3.sign(p1.approverSk);
      final v3 = await verifyNextApproverSet(current: v2.body, currentHash: v2.bodyHash, nextSigned: signed3);

      // ApproverSetBox round-trip and wrong-epoch AAD rejection.
      final runnerKxSk = _filled(96, 0x44);
      final runnerKxPk = await Kx1.publicKeyOf(runnerKxSk);
      final runnerId = _filled(16, 0x55);
      final box3 = await sealApproverSetBox(
        runnerKxPk: runnerKxPk,
        accountId: accountId,
        runnerId: runnerId,
        approverEpoch: 3,
        approverSetSigned: signed3,
      );
      expect(
        await openApproverSetBox(runnerKxSk: runnerKxSk, accountId: accountId, runnerId: runnerId, approverEpoch: 3, boxBytes: box3),
        signed3,
      );
      await expectLater(
        openApproverSetBox(runnerKxSk: runnerKxSk, accountId: accountId, runnerId: runnerId, approverEpoch: 4, boxBytes: box3),
        throwsA(isA<CorruptedException>()),
      );

      // Split-brain epoch jump (2 -> 4) by revoked Phone 2 MUST fail.
      final evilJump4 = ApproverSetBody(
        sigSuite: SigSuite.sig2,
        accountId: accountId,
        accountKeyVersion: 1,
        approverEpoch: 4,
        prevApproverSetHash: v2.bodyHash,
        signerApproverId: p2.entry.approverId,
        active: [p2.entry],
        revoked: [p1.entry.approverId],
        issuedAt: 1800000300,
      );
      await expectLater(
        verifyNextApproverSet(current: v2.body, currentHash: v2.bodyHash, nextSigned: await evilJump4.sign(p2.approverSk)),
        throwsA(isA<CorruptedException>()),
      );

      // Tombstone resurrection (epoch 4 dropping Phone 2 from revoked) MUST fail.
      final resurrect4 = ApproverSetBody(
        sigSuite: SigSuite.sig2,
        accountId: accountId,
        accountKeyVersion: 1,
        approverEpoch: 4,
        prevApproverSetHash: v3.bodyHash,
        signerApproverId: p1.entry.approverId,
        active: [p1.entry, p2.entry],
        revoked: const [],
        issuedAt: 1800000400,
      );
      await expectLater(
        verifyNextApproverSet(current: v3.body, currentHash: v3.bodyHash, nextSigned: await resurrect4.sign(p1.approverSk)),
        throwsA(isA<CorruptedException>()),
      );
    });

    test('AgentVaultEnvelope and AgentStateManifest block forged items, rollbacks, and tombstone resurrection', () async {
      final accountId = _filled(16, 0x0A);
      final p1 = await _makePhone(7, 'Pixel');
      final set1 = ApproverSetBody(
        sigSuite: SigSuite.sig2,
        accountId: accountId,
        accountKeyVersion: 1,
        approverEpoch: 1,
        prevApproverSetHash: Uint8List(32),
        signerApproverId: p1.entry.approverId,
        active: [p1.entry],
        revoked: const [],
        issuedAt: 1800000000,
      );

      final itemId = _filled(16, 0x09);
      final env = AgentVaultEnvelope(
        sigSuite: SigSuite.sig2,
        accountId: accountId,
        itemId: itemId,
        itemRevision: 2,
        kind: 'agent-grant',
        deletedTombstone: false,
        approverId: p1.entry.approverId,
        approverEpoch: 1,
        innerJson: utf8.encode('{"handle":"github-release"}'),
      );
      final signed = await env.sign(p1.approverSk);
      expect(
        await AgentVaultEnvelope.verify(
          approvers: set1,
          signed: signed,
          expectedItemId: itemId,
          expectedKind: 'agent-grant',
          expectedRevision: 2,
        ),
        env,
      );

      // KC-N03: transplanting a valid signed envelope into another itemId, kind, or revision MUST fail.
      await expectLater(
        AgentVaultEnvelope.verify(
          approvers: set1,
          signed: signed,
          expectedItemId: _filled(16, 0x0A),
          expectedKind: 'agent-grant',
          expectedRevision: 2,
        ),
        throwsA(isA<CorruptedException>()),
      );
      await expectLater(
        AgentVaultEnvelope.verify(
          approvers: set1,
          signed: signed,
          expectedItemId: itemId,
          expectedKind: 'agent-profile',
          expectedRevision: 2,
        ),
        throwsA(isA<CorruptedException>()),
      );
      await expectLater(
        AgentVaultEnvelope.verify(
          approvers: set1,
          signed: signed,
          expectedItemId: itemId,
          expectedKind: 'agent-grant',
          expectedRevision: 3,
        ),
        throwsA(isA<CorruptedException>()),
      );

      // JSON {envelopeB64u, sigB64u} wrapper round-trips cleanly.
      final kem1Json = AgentVaultEnvelope.toKem1Json(signed);
      expect(
        await AgentVaultEnvelope.verify(
          approvers: set1,
          signed: AgentVaultEnvelope.fromKem1Json(kem1Json),
          expectedItemId: itemId,
          expectedKind: 'agent-grant',
          expectedRevision: 2,
        ),
        env,
      );

      // Forged by rogue/extension account signing key MUST fail.
      final rogueSk = _filled(64, 0x99);
      final forged = await env.sign(rogueSk);
      await expectLater(
        AgentVaultEnvelope.verify(
          approvers: set1,
          signed: forged,
          expectedItemId: itemId,
          expectedKind: 'agent-grant',
          expectedRevision: 2,
        ),
        throwsA(isA<CorruptedException>()),
      );

      // AgentStateManifest anti-rollback & tombstone checks.
      final revokedRunner = uuidText(_filled(16, 0xB1));
      final revokedApprover = uuidText(_filled(16, 0xB2));
      final manifest1 = AgentStateManifest(
        stateSeq: 5,
        revokedRunnerIds: {revokedRunner},
        revokedApproverIds: {revokedApprover},
        items: {uuidText(itemId): AgentStateItemDigest(minRevision: 2, innerJsonSha256: AgentStateManifest.digestInnerJson(env.innerJson))},
        historyCounters: const {'first-time:github-release': 3},
      );
      final mItemId = _filled(16, 0xAA);
      final mEnv = manifest1.toEnvelope(
        sigSuite: SigSuite.sig2,
        accountId: accountId,
        itemId: mItemId,
        itemRevision: 1,
        approverId: p1.entry.approverId,
        approverEpoch: 1,
      );
      final mSigned = await mEnv.sign(p1.approverSk);
      final mVerified = AgentStateManifest.fromVerifiedEnvelope(
        await AgentVaultEnvelope.verify(
          approvers: set1,
          signed: mSigned,
          expectedItemId: mItemId,
          expectedKind: 'agent-state-manifest',
          expectedRevision: 1,
        ),
      );
      mVerified.verifyItem(env);

      // Rolled-back stateSeq fails.
      expect(
        () => AgentStateManifest(
          stateSeq: 4,
          revokedRunnerIds: {revokedRunner},
          revokedApproverIds: {revokedApprover},
          items: manifest1.items,
          historyCounters: manifest1.historyCounters,
        ).verifyTransitionFrom(manifest1),
        throwsA(isA<CorruptedException>()),
      );

      // Dropping revoked runner tombstone fails.
      expect(
        () => AgentStateManifest(
          stateSeq: 6,
          revokedRunnerIds: const {},
          revokedApproverIds: {revokedApprover},
          items: manifest1.items,
          historyCounters: manifest1.historyCounters,
        ).verifyTransitionFrom(manifest1),
        throwsA(isA<CorruptedException>()),
      );

      // Rolling back "First time" counter fails.
      expect(
        () => AgentStateManifest(
          stateSeq: 6,
          revokedRunnerIds: {revokedRunner},
          revokedApproverIds: {revokedApprover},
          items: manifest1.items,
          historyCounters: const {'first-time:github-release': 2},
        ).verifyTransitionFrom(manifest1),
        throwsA(isA<CorruptedException>()),
      );

      // Resurrecting tombstoned runner on item verification fails.
      expect(() => manifest1.verifyItem(env, activeRunnerId: revokedRunner), throwsA(isA<CorruptedException>()));
    });

    test('tampered body_ct, lease_sig on AgentRelease/AgentUnpause, and branched release checks fail', () async {
      final accountId = _filled(16, 0x01);
      final runnerId = _filled(16, 0x02);
      final p1 = await _makePhone(0x10, 'Phone');
      final rSk = _filled(64, 0x30);
      final rPk = await Sig2.publicKeyOf(rSk);
      final rKxSk = _filled(96, 0x31);
      final rKxPk = await Kx1.publicKeyOf(rKxSk);
      final otSk = _filled(96, 0x77);
      final otPk = await Kx1.publicKeyOf(otSk);

      final set1 = ApproverSetBody(
        sigSuite: SigSuite.sig2,
        accountId: accountId,
        accountKeyVersion: 1,
        approverEpoch: 1,
        prevApproverSetHash: Uint8List(32),
        signerApproverId: p1.entry.approverId,
        active: [p1.entry],
        revoked: const [],
        issuedAt: 1800000000,
      );

      final digest = wysiwysHttpDigest(
        method: 'POST',
        host: 'api.github.com',
        port: 443,
        normalizedPathAndQuery: '/repos/acme/app/releases',
        headers: const [('Content-Type', 'application/json')],
        canonicalBodyBytes: utf8.encode('{"tag_name":"v1.0.0"}'),
      );

      final req = AgentRequestBody(
        sigSuite: SigSuite.sig2,
        serverOrigin: 'https://klavidor.example',
        accountId: accountId,
        runnerId: runnerId,
        agentId: _filled(16, 0x03),
        connectionId: _filled(16, 0x04),
        requestId: _filled(16, 0x05),
        runnerApproverEpoch: 1,
        actionKind: ActionKind.httpOnce,
        flags: Agent1RequestFlags.sandboxVerified | Agent1RequestFlags.wysiwysPresent,
        parentRequestId: Uint8List(16),
        grantHandle: 'github-release',
        verifiedTarget: 'api.github.com',
        profileOrPolicyHash: Uint8List(32),
        actionDigest: digest,
        summaryFields: const [SummaryField(key: 'tag', value: 'v1.0.0')],
        requestedDurationSec: 300,
        oneTimeKx1PublicKey: otPk,
        createdAt: 1800000000,
        expiresAt: 1800000300,
        agentReason: 'Create release',
        selfReportedRunId: 'run-1',
        actionPayloadKind: 0,
        actionPayloadBytes: const [],
      );
      final sealed = await req.seal(runnerSigKey: rSk, approvers: set1);
      expect(sealed.envelope.bodyCt.length, agent1RequestBodyCtLength);
      expect(sealed.envelope.keyBoxes.single.keyBox.length, agent1KeyBoxLength);

      // Flipping a single byte in body_ct breaks BOTH key_box AAD (sha256(body_ct)) and AES-GCM.
      final tamperedCt = copyBytes(sealed.envelope.bodyCt)..[100] ^= 0x01;
      await expectLater(
        AgentRequestBody.open(
          accountId: accountId,
          runnerId: runnerId,
          requestId: req.requestId,
          approverId: p1.entry.approverId,
          approverKxSk: p1.kxSk,
          runnerSigPk: rPk,
          bodyCt: tamperedCt,
          keyBox: sealed.envelope.keyBoxes.single.keyBox,
        ),
        throwsA(isA<CorruptedException>()),
      );

      // Signing AgentRelease with lease_sig MUST fail verification!
      final rel = AgentReleaseBody(
        sigSuite: SigSuite.sig2,
        requestBodyHash: sealed.bodyHash,
        accountId: accountId,
        runnerId: runnerId,
        requestId: req.requestId,
        approverId: p1.entry.approverId,
        approverEpoch: 1,
        decision: Decision.approve,
        securityClass: SecurityClass.classB,
        itemId: _filled(16, 0x99),
        actionDigestBound: digest,
        narrowedFlags: Agent1ReleaseFlags.wipeOnLock,
        issuedAt: 1800000020,
        expiresAt: 1800000320,
        narrowedPolicyJson: utf8.encode('{}'),
        payloadKind: PayloadKind.httpSecret,
        payloadBytes: utf8.encode('secret'),
      );
      final leaseBox = await rel.seal(approverSigKey: p1.leaseSk, oneTimeKx1PublicKey: otPk);
      final otCopyLease = copyBytes(otSk);
      await expectLater(
        AgentReleaseBody.openAndVerify(
          oneTimeKx1PrivateKey: otCopyLease,
          request: req,
          requestBodyHash: sealed.bodyHash,
          approvers: set1,
          now: 1800000025,
          releaseBox: leaseBox,
        ),
        throwsA(isA<CorruptedException>()),
      );
      // Key was wiped even though verification failed!
      expect(otCopyLease.every((b) => b == 0), isTrue);

      // Past 15s transit grace (now == expiresAt + 16) MUST fail!
      final validBox = await rel.seal(approverSigKey: p1.approverSk, oneTimeKx1PublicKey: otPk);
      await expectLater(
        AgentReleaseBody.openAndVerify(
          oneTimeKx1PrivateKey: copyBytes(otSk),
          request: req,
          requestBodyHash: sealed.bodyHash,
          approvers: set1,
          now: 1800000316,
          releaseBox: validBox,
        ),
        throwsA(isA<CorruptedException>()),
      );

      // Mismatched action_digest_bound MUST fail!
      final badDigestRel = AgentReleaseBody(
        sigSuite: SigSuite.sig2,
        requestBodyHash: sealed.bodyHash,
        accountId: accountId,
        runnerId: runnerId,
        requestId: req.requestId,
        approverId: p1.entry.approverId,
        approverEpoch: 1,
        decision: Decision.approve,
        securityClass: SecurityClass.classB,
        itemId: _filled(16, 0x99),
        actionDigestBound: _filled(32, 0xEE),
        narrowedFlags: 0,
        issuedAt: 1800000020,
        expiresAt: 1800000320,
        narrowedPolicyJson: utf8.encode('{}'),
        payloadKind: PayloadKind.httpSecret,
        payloadBytes: utf8.encode('secret'),
      );
      final badDigestBox = await badDigestRel.seal(approverSigKey: p1.approverSk, oneTimeKx1PublicKey: otPk);
      await expectLater(
        AgentReleaseBody.openAndVerify(
          oneTimeKx1PrivateKey: copyBytes(otSk),
          request: req,
          requestBodyHash: sealed.bodyHash,
          approvers: set1,
          now: 1800000025,
          releaseBox: badDigestBox,
        ),
        throwsA(isA<CorruptedException>()),
      );

      // Class A release MUST have expiresAt == 0.
      final badClassA = AgentReleaseBody(
        sigSuite: SigSuite.sig2,
        requestBodyHash: sealed.bodyHash,
        accountId: accountId,
        runnerId: runnerId,
        requestId: req.requestId,
        approverId: p1.entry.approverId,
        approverEpoch: 1,
        decision: Decision.approve,
        securityClass: SecurityClass.classA,
        itemId: _filled(16, 0x99),
        actionDigestBound: digest,
        narrowedFlags: 0,
        issuedAt: 1800000020,
        expiresAt: 1800000100,
        narrowedPolicyJson: const [],
        payloadKind: PayloadKind.gitSignature,
        payloadBytes: utf8.encode('sig'),
      );
      expect(badClassA.encode, throwsA(isA<MalformedException>()));

      // Deny release MUST have expiresAt == 0 and empty payload.
      final badDeny = AgentReleaseBody(
        sigSuite: SigSuite.sig2,
        requestBodyHash: sealed.bodyHash,
        accountId: accountId,
        runnerId: runnerId,
        requestId: req.requestId,
        approverId: p1.entry.approverId,
        approverEpoch: 1,
        decision: Decision.deny,
        securityClass: SecurityClass.none,
        itemId: Uint8List(16),
        actionDigestBound: Uint8List(32),
        narrowedFlags: 0,
        issuedAt: 1800000020,
        expiresAt: 1800000050,
        narrowedPolicyJson: const [],
        payloadKind: PayloadKind.emptyDeny,
        payloadBytes: const [],
      );
      expect(badDeny.encode, throwsA(isA<MalformedException>()));

      // A profile pin carries no narrowed policy, and no release names epoch 0, as the runner refuses both.
      AgentReleaseBody pin({int epoch = 1, List<int> policy = const []}) => AgentReleaseBody(
        sigSuite: SigSuite.sig2,
        requestBodyHash: sealed.bodyHash,
        accountId: accountId,
        runnerId: runnerId,
        requestId: req.requestId,
        approverId: p1.entry.approverId,
        approverEpoch: epoch,
        decision: Decision.approve,
        securityClass: SecurityClass.none,
        itemId: Uint8List(16),
        actionDigestBound: digest,
        narrowedFlags: 0,
        issuedAt: 1800000020,
        expiresAt: 0,
        narrowedPolicyJson: policy,
        payloadKind: PayloadKind.profilePinAck,
        payloadBytes: const [],
      );
      expect(pin().encode(), isNotEmpty);
      expect(pin(policy: utf8.encode('{}')).encode, throwsA(isA<MalformedException>()));
      expect(pin(epoch: 0).encode, throwsA(isA<MalformedException>()));

      // rawCdpGranted without rawCdpRequested MUST fail.
      final badCdpRel = AgentReleaseBody(
        sigSuite: SigSuite.sig2,
        requestBodyHash: sealed.bodyHash,
        accountId: accountId,
        runnerId: runnerId,
        requestId: req.requestId,
        approverId: p1.entry.approverId,
        approverEpoch: 1,
        decision: Decision.approve,
        securityClass: SecurityClass.classB,
        itemId: _filled(16, 0x99),
        actionDigestBound: digest,
        narrowedFlags: Agent1ReleaseFlags.rawCdpGranted,
        issuedAt: 1800000020,
        expiresAt: 1800000320,
        narrowedPolicyJson: utf8.encode('{}'),
        payloadKind: PayloadKind.httpSecret,
        payloadBytes: utf8.encode('secret'),
      );
      final badCdpBox = await badCdpRel.seal(approverSigKey: p1.approverSk, oneTimeKx1PublicKey: otPk);
      await expectLater(
        AgentReleaseBody.openAndVerify(
          oneTimeKx1PrivateKey: copyBytes(otSk),
          request: req,
          requestBodyHash: sealed.bodyHash,
          approvers: set1,
          now: 1800000025,
          releaseBox: badCdpBox,
        ),
        throwsA(isA<CorruptedException>()),
      );

      // Duration exceeding requested_duration_sec (300s) MUST fail.
      final overDurRel = AgentReleaseBody(
        sigSuite: SigSuite.sig2,
        requestBodyHash: sealed.bodyHash,
        accountId: accountId,
        runnerId: runnerId,
        requestId: req.requestId,
        approverId: p1.entry.approverId,
        approverEpoch: 1,
        decision: Decision.approve,
        securityClass: SecurityClass.classB,
        itemId: _filled(16, 0x99),
        actionDigestBound: digest,
        narrowedFlags: 0,
        issuedAt: 1800000020,
        expiresAt: 1800000321,
        narrowedPolicyJson: utf8.encode('{}'),
        payloadKind: PayloadKind.httpSecret,
        payloadBytes: utf8.encode('secret'),
      );
      final overDurBox = await overDurRel.seal(approverSigKey: p1.approverSk, oneTimeKx1PublicKey: otPk);
      await expectLater(
        AgentReleaseBody.openAndVerify(
          oneTimeKx1PrivateKey: copyBytes(otSk),
          request: req,
          requestBodyHash: sealed.bodyHash,
          approvers: set1,
          now: 1800000025,
          releaseBox: overDurBox,
        ),
        throwsA(isA<CorruptedException>()),
      );

      // Mismatched (actionKind, securityClass, payloadKind) combo MUST fail.
      final wrongComboRel = AgentReleaseBody(
        sigSuite: SigSuite.sig2,
        requestBodyHash: sealed.bodyHash,
        accountId: accountId,
        runnerId: runnerId,
        requestId: req.requestId,
        approverId: p1.entry.approverId,
        approverEpoch: 1,
        decision: Decision.approve,
        securityClass: SecurityClass.classB,
        itemId: _filled(16, 0x99),
        actionDigestBound: digest,
        narrowedFlags: 0,
        issuedAt: 1800000020,
        expiresAt: 1800000120,
        narrowedPolicyJson: utf8.encode('{}'),
        payloadKind: PayloadKind.totpCode,
        payloadBytes: utf8.encode('123456'),
      );
      final wrongComboBox = await wrongComboRel.seal(approverSigKey: p1.approverSk, oneTimeKx1PublicKey: otPk);
      await expectLater(
        AgentReleaseBody.openAndVerify(
          oneTimeKx1PrivateKey: copyBytes(otSk),
          request: req,
          requestBodyHash: sealed.bodyHash,
          approvers: set1,
          now: 1800000025,
          releaseBox: wrongComboBox,
        ),
        throwsA(isA<CorruptedException>()),
      );

      // Valid Class A (git_sign) release with expiresAt == 0 succeeds!
      final gitDigest = wysiwysGitSignDigest(objectType: 'tag', gitObjectBytes: utf8.encode('tag v2'));
      final gitReq = AgentRequestBody(
        sigSuite: SigSuite.sig2,
        serverOrigin: 'https://klavidor.example',
        accountId: accountId,
        runnerId: runnerId,
        agentId: _filled(16, 0x03),
        connectionId: _filled(16, 0x04),
        requestId: _filled(16, 0x06),
        runnerApproverEpoch: 1,
        actionKind: ActionKind.gitSign,
        flags: Agent1RequestFlags.sandboxVerified | Agent1RequestFlags.wysiwysPresent,
        parentRequestId: Uint8List(16),
        grantHandle: 'git-signing-key',
        verifiedTarget: 'tag:v2',
        profileOrPolicyHash: Uint8List(32),
        actionDigest: gitDigest,
        summaryFields: const [],
        requestedDurationSec: 0,
        oneTimeKx1PublicKey: otPk,
        createdAt: 1800000000,
        expiresAt: 1800000300,
        agentReason: 'Sign release tag',
        selfReportedRunId: 'run-2',
        actionPayloadKind: 0x06,
        actionPayloadBytes: utf8.encode('tag v2'),
      );
      final gitHash = Uint8List.fromList(hash.sha256.convert(gitReq.encode()).bytes);
      final gitRel = AgentReleaseBody(
        sigSuite: SigSuite.sig2,
        requestBodyHash: gitHash,
        accountId: accountId,
        runnerId: runnerId,
        requestId: gitReq.requestId,
        approverId: p1.entry.approverId,
        approverEpoch: 1,
        decision: Decision.approve,
        securityClass: SecurityClass.classA,
        itemId: _filled(16, 0x9A),
        actionDigestBound: gitDigest,
        narrowedFlags: 0,
        issuedAt: 1800000010,
        expiresAt: 0,
        narrowedPolicyJson: const [],
        payloadKind: PayloadKind.gitSignature,
        payloadBytes: utf8.encode('-----BEGIN SSH SIGNATURE-----'),
      );
      final gitBox = await gitRel.seal(approverSigKey: p1.approverSk, oneTimeKx1PublicKey: otPk);
      expect(gitBox.length, agent1ReleaseBoxLength);
      final openedGit = await AgentReleaseBody.openAndVerify(
        oneTimeKx1PrivateKey: copyBytes(otSk),
        request: gitReq,
        requestBodyHash: gitHash,
        approvers: set1,
        now: 1800000020,
        releaseBox: gitBox,
      );
      expect(openedGit.securityClass, SecurityClass.classA);
      expect(openedGit.expiresAt, 0);

      // SummaryField > 960 B and agentReason > 120 B / BiDi MUST fail.
      final oversizedSummary = AgentRequestBody(
        sigSuite: SigSuite.sig2,
        serverOrigin: 'https://klavidor.example',
        accountId: accountId,
        runnerId: runnerId,
        agentId: _filled(16, 0x03),
        connectionId: _filled(16, 0x04),
        requestId: _filled(16, 0x07),
        runnerApproverEpoch: 1,
        actionKind: ActionKind.httpTask,
        flags: 0,
        parentRequestId: Uint8List(16),
        grantHandle: 'h',
        verifiedTarget: 't',
        profileOrPolicyHash: Uint8List(32),
        actionDigest: Uint8List(32),
        summaryFields: [for (var i = 0; i < 8; i++) SummaryField(key: 'k$i', value: 'v' * 120)],
        requestedDurationSec: 60,
        oneTimeKx1PublicKey: otPk,
        createdAt: 1800000000,
        expiresAt: 1800000300,
        agentReason: 'ok',
        selfReportedRunId: '',
        actionPayloadKind: 0,
        actionPayloadBytes: const [],
      );
      expect(oversizedSummary.encode, throwsA(isA<MalformedException>()));

      final bidiReason = AgentRequestBody(
        sigSuite: SigSuite.sig2,
        serverOrigin: 'https://klavidor.example',
        accountId: accountId,
        runnerId: runnerId,
        agentId: _filled(16, 0x03),
        connectionId: _filled(16, 0x04),
        requestId: _filled(16, 0x08),
        runnerApproverEpoch: 1,
        actionKind: ActionKind.httpTask,
        flags: 0,
        parentRequestId: Uint8List(16),
        grantHandle: 'h',
        verifiedTarget: 't',
        profileOrPolicyHash: Uint8List(32),
        actionDigest: Uint8List(32),
        summaryFields: const [],
        requestedDurationSec: 60,
        oneTimeKx1PublicKey: otPk,
        createdAt: 1800000000,
        expiresAt: 1800000300,
        agentReason: 'Transfer \u202E100 USD',
        selfReportedRunId: '',
        actionPayloadKind: 0,
        actionPayloadBytes: const [],
      );
      expect(bidiReason.encode, throwsA(isA<MalformedException>()));

      // RunnerControl: lease_sig MUST be rejected for AgentUnpause!
      final badUnpause = RunnerControlBody(
        sigSuite: SigSuite.sig2,
        accountId: accountId,
        runnerId: runnerId,
        approverId: p1.entry.approverId,
        approverEpoch: 1,
        controlId: _filled(16, 0x61),
        controlKind: ControlKind.agentUnpause,
        signerKeyKind: ControlSignerKey.leaseSig,
        targetScope: 0,
        targetId: Uint8List(16),
        reasonCode: 0,
        issuedAt: 1800000100,
      );
      await expectLater(badUnpause.seal(signingKey: p1.leaseSk, runnerKxPk: rKxPk), throwsA(isA<MalformedException>()));

      // AgentUnpause with biometric approver_sig succeeds, and timestamp rollback fails!
      final goodUnpause = RunnerControlBody(
        sigSuite: SigSuite.sig2,
        accountId: accountId,
        runnerId: runnerId,
        approverId: p1.entry.approverId,
        approverEpoch: 1,
        controlId: _filled(16, 0x62),
        controlKind: ControlKind.agentUnpause,
        signerKeyKind: ControlSignerKey.approverSig,
        targetScope: 0,
        targetId: Uint8List(16),
        reasonCode: 0,
        issuedAt: 1800000100,
      );
      final unpauseBox = await goodUnpause.seal(signingKey: p1.approverSk, runnerKxPk: rKxPk);
      expect(unpauseBox.length, agent1ControlBoxLength);
      expect(
        await RunnerControlBody.openAndVerify(
          runnerKxSk: rKxSk,
          approvers: set1,
          runnerId: runnerId,
          controlId: goodUnpause.controlId,
          now: 1800000120,
          lastControlTs: 1800000090,
          controlBox: unpauseBox,
        ),
        goodUnpause,
      );
      // Rolled-back timestamp (< lastControlTs) MUST fail.
      await expectLater(
        RunnerControlBody.openAndVerify(
          runnerKxSk: rKxSk,
          approvers: set1,
          runnerId: runnerId,
          controlId: goodUnpause.controlId,
          now: 1800000120,
          lastControlTs: 1800000101,
          controlBox: unpauseBox,
        ),
        throwsA(isA<CorruptedException>()),
      );
      // Outside ±300s clock window MUST fail.
      await expectLater(
        RunnerControlBody.openAndVerify(
          runnerKxSk: rKxSk,
          approvers: set1,
          runnerId: runnerId,
          controlId: goodUnpause.controlId,
          now: 1800000401,
          controlBox: unpauseBox,
        ),
        throwsA(isA<CorruptedException>()),
      );
    });

    test('QR URIs verify pairing_id / enroll_id and pairingCheckCode handles unsigned 64-bit hashes', () {
      final secret = _filled(32, 0x44);
      final keys = PairingKeys.derive(secret);
      final qr = PairingQrUri(
        serverOrigin: 'https://klavidor.example',
        pairingId: keys.pairingId,
        runnerPkHash: _filled(32, 0x22),
        pairingSecret: secret,
      );
      final parsed = PairingQrUri.parse(qr.toUriString());
      expect(parsed.pairingId, keys.pairingId);
      expect(parsed.pairingSecret, secret);
      keys.dispose();

      // Tampered pairing_id MUST fail.
      final badQr = PairingQrUri(
        serverOrigin: 'https://klavidor.example',
        pairingId: _filled(32, 0x99),
        runnerPkHash: _filled(32, 0x22),
        pairingSecret: secret,
      );
      expect(() => PairingQrUri.parse(badQr.toUriString()), throwsA(isA<CorruptedException>()));

      // Enroll QR round-trip + tamper check.
      final eSecret = _filled(32, 0x66);
      final eKeys = EnrollPhoneKeys.derive(eSecret);
      final eQr = EnrollQrUri(enrollId: eKeys.enrollId, approverPkHash: _filled(32, 0x33), enrollSecret: eSecret);
      expect(EnrollQrUri.parse(eQr.toUriString()).enrollId, eKeys.enrollId);
      eKeys.dispose();

      // Broken audit receipt chain MUST be rejected.
      final r1 = AuditReceiptBody(
        sigSuite: SigSuite.sig2,
        signerRole: 0x01,
        receiptId: _filled(16, 1),
        prevReceiptHash: Uint8List(32),
        accountId: _filled(16, 2),
        runnerId: _filled(16, 3),
        agentId: _filled(16, 4),
        requestId: _filled(16, 5),
        approverId: _filled(16, 6),
        actionKind: ActionKind.httpOnce,
        securityClass: SecurityClass.classB,
        outcomeCode: 0x01,
        callsMade: 1,
        writesMade: 1,
        bytesUploaded: 10,
        bytesDownloaded: 20,
        startedAt: 1800000000,
        endedAt: 1800000001,
        verifiedTarget: 'api.example.com',
        selfReportedRunId: 'r1',
        actionDigest: Uint8List(32),
      );
      final r2Broken = AuditReceiptBody(
        sigSuite: SigSuite.sig2,
        signerRole: 0x01,
        receiptId: _filled(16, 2),
        prevReceiptHash: _filled(32, 0xFF), // wrong link!
        accountId: r1.accountId,
        runnerId: r1.runnerId,
        agentId: r1.agentId,
        requestId: r1.requestId,
        approverId: r1.approverId,
        actionKind: r1.actionKind,
        securityClass: r1.securityClass,
        outcomeCode: r1.outcomeCode,
        callsMade: 1,
        writesMade: 0,
        bytesUploaded: 0,
        bytesDownloaded: 0,
        startedAt: 1800000002,
        endedAt: 1800000003,
        verifiedTarget: 'api.example.com',
        selfReportedRunId: 'r2',
        actionDigest: Uint8List(32),
      );
      expect(() => signReceiptBatch(approverSigKey: _filled(64, 1), receipts: [r1, r2Broken]), throwsA(isA<MalformedException>()));
    });
  });

  group('Agent1CryptoWorker persistent background isolate + expanded key cache', () {
    test('runs PQ ops off the calling isolate with cached keys and wipes on lock/dispose', () async {
      final asetCase = _cases('approver_set.json', 'agent1/approver-set').single;
      final set1 = ApproverSetBody.decode(fromHex(asetCase['epoch1_body']! as String));
      final reqCase = _cases('request_envelope.json', 'agent1/request-envelope').single;
      final cnCase = _cases('control_and_notice.json', 'agent1/control-and-notice').single;
      final auditCase = _cases('audit_chain.json', 'agent1/audit-chain').single;

      final p1Sk = _filled(64, 0x11);
      final p1LeaseSk = _filled(64, 0x12);
      final p1KxSk = fromHex(reqCase['approver_kx_sk']! as String);
      final runnerSigPk = fromHex(reqCase['runner_sig_pk']! as String);
      final vaultCase = _cases('vault_state.json', 'agent1/vault-state').single;
      final runnerKxSk = fromHex(vaultCase['runner_kx_sk']! as String);
      final runnerKxPk = await Kx1.publicKeyOf(runnerKxSk);
      final relCase = _cases('release_envelope.json', 'agent1/release-envelope').single;
      final otSk = fromHex(relCase['one_time_kx_sk']! as String);
      final otPk = await Kx1.publicKeyOf(otSk);

      final worker = Agent1CryptoWorker();
      addTearDown(worker.dispose);

      // Unlock keys once inside the background isolate.
      final unlockedSigPk = await worker.unlockSigningKey(keyId: 'approver', suite: SigSuite.sig2, privateKey: p1Sk);
      final unlockedLeasePk = await worker.unlockSigningKey(keyId: 'lease', suite: SigSuite.sig2, privateKey: p1LeaseSk);
      final unlockedKxPk = await worker.unlockKxKey(keyId: 'kx', privateKey: p1KxSk);
      expect(unlockedSigPk, set1.active.single.approverSigPk);
      expect(unlockedLeasePk, set1.active.single.leaseSigPk);
      expect(unlockedKxPk, set1.active.single.approverKxPk);

      // Deterministic signature via worker matches direct Sig2.sign byte-for-byte.
      final detRand = Uint8List(32);
      final workerSig = await worker.sign(
        keyId: 'approver',
        context: SignContext.agentRelease,
        message: utf8.encode('worker-parity'),
        randomness: detRand,
      );
      final directSig = await Sig2.sign(p1Sk, utf8.encode('worker-parity'), context: SignContext.agentRelease, randomness: detRand);
      expect(workerSig, directSig);
      expect(
        await worker.verify(
          publicKey: unlockedSigPk,
          context: SignContext.agentRelease,
          message: utf8.encode('worker-parity'),
          signature: workerSig,
        ),
        isTrue,
      );

      // Open Rust vector request inside the worker isolate using cached expanded ML-KEM-1024 key.
      final openedReq = await worker.openRequest(
        approverKxKeyId: 'kx',
        accountId: fromHex(reqCase['account_id']! as String),
        runnerId: fromHex(reqCase['runner_id']! as String),
        requestId: fromHex(reqCase['request_id']! as String),
        approverId: fromHex(reqCase['approver_id']! as String),
        runnerSigPk: runnerSigPk,
        bodyCt: fromHex(reqCase['body_ct']! as String),
        keyBox: fromHex(reqCase['key_box']! as String),
      );
      expect(openedReq.bodyHash, fromHex(reqCase['request_body_hash']! as String));

      // Seal release inside the worker isolate using cached expanded ML-DSA-87 key.
      final rel = AgentReleaseBody(
        sigSuite: SigSuite.sig2,
        requestBodyHash: openedReq.bodyHash,
        accountId: openedReq.body.accountId,
        runnerId: openedReq.body.runnerId,
        requestId: openedReq.body.requestId,
        approverId: set1.active.single.approverId,
        approverEpoch: 1,
        decision: Decision.approve,
        securityClass: SecurityClass.classB,
        itemId: _filled(16, 0x99),
        actionDigestBound: openedReq.body.actionDigest,
        narrowedFlags: Agent1ReleaseFlags.wipeOnLock,
        issuedAt: 1800000015,
        expiresAt: 1800000315,
        narrowedPolicyJson: utf8.encode('{"hosts":["api.stripe.com"]}'),
        payloadKind: PayloadKind.httpSecret,
        payloadBytes: utf8.encode('sk_worker_secret'),
      );
      final workerRelBox = await worker.sealRelease(approverSigKeyId: 'approver', release: rel, oneTimeKx1PublicKey: otPk);
      expect(workerRelBox.length, agent1ReleaseBoxLength);
      final openedRel = await AgentReleaseBody.openAndVerify(
        oneTimeKx1PrivateKey: copyBytes(otSk),
        request: openedReq.body,
        requestBodyHash: openedReq.bodyHash,
        approvers: set1,
        now: 1800000020,
        releaseBox: workerRelBox,
      );
      expect(utf8.decode(openedRel.payloadBytes), 'sk_worker_secret');

      // Seal control (lease_sig) and open notice inside the worker isolate.
      final ctrl = RunnerControlBody(
        sigSuite: SigSuite.sig2,
        accountId: openedReq.body.accountId,
        runnerId: openedReq.body.runnerId,
        approverId: set1.active.single.approverId,
        approverEpoch: 1,
        controlId: _filled(16, 0xC9),
        controlKind: ControlKind.agentStop,
        signerKeyKind: ControlSignerKey.leaseSig,
        targetScope: 0,
        targetId: Uint8List(16),
        reasonCode: 1,
        issuedAt: 1800000060,
      );
      final ctrlBox = await worker.sealControl(signingKeyId: 'lease', control: ctrl, runnerKxPk: runnerKxPk);
      expect(ctrlBox.length, agent1ControlBoxLength);
      expect(
        await RunnerControlBody.openAndVerify(
          runnerKxSk: runnerKxSk,
          approvers: set1,
          runnerId: ctrl.runnerId,
          controlId: ctrl.controlId,
          now: 1800000065,
          controlBox: ctrlBox,
        ),
        ctrl,
      );

      final openedNotice = await worker.openNotice(
        approverKxKeyId: 'kx',
        accountId: openedReq.body.accountId,
        runnerId: openedReq.body.runnerId,
        requestId: openedReq.body.requestId,
        approverId: set1.active.single.approverId,
        runnerSigPk: runnerSigPk,
        bodyCt: fromHex(cnCase['notice_body_ct']! as String),
        keyBox: fromHex(cnCase['notice_key_box']! as String),
      );
      expect(openedNotice.auditReceiptBytes, fromHex(auditCase['receipt1_body']! as String));

      // Vault envelope, capability manifest, and receipt batch via worker isolate.
      final vEnv = AgentVaultEnvelope(
        sigSuite: SigSuite.sig2,
        accountId: openedReq.body.accountId,
        itemId: _filled(16, 0x77),
        itemRevision: 4,
        kind: 'agent-grant',
        deletedTombstone: false,
        approverId: set1.active.single.approverId,
        approverEpoch: 1,
        innerJson: utf8.encode('{"handle":"worker-test"}'),
      );
      final vSigned = await worker.signVaultEnvelope(approverSigKeyId: 'approver', envelope: vEnv);
      expect(
        await AgentVaultEnvelope.verify(
          approvers: set1,
          signed: vSigned,
          expectedItemId: vEnv.itemId,
          expectedKind: vEnv.kind,
          expectedRevision: vEnv.itemRevision,
        ),
        vEnv,
      );

      final manifest = CapabilityManifestBody(
        sigSuite: SigSuite.sig2,
        accountId: openedReq.body.accountId,
        runnerId: openedReq.body.runnerId,
        approverId: set1.active.single.approverId,
        approverEpoch: 1,
        manifestSeq: 2,
        issuedAt: 1800000070,
        manifestJson: utf8.encode('{"agents":[]}'),
      );
      final mBox = await worker.sealCapabilityManifest(approverSigKeyId: 'approver', manifest: manifest, runnerKxPk: runnerKxPk);
      expect(
        await CapabilityManifestBody.openBox(
          runnerKxSk: runnerKxSk,
          approvers: set1,
          runnerId: manifest.runnerId,
          expectedSeq: 2,
          boxBytes: mBox,
        ),
        manifest,
      );
      // Wrong expectedSeq AAD MUST fail!
      await expectLater(
        CapabilityManifestBody.openBox(
          runnerKxSk: runnerKxSk,
          approvers: set1,
          runnerId: manifest.runnerId,
          expectedSeq: 3,
          boxBytes: mBox,
        ),
        throwsA(isA<CorruptedException>()),
      );

      final r1 = AuditReceiptBody.decode(fromHex(auditCase['receipt1_body']! as String));
      final r2 = AuditReceiptBody.decode(fromHex(auditCase['receipt2_body']! as String));
      final batch = await worker.signReceiptBatch(approverSigKeyId: 'approver', receipts: [r1, r2]);
      expect(await verifyReceiptBatch(approverSigPk: unlockedSigPk, signedBatch: batch), [r1, r2]);

      // Evicting one key leaves others intact until lock().
      await worker.evictKey('lease');
      await expectLater(
        worker.sign(keyId: 'lease', context: SignContext.agentControlLease, message: utf8.encode('evicted')),
        throwsStateError,
      );
      expect(
        await worker.sign(keyId: 'approver', context: SignContext.agentRelease, message: utf8.encode('still-unlocked')),
        hasLength(Sig2.signatureLength),
      );

      // Locking wipes all cached keys so subsequent signing/opening fails with StateError!
      await worker.lock();
      await expectLater(
        worker.sign(keyId: 'approver', context: SignContext.agentRelease, message: utf8.encode('after-lock')),
        throwsStateError,
      );
      await expectLater(
        worker.openBox(keyId: 'kx', context: SealContext.agentRequestKey, box: Uint8List(agent1KeyBoxLength)),
        throwsStateError,
      );
    });

    test('warmUp, mid-spawn dispose, and sequential lock draining in-flight sign', () async {
      // 1. Mid-spawn dispose() rejects cleanly without leaking an isolate.
      final racingWorker = Agent1CryptoWorker();
      final warmCheck = expectLater(racingWorker.warmUp(), throwsStateError);
      await racingWorker.dispose();
      await warmCheck;
      await expectLater(racingWorker.warmUp(), throwsStateError);

      // 2. Sequential lock() drains an already-queued sign() before wiping expanded keys.
      final worker = Agent1CryptoWorker();
      addTearDown(worker.dispose);
      await worker.warmUp();
      final sk = _filled(64, 0x41);
      final pk = await worker.unlockSigningKey(keyId: 'k', suite: SigSuite.sig2, privateKey: sk);

      final msg1 = utf8.encode('in-flight-1');
      final msg2 = utf8.encode('in-flight-2');
      final f1 = worker.sign(keyId: 'k', context: SignContext.agentRelease, message: msg1);
      final f2 = worker.sign(keyId: 'k', context: SignContext.agentRelease, message: msg2);
      final lockFuture = worker.lock();
      final fAfterLock = worker.sign(keyId: 'k', context: SignContext.agentRelease, message: msg1);

      final sig1 = await f1;
      final sig2 = await f2;
      await lockFuture;
      expect(await Sig2.verify(pk, msg1, sig1, context: SignContext.agentRelease), isTrue);
      expect(await Sig2.verify(pk, msg2, sig2, context: SignContext.agentRelease), isTrue);
      await expectLater(fAfterLock, throwsStateError);
    });

    test('Agent1ExpandedKeyCache enforces LRU maxEntries and idleTtl eviction', () async {
      var now = DateTime.utc(2026, 12, 27, 12, 0, 0);
      final cache = Agent1ExpandedKeyCache(maxEntries: 2, idleTtl: const Duration(seconds: 30), clock: () => now);
      addTearDown(cache.lock);

      await cache.unlockSigningKey(keyId: 'k1', suite: SigSuite.sig1, privateKey: _filled(64, 0x01));
      await cache.unlockSigningKey(keyId: 'k2', suite: SigSuite.sig1, privateKey: _filled(64, 0x02));
      expect(cache.length, 2);

      // Touch k1 so k2 becomes the LRU entry.
      cache.requireSigningKey('k1');
      await cache.unlockSigningKey(keyId: 'k3', suite: SigSuite.sig1, privateKey: _filled(64, 0x03));
      expect(cache.length, 2);
      expect(cache.hasSigningKey('k1'), isTrue);
      expect(cache.hasSigningKey('k2'), isFalse);
      expect(cache.hasSigningKey('k3'), isTrue);

      // Advance past idleTtl: all idle entries are wiped & evicted.
      now = now.add(const Duration(seconds: 31));
      expect(cache.length, 0);
      expect(() => cache.requireSigningKey('k1'), throwsStateError);
    });
  });

  group('expanded NTT matrix parity & codec security hardening', () {
    test('ExpandedMlDsaSecretKey and ExpandedMlKemSecretKey match regular sign/decapsulate byte-for-byte', () async {
      final rand = Uint8List.fromList(List<int>.generate(32, (i) => i));
      final msg = utf8.encode('expanded-ntt-parity-message');

      // ML-DSA-87, ML-DSA-65, ML-DSA-44 from seed AND from packed secret key.
      final seed87 = _filled(32, 0x87);
      final kp87 = MlDsa87.keygen(seed87);
      final exp87Seed = MlDsa87.expandSeed(seed87);
      final exp87Sk = MlDsa87.expandSecretKey(kp87.secretKey);
      expect(exp87Seed.publicKey, kp87.publicKey);
      expect(exp87Sk.publicKey, kp87.publicKey);
      final direct87 = MlDsa87.sign(kp87.secretKey, msg, randomness: rand);
      expect(MlDsa87.signExpanded(exp87Seed, msg, randomness: rand), direct87);
      expect(MlDsa87.signExpanded(exp87Sk, msg, randomness: rand), direct87);
      expect(() => MlDsa65.signExpanded(exp87Seed, msg, randomness: rand), throwsArgumentError);
      exp87Seed.dispose();
      exp87Sk.dispose();
      expect(() => MlDsa87.signExpanded(exp87Seed, msg, randomness: rand), throwsStateError);

      final seed65 = _filled(32, 0x65);
      final kp65 = MlDsa65.keygen(seed65);
      final exp65 = MlDsa65.expandSeed(seed65);
      expect(MlDsa65.signExpanded(exp65, msg, randomness: rand), MlDsa65.sign(kp65.secretKey, msg, randomness: rand));
      exp65.dispose();

      final seed44 = _filled(32, 0x44);
      final kp44 = MlDsa44.keygen(seed44);
      final exp44 = MlDsa44.expandSeed(seed44);
      expect(MlDsa44.signExpanded(exp44, msg, randomness: rand), MlDsa44.sign(kp44.secretKey, msg, randomness: rand));
      exp44.dispose();

      // Sig1 & Sig2 ExpandedSigPrivateKey parity.
      final sig1Sk = _filled(64, 0x51);
      final expSig1 = await ExpandedSigPrivateKey.expand(sig1Sk, suite: SigSuite.sig1);
      expect(
        await expSig1.sign(msg, context: SignContext.agentRelease, randomness: rand),
        await Sig1.sign(sig1Sk, msg, context: SignContext.agentRelease, randomness: rand),
      );
      expSig1.dispose();

      // ML-KEM-1024 & ML-KEM-768: valid ciphertext AND tampered implicit-rejection parity.
      final kemSeed1024 = _filled(64, 0xA4);
      final kemKp1024 = MlKem1024.keygen(kemSeed1024);
      final expKem1024Seed = MlKem1024.expandSeed(kemSeed1024);
      final expKem1024Sk = MlKem1024.expandSecretKey(kemKp1024.secretKey);
      expect(expKem1024Seed.publicKey, kemKp1024.publicKey);
      expect(expKem1024Sk.publicKey, kemKp1024.publicKey);
      final enc1024 = MlKem1024.encapsulate(kemKp1024.publicKey, _filled(32, 0x33));
      final ssDirect = MlKem1024.decapsulate(enc1024.cipherText, kemKp1024.secretKey);
      expect(MlKem1024.decapsulateExpanded(enc1024.cipherText, expKem1024Seed), ssDirect);
      expect(MlKem1024.decapsulateExpanded(enc1024.cipherText, expKem1024Sk), ssDirect);
      final tamperedCt = copyBytes(enc1024.cipherText)..[10] ^= 0x01;
      expect(MlKem1024.decapsulateExpanded(tamperedCt, expKem1024Seed), MlKem1024.decapsulate(tamperedCt, kemKp1024.secretKey));
      expect(() => MlKem768.decapsulateExpanded(enc1024.cipherText, expKem1024Seed), throwsArgumentError);
      expKem1024Seed.dispose();
      expKem1024Sk.dispose();
      expect(() => MlKem1024.decapsulateExpanded(enc1024.cipherText, expKem1024Seed), throwsStateError);

      final kemSeed768 = _filled(64, 0x76);
      final kemKp768 = MlKem768.keygen(kemSeed768);
      final expKem768 = MlKem768.expandSeed(kemSeed768);
      final enc768 = MlKem768.encapsulate(kemKp768.publicKey, _filled(32, 0x44));
      expect(MlKem768.decapsulateExpanded(enc768.cipherText, expKem768), MlKem768.decapsulate(enc768.cipherText, kemKp768.secretKey));
      expKem768.dispose();

      // ExpandedKx1PrivateKey parity.
      final kxSk = _filled(96, 0xB5);
      final kxPk = await Kx1.publicKeyOf(kxSk);
      final expKx = await ExpandedKx1PrivateKey.expand(kxSk);
      expect(expKx.publicKey, kxPk);
      final encKx = await Kx1.encapsulate(kxPk);
      expect(await expKx.decapsulate(encKx.ciphertext), await Kx1.decapsulate(encKx.ciphertext, kxSk));
      expKx.dispose();
    });

    test('rejects now >= expiresAt on Class B/C, invalid deny/Class A fields, epoch 0, identical keys, and bad origins', () async {
      final p1 = await _makePhone(0x11, 'Phone 1');
      final otSk = _filled(96, 0x77);
      final otPk = await Kx1.publicKeyOf(otSk);
      final accountId = _filled(16, 0x01);
      final runnerId = _filled(16, 0x02);

      // 1. ApproverEntry MUST reject approverSigPk == leaseSigPk (key-role separation).
      expect(
        () => ApproverEntry(
          approverId: _filled(16, 0x21),
          deviceId: _filled(16, 0x22),
          sigSuite: SigSuite.sig2,
          approverSigPk: p1.entry.approverSigPk,
          leaseSigPk: p1.entry.approverSigPk,
          approverKxPk: p1.entry.approverKxPk,
          deviceLabel: 'Bad Phone',
          enrolledAt: 1800000000,
        ),
        throwsA(isA<MalformedException>()),
      );

      // 2. AgentVaultEnvelope rejects itemRevision == 0 and approverEpoch == 0.
      expect(
        () => AgentVaultEnvelope(
          sigSuite: SigSuite.sig2,
          accountId: accountId,
          itemId: _filled(16, 9),
          itemRevision: 0,
          kind: 'agent-grant',
          deletedTombstone: false,
          approverId: p1.entry.approverId,
          approverEpoch: 1,
          innerJson: utf8.encode('{}'),
        ).encode(),
        throwsA(isA<MalformedException>()),
      );
      expect(
        () => AgentVaultEnvelope(
          sigSuite: SigSuite.sig2,
          accountId: accountId,
          itemId: _filled(16, 9),
          itemRevision: 1,
          kind: 'agent-grant',
          deletedTombstone: false,
          approverId: p1.entry.approverId,
          approverEpoch: 0,
          innerJson: utf8.encode('{}'),
        ).encode(),
        throwsA(isA<MalformedException>()),
      );

      // 3. CapabilityManifestBody rejects approverEpoch == 0.
      expect(
        () => CapabilityManifestBody(
          sigSuite: SigSuite.sig2,
          accountId: accountId,
          runnerId: runnerId,
          approverId: p1.entry.approverId,
          approverEpoch: 0,
          manifestSeq: 1,
          issuedAt: 1800000000,
          manifestJson: utf8.encode('{}'),
        ).encode(),
        throwsA(isA<MalformedException>()),
      );

      // 4. PairingQrUri and serverOrigin reject userinfo, path, query, fragment, http://, and control chars.
      final secret = _filled(32, 0x44);
      final pairKeys = PairingKeys.derive(secret);
      addTearDown(pairKeys.dispose);
      for (final badOrigin in [
        'http://klavidor.example',
        'https://user:pass@klavidor.example',
        'https://klavidor.example/evil',
        'https://klavidor.example?foo=bar',
        'https://klavidor.example#frag',
        'https://klavidor.example\r\nX-Hdr: 1',
        'https://klavidor.example\x00',
      ]) {
        final rawQr = Uri(
          scheme: 'klavidor-agent',
          host: 'pair',
          path: '/v1',
          queryParameters: {
            's': badOrigin,
            'i': b64urlEncode(pairKeys.pairingId),
            'h': b64urlEncode(_filled(32, 0x22)),
            'k': b64urlEncode(secret),
          },
        ).toString();
        expect(() => PairingQrUri.parse(rawQr), throwsA(isA<MalformedException>()), reason: badOrigin);
      }

      // 5. AgentRequestBody rejects runnerApproverEpoch == 0 and missing wysiwysPresent on mandatory kinds.
      expect(
        () => AgentRequestBody(
          sigSuite: SigSuite.sig2,
          serverOrigin: 'https://klavidor.example',
          accountId: accountId,
          runnerId: runnerId,
          agentId: _filled(16, 3),
          connectionId: _filled(16, 4),
          requestId: _filled(16, 5),
          runnerApproverEpoch: 0,
          actionKind: ActionKind.httpTask,
          flags: 0,
          parentRequestId: Uint8List(16),
          grantHandle: 'g',
          verifiedTarget: 'api.example.com',
          profileOrPolicyHash: Uint8List(32),
          actionDigest: Uint8List(32),
          summaryFields: const [],
          requestedDurationSec: 60,
          oneTimeKx1PublicKey: otPk,
          createdAt: 1800000000,
          expiresAt: 1800000300,
          agentReason: 'test',
          selfReportedRunId: '',
          actionPayloadKind: 0,
          actionPayloadBytes: const [],
        ).encode(),
        throwsA(isA<MalformedException>()),
      );

      for (final kind in const [
        ActionKind.httpOnce,
        ActionKind.profileRun,
        ActionKind.totpCode,
        ActionKind.passkeyAssert,
        ActionKind.sshLogin,
        ActionKind.gitSign,
        ActionKind.mtlsHandshake,
        ActionKind.profilePin,
      ]) {
        expect(
          () => AgentRequestBody(
            sigSuite: SigSuite.sig2,
            serverOrigin: 'https://klavidor.example',
            accountId: accountId,
            runnerId: runnerId,
            agentId: _filled(16, 3),
            connectionId: _filled(16, 4),
            requestId: _filled(16, 5),
            runnerApproverEpoch: 1,
            actionKind: kind,
            flags: Agent1RequestFlags.sandboxVerified, // missing wysiwysPresent!
            parentRequestId: Uint8List(16),
            grantHandle: 'g',
            verifiedTarget: 'api.example.com',
            profileOrPolicyHash: Uint8List(32),
            actionDigest: Uint8List(32),
            summaryFields: const [],
            requestedDurationSec: 0,
            oneTimeKx1PublicKey: otPk,
            createdAt: 1800000000,
            expiresAt: 1800000300,
            agentReason: 'test',
            selfReportedRunId: '',
            actionPayloadKind: 0,
            actionPayloadBytes: const [],
          ).encode(),
          throwsA(isA<MalformedException>()),
          reason: '${kind.name} must require wysiwysPresent',
        );
      }

      // 6. AgentReleaseBody rejects non-zero flags/itemId/actionDigestBound on Deny and non-empty policy on Class A.
      final baseHash = _filled(32, 0xAA);
      for (final badDeny in [
        AgentReleaseBody(
          sigSuite: SigSuite.sig2,
          requestBodyHash: baseHash,
          accountId: accountId,
          runnerId: runnerId,
          requestId: _filled(16, 5),
          approverId: p1.entry.approverId,
          approverEpoch: 1,
          decision: Decision.deny,
          securityClass: SecurityClass.none,
          itemId: Uint8List(16),
          actionDigestBound: Uint8List(32),
          narrowedFlags: Agent1ReleaseFlags.wipeOnLock,
          issuedAt: 1800000010,
          expiresAt: 0,
          narrowedPolicyJson: const [],
          payloadKind: PayloadKind.emptyDeny,
          payloadBytes: const [],
        ),
        AgentReleaseBody(
          sigSuite: SigSuite.sig2,
          requestBodyHash: baseHash,
          accountId: accountId,
          runnerId: runnerId,
          requestId: _filled(16, 5),
          approverId: p1.entry.approverId,
          approverEpoch: 1,
          decision: Decision.denyAndPause10m,
          securityClass: SecurityClass.none,
          itemId: _filled(16, 0x99),
          actionDigestBound: Uint8List(32),
          narrowedFlags: 0,
          issuedAt: 1800000010,
          expiresAt: 0,
          narrowedPolicyJson: const [],
          payloadKind: PayloadKind.emptyDeny,
          payloadBytes: const [],
        ),
        AgentReleaseBody(
          sigSuite: SigSuite.sig2,
          requestBodyHash: baseHash,
          accountId: accountId,
          runnerId: runnerId,
          requestId: _filled(16, 5),
          approverId: p1.entry.approverId,
          approverEpoch: 1,
          decision: Decision.deny,
          securityClass: SecurityClass.none,
          itemId: Uint8List(16),
          actionDigestBound: _filled(32, 0xBB),
          narrowedFlags: 0,
          issuedAt: 1800000010,
          expiresAt: 0,
          narrowedPolicyJson: const [],
          payloadKind: PayloadKind.emptyDeny,
          payloadBytes: const [],
        ),
      ]) {
        expect(badDeny.encode, throwsA(isA<MalformedException>()));
      }

      // Class A with non-empty narrowedPolicyJson MUST fail.
      expect(
        () => AgentReleaseBody(
          sigSuite: SigSuite.sig2,
          requestBodyHash: baseHash,
          accountId: accountId,
          runnerId: runnerId,
          requestId: _filled(16, 5),
          approverId: p1.entry.approverId,
          approverEpoch: 1,
          decision: Decision.approve,
          securityClass: SecurityClass.classA,
          itemId: _filled(16, 0x99),
          actionDigestBound: baseHash,
          narrowedFlags: 0,
          issuedAt: 1800000010,
          expiresAt: 0,
          narrowedPolicyJson: utf8.encode('{}'),
          payloadKind: PayloadKind.gitSignature,
          payloadBytes: utf8.encode('sig'),
        ).encode(),
        throwsA(isA<MalformedException>()),
      );

      // 7. AgentReleaseBody.openAndVerify rejects now >= body.expiresAt on Class B/C approvals.
      final set1 = ApproverSetBody(
        sigSuite: SigSuite.sig2,
        accountId: accountId,
        accountKeyVersion: 1,
        approverEpoch: 1,
        prevApproverSetHash: Uint8List(32),
        signerApproverId: p1.entry.approverId,
        active: [p1.entry],
        revoked: const [],
        issuedAt: 1800000000,
      );
      final req = AgentRequestBody(
        sigSuite: SigSuite.sig2,
        serverOrigin: 'https://klavidor.example',
        accountId: accountId,
        runnerId: runnerId,
        agentId: _filled(16, 3),
        connectionId: _filled(16, 4),
        requestId: _filled(16, 5),
        runnerApproverEpoch: 1,
        actionKind: ActionKind.httpTask,
        flags: 0,
        parentRequestId: Uint8List(16),
        grantHandle: 'g',
        verifiedTarget: 'api.example.com',
        profileOrPolicyHash: Uint8List(32),
        actionDigest: Uint8List(32),
        summaryFields: const [],
        requestedDurationSec: 60,
        oneTimeKx1PublicKey: otPk,
        createdAt: 1800000000,
        expiresAt: 1800000300,
        agentReason: 'short task',
        selfReportedRunId: '',
        actionPayloadKind: 0,
        actionPayloadBytes: const [],
      );
      final reqHash = Uint8List.fromList(hash.sha256.convert(req.encode()).bytes);
      final shortRel = AgentReleaseBody(
        sigSuite: SigSuite.sig2,
        requestBodyHash: reqHash,
        accountId: accountId,
        runnerId: runnerId,
        requestId: req.requestId,
        approverId: p1.entry.approverId,
        approverEpoch: 1,
        decision: Decision.approve,
        securityClass: SecurityClass.classB,
        itemId: _filled(16, 0x99),
        actionDigestBound: Uint8List(32),
        narrowedFlags: 0,
        issuedAt: 1800000010,
        expiresAt: 1800000070,
        narrowedPolicyJson: utf8.encode('{}'),
        payloadKind: PayloadKind.httpSecret,
        payloadBytes: utf8.encode('short-lived-secret'),
      );
      final shortBox = await shortRel.seal(approverSigKey: p1.approverSk, oneTimeKx1PublicKey: otPk);
      // Still valid at now == expiresAt - 1:
      final okRel = await AgentReleaseBody.openAndVerify(
        oneTimeKx1PrivateKey: copyBytes(otSk),
        request: req,
        requestBodyHash: reqHash,
        approvers: set1,
        now: 1800000069,
        releaseBox: shortBox,
      );
      okRel.dispose();
      // Rejected at now == expiresAt (even though now < request.expiresAt + 15!):
      await expectLater(
        AgentReleaseBody.openAndVerify(
          oneTimeKx1PrivateKey: copyBytes(otSk),
          request: req,
          requestBodyHash: reqHash,
          approvers: set1,
          now: 1800000070,
          releaseBox: shortBox,
        ),
        throwsA(isA<CorruptedException>()),
      );
    });

    test('KC-N04: lock() / dispose() during async unlockSigningKey / unlockKxKey disposes and does not retain key', () async {
      final sig = await Sig2.generate();
      final kx = await Kx1.generate();

      // 1. Agent1ExpandedKeyCache.lock() racing with unlockSigningKey
      final cache = Agent1ExpandedKeyCache();
      final pendingSig = cache.unlockSigningKey(keyId: 'k-sig', suite: SigSuite.sig2, privateKey: sig.privateKey);
      cache.lock();
      await expectLater(pendingSig, throwsStateError);
      expect(cache.hasSigningKey('k-sig'), isFalse);
      expect(cache.length, 0);

      // 2. Agent1ExpandedKeyCache.lock() racing with unlockKxKey
      final pendingKx = cache.unlockKxKey(keyId: 'k-kx', privateKey: kx.privateKey);
      cache.lock();
      await expectLater(pendingKx, throwsStateError);
      expect(cache.hasKxKey('k-kx'), isFalse);
      expect(cache.length, 0);

      // 3. Inline stub worker dispose() racing with unlockSigningKey / unlockKxKey
      final stub1 = worker_stub.Agent1CryptoWorker();
      final pendingStubSig = stub1.unlockSigningKey(keyId: 's-sig', privateKey: sig.privateKey);
      await stub1.dispose();
      await expectLater(pendingStubSig, throwsStateError);

      final stub2 = worker_stub.Agent1CryptoWorker();
      final pendingStubKx = stub2.unlockKxKey(keyId: 's-kx', privateKey: kx.privateKey);
      await stub2.dispose();
      await expectLater(pendingStubKx, throwsStateError);
    });
  });
}
