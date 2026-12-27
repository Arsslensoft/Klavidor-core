@TestOn('vm')
library;

import 'dart:typed_data';

import 'package:kemlock_core/crypto/account/agent1.dart';
import 'package:kemlock_core/crypto/account/encoding.dart';
import 'package:kemlock_core/crypto/account/kx1.dart';
import 'package:kemlock_core/crypto/account/sig2.dart';
import 'package:kemlock_core/crypto/bytes.dart' show constantTimeEquals, randomBytes;
import 'package:test/test.dart';

void main() {
  late Agent1CryptoWorker worker;

  setUp(() {
    worker = Agent1CryptoWorker();
  });

  tearDown(() async {
    await worker.dispose();
  });

  test('runs generateApproverKeys, ApproverSet verification, enroll-phone, and RunnerPairCommit off-isolate', () async {
    final keys1 = await worker.generateApproverKeys();
    final keys2 = await worker.generateApproverKeys();
    expect(keys1.approverSigSk.length, Sig2.privateKeyLength);
    expect(keys1.approverSigPk.length, Sig2.publicKeyLength);
    expect(keys1.leaseSigSk.length, Sig2.privateKeyLength);
    expect(keys1.approverKxSk.length, Kx1.privateKeyLength);
    expect(keys1.approverKxPk.length, Kx1.publicKeyLength);

    final accountId = randomBytes(16);
    final id1 = Uint8List(16)..[0] = 0x01;
    final id2 = Uint8List(16)..[0] = 0x02;
    final entry1 = ApproverEntry(
      approverId: id1,
      deviceId: randomBytes(16),
      sigSuite: SigSuite.sig2,
      approverSigPk: keys1.approverSigPk,
      leaseSigPk: keys1.leaseSigPk,
      approverKxPk: keys1.approverKxPk,
      deviceLabel: 'Phone 1',
      enrolledAt: 1800000000,
    );
    final entry2 = ApproverEntry(
      approverId: id2,
      deviceId: randomBytes(16),
      sigSuite: SigSuite.sig2,
      approverSigPk: keys2.approverSigPk,
      leaseSigPk: keys2.leaseSigPk,
      approverKxPk: keys2.approverKxPk,
      deviceLabel: 'Phone 2',
      enrolledAt: 1800000010,
    );

    // 1) verifyInitialApproverSet
    final body1 = ApproverSetBody(
      sigSuite: SigSuite.sig2,
      accountId: accountId,
      accountKeyVersion: 1,
      approverEpoch: 1,
      prevApproverSetHash: Uint8List(32),
      signerApproverId: id1,
      active: [entry1],
      revoked: const [],
      issuedAt: 1800000000,
    );
    final signed1 = await body1.sign(keys1.approverSigSk);
    final v1 = await worker.verifyInitialApproverSet(signed1);
    expect(v1.body, body1);

    // 2) signEnrollCandidate & verifyEnrollCandidate
    final enrollKeys = EnrollPhoneKeys.derive(randomBytes(32));
    final signedCand = await worker.signEnrollCandidate(
      entry: entry2,
      candidateApproverSk: keys2.approverSigSk,
      kEnroll: enrollKeys.kEnroll,
    );
    final verifiedCand = await worker.verifyEnrollCandidate(
      entryBytes: signedCand.entryBytes,
      signature: signedCand.signature,
      mac: signedCand.mac,
      kEnroll: enrollKeys.kEnroll,
      expectedPkHash: approverPkHash(entry2),
    );
    expect(verifiedCand, entry2);

    // 3) verifyNextApproverSet
    final body2 = ApproverSetBody(
      sigSuite: SigSuite.sig2,
      accountId: accountId,
      accountKeyVersion: 1,
      approverEpoch: 2,
      prevApproverSetHash: v1.bodyHash,
      signerApproverId: id1,
      active: [entry1, entry2],
      revoked: const [],
      issuedAt: 1800000020,
    );
    final signed2 = await body2.sign(keys1.approverSigSk);
    final v2 = await worker.verifyNextApproverSet(current: v1.body, currentHash: v1.bodyHash, nextSigned: signed2);
    expect(v2.body, body2);

    // 4) verifyRunnerPairCommit
    final runnerSig = await Sig2.generate();
    final runnerKx = await Kx1.generate();
    final pairKeys = PairingKeys.derive(randomBytes(32));
    final commitBody = RunnerPairCommitBody(
      sigSuite: SigSuite.sig2,
      serverOrigin: 'https://vault.example.com',
      pairingId: pairKeys.pairingId,
      accountId: accountId,
      runnerId: randomBytes(16),
      runnerSigPk: runnerSig.publicKey,
      runnerKxPk: runnerKx.publicKey,
      dpopJwkJson: '{"crv":"P-256","kty":"EC","x":"abc","y":"def"}',
      runnerHostname: 'workstation',
      osSummary: 'Fedora',
      phoneBindingHash: randomBytes(32),
      issuedAt: 1800000030,
    );
    final signedCommit = await commitBody.signAndMac(
      runnerSigKey: runnerSig.privateKey,
      kPairRunner: pairKeys.kPairRunner,
    );
    final verifiedCommit = await worker.verifyRunnerPairCommit(
      bodyBytes: signedCommit.bodyBytes,
      runnerSig: signedCommit.signature,
      runnerMac: signedCommit.mac,
      kPairRunner: pairKeys.kPairRunner,
    );
    expect(constantTimeEquals(verifiedCommit.runnerId, commitBody.runnerId), isTrue);

    enrollKeys.dispose();
    pairKeys.dispose();
    wipe(keys1.approverSigSk);
    wipe(keys1.leaseSigSk);
    wipe(keys1.approverKxSk);
    wipe(keys2.approverSigSk);
    wipe(keys2.leaseSigSk);
    wipe(keys2.approverKxSk);
  });
}
