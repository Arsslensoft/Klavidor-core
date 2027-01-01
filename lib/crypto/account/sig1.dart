// `sig1`, the hybrid signing key of `docs/crypto.md`: ML-DSA-65 and Ed25519,
// both of which must verify.
//
//   public key   ML-DSA-65 public key (1952) || Ed25519 public key (32)    1984 bytes
//   private key  ML-DSA-65 seed xi (32) || Ed25519 seed (32)                 64 bytes
//   signed       m' = "kemlock/v1/sig1" || lp(context) || lp(message)
//   signature    ML-DSA-65.Sign(sk_m, m', ctx = empty) (3309) || Ed25519.Sign(sk_e, m') (64)
//                                                                          3373 bytes
//
// ML-DSA signing is hedged unless fixed randomness is passed, and verifiers
// accept both. The context is a label such as "bundle" or "manifest"; a
// signature made under one does not verify under another.
//
// ML-DSA is the platform's (ml_dsa_provider.dart): the Dart code, which is not
// constant-time, unless the platform has a better one. Ed25519 is
// `package:cryptography`'s.

library;

import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;

import '../bytes.dart';
import '../ml_dsa.dart';
import '../ml_dsa_provider.dart';
import 'ed25519_scalar.dart';
import 'encoding.dart';

/// The contexts `crypto.md` names for `sig1`.
abstract final class SignContext {
  /// A key bundle, signed by its own account.
  static const bundle = 'bundle';

  /// A signed manifest.
  static const manifest = 'manifest';

  /// A member confirmation, signed by whoever compared the member's fingerprint (confirm.dart).
  static const confirm = 'confirm';

  /// An entry of a space's chain, signed by the member who made it (features/spaces/space_chain.dart).
  // server: to confirm
  // crypto.md doesn't list this context yet.
  static const spaceChain = 'space-chain';

  /// An `opaque2` server static `kx1` public key pinned by the server's `sig2` identity key.
  static const opaque2ServerKey = 'opaque2-server-key';

  /// One write of a `kem1` item, signed by the writing account (item_write.dart).
  static const itemWrite = 'item-write';

  /// A proof of holding the account's keys, for a first password (first_password.dart).
  static const firstPassword = 'first-password';

  /// `agent1`: signing an `ApproverSetBody` (`approver_sig`).
  static const agentApproverSet = 'agent-approver-set';

  /// `agent1`: phone-to-phone approver enrollment (`agent1/enroll-phone`).
  static const agentEnrollPhone = 'agent-enroll-phone';

  /// `agent1`: signing `PhonePairInitBody` by the enrolling phone.
  static const agentPairPhone = 'agent-pair-phone';

  /// `agent1`: signing `RunnerPairCommitBody` by the pairing runner.
  static const agentPairRunner = 'agent-pair-runner';

  /// `agent1`: signing `AgentRequestBody` by the runner.
  static const agentRequest = 'agent-request';

  /// `agent1`: signing `AgentReleaseBody` by the approving phone.
  static const agentRelease = 'agent-release';

  /// `agent1`: signing `AgentNoticeBody` (`Cancel`/`Result`/`HumanRequired`) by the runner.
  static const agentNotice = 'agent-notice';

  /// `agent1`: signing `RunnerControlBody` (`AgentStop`/`LeaseRefresh`) by `lease_sig` or `approver_sig`.
  static const agentControlLease = 'agent-control-lease';

  /// `agent1`: signing `RunnerControlBody` (`AgentUnpause`) by `approver_sig` only.
  static const agentControlAdmin = 'agent-control-admin';

  /// `agent1`: signing `CapabilityManifestBody` by `approver_sig`.
  static const agentManifest = 'agent-manifest';

  /// `agent1`: signing inner phone-authenticated `agent-*` `kem1` vault item envelopes.
  static const agentVaultState = 'agent-vault-state';

  /// `agent1`: checkpoint-signing immutable batched `AuditReceipt` chunks.
  static const agentReceiptBatch = 'agent-receipt-batch';
}

abstract final class Sig1 {
  static const publicKeyLength = 1984;
  static const privateKeyLength = 64;
  static const signatureLength = 3373;

  static const _mlDsaPublic = MlDsa65.publicKeyLength; // 1952
  static const _mlDsaSignature = MlDsa65.signatureLength; // 3309

  /// A key pair from the 64-byte [privateKey], or from 64 fresh random bytes.
  /// The caller owns and should wipe the returned private key.
  static Future<({Uint8List publicKey, Uint8List privateKey})> generate([Uint8List? privateKey]) async {
    final sk = copyBytes(requireLength(privateKey ?? randomBytes(privateKeyLength), privateKeyLength, 'a sig1 private key'));
    return (publicKey: await publicKeyOf(sk), privateKey: sk);
  }

  /// The 1984-byte public key of the 64-byte [privateKey].
  static Future<Uint8List> publicKeyOf(Uint8List privateKey) async {
    requireLength(privateKey, privateKeyLength, 'a sig1 private key');
    final mlDsaPublicKey = mlDsa.publicKeyFromSeed(MlDsaLevel.l65, Uint8List.sublistView(privateKey, 0, 32));
    final ed = await c.Ed25519().newKeyPairFromSeed(privateKey.sublist(32, 64));
    return concatBytes([mlDsaPublicKey, (await ed.extractPublicKey()).bytes]);
  }

  /// The 3373-byte signature of [message] under [privateKey] in [context].
  /// [randomness] (32 bytes) is for ML-DSA's hedging, fresh unless given; fix
  /// it only for known-answer tests.
  static Future<Uint8List> sign(Uint8List privateKey, List<int> message, {required String context, Uint8List? randomness}) async =>
      (await signAll(privateKey, [message], context: context, randomness: randomness)).single;

  /// [sign] for several messages under one key, which the key pair is expanded from once.
  static Future<List<Uint8List>> signAll(
    Uint8List privateKey,
    List<List<int>> messages, {
    required String context,
    Uint8List? randomness,
  }) async {
    requireLength(privateKey, privateKeyLength, 'a sig1 private key');
    final mlDsaKey = mlDsa.expand(MlDsaLevel.l65, Uint8List.sublistView(privateKey, 0, 32));
    try {
      final ed = c.Ed25519();
      final pair = await ed.newKeyPairFromSeed(privateKey.sublist(32, 64));
      final signatures = <Uint8List>[];
      for (final message in messages) {
        final signed = _signedMessage(context, message);
        final mlDsaSignature = mlDsaKey.sign(signed, randomness: randomness);
        final edSignature = (await ed.sign(signed, keyPair: pair)).bytes;
        signatures.add(concatBytes([mlDsaSignature, edSignature]));
      }
      return signatures;
    } finally {
      mlDsaKey.dispose();
    }
  }

  /// Whether [signature] signs [message] in [context] under [publicKey]:
  /// true only when both the ML-DSA-65 and the Ed25519 half verify over the
  /// same `m'`, the Ed25519 half by the strict rule of [passesEd25519Rule]. A public key or signature of the wrong length is a
  /// [MalformedException]; one that does not verify is false.
  static Future<bool> verify(Uint8List publicKey, List<int> message, Uint8List signature, {required String context}) async {
    requireLength(publicKey, publicKeyLength, 'a sig1 public key');
    requireLength(signature, signatureLength, 'a sig1 signature');
    // The Ed25519 half by one rule, as sig2's and every other implementation's
    if (!passesEd25519Rule(Uint8List.sublistView(publicKey, _mlDsaPublic), Uint8List.sublistView(signature, _mlDsaSignature))) {
      return false;
    }
    final signed = _signedMessage(context, message);
    final mlDsaOk = mlDsa.verify(
      MlDsaLevel.l65,
      Uint8List.sublistView(publicKey, 0, _mlDsaPublic),
      signed,
      Uint8List.sublistView(signature, 0, _mlDsaSignature),
    );
    final edOk = await c.Ed25519().verify(
      signed,
      signature: c.Signature(
        signature.sublist(_mlDsaSignature),
        publicKey: c.SimplePublicKey(publicKey.sublist(_mlDsaPublic), type: c.KeyPairType.ed25519),
      ),
    );
    return mlDsaOk & edOk;
  }
}

/// `m' = "kemlock/v1/sig1" || lp(context) || lp(message)`.
Uint8List _signedMessage(String context, List<int> message) {
  if (context.isEmpty) throw ArgumentError.value(context, 'context', 'must not be empty');
  return concatBytes([label('kemlock/v1/sig1'), lp(label(context)), lp(message)]);
}
