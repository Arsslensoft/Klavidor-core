@TestOn('vm')
library;

// The approving device asks for the five words read from the new device, takes a fresh proof where the server wants one,
// and a new device answers its account's second step before it gets the account.
import 'dart:io' show HttpDate;
import 'dart:typed_data';

import 'package:klavidor_core/crypto/account/sealed_box.dart';
import 'package:klavidor_core/crypto/account/secret_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_account_changes.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_approvals.dart';
import 'package:klavidor_core/features/sync/klavidor/km_auth_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_dpop.dart';
import 'package:klavidor_core/features/sync/klavidor/km_fresh_proof.dart';
import 'package:klavidor_core/features/sync/klavidor/km_marks.dart';
import 'package:klavidor_core/features/sync/klavidor/km_phrase.dart';
import 'package:klavidor_core/features/sync/klavidor/km_signin.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';

const _userId = '00000000-0000-4000-8000-000000000001';
const _password = 'correct horse battery staple';

final _words = List.generate(7776, (i) => 'word$i');

late KmTestAccount _account;

KmSignIn _signInTo(FakeKlavidorAccountServer server, {KmMarks? marks, KmDpop? proofs}) => KmSignIn(
  api: KmApi(server.client, proofs: proofs ?? KmDpop(SoftwareDeviceKey.generate())),
  server: FakeKlavidorServer.url,
  device: const KmDeviceInfo(name: 'Klavidor on Pixel 9', kind: 'kemlock-android'),
  opaque: FakeKmOpaque(),
  deviceKey: const {'protection': 'software'},
  marks: marks,
  argon2: cheapArgon2,
);

/// An open, signed-in device and a new one that asked it.
Future<({FakeKlavidorAccountServer server, KmApprovals approvals, KmConnection connection, KmApprovalFlow flow, String phrase})> _asked({
  List<String> features = const ['approval-proof'],
  DateTime Function()? clock,
}) async {
  final server = FakeKlavidorAccountServer(userId: _userId)..approvalWords = _words;
  server.features = [...server.features, ...features];
  await server.registerOpaque(_password, _account);
  final proofs = KmDpop(SoftwareDeviceKey.generate(), clock: clock ?? DateTime.now);
  // As the first answer of the server's would tell a device whose clock is wrong
  if (clock != null) proofs.observe(FakeKlavidorServer.url, {'date': HttpDate.format(DateTime.now())});
  final open = _signInTo(server, proofs: proofs);
  final done = await open.password('me@example.com', _password) as KmSignedIn;
  final connection = KmConnection(api: open.api, server: FakeKlavidorServer.url, session: done.session, save: (_) async {});
  final flow = KmApprovalFlow(_signInTo(server), words: _words, delay: (_) async {});
  final phrase = await flow.start('me@example.com');
  // Its own memory: every fake server numbers its requests the same way
  final approvals = KmApprovals(
    auth: open.auth,
    connection: connection,
    words: _words,
    account: done.account!,
    ownerCheck: (_) async => true,
    memory: MemoryKmApprovalMemory(),
    clock: clock ?? DateTime.now,
  );
  return (server: server, approvals: approvals, connection: connection, flow: flow, phrase: phrase);
}

const _wrong = ['nope', 'nope', 'nope', 'nope', 'nope'];

Matcher _stops(KmApprovalIssue issue) => throwsA(isA<KmApprovalError>().having((e) => e.issue, 'issue', issue));

void main() {
  setUpAll(() async => _account = await KmTestAccount.create(_userId));

  test('all five words are compared, whatever their case, accents, spacing and hyphens', () {
    const phrase = 'abacus t-shirt yo-yo drop-down zoom';
    expect(approvalWordsMatch(phrase, const [' Abacus ', 'tshirt', 'yo yo', 'DROP-DOWN', 'z\u00f3om']), isTrue);
    expect(approvalWordsMatch(phrase, const ['abacus', 'tshirt', 'yoyo', 'dropdown']), isFalse);
    expect(approvalWordsMatch(phrase, const ['t-shirt', 'abacus', 'yoyo', 'dropdown', 'zoom']), isFalse);
    expect(approvalWordsMatch(phrase, const []), isFalse);
  });

  test('a word is completed from the public list once three letters are there', () {
    const list = ['tulip', 'tumble', 'turtle', 't-shirt', 'zoom'];
    expect(approvalWordCompletions('tu', list), isEmpty);
    expect(approvalWordCompletions('TUL', list), ['tulip']);
    expect(approvalWordCompletions('tsh', list), ['t-shirt']);
    expect(approvalWordCompletions('tur', list, limit: 1), ['turtle']);
  });

  test('a name is shown only when it is plain and holds none of the words', () {
    const phrase = 'tulip anchor t-shirt mint ladle';
    expect(approvalDeviceName('  Ada’s laptop ', phrase), isNull, reason: 'not plain ASCII');
    expect(approvalDeviceName("  Ada's laptop (2) ", phrase), "Ada's laptop (2)");
    for (final name in ['Chrome tulip', 'T U L I P', 'my anc-hor', 'Tshirt', 'pilut', 'ladle9']) {
      expect(approvalDeviceName(name, phrase), isNull, reason: name);
    }
    expect(approvalDeviceName('\u0421hrome', phrase), isNull, reason: 'a look-alike letter');
  });

  test('what is remembered of a request is kept as JSON, and dropped a day later', () async {
    final first = KmApprovalSeen(keyHash: 'k', seenAt: DateTime.utc(2026, 12, 1), wrong: 2);
    expect(KmApprovalSeen.fromJson(first.toJson()).wrong, 2);
    final memory = MemoryKmApprovalMemory();
    await memory.write('account', 'one', first);
    expect((await memory.read('account', 'one'))!.wrong, 2);

    await memory.write('account', 'two', KmApprovalSeen(keyHash: 'k', seenAt: DateTime.utc(2026, 12, 3)));

    expect(await memory.read('account', 'one'), isNull);
  });

  test('look-alikes read as the letter they imitate', () {
    const phrase = 'tulip anchor t-shirt mint ladle';
    for (final name in ['tuIip', 'anch0r', 'm1nt', '1adle', 'rnint', 'tu!ip', '+shirt', '7u11p']) {
      expect(approvalDeviceName(name, phrase), isNull, reason: name);
    }
    expect(approvalDeviceName('Nour (work) 10!', phrase), 'Nour (work) 10!');
  });

  test('only a cut network and a known kind are passed on', () {
    for (final network in ['203.0.113.0/24', '2001:db8:1::/48', '0:0:0::/48']) {
      expect(approvalNetwork(network), network);
    }
    for (final other in ['203.0.113.7', '203.0.113.0/24 tulip', 'tulip anchor', '999.0.0.0/24', '2001:db8::1', '']) {
      expect(approvalNetwork(other), isEmpty, reason: other);
    }
    expect(approvalDeviceKind('kemlock-ios'), 'kemlock-ios');
    expect(approvalDeviceKind('tulip anchor'), 'other');
  });

  group('the approving device', () {
    test('lists a request by the server\'s time when its own clock is wrong, and says so', () async {
      final (:server, :approvals, connection: _, flow: _, :phrase) = await _asked(
        clock: () => DateTime.now().add(const Duration(hours: 1)),
      );

      final pending = (await approvals.pending()).single;

      expect(approvals.deviceClockWrong, isTrue);
      expect(approvals.clockSkew.inMinutes, inInclusiveRange(-61, -59));
      await approvals.approve(pending, reason: 'r', words: phraseWords(phrase), proof: const KmFreshProof.code('123456'));
      expect(server.answers.single['decision'], 'approve');
    });

    test('approves for all five words, and lists no words and no name as it was sent', () async {
      final (:server, :approvals, connection: _, flow: _, :phrase) = await _asked();
      final pending = (await approvals.pending()).single;
      expect(pending.canApprove, isTrue);
      expect(pending.deviceKind, 'kemlock-android');
      expect(pending.deviceName, 'Klavidor on Pixel 9');

      await approvals.approve(pending, reason: 'r', words: phraseWords(phrase), proof: const KmFreshProof.code('123456'));

      expect(server.answers.single['decision'], 'approve');
      expect(server.answers.single['proof'], '123456');
    });

    test('denies the request at the third wrong answer, tries kept with the request', () async {
      final (:server, :approvals, :connection, flow: _, :phrase) = await _asked();
      final pending = (await approvals.pending()).single;
      Future<void> wrong() => approvals.approve(pending, reason: 'r', words: _wrong);

      await expectLater(wrong(), throwsA(isA<KmApprovalError>().having((e) => e.triesLeft, 'left', 2)));
      // Another screen over the same memory
      final again = KmApprovals(
        auth: approvals.auth,
        connection: connection,
        words: _words,
        account: approvals.account,
        ownerCheck: (_) async => true,
        memory: approvals.memory,
      );
      expect((await again.pending()).single.triesLeft, 2);
      await expectLater(wrong(), throwsA(isA<KmApprovalError>().having((e) => e.triesLeft, 'left', 1)));
      expect(server.answers, isEmpty);
      await expectLater(wrong(), _stops(KmApprovalIssue.tooManyTries));

      expect(server.answers.single, {'decision': 'deny'});
      await expectLater(approvals.approve(pending, reason: 'r', words: phraseWords(phrase)), _stops(KmApprovalIssue.tooManyTries));
    });

    test('denies at once a request that comes back with another key', () async {
      final (:server, :approvals, connection: _, :flow, phrase: _) = await _asked();
      final first = (await approvals.pending()).single;
      final asked = server.approvals[flow.requestId]!;
      final other = Uint8List.fromList(asked.publicKey)..[asked.publicKey.length - 1] ^= 1;
      server.approvals[asked.id] = FakeApproval(
        id: asked.id,
        publicKey: other,
        jkt: asked.jkt,
        deviceName: asked.deviceName,
        createdAt: asked.createdAt,
        phrase: approvalPhrase(other, _words),
      );

      final changed = (await approvals.pending()).single;

      expect(changed.keyChanged, isTrue);
      expect(changed.canApprove, isFalse);
      expect(server.answers.single, {'decision': 'deny'});
      await expectLater(
        approvals.approve(changed, reason: 'r', words: phraseWords(approvalPhrase(other, _words))),
        _stops(KmApprovalIssue.keyChanged),
      );
      expect(server.answers.where((a) => a['decision'] == 'approve'), isEmpty);
      expect(first.keyChanged, isFalse);
      // A sheet still open on the request as first listed is told the same, not that the words were wrong
      await expectLater(
        approvals.approve(first, reason: 'r', words: phraseWords(approvalPhrase(asked.publicKey, _words))),
        _stops(KmApprovalIssue.keyChanged),
      );
    });

    test('sends no proof to a server that takes none', () async {
      final (:server, :approvals, connection: _, flow: _, :phrase) = await _asked(features: const []);
      final pending = (await approvals.pending()).single;
      expect(await approvals.needsProof(), KmProofNeed.none);

      await approvals.approve(pending, reason: 'r', words: phraseWords(phrase), proof: const KmFreshProof.code('123456'));

      expect(server.answers.single.containsKey('proof'), isFalse);
    });

    test('tells a proof to collect from an account with nothing to prove', () async {
      final (:server, :approvals, connection: _, flow: _, phrase: _) = await _asked();
      expect(await approvals.needsProof(), KmProofNeed.proof);

      server.profile = {'hasPassword': false, 'twoStep': false};
      expect(await approvals.needsProof(), KmProofNeed.recentSignIn);

      server.hasProofKey = true;
      expect(await approvals.needsProof(), KmProofNeed.proof);

      server.hasProofKey = false;
      server.profile = {'hasPassword': false, 'twoStep': true};
      expect(await approvals.needsProof(), KmProofNeed.proof);
    });

    test('says a missing proof apart from a sign-in that is too old, and the request stays', () async {
      final (:server, :approvals, connection: _, flow: _, :phrase) = await _asked();
      final pending = (await approvals.pending()).single;
      Future<void> approve() => approvals.approve(pending, reason: 'r', words: phraseWords(phrase));

      server.proofRefusal = 'proof-required';
      await expectLater(approve(), _stops(KmApprovalIssue.proofNeeded));
      server.proofRefusal = 'sign-in-again';
      await expectLater(approve(), _stops(KmApprovalIssue.signInAgain));
      server.proofRefusal = 'proof-refused';
      await expectLater(approve(), _stops(KmApprovalIssue.proofRefused));

      server.proofRefusal = null;
      await approve();
      expect(server.answers.single['decision'], 'approve');
    });
  });

  group('the other changes that take a proof', () {
    test('say sign in again apart from proof needed', () async {
      final (:server, approvals: _, :connection, flow: _, phrase: _) = await _asked(features: const ['approval-proof', 'secret-key']);
      final changes = KmAccountChanges(connection: connection, opaque: FakeKmOpaque(), argon2: cheapArgon2);
      final authApi = KmAuthApi(connection.api);
      final done = await _signInTo(server).password('me@example.com', _password) as KmSignedIn;
      Matcher account(KmAccountIssue issue) => throwsA(isA<KmAccountError>().having((e) => e.issue, 'issue', issue));

      for (final (slug, issue) in [
        ('proof-required', KmAccountIssue.proofNeeded),
        ('proof-refused', KmAccountIssue.proofRefused),
        ('sign-in-again', KmAccountIssue.signInAgain),
      ]) {
        server.proofRefusal = slug;
        await expectLater(changes.setAllowDeviceRequests(true), account(issue));
        await expectLater(changes.saveSecretKeyCopy(done.account!, KmSecretKeyV2.generate()), account(issue));
        await expectLater(
          connection.call((token) => authApi.setPasskeyPrf(connection.server, token, server.passkeyId, Uint8List(92), 1)),
          account(issue),
        );
      }
    });

    test('turning sign-in requests off sends no proof', () async {
      final (:server, approvals: _, :connection, flow: _, phrase: _) = await _asked();
      final changes = KmAccountChanges(connection: connection, opaque: FakeKmOpaque(), argon2: cheapArgon2);

      await changes.setAllowDeviceRequests(false, proof: const KmFreshProof.code('123456'));
      await changes.setAllowDeviceRequests(true, proof: const KmFreshProof.code('123456'));

      expect(server.profilePatches, [
        {'allowDeviceRequests': false},
        {'allowDeviceRequests': true, 'proof': '123456'},
      ]);
    });
  });

  test('a new device answers the second step before it gets the account', () async {
    final (:server, approvals: _, connection: _, :flow, phrase: _) = await _asked();
    final asked = server.approvals[flow.requestId]!;
    asked.sealedKey = await sealBox(
      asked.publicKey,
      _account.root,
      context: SealContext.deviceApproval,
      aad: approvalAad(_userId, asked.id),
    );
    asked.status = 'approved';
    server.secondStep = ['totp'];

    final step = await flow.wait() as KmApprovalSecondStep;

    expect(step.methods, ['totp', 'recovery']);
    await expectLater(step.answer('totp', '000000'), throwsA(anything));
    final compare = await step.answer('totp', server.totpCode);
    final done = await compare.confirm([for (final group in compare.asked) compare.fingerprint.split(' ')[group - 1]]);
    expect(done.account!.rootKey, _account.root);
    await expectLater(step.answer('totp', server.totpCode), throwsStateError);
  });
}
