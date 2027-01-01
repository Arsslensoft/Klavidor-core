@TestOn('vm')
library;

// A new device's side of an approval: nothing says who sealed the root key, so the account is handed out only after the
// person typed the four groups of its fingerprint the device picked.
import 'package:klavidor_core/crypto/account/sealed_box.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_approvals.dart';
import 'package:klavidor_core/features/sync/klavidor/km_auth_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_dpop.dart';
import 'package:klavidor_core/features/sync/klavidor/km_marks.dart';
import 'package:klavidor_core/features/sync/klavidor/km_signin.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';

final _words = List.generate(7776, (i) => 'word$i');

/// A device whose storage takes nothing any more.
class _FullMarks extends MemoryKmMarks {
  @override
  Future<void> saveKeyMark(String accountId, KmKeyMark mark) async => throw StateError('storage is full');
}

/// A new device whose request an open device has approved.
Future<({FakeKlavidorAccountServer server, KmTestAccount account, KmApprovalCompare compare})> _approved({KmMarks? marks}) async {
  final account = await KmTestAccount.create('00000000-0000-4000-8000-000000000001');
  final server = FakeKlavidorAccountServer(userId: account.userId)
    ..material = account.material()
    ..approvalWords = _words;
  final signIn = KmSignIn(
    api: KmApi(server.client, proofs: KmDpop(SoftwareDeviceKey.generate())),
    server: FakeKlavidorServer.url,
    device: const KmDeviceInfo(name: 'Klavidor on Pixel 9', kind: 'kemlock-android'),
    opaque: FakeKmOpaque(),
    deviceKey: const {'protection': 'software'},
    argon2: cheapArgon2,
    marks: marks,
  );
  final flow = KmApprovalFlow(signIn, words: _words, delay: (_) async {});
  await flow.start('me@example.com');
  final asked = server.approvals[flow.requestId]!;
  asked.sealedKey = await sealBox(
    asked.publicKey,
    account.root,
    context: SealContext.deviceApproval,
    aad: approvalAad(account.userId, asked.id),
  );
  asked.status = 'approved';
  final outcome = await flow.wait();
  return (server: server, account: account, compare: (outcome as KmApproved).compare);
}

List<String> _typed(KmApprovalCompare compare) => [for (final group in compare.asked) compare.fingerprint.split(' ')[group - 1]];

void main() {
  test('the account is handed out for the four groups of its fingerprint the device asks for', () async {
    final (:server, :account, :compare) = await _approved();
    expect(compare.fingerprint.split(' '), hasLength(12));
    expect(compare.asked, hasLength(4));
    expect(compare.asked, [...compare.asked.toSet()]..sort(), reason: 'distinct, in ascending order');
    expect(compare.asked, everyElement(inInclusiveRange(1, 12)));

    final signedIn = await compare.confirm(_typed(compare));

    expect(signedIn.account!.rootKey, account.root);
    expect(signedIn.session.userId, account.userId);
    expect(server.signedOut, isEmpty);
  });

  for (final wrong in [0, 1, 2, 3]) {
    test('a wrong digit in group ${wrong + 1} of the four ends the session and nothing is handed out', () async {
      final (:server, account: _, :compare) = await _approved();
      final typed = _typed(compare);
      typed[wrong] = typed[wrong] == '00000' ? '00001' : '00000';

      await expectLater(
        compare.confirm(typed),
        throwsA(isA<KmApprovalError>().having((e) => e.issue, 'issue', KmApprovalIssue.fingerprintMismatch)),
      );

      expect(server.signedOut, hasLength(1));
      await expectLater(compare.confirm(_typed(compare)), throwsStateError, reason: 'one answer only');
    });
  }

  test('three of the four groups are not enough', () async {
    final (server: _, account: _, :compare) = await _approved();

    await expectLater(compare.confirm(_typed(compare).sublist(0, 3)), throwsA(isA<KmApprovalError>()));
  });

  test('the groups asked for are picked anew each time', () async {
    final seen = <String>{};
    for (var i = 0; i < 8; i++) {
      seen.add((await _approved()).compare.asked.join(','));
    }
    expect(seen.length, greaterThan(1));
  });

  test('turning it down ends the session once', () async {
    final (:server, account: _, :compare) = await _approved();

    await compare.reject();
    await compare.reject();

    expect(server.signedOut, hasLength(1));
  });

  test('a device that can’t remember the account’s keys hands out nothing and ends the session', () async {
    final (:server, account: _, :compare) = await _approved(marks: _FullMarks());

    await expectLater(compare.confirm(_typed(compare)), throwsStateError);

    expect(server.signedOut, hasLength(1));
  });
}
