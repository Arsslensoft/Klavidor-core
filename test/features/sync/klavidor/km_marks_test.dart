@TestOn('vm')
library;

// A device remembers the newest keys of an account: a server that answers older ones, or other ones under the same
// version, stops the sign-in until the person chooses.
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_auth_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_dpop.dart';
import 'package:klavidor_core/features/sync/klavidor/km_marks.dart';
import 'package:klavidor_core/features/sync/klavidor/km_signin.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';

const _userId = '00000000-0000-4000-8000-000000000001';
const _email = 'me@example.com';
const _password = 'correct horse battery';

Future<KmSignInStep> _signIn(FakeKlavidorAccountServer server, KmMarks marks) => KmSignIn(
  api: KmApi(server.client, proofs: KmDpop(SoftwareDeviceKey.generate())),
  server: FakeKlavidorServer.url,
  device: const KmDeviceInfo(name: 'Klavidor on Pixel 9', kind: 'kemlock-android'),
  opaque: FakeKmOpaque(),
  deviceKey: const {'protection': 'software'},
  marks: marks,
  argon2: cheapArgon2,
).password(_email, _password);

Future<FakeKlavidorAccountServer> _server(KmTestAccount account) async {
  final server = FakeKlavidorAccountServer(userId: _userId);
  await server.registerOpaque(_password, account);
  return server;
}

Matcher _wentBack(int known, int served) =>
    throwsA(isA<KmKeysWentBack>().having((e) => e.known.keyVersion, 'known', known).having((e) => e.served.keyVersion, 'served', served));

void main() {
  test('the keys of a sign-in are remembered, and newer ones replace them', () async {
    final marks = MemoryKmMarks();
    final first = await KmTestAccount.create(_userId);

    await _signIn(await _server(first), marks);
    expect((await marks.keyMark(_userId))!.keyVersion, 1);
    expect((await marks.keyMark(_userId))!.fingerprint, first.bundle.fingerprintDigits);

    final rotated = await KmTestAccount.create(_userId, keyVersion: 2);
    await _signIn(await _server(rotated), marks);
    expect((await marks.keyMark(_userId))!.keyVersion, 2);
    expect((await marks.keyMark(_userId))!.fingerprint, rotated.bundle.fingerprintDigits);
  });

  test('older keys stop the sign-in, until the person accepts them', () async {
    final marks = MemoryKmMarks();
    await _signIn(await _server(await KmTestAccount.create(_userId, keyVersion: 2)), marks);
    final old = await KmTestAccount.create(_userId);
    final server = await _server(old);

    KmKeysWentBack? stopped;
    try {
      await _signIn(server, marks);
    } on KmKeysWentBack catch (e) {
      stopped = e;
    }
    expect(stopped!.served.keyVersion, 1);
    expect((await marks.keyMark(_userId))!.keyVersion, 2, reason: 'never lowered on the server\'s word');

    await marks.saveKeyMark(stopped.accountId, stopped.served);
    final step = await _signIn(server, marks) as KmSignedIn;
    expect(step.account!.rootKey, old.root);
  });

  test('other keys under the same version stop it too', () async {
    final marks = MemoryKmMarks();
    await _signIn(await _server(await KmTestAccount.create(_userId)), marks);

    await expectLater(_signIn(await _server(await KmTestAccount.create(_userId)), marks), _wentBack(1, 1));
  });

  test('a mark is read back as it was written', () {
    const mark = KmKeyMark(keyVersion: 3, fingerprint: '00000 11111');

    final read = KmKeyMark.fromJson(mark.toJson());

    expect(read.keyVersion, 3);
    expect(read.fingerprint, '00000 11111');
    expect(() => KmKeyMark.fromJson(const {'keyVersion': '3'}), throwsFormatException);
  });
}
