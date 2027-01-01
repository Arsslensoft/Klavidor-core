@TestOn('vm')
library;

import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_auth_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_dpop.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';

void main() {
  test('the device list reads each device\'s last request, this phone and trust', () async {
    final server = FakeKlavidorAccountServer()
      ..deviceList = [
        {
          'id': 'dev-1',
          'name': 'Klavidor on Pixel 9',
          'kind': 'kemlock-android',
          'createdAt': '2026-11-01T08:00:00Z',
          'lastSeenAt': '2026-11-22T09:00:00Z',
          'current': true,
          'trusted': true,
        },
        {
          'id': 'dev-2',
          'name': 'Klavidor extension',
          'kind': 'kemlock-browser',
          'createdAt': '2026-10-01T08:00:00Z',
          'lastSeenAt': '2026-11-20T09:00:00Z',
          'current': false,
          'trusted': false,
        },
      ];
    final key = SoftwareDeviceKey.generate();
    final token = server.issueTokens(FakeKlavidorServer.thumbprint(key.publicJwk))['accessToken']! as String;
    final devices = await KmAuthApi(KmApi(server.client, proofs: KmDpop(key))).devices(FakeKlavidorServer.url, token);

    expect(devices, hasLength(2));
    final phone = devices.first;
    expect(phone.current, isTrue);
    expect(phone.trusted, isTrue);
    expect(phone.createdAt, DateTime.utc(2026, 11, 1, 8));
    final extension = devices.last;
    expect(extension.current, isFalse);
  });

  test('signing out a device that is gone already is done, any other refusal is not', () async {
    final server = FakeKlavidorAccountServer(userId: 'u');
    final key = SoftwareDeviceKey.generate();
    final token = server.issueTokens(FakeKlavidorServer.thumbprint(key.publicJwk))['accessToken']! as String;
    final auth = KmAuthApi(KmApi(server.client, proofs: KmDpop(key)));

    server.respond = (request) async => server.problem(404, 'not-found');
    await auth.signOutDevice(FakeKlavidorServer.url, token, 'dev-2');

    server.respond = (request) async => server.problem(403, 'forbidden');
    await expectLater(auth.signOutDevice(FakeKlavidorServer.url, token, 'dev-2'), throwsA(isA<KmError>()));
  });
}
