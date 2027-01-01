@TestOn('vm')
library;

import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:klavidor_core/features/sync/klavidor/km_account.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_cache.dart';
import 'package:klavidor_core/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_dpop.dart';
import 'package:klavidor_core/features/sync/klavidor/km_host.dart';
import 'package:klavidor_core/features/sync/klavidor/km_rotation_items.dart';
import 'package:klavidor_core/features/sync/klavidor/km_session.dart';
import 'package:klavidor_core/features/sync/klavidor/km_signed_writes.dart';
import 'package:klavidor_core/features/sync/sync_merge.dart';
import 'package:test/test.dart';

import 'fake_klavidor_accounts.dart';
import 'fake_klavidor_server.dart';
import 'km_host_kit.dart';
import 'km_sync_kit.dart';

final _url = Uri.parse('https://kem.example.com');
const _owner = 'user:00000000-0000-4000-8000-000000000001';

KmConnection _connection(Future<http.Response> Function(http.Request request) handle) => KmConnection(
  api: KmApi(MockClient(handle)),
  server: _url,
  session: KmSession(
    userId: '00000000-0000-4000-8000-000000000001',
    deviceId: '00000000-0000-4000-8000-0000000000d1',
    tokens: KmTokens(access: 'token', refresh: 'refresh', accessExpiresAt: 1 << 50, refreshExpiresAt: 1 << 50),
  ),
  save: (_) async {},
);

void main() {
  test('reads whether an owner takes signed writes only', () async {
    for (final required in [true, false]) {
      final connection = _connection((request) async {
        expect((request.method, request.url.path), ('GET', '/kem/v1/owners/$_owner/signed-writes'));
        return http.Response(jsonEncode({'required': required}), 200, headers: {'content-type': 'application/json'});
      });
      expect(await kmReadSignedWrites(connection, _url, _owner), required);
    }
  });

  test('a server without the route, or that refuses to say, answers nothing', () async {
    for (final status in [403, 404]) {
      final connection = _connection((_) async => http.Response('', status));
      expect(await kmReadSignedWrites(connection, _url, _owner), isNull);
    }
  });

  test('any other failure is not an answer, and is not remembered as one', () async {
    for (final status in [429, 500, 503]) {
      final connection = _connection((_) async => http.Response('', status));
      final work = KmCache();
      await expectLater(kmSignedOnly(work, connection, _url, _owner, 1000), throwsA(isA<KmError>()));
      expect(work.extra, isEmpty);
    }
  });

  test('is asked once a day until the answer is yes, which is kept', () async {
    var asked = 0;
    var required = false;
    final connection = _connection((_) async {
      asked++;
      return http.Response(jsonEncode({'required': required}), 200, headers: {'content-type': 'application/json'});
    });
    final work = KmCache();
    const day = 24 * 60 * 60 * 1000;

    expect(await kmSignedOnly(work, connection, _url, _owner, 1000), isFalse);
    required = true;
    expect(await kmSignedOnly(work, connection, _url, _owner, 2000), isFalse);
    expect(await kmSignedOnly(work, connection, _url, _owner, 1000 + day), isTrue);
    required = false;
    expect(await kmSignedOnly(work, connection, _url, _owner, 1000 + 3 * day), isTrue);
    expect(asked, 2);
  });

  test('a server that cannot be reached is not an answer', () async {
    final connection = _connection((_) async => throw http.ClientException('the connection dropped'));
    await expectLater(kmReadSignedWrites(connection, _url, _owner), throwsA(isA<KmError>()));
  });

  test('turning it on sends a PUT', () async {
    final seen = <String>[];
    final connection = _connection((request) async {
      seen.add('${request.method} ${request.url.path}');
      return http.Response('', 204);
    });
    await kmRequireSignedWrites(connection, _url, _owner);
    expect(seen, ['PUT /kem/v1/owners/$_owner/signed-writes']);
  });

  group('KC-N01: sticky keyKemlockSignedWrites pin survives sign-out', () {
    test('kmSignedOnly persists true via onSignedOnly and KmCacheStore seeds and persists it across cache wipes', () async {
      final values = MemoryValues();
      var required = true;
      final connection = _connection(
        (_) async => http.Response(jsonEncode({'required': required}), 200, headers: {'content-type': 'application/json'}),
      );
      final work = KmCache();
      expect(
        await kmSignedOnly(work, connection, _url, _owner, 1000, onSignedOnly: () => kmKeepSignedWrites(values.load, values.save, _owner)),
        isTrue,
      );
      expect(await kmReadKeptSignedWrites(values.load, _owner), isTrue);

      // Simulate sign-out wiping the sync cache while preserving keyKlavidorSignedWrites
      for (final key in kmSignOutKeys) {
        values.remove(key);
      }
      // Server now flips /signed-writes to false
      required = false;

      // Loading a fresh cache for the owner (vault or space) seeds kmSignedOnlyKey = true
      final reloaded = await kmCacheStore(values, keyKlavidorCache, _owner).read();
      expect(reloaded.extra[kmSignedOnlyKey], isTrue);
      expect(await kmSignedOnly(reloaded, connection, _url, _owner, 2000), isTrue);
    });

    test('KmHost sign-out/re-sign-in refuses server downgrade of /signed-writes to false', () async {
      hostAccount = await KmTestAccount.create(kmTarget.accountId);
      final server = FakeKlavidorAccountServer(userId: hostAccount.userId);
      var signedWritesFlag = true;
      server.respond = (request) async {
        if (request.url.path.endsWith('/signed-writes')) {
          return http.Response(jsonEncode({'required': signedWritesFlag}), 200, headers: {'content-type': 'application/json'});
        }
        return server.handle(request);
      };

      final phone = await hostPhone(server);
      const itemA = '3f2c9a71-e4b0-4856-8a00-0000000000a1';
      const itemB = '3f2c9a71-e4b0-4856-8a00-0000000000b2';
      await phone.sync(1000, Lists(accounts: [acct(itemA)]));

      // Pre-sync check (or earlier sync) observes signed-writes = true and pins it in keyKlavidorSignedWrites
      expect(await phone.host.signedWritesRequired(kmTarget), isTrue);
      expect(await kmReadKeptSignedWrites(phone.values.load, 'user:${hostAccount.userId}'), isTrue);

      // Sign out: remove all kmSignOutKeys (wiping cache, session, account), then re-sign in on the same vault
      final keptSession = await phone.values.load(keyKlavidorSession);
      final keptAccount = await phone.values.load(keyKlavidorAccount);
      for (final key in kmSignOutKeys) {
        phone.values.remove(key);
      }
      await phone.values.save(keyKlavidorSession, keptSession);
      await phone.values.save(keyKlavidorAccount, keptAccount);

      // Compromised server flips /signed-writes to false and serves an unsigned item listed in the manifest
      signedWritesFlag = false;
      final second = await hostPhone(server);
      await second.sync(2000, Lists(accounts: [acct(itemA), acct(itemB)]));
      server.items[itemB]!.signature = {};

      // Re-signed-in phone syncs against the downgraded server: must STILL enforce signed-only and hold unsigned itemB!
      final res = await phone.sync(3000);
      expect(res.doc.accounts.map((a) => a.id), [itemA]);
      final held = await phone.host.heldItems();
      expect(held.map((h) => (h.id, h.why)), [(itemB, KmHeldWhy.noSignature)]);

      // Rotation vault read after cache clearance must ALSO honor the sticky pin and hold unsigned itemB!
      kmForgetCache(phone.values);
      final account = KmAccount.fromJson(Map<String, Object?>.from(keptAccount! as Map));
      final rotKey = SoftwareDeviceKey.generate();
      final rawTokens = server.issueTokens(FakeKlavidorServer.thumbprint(rotKey.publicJwk));
      final rotSession = KmSession(
        userId: hostAccount.userId,
        deviceId: FakeKlavidorServer.deviceId,
        tokens: KmTokens(
          access: rawTokens['accessToken']! as String,
          refresh: rawTokens['refreshToken']! as String,
          accessExpiresAt: 1 << 50,
          refreshExpiresAt: 1 << 50,
        ),
      );
      final conn = KmConnection(
        api: KmApi(MockClient(server.respond!), proofs: KmDpop(rotKey)),
        server: Uri.parse(kmTarget.servers.first.url),
        session: rotSession,
        save: (_) async {},
      );
      final rot = await kmReadRotationVault(conn, phone.values, account, now: 4000);
      expect(rot.work.extra[kmSignedOnlyKey], isTrue);
      expect(rot.work.items[itemB]?.extra[kmHeldWhyKey], KmHeldWhy.noSignature.name);
    });
  });
}
