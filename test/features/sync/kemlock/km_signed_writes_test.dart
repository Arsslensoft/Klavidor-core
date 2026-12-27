@TestOn('vm')
library;

import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_cache.dart';
import 'package:kemlock_core/features/sync/kemlock/km_session.dart';
import 'package:kemlock_core/features/sync/kemlock/km_signed_writes.dart';
import 'package:test/test.dart';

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
}
