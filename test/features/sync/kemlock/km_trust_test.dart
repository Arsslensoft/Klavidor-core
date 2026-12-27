@TestOn('vm')
library;

// Trusting a phone again never leaves the copy on the server without the key that opens it.
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:kemlock_core/features/sync/kemlock/km_api.dart';
import 'package:kemlock_core/features/sync/kemlock/km_device_key.dart';
import 'package:kemlock_core/features/sync/kemlock/km_dpop.dart';
import 'package:kemlock_core/features/sync/kemlock/km_trust.dart';
import 'package:test/test.dart';

import 'fake_kemlock_server.dart';

/// Keys that wrap by putting their number before the bytes: another key's wrap doesn't open.
class _Keys implements KmKeyWrapper {
  final keys = <String, int>{};
  var _made = 0;

  @override
  String get protection => 'keystore';

  @override
  Future<void> create(String tag) async {
    keys[tag] = ++_made;
  }

  @override
  Future<bool> exists(String tag) async => keys.containsKey(tag);

  @override
  Future<Uint8List> wrap(String tag, Uint8List key) async => Uint8List.fromList([keys[tag]!, ...key]);

  /// The tags of the keys that asked for the person, each time one did.
  final asked = <String>[];

  /// Whether the person turns the next request down.
  var refuses = false;

  @override
  Future<Uint8List> unwrap(String tag, Uint8List wrapped) async {
    if (tag.startsWith('trust2.')) {
      asked.add(tag);
      if (refuses) throw const KmTrustCancelled();
    }
    if (keys[tag] != wrapped.first) throw StateError('not this key’s wrap');
    return wrapped.sublist(1);
  }

  @override
  Future<void> delete(String tag) async {
    keys.remove(tag);
  }
}

final _root = Uint8List.fromList(List.filled(64, 7));
final _account = List.filled(16, 1);
final _device = List.filled(16, 2);
final _tag = kmTrustTag('main', 'account');

void main() {
  late FakeKemlockServer server;
  late _Keys keys;
  late KmTrust trust;
  late KmApi api;
  late String token;

  setUp(() {
    server = FakeKemlockServer();
    keys = _Keys();
    trust = KmTrust(wrapper: keys);
    final device = SoftwareDeviceKey.generate();
    token = server.issueTokens(FakeKemlockServer.thumbprint(device.publicJwk))['accessToken']! as String;
    api = KmApi(server.client, proofs: KmDpop(device));
  });

  Future<void> trustAgain() => trust.trust(
    api: api,
    server: FakeKemlockServer.url,
    token: token,
    tag: _tag,
    rootKey: _root,
    accountId: _account,
    deviceId: _device,
    keyVersion: 1,
  );

  Future<Uint8List?> opened() => trust.openAfterSso(
    api: api,
    server: FakeKemlockServer.url,
    token: token,
    tag: _tag,
    accountId: _account,
    deviceId: _device,
    keyVersion: 1,
  );

  test('trusting again keeps one key, the one that opens the stored copy', () async {
    for (var i = 0; i < 3; i++) {
      await trustAgain();
      expect(keys.keys, hasLength(1));
      expect(await opened(), _root);
    }
  });

  for (final stored in [false, true]) {
    test('an upload with no answer, ${stored ? 'stored' : 'lost'}, leaves a copy that opens, and so does the next try', () async {
      await trustAgain();
      server.respond = (request) async {
        if (request.method != 'PUT') return server.handle(request);
        if (stored) await server.handle(request);
        throw http.ClientException('no answer');
      };
      await expectLater(trustAgain(), throwsA(isA<KmError>()));
      server.respond = null;
      expect(await opened(), _root);

      await trustAgain();
      expect(keys.keys, hasLength(1));
      expect(await opened(), _root);
    });
  }

  for (final (status, slug) in [(408, 'request-timeout'), (401, 'invalid-dpop-proof')]) {
    test('an upload stored but answered $status leaves a copy that opens, and so does the next try', () async {
      await trustAgain();
      server.respond = (request) async {
        final answer = await server.handle(request);
        return request.method == 'PUT' ? server.problem(status, slug) : answer;
      };
      await expectLater(trustAgain(), throwsA(isA<KmError>()));
      server.respond = null;
      expect(await opened(), _root);

      await trustAgain();
      expect(keys.keys, hasLength(1));
      expect(await opened(), _root);
    });
  }

  test('a refused upload keeps the key in use and no other', () async {
    await trustAgain();
    final before = {...keys.keys};
    server.respond = (request) async => request.method == 'PUT' ? server.problem(400, 'invalid-request') : server.handle(request);

    await expectLater(trustAgain(), throwsA(isA<KmError>()));

    expect(keys.keys, before);
    server.respond = null;
    expect(await opened(), _root);
  });

  test('trusting asks the person nothing', () async {
    await trustAgain();
    await trustAgain();

    expect(keys.asked, isEmpty);
  });

  test('opening asks for the person, and a refusal opens nothing', () async {
    await trustAgain();
    keys.refuses = true;

    await expectLater(opened(), throwsA(isA<KmTrustCancelled>()));
    expect(keys.asked, hasLength(1));
  });

  /// The copy and the key as an earlier version left them.
  Future<String> trustAsBefore() async {
    final older = 'trust.main.account';
    final before = KmTrust(wrapper: keys);
    await before.trust(
      api: api,
      server: FakeKemlockServer.url,
      token: token,
      tag: older,
      rootKey: _root,
      accountId: _account,
      deviceId: _device,
      keyVersion: 1,
    );
    return older;
  }

  Future<void> upgrade() => trust.upgrade(
    api: api,
    server: FakeKemlockServer.url,
    token: token,
    tag: _tag,
    rootKey: _root,
    accountId: _account,
    deviceId: _device,
    keyVersion: 1,
  );

  test('a trust of an earlier version moves to a key that asks, with no prompt', () async {
    final older = await trustAsBefore();

    await upgrade();

    expect(keys.asked, isEmpty);
    expect(keys.keys.keys, [_tag]);
    expect(keys.keys, isNot(contains(older)));
    expect(await opened(), _root);
  });

  test('the first opening after the update moves the trust', () async {
    await trustAsBefore();

    expect(await opened(), _root);

    expect(keys.keys.keys, [_tag]);
  });

  test('a trust removed from another device loses its old key and is not made again', () async {
    await trustAsBefore();
    await api.deleteKeyCopy(FakeKemlockServer.url, token);

    await upgrade();

    expect(keys.keys, isEmpty);
    expect(await api.keyCopy(FakeKemlockServer.url, token), isNull);
  });

  test('a copy sent with other things is made beside the key in use, which still opens the stored one', () async {
    await trustAgain();
    final before = {...keys.keys};

    final sealed = await trust.sealBeside(tag: _tag, rootKey: _root, accountId: _account, deviceId: _device, keyVersion: 2);

    expect(sealed, isNotNull);
    expect(before.keys, contains(sealed!.spare));
    expect(keys.keys.keys, containsAll(before.keys));
    expect(keys.keys, hasLength(2));
    expect(await opened(), _root);
  });

  test('a phone that holds no trust has no copy to send', () async {
    expect(await trust.sealBeside(tag: _tag, rootKey: _root, accountId: _account, deviceId: _device, keyVersion: 2), isNull);
    expect(keys.keys, isEmpty);
  });

  test('removing trust deletes both keys', () async {
    await trustAgain();
    keys.keys[kmTrustTags(_tag).last] = 9;

    await trust.removeTrust(api: api, server: FakeKemlockServer.url, token: token, tag: _tag);

    expect(keys.keys, isEmpty);
  });
}
