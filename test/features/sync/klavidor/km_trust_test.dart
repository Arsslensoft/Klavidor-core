@TestOn('vm')
library;

// Trusting a phone again never leaves the copy on the server without the key that opens it, nor does moving a trusted
// phone to a version 3 key.
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_device_key.dart';
import 'package:klavidor_core/features/sync/klavidor/km_dpop.dart';
import 'package:klavidor_core/features/sync/klavidor/km_trust.dart';
import 'package:test/test.dart';

import 'fake_klavidor_server.dart';

/// Keys that wrap by putting their number before the bytes: another key's wrap doesn't open. A wrap is as long as the
/// hardware's: 175 bytes for a `trust3.` key, naming its slot; 113 (iPhone) or 256 (Android) for the others.
class _Keys implements KmKeyWrapper {
  final keys = <String, int>{};
  var _made = 0;

  @override
  String protection = 'keystore';

  @override
  bool makesTrust3 = false;

  /// Whether the screen lock is gone: no key that asks for the person can be made.
  var noLock = false;

  /// Keys that are there and no longer work.
  final dead = <String>{};

  /// Whether the phone refuses to delete a key.
  var keepsKeys = false;

  /// The tags of the keys that asked for the person, each time one did.
  final asked = <String>[];

  /// The tags [unwrap] was called for, prompt or not.
  final unwrapped = <String>[];

  /// Whether the person turns the next request down.
  var refuses = false;

  /// The phone's time, which [createAndWrap] dates a key with.
  var now = DateTime.utc(2027);

  final _dates = <String, DateTime>{};

  /// What each key sealed.
  final _sealed = <String, String>{};

  int _slot(String tag) => tag.endsWith('.2') ? 2 : 1;

  @override
  Future<Uint8List> createAndWrap(String tag, Uint8List key) async {
    keys.remove(tag);
    dead.remove(tag);
    final newest = tag.startsWith('trust3.');
    if (newest && !makesTrust3) throw const KmTrustUnavailable();
    if (noLock && !tag.startsWith('trust.')) throw const KmTrustUnavailable();
    final number = keys[tag] = ++_made;
    _dates[tag] = now;
    final body = [
      if (newest) ...[3, _slot(tag)],
      number,
      ...key,
    ];
    final length = newest ? 175 : (protection == 'secure-enclave' ? 113 : 256);
    final wrapped = Uint8List(length)..setAll(0, body);
    _sealed[tag] = wrapped.join(',');
    return wrapped;
  }

  @override
  Future<bool> exists(String tag) async => keys.containsKey(tag);

  @override
  Future<bool> usable(String tag, {Uint8List? wrapped}) async =>
      keys.containsKey(tag) && !dead.contains(tag) && (wrapped == null || _sealed[tag] == wrapped.join(','));

  @override
  Future<DateTime?> madeAt(String tag) async => keys.containsKey(tag) ? _dates[tag] : null;

  @override
  Future<Uint8List> unwrap(String tag, Uint8List wrapped) async {
    unwrapped.add(tag);
    if (!tag.startsWith('trust.')) {
      asked.add(tag);
      if (refuses) throw const KmTrustCancelled();
    }
    final newest = tag.startsWith('trust3.');
    final start = newest ? 2 : 0;
    if (dead.contains(tag) || (newest && wrapped[0] != 3) || keys[tag] != wrapped[start]) throw StateError('not this key’s wrap');
    return wrapped.sublist(start + 1, start + 33);
  }

  @override
  Future<void> delete(String tag) async {
    if (keepsKeys) throw StateError('the key stays');
    keys.remove(tag);
  }
}

final _root = Uint8List.fromList(List.filled(64, 7));
final _account = List.filled(16, 1);
final _device = List.filled(16, 2);
final _tag = kmTrustTag('main', 'account');

void main() {
  late FakeKlavidorServer server;
  late _Keys keys;
  late KmTrust trust;
  late KmApi api;
  late String token;

  setUp(() {
    server = FakeKlavidorServer();
    keys = _Keys();
    trust = KmTrust(wrapper: keys, clock: () => keys.now);
    final device = SoftwareDeviceKey.generate();
    token = server.issueTokens(FakeKlavidorServer.thumbprint(device.publicJwk))['accessToken']! as String;
    api = KmApi(server.client, proofs: KmDpop(device));
  });

  Future<void> trustAgain() => trust.trust(
    api: api,
    server: FakeKlavidorServer.url,
    token: token,
    tag: _tag,
    rootKey: _root,
    accountId: _account,
    deviceId: _device,
    keyVersion: 1,
  );

  Future<Uint8List?> opened() => trust.openAfterSso(
    api: api,
    server: FakeKlavidorServer.url,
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

  test('a refused answer for a copy the server holds keeps its key', () async {
    await trustAgain();
    final before = {...keys.keys};
    server.respond = (request) async {
      final answer = await server.handle(request);
      return request.method == 'PUT' ? server.problem(409, 'key-version-stale') : answer;
    };

    await expectLater(trustAgain(), throwsA(isA<KmError>()));
    server.respond = null;

    expect(keys.keys, hasLength(before.length + 1));
    expect(await opened(), _root);
  });

  test('a copy of keys the account has replaced is refused, and its key goes', () async {
    server.accountKeyVersion = 2;

    await expectLater(trustAgain(), throwsA(isA<KmError>()));

    expect(server.keyCopy, isNull);
    expect(keys.keys, isEmpty);
  });

  test('a server that does not know the key version gets the copy without it', () async {
    final sent = <bool>[];
    server.respond = (request) async {
      if (request.method != 'PUT') return server.handle(request);
      sent.add(request.body.contains('keyVersion'));
      return sent.last ? server.problem(400, 'invalid-request') : server.handle(request);
    };

    await trustAgain();
    server.respond = null;

    expect(sent, [true, false]);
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
      server: FakeKlavidorServer.url,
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
    server: FakeKlavidorServer.url,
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
    await api.deleteKeyCopy(FakeKlavidorServer.url, token);

    await upgrade();

    expect(keys.keys, isEmpty);
    expect(await api.keyCopy(FakeKlavidorServer.url, token), isNull);
  });

  test('a copy sent with other things is made beside the key in use, which still opens the stored one', () async {
    await trustAgain();
    final before = {...keys.keys};

    final sealed = await trust.sealBeside(tag: _tag, rootKey: _root, accountId: _account, deviceId: _device, keyVersion: 2);

    expect(sealed, isNotNull);
    expect(sealed!.spare, unorderedEquals(before.keys));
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

    await trust.removeTrust(api: api, server: FakeKlavidorServer.url, token: token, tag: _tag);

    expect(keys.keys, isEmpty);
  });

  test('removing the copy takes only the server’s own 404 as nothing to remove', () async {
    server.respond = (request) async => http.Response('404 page not found', 404);
    await expectLater(api.deleteKeyCopy(FakeKlavidorServer.url, token), throwsA(isA<KmError>()));

    server.respond = (request) async => server.problem(404, 'not-found');
    await api.deleteKeyCopy(FakeKlavidorServer.url, token);
  });

  test('the tags of all three generations are listed', () {
    expect(kmTrustTags(_tag), [
      'trust3.main.account',
      'trust3.main.account.2',
      'trust2.main.account',
      'trust2.main.account.2',
      'trust.main.account',
      'trust.main.account.2',
    ]);
  });

  test('an earlier wrap that begins with a 3 still opens', () async {
    // The third key made is number 3, the first byte of its wrap
    for (var i = 0; i < 3; i++) {
      await trustAgain();
    }
    expect(server.keyCopy, isNotNull);
    expect((await api.keyCopy(FakeKlavidorServer.url, token))!.wrappedKey[94], 3);

    expect(await opened(), _root);
    expect(keys.asked, hasLength(1));
  });

  test('a phone that makes no version 3 key is never moved', () async {
    await trustAgain();
    final before = {...keys.keys};
    server.requests.clear();

    await trust.moveToTrust3(
      api: api,
      server: FakeKlavidorServer.url,
      token: token,
      tag: _tag,
      rootKey: _root,
      accountId: _account,
      deviceId: _device,
      keyVersion: 1,
    );

    expect(server.requests, isEmpty);
    expect(keys.keys, before);
    expect(keys.keys.keys.single, startsWith('trust2.'));
  });

  group('moving a trusted phone to a version 3 key', () {
    const old = 'trust2.main.account';
    const first = 'trust3.main.account';
    const second = 'trust3.main.account.2';

    Future<void> move() => trust.moveToTrust3(
      api: api,
      server: FakeKlavidorServer.url,
      token: token,
      tag: _tag,
      rootKey: _root,
      accountId: _account,
      deviceId: _device,
      keyVersion: 1,
    );

    Future<Uint8List> stored() async => (await api.keyCopy(FakeKlavidorServer.url, token))!.wrappedKey;

    int uploads() => server.requests.where((r) => r.method == 'PUT').length;

    /// An iPhone trusted before the update.
    setUp(() async {
      keys.protection = 'secure-enclave';
      await trustAgain();
      keys
        ..makesTrust3 = true
        ..asked.clear()
        ..unwrapped.clear();
      server.requests.clear();
    });

    /// Runs a move whose upload gets no answer; [arrives] says whether the server took it.
    Future<void> moveUnanswered({required bool arrives}) async {
      server.respond = (request) async {
        if (request.method != 'PUT') return server.handle(request);
        if (arrives) await server.handle(request);
        throw http.ClientException('no answer');
      };
      await expectLater(move(), throwsA(isA<KmError>()));
      server.respond = null;
    }

    test('moves the copy without opening anything, and it still opens with one prompt', () async {
      await move();

      expect(keys.unwrapped, isEmpty);
      expect(keys.keys.keys, [first]);
      final blob = await stored();
      expect(blob, hasLength(94 + 175));
      expect(blob.sublist(94, 96), [3, 1]);
      expect(await opened(), _root);
      expect(keys.asked, [first]);
    });

    test('keeps every key when the upload is lost, and the phone still opens', () async {
      await moveUnanswered(arrives: false);

      expect(keys.keys.keys, unorderedEquals([old, first]));
      expect(await opened(), _root);
    });

    test('keeps every key when the answer is lost, and the phone still opens with one prompt', () async {
      await moveUnanswered(arrives: true);

      expect(keys.keys.keys, unorderedEquals([old, first]));
      expect(keys.unwrapped, isEmpty);
      expect(await opened(), _root);
    });

    test('a run after a lost answer keeps the key the server’s copy needs', () async {
      await moveUnanswered(arrives: true);
      server.requests.clear();

      await move();

      expect(uploads(), 0);
      expect(keys.keys.keys, [first]);
      expect(keys.unwrapped, isEmpty);
      expect(await opened(), _root);
    });

    test('a run after an upload that never arrived takes the other slot', () async {
      await moveUnanswered(arrives: false);

      await move();

      expect(keys.keys.keys, [second]);
      expect((await stored()).sublist(94, 96), [3, 2]);
      expect(await opened(), _root);
    });

    test('makes and deletes nothing with both new slots taken and an earlier copy', () async {
      await moveUnanswered(arrives: false);
      await moveUnanswered(arrives: false);
      final before = {...keys.keys};
      server.requests.clear();

      await move();

      expect(uploads(), 0);
      expect(keys.keys, before);
      expect(await opened(), _root);
    });

    test('drops only the key just made when the server refuses the copy', () async {
      server.respond = (request) async => request.method == 'PUT' ? server.problem(409, 'key-version-stale') : server.handle(request);

      await expectLater(move(), throwsA(isA<KmError>()));
      server.respond = null;

      expect(keys.keys.keys, [old]);
      expect(await opened(), _root);
    });

    test('keeps the old key when the copy reads back differently', () async {
      final before = server.keyCopy;
      server.respond = (request) async {
        final answer = await server.handle(request);
        if (request.method == 'PUT') server.keyCopy = before;
        return answer;
      };

      await move();
      server.respond = null;

      expect(keys.keys.keys, unorderedEquals([old, first]));
      expect(await opened(), _root);
    });

    test('makes another copy when the key the server’s copy names no longer works', () async {
      await moveUnanswered(arrives: true);
      keys.dead.add(first);

      await move();

      expect(keys.keys.keys, [second]);
      expect((await stored()).sublist(94, 96), [3, 2]);
      expect(await opened(), _root);
    });

    test('deletes two earlier keys only at the end', () async {
      keys.keys['$old.2'] = 99;
      server.respond = (request) async {
        if (request.method == 'PUT') expect(keys.keys.keys, containsAll([old, '$old.2', first]));
        return server.handle(request);
      };

      await move();

      expect(keys.keys.keys, [first]);
    });

    test('a phone with no screen lock keeps its old key', () async {
      keys.noLock = true;

      await move();

      expect(uploads(), 0);
      expect(keys.keys.keys, [old]);
    });

    for (final (name, body) in [('plain text', '404 page not found'), ('HTML', '<html><body><h1>404 Not Found</h1></body></html>')]) {
      test('a 404 that is not the server’s own, in $name, deletes no key', () async {
        server.respond = (request) async =>
            request.url.path.endsWith('/devices/key-copy') ? http.Response(body, 404) : server.handle(request);

        await expectLater(move(), throwsA(isA<KmError>()));
        server.respond = null;

        expect(keys.keys.keys, [old]);
        expect(await opened(), _root);
      });
    }

    test('a copy restored from an older backup, which no key here opens, is replaced without a prompt', () async {
      final restored = server.keyCopy;
      await move();
      server.keyCopy = restored;
      keys.asked.clear();

      await move();

      expect(keys.asked, isEmpty);
      expect(keys.keys.keys, [second]);
      expect(await opened(), _root);
    });

    test('a restored copy of an earlier key in the same slot is replaced too', () async {
      await move();
      final restored = server.keyCopy;
      await trustAgain();
      await trustAgain();
      expect(keys.keys.keys, [first]);
      server.keyCopy = restored;

      await move();

      expect(keys.keys.keys, [second]);
      expect(await opened(), _root);
    });

    test('a moved phone whose copy opens is left as it is', () async {
      await move();
      server.requests.clear();

      await move();

      expect(uploads(), 0);
      expect(keys.keys.keys, [first]);
    });

    test('takes a slot back once two uploads with no answer can no longer arrive', () async {
      await moveUnanswered(arrives: false);
      await moveUnanswered(arrives: false);
      expect(keys.keys.keys, unorderedEquals([old, first, second]));

      keys.now = keys.now.add(const Duration(minutes: 1));
      await move();
      expect(uploads(), 2);

      keys.now = keys.now.add(const Duration(minutes: 2));
      await move();

      expect(keys.keys.keys, [first]);
      expect(await opened(), _root);
    });

    test('a copy sent with other things takes a slot back too, and never the one the stored copy names', () async {
      await moveUnanswered(arrives: false);
      await moveUnanswered(arrives: false);
      Future<String?> made() async =>
          (await trust.sealBeside(tag: _tag, rootKey: _root, accountId: _account, deviceId: _device, keyVersion: 2, stored: stored))?.made;

      expect(await made(), isNull);
      keys.now = keys.now.add(const Duration(minutes: 3));
      expect(await made(), first);
      expect(keys.keys.keys, containsAll([old, first, second]));
    });

    test('a key dated in the future does not hold its slot for good', () async {
      final now = keys.now;
      keys.now = now.add(const Duration(days: 1));
      await moveUnanswered(arrives: false);
      await moveUnanswered(arrives: false);
      keys.now = now;

      await move();

      expect(keys.keys.keys, [first]);
      expect(await opened(), _root);
    });

    test('a removed trust makes no new copy and loses its keys', () async {
      await api.deleteKeyCopy(FakeKlavidorServer.url, token);
      server.requests.clear();

      await move();

      expect(uploads(), 0);
      expect(keys.keys, isEmpty);
      expect(server.keyCopy, isNull);
    });

    test('moves a copy under a key that asks for nothing too', () async {
      await trust.removeTrust(api: api, server: FakeKlavidorServer.url, token: token, tag: _tag);
      keys.makesTrust3 = false;
      await trustAsBefore();
      keys.makesTrust3 = true;
      keys.unwrapped.clear();

      await move();

      expect(keys.unwrapped, isEmpty);
      expect(keys.keys.keys, [first]);
      expect(await opened(), _root);
    });

    test('the first opening after the update asks once and moves the trust', () async {
      expect(await opened(), _root);

      expect(keys.asked, [old]);
      expect(keys.keys.keys, [first]);
    });

    test('a key that lost its secret opens nothing and asks for nothing', () async {
      await trustAgain();
      final copy = await stored();
      // The phone says such a key is not there
      keys.keys.clear();
      keys.asked.clear();

      await expectLater(
        trust.open(tag: _tag, blob: copy, accountId: _account, deviceId: _device, keyVersion: 1),
        throwsA(isA<KmTrustUnreadable>()),
      );
      expect(await opened(), isNull);
      expect(keys.asked, isEmpty);
    });

    test('an opening told not to move leaves the trust as it is', () async {
      final root = await trust.openAfterSso(
        api: api,
        server: FakeKlavidorServer.url,
        token: token,
        tag: _tag,
        accountId: _account,
        deviceId: _device,
        keyVersion: 1,
        mayMove: () async => false,
      );

      expect(root, _root);
      expect(keys.keys.keys, [old]);
      expect(server.requests.where((r) => r.method == 'PUT'), isEmpty);
    });

    test('a new trust after the move takes the other slot, and leaves the stored copy until then', () async {
      await move();
      server.requests.clear();

      await trustAgain();

      expect(server.requests.where((r) => r.method == 'DELETE'), isEmpty);
      expect(keys.keys.keys, [second]);
      expect(await opened(), _root);
    });

    test('a new trust on a phone not yet moved deletes the older key once the copy is stored', () async {
      await trustAgain();

      expect(keys.keys.keys, [first]);
      expect(await opened(), _root);
    });

    test('a copy sent with other things is a version 3 one, and lists every other key', () async {
      final sealed = await trust.sealBeside(tag: _tag, rootKey: _root, accountId: _account, deviceId: _device, keyVersion: 2);

      expect(sealed!.made, first);
      expect(sealed.spare, [old]);
      expect(sealed.blob.sublist(94, 96), [3, 1]);
      expect(await opened(), _root);
    });

    test('a replacement that began while the move waited its turn leaves its key and the older ones', () async {
      var pending = false;
      final sealing = trust.sealBeside(tag: _tag, rootKey: _root, accountId: _account, deviceId: _device, keyVersion: 2);
      final moving = trust.moveToTrust3(
        api: api,
        server: FakeKlavidorServer.url,
        token: token,
        tag: _tag,
        rootKey: _root,
        accountId: _account,
        deviceId: _device,
        keyVersion: 1,
        mayMove: () async => !pending,
      );
      pending = true;
      final sealed = await sealing;
      await moving;

      expect(uploads(), 0);
      expect(keys.keys.keys, unorderedEquals([old, sealed!.made]));
    });

    test('a replacement that began during the move stops it before any key goes', () async {
      var asked = 0;

      await trust.moveToTrust3(
        api: api,
        server: FakeKlavidorServer.url,
        token: token,
        tag: _tag,
        rootKey: _root,
        accountId: _account,
        deviceId: _device,
        keyVersion: 1,
        mayMove: () async => ++asked == 1,
      );

      expect(keys.keys.keys, unorderedEquals([old, first]));
      expect(await opened(), _root);
    });

    test('a move and a copy sent with other things take different slots', () async {
      final moved = move();
      final sealed = trust.sealBeside(tag: _tag, rootKey: _root, accountId: _account, deviceId: _device, keyVersion: 2);
      await moved;

      expect((await sealed)!.made, second);
      expect(await opened(), _root);
    });

    // An account that single sign-on alone signs in to has no password: the copy is its way in
    for (final step in ['the key was made', 'the upload was lost', 'the answer was lost', 'the read back', 'deleting the old keys']) {
      test('the account still opens after a move cut short at $step, and the next move ends it', () async {
        var sent = false;
        switch (step) {
          case 'the key was made':
            keys.keys[first] = 50;
          case 'the upload was lost':
            await moveUnanswered(arrives: false);
          case 'the answer was lost':
            await moveUnanswered(arrives: true);
          case 'the read back':
            server.respond = (request) async {
              if (request.method == 'PUT') sent = true;
              return sent && request.method == 'GET' ? server.problem(500, 'internal') : server.handle(request);
            };
            await expectLater(move(), throwsA(isA<KmError>()));
            server.respond = null;
          case 'deleting the old keys':
            keys.keepsKeys = true;
            await move();
            keys.keepsKeys = false;
        }
        expect(await opened(), _root);

        await move();

        expect(keys.keys, hasLength(1));
        expect(keys.keys.keys.single, startsWith('trust3.'));
        expect(await opened(), _root);
      });
    }
  });
}
