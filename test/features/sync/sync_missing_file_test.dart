@TestOn('vm')
library;

// A sync file that is gone once this device saw one is not a fresh start: the server may mean to bring back the entries the other
// devices deleted, whose tombstones were in it. The sync stops with `missing` (not `older`, which is a file that is there and behind)
// unless the caller asked the person first.
import 'package:klavidor_core/crypto/bytes.dart';
import 'package:klavidor_core/features/sync/space_bridge_run.dart';
import 'package:klavidor_core/features/sync/sync.dart';
import 'package:klavidor_core/features/sync/sync_crypto.dart';
import 'package:klavidor_core/features/sync/sync_merge.dart';
import 'package:klavidor_core/features/sync/webdav.dart';
import 'package:klavidor_core/models/otp_account.dart';
import 'package:test/test.dart';

import 'fake_webdav.dart';

const _dav = DavAccount(url: 'https://dav.example.com/files/me/Kemlock/', username: 'me', password: 'app-pw');
const _path = '/files/me/Kemlock/$syncFile';

OtpAccount _acct(String id) => OtpAccount(id: id, issuer: id, label: '', secret: 'S$id', addedAt: 1);

void main() {
  late FakeWebDav server;
  late WebDav webDav;
  late SyncTarget target;

  setUp(() {
    server = FakeWebDav();
    webDav = WebDav(server.client);
    target = SyncTarget(dav: _dav, file: syncFile, key: b64(randomBytes(32)));
  });

  test('a file that vanished after this device saw one stops the sync and writes nothing', () async {
    final first = await syncScope(webDav, target, Lists(accounts: [_acct('a')]), const [], now: 1000);
    server.files.remove(_path);
    final writes = server.requests.where((r) => r.method == 'PUT').length;

    await expectLater(
      syncScope(webDav, target, Lists(accounts: [_acct('a')]), first.known, now: 2000, seen: first.seq),
      throwsA(isA<SyncFileError>().having((e) => e.problem, 'problem', SyncFileProblem.missing)),
    );
    expect(server.requests.where((r) => r.method == 'PUT').length, writes);
    expect(server.files.containsKey(_path), isFalse);
    expect(problemOf(const SyncFileError(SyncFileProblem.missing)), SyncProblem.missing);
  });

  test('the caller that asked the person starts the file again from this device', () async {
    final first = await syncScope(webDav, target, Lists(accounts: [_acct('a')]), const [], now: 1000);
    server.files.remove(_path);

    final again = await syncScope(
      webDav,
      target,
      Lists(accounts: [_acct('a')]),
      first.known,
      now: 2000,
      seen: first.seq,
      allowMissingFile: true,
    );

    expect(again.doc.accounts.single.id, 'a');
    expect(server.files.containsKey(_path), isTrue);
  });

  test('a moved space whose file vanished starts it again only when the caller asked', () async {
    Future<BridgedRun> run(ScopeState state, {bool allowMissingFile = false}) => runBridged(
      webDav: webDav,
      target: target,
      scope: 'space',
      local: Lists(accounts: [_acct('a')]),
      state: state,
      now: 1000,
      server: (lists, kept) async =>
          (doc: listsAsDoc(lists), known: const <String>[], state: kept.extra, skipped: 0, takenIds: const <String>[]),
      allowMissingFile: allowMissingFile,
    );
    final first = await run(const ScopeState(known: []));
    final kept = ScopeState(known: first.known, extra: first.state);
    server.files.remove(_path);

    final stopped = await run(kept);
    expect(stopped.failure, isA<SyncFileError>().having((e) => e.problem, 'problem', SyncFileProblem.missing));
    expect(server.files.containsKey(_path), isFalse);

    final again = await run(kept, allowMissingFile: true);
    expect(again.failure, isNull);
    expect(server.files.containsKey(_path), isTrue);
  });

  test('one read lets a file that lost its count in only when the caller asked, and reads an old copy again', () async {
    final first = await syncScope(webDav, target, Lists(accounts: [_acct('a')]), const [], now: 1000);
    final read = await readWebDavOnce(webDav, target, const Lists(), const ScopeState(known: []), 2000);
    final kept = ScopeState(known: read.known, extra: read.state);
    final current = server.files[_path]!;

    // Served once as an older copy, then as it is
    server.put(_path, await encryptSyncFile(SyncDoc(accounts: [_acct('a'), _acct('c')]), unb64(target.key)));
    final old = server.files[_path]!;
    server.respond = (request) async {
      final answer = await server.handle(request);
      server
        ..files[_path] = current
        ..respond = null;
      return answer;
    };
    final caughtUp = await readWebDavOnce(webDav, target, const Lists(), kept, 3000);
    expect(seenSeq(caughtUp.state), first.seq);

    server.files[_path] = old;
    final again = await readWebDavOnce(webDav, target, Lists(accounts: [_acct('a')]), kept, 4000, allowMissingFile: true);
    expect(again.doc.accounts.map((a) => a.id), ['a', 'c']);
    expect(seenSeq(again.state), first.seq);

    final joining = await runBridged(
      webDav: webDav,
      target: target,
      scope: 'space',
      local: const Lists(),
      state: kept,
      now: 5000,
      writeFile: false,
      allowMissingFile: true,
      server: (lists, state) async =>
          (doc: listsAsDoc(lists), known: const <String>[], state: state.extra, skipped: 0, takenIds: const <String>[]),
    );
    expect(joining.failure, isNull);
    expect(server.files[_path], old);
  });

  test('a moved space keeps knowing an entry its server refuses as taken while the file holds it', () async {
    await syncScope(webDav, target, Lists(accounts: [_acct('c')]), const [], now: 1000);

    final run = await runBridged(
      webDav: webDav,
      target: target,
      scope: 'space',
      local: Lists(accounts: [_acct('a')]),
      state: const ScopeState(known: []),
      now: 2000,
      server: (lists, kept) async =>
          (doc: listsAsDoc(lists), known: const <String>[], state: kept.extra, skipped: 0, takenIds: const <String>['a']),
    );

    expect(run.takenIds, ['a']);
    // Only the file has it: without this, giving it a new id would leave the old one in the file to come back
    expect(run.known, ['a']);
  });

  test('the first sync, with no count seen, creates the file as before', () async {
    await syncScope(webDav, target, Lists(accounts: [_acct('a')]), const [], now: 1000);

    expect(server.files.containsKey(_path), isTrue);
  });

  test('readWebDavOnce rejects a rolled-back seq and records the new seenSeq (KC-M01)', () async {
    final first = await syncScope(webDav, target, Lists(accounts: [_acct('a')]), const [], now: 1000);
    final oldCiphertext = server.files[_path]!;
    final second = await syncScope(webDav, target, Lists(accounts: [_acct('a'), _acct('b')]), first.known, now: 2000, seen: first.seq);
    expect(second.seq, greaterThan(first.seq!));

    // Fresh readWebDavOnce picks up the higher seq in returned state
    final read = await readWebDavOnce(webDav, target, const Lists(), const ScopeState(known: []), 3000);
    expect(seenSeq(read.state), second.seq);

    // Rolling the WebDAV file back to the older ciphertext must fail with SyncFileProblem.older
    server.files[_path] = oldCiphertext;
    await expectLater(
      readWebDavOnce(webDav, target, Lists(accounts: [_acct('a'), _acct('b')]), ScopeState(known: read.known, extra: read.state), 4000),
      throwsA(isA<SyncFileError>().having((e) => e.problem, 'problem', SyncFileProblem.older)),
    );

    // Replaying an uncounted (seq == null) file once a counted seq was seen must fail closed
    server.files[_path] = (text: await encryptSyncFile(SyncDoc(accounts: [_acct('a')]), unb64(target.key)), etag: '"v99"');
    await expectLater(
      readWebDavOnce(webDav, target, Lists(accounts: [_acct('a'), _acct('b')]), ScopeState(known: read.known, extra: read.state), 5000),
      throwsA(
        isA<SyncFileError>().having((e) => e.problem, 'problem', SyncFileProblem.missing).having((e) => e.uncounted, 'uncounted', isTrue),
      ),
    );
  });
}
