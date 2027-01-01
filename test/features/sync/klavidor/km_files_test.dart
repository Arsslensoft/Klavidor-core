@TestOn('vm')
library;

// A note's files over Klavidor Server (add-kemlock-server-sync, task 8.5): the
// same KMA1 bytes, uploaded once their note's item is there, naming the
// server's file id, and fetched with a cap and a check.
import 'dart:typed_data';

import 'package:klavidor_core/crypto/attachment_format.dart';
import 'package:klavidor_core/crypto/bytes.dart';
import 'package:klavidor_core/features/sync/klavidor/km_api.dart';
import 'package:klavidor_core/features/sync/klavidor/km_files.dart';
import 'package:klavidor_core/features/sync/sync_merge.dart';
import 'package:klavidor_core/models/secure_note.dart';
import 'package:klavidor_core/vault/attachment_seal.dart' show sha256Hex;
import 'package:test/test.dart';

import 'fake_klavidor_server.dart';
import 'km_sync_kit.dart';

const _note = '3f2c9a71-e4b0-4856-8a00-0000000000d1';

({FakeKlavidorServer server, KmClock clock}) _world() => (server: FakeKlavidorServer()..checkTokens = false, clock: KmClock());

/// An attached file of [size] bytes: its sealed KMA1 bytes, and the attachment that names it.
({Uint8List sealed, NoteAttachment file}) _attachment(String id, int size) {
  final key = randomBytes(32);
  final plain = randomBytes(size);
  return (sealed: kma1EncryptSync(plain, key), file: NoteAttachment(id: id, name: '$id.jpg', size: size, key: b64(key), addedAt: 1));
}

SecureNote _noteWith(List<NoteAttachment> files, {int? updatedAt}) =>
    SecureNote(id: _note, title: 'Photos', addedAt: 1, updatedAt: updatedAt, attachments: files);

const _space = '7b1c3f54-2a10-4a7e-9c38-0000000000a1';

/// A store that can't give one of its files.
class _BrokenStore extends FakeFileStore {
  @override
  Future<Uint8List?> readSealed(String id) async => id == 'broken' ? throw StateError('unreadable') : files[id];
}

void main() {
  test('files are taken back only after a write the server refused, not after a time limit or a lost session', () {
    bool refused(int status, {String? slug, KmProblem problem = KmProblem.server}) =>
        kmWriteRefused(KmError(problem, status: status, slug: slug));

    expect(refused(409, problem: KmProblem.stale), isTrue);
    expect(refused(422), isTrue);
    expect(refused(408, slug: 'request-timeout'), isFalse);
    expect(refused(503, slug: 'account-busy'), isFalse);
    expect(refused(401, slug: 'invalid-dpop-proof', problem: KmProblem.auth), isFalse);
    expect(refused(401, problem: KmProblem.sessionEnded), isFalse);
  });

  test('a 3 MB photo arrives byte for byte on the second phone, which opens it', () async {
    final w = _world();
    final photo = _attachment('photo-1', 3 * 1024 * 1024);
    final storeOne = FakeFileStore()..files['photo-1'] = photo.sealed;
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: storeOne,
      lists: Lists(
        notes: [
          _noteWith([photo.file]),
        ],
      ),
    );

    await one.run();

    expect(w.server.files, hasLength(1));
    expect(w.server.files.values.single.bytes, photo.sealed, reason: 'the KMA1 bytes as the phone keeps them');
    final named = one.lists.notes.single.files.single;
    expect(kmServerFileId(named), w.server.files.keys.single);
    expect(named.id, 'photo-1', reason: 'the phone’s own name for it stays');

    final storeTwo = FakeFileStore();
    final two = one.another(fileStore: storeTwo);
    await two.run();

    expect(storeTwo.files['photo-1'], photo.sealed);
    final opened = await kma1Decrypt(storeTwo.files['photo-1']!, unb64(photo.file.key));
    expect(opened, hasLength(3 * 1024 * 1024));
    expect(two.lists.notes.single.files.single.name, 'photo-1.jpg');
  });

  test('the note’s item goes up first, then the file, then the note again naming it, and the manifest last', () async {
    final w = _world();
    final photo = _attachment('photo-1', 1000);
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: FakeFileStore()..files['photo-1'] = photo.sealed,
      lists: Lists(
        notes: [
          _noteWith([photo.file]),
        ],
      ),
    );

    await one.run();

    expect(w.server.events, ['sync', 'batch', 'file', 'batch', 'manifest']);
    expect(w.server.items[_note]!.revision, 2, reason: 'written, then written again with the file’s id');
  });

  test('a file is uploaded once: the next runs send nothing', () async {
    final w = _world();
    final photo = _attachment('photo-1', 1000);
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: FakeFileStore()..files['photo-1'] = photo.sealed,
      lists: Lists(
        notes: [
          _noteWith([photo.file]),
        ],
      ),
    );
    await one.run();
    w.server.events.clear();

    await one.run();
    await one.run();

    expect(w.server.events.where((event) => event == 'file' || event == 'batch'), isEmpty);
    expect(w.server.files, hasLength(1));
  });

  test('a file this phone does not have is left for the phone that does, and the note is written without it', () async {
    final w = _world();
    final photo = _attachment('photo-1', 1000);
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: FakeFileStore(),
      lists: Lists(
        notes: [
          _noteWith([photo.file]),
        ],
      ),
    );

    await one.run();

    expect(w.server.files, isEmpty);
    expect(kmServerFileId(one.lists.notes.single.files.single), isNull);
    expect(w.server.items[_note]!.revision, 1);
  });

  test('a file the server will not take is skipped, and the run goes on', () async {
    final w = _world();
    w.server.maxFileSize = 500;
    final photo = _attachment('photo-1', 1000);
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: FakeFileStore()..files['photo-1'] = photo.sealed,
      lists: Lists(
        notes: [
          _noteWith([photo.file]),
        ],
      ),
    );

    await one.run();

    expect(w.server.files, isEmpty);
    expect(w.server.items[_note], isNotNull);
    expect(kmServerFileId(one.lists.notes.single.files.single), isNull);
  });

  for (final (status, slug) in const [
    (403, 'forbidden'),
    (404, 'not-found'),
    (413, 'storage-limit-reached'),
    (422, 'invalid-request'),
    (423, 'space-keys-pending'),
  ]) {
    test('a file the server refuses with $status is reported, and the run goes on', () async {
      final w = _world();
      w.server.respond = (request) async =>
          request.method == 'POST' && request.url.path.endsWith('/files') ? w.server.problem(status, slug) : w.server.handle(request);
      final photo = _attachment('photo-1', 1000);
      final one = KmPhone(
        w.server,
        clock: w.clock,
        fileStore: FakeFileStore()..files['photo-1'] = photo.sealed,
        lists: Lists(
          notes: [
            _noteWith([photo.file]),
          ],
        ),
      );

      final run = await one.run();

      expect(w.server.items[_note], isNotNull);
      expect(w.server.manifest, isNotNull, reason: 'the run reached its end');
      expect(kmUnsentFilesOf(run.state), {'photo-1'});
    });
  }

  test('when the answer to the write that names a file is lost, the file stays on the server', () async {
    final w = _world();
    var batches = 0;
    w.server.respond = (request) async {
      final answer = await w.server.handle(request);
      final named = request.method == 'POST' && request.url.path.endsWith('/items:batch') && ++batches == 2;
      return named ? w.server.problem(502, 'internal') : answer;
    };
    final photo = _attachment('photo-1', 1000);
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: FakeFileStore()..files['photo-1'] = photo.sealed,
      lists: Lists(
        notes: [
          _noteWith([photo.file]),
        ],
      ),
    );

    await expectLater(one.run(), throwsA(anything));

    expect(w.server.items[_note]!.revision, 2, reason: 'the write was stored');
    expect(w.server.files.values.single.bytes, photo.sealed);
  });

  test('a file that is not the size its note says is not sent', () async {
    final w = _world();
    final photo = _attachment('photo-1', 1000);
    final wrong = NoteAttachment(id: 'photo-1', name: 'x.jpg', size: 999, key: photo.file.key, addedAt: 1);
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: FakeFileStore()..files['photo-1'] = photo.sealed,
      lists: Lists(
        notes: [
          _noteWith([wrong]),
        ],
      ),
    );

    await one.run();

    expect(w.server.files, isEmpty);
  });

  test('a download stops at the size its note names, and nothing is stored', () async {
    final w = _world();
    final photo = _attachment('photo-1', 1000);
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: FakeFileStore()..files['photo-1'] = photo.sealed,
      lists: Lists(
        notes: [
          _noteWith([photo.file]),
        ],
      ),
    );
    await one.run();
    final file = w.server.files.values.single;
    file.bytes = Uint8List.fromList([...file.bytes!, ...Uint8List(5000)]);

    final store = FakeFileStore();
    final two = one.another(fileStore: store);
    await two.run();

    expect(store.files, isEmpty, reason: 'more bytes than promised');
    expect(two.lists.notes, hasLength(1), reason: 'and the run still went through');
  });

  test('a download that does not open with its attachment’s key is thrown away, and fetched again at the next run', () async {
    final w = _world();
    final photo = _attachment('photo-1', 1000);
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: FakeFileStore()..files['photo-1'] = photo.sealed,
      lists: Lists(
        notes: [
          _noteWith([photo.file]),
        ],
      ),
    );
    await one.run();
    final file = w.server.files.values.single;
    final damaged = Uint8List.fromList(file.bytes!)..[40] ^= 1;
    file.bytes = damaged;

    final store = FakeFileStore();
    final two = one.another(fileStore: store);
    await two.run();
    expect(store.files, isEmpty);

    file.bytes = photo.sealed;
    await two.run();
    expect(store.files['photo-1'], photo.sealed);
  });

  test('a download whose plaintext hash does not match the entry’s sha256 is refused and leaves the store untouched', () async {
    final w = _world();
    final photo = _attachment('photo-1', 1000);
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: FakeFileStore()..files['photo-1'] = photo.sealed,
      lists: Lists(
        notes: [
          _noteWith([photo.file]),
        ],
      ),
    );
    await one.run();
    expect(one.lists.notes.single.files.single.sha256, isNotNull);

    // Replace the server blob with different plaintext of the same size sealed under the same key so decryption and length pass
    final file = w.server.files.values.single;
    final original = await kma1Decrypt(photo.sealed, unb64(photo.file.key));
    final swapped = Uint8List.fromList(original)..[0] ^= 1;
    file.bytes = kma1EncryptSync(swapped, unb64(photo.file.key));

    final store = FakeFileStore();
    final two = one.another(fileStore: store);
    await two.run();
    expect(store.files, isEmpty, reason: 'hash mismatch refuses the file without writing');

    file.bytes = photo.sealed;
    await two.run();
    expect(store.files['photo-1'], photo.sealed);
  });

  test('the files of an attachment a note no longer names are deleted from the server', () async {
    final w = _world();
    final photo = _attachment('photo-1', 1000);
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: FakeFileStore()..files['photo-1'] = photo.sealed,
      lists: Lists(
        notes: [
          _noteWith([photo.file]),
        ],
      ),
    );
    await one.run();
    expect(w.server.files, hasLength(1));

    one.lists = Lists(notes: [_noteWith(const [], updatedAt: w.clock.ms + 1)]);
    await one.run();

    expect(w.server.files, isEmpty);
  });

  test('an upload without sha256 hashes a valid file and refuses damaged bytes or a bad key', () async {
    final w = _world();
    final key = randomBytes(32);
    final plain = randomBytes(512);
    final sealed = kma1EncryptSync(plain, key);
    final damaged = Uint8List.fromList(sealed)..[40] ^= 1;
    final good = NoteAttachment(id: 'good', name: 'good.bin', size: 512, key: b64(key), addedAt: 1);
    final badBytes = NoteAttachment(id: 'bad-bytes', name: 'bad.bin', size: 512, key: b64(key), addedAt: 1);
    final badKey = NoteAttachment(id: 'bad-key', name: 'key.bin', size: 512, key: '!!!', addedAt: 1);
    final store = FakeFileStore()
      ..files['good'] = sealed
      ..files['bad-bytes'] = damaged
      ..files['bad-key'] = sealed;
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: store,
      lists: Lists(
        notes: [
          _noteWith([good, badBytes, badKey]),
        ],
      ),
    );

    await one.run();

    expect(w.server.files, hasLength(1));
    final files = one.lists.notes.single.files;
    expect(files[0].sha256, sha256Hex(plain));
    expect(kmServerFileId(files[0]), isNotNull);
    expect(kmServerFileId(files[1]), isNull);
    expect(kmServerFileId(files[2]), isNull);
  });

  test('a file the store can’t give is reported, and the run sends the others', () async {
    final w = _world();
    final broken = _attachment('broken', 1000);
    final photo = _attachment('photo-1', 1000);
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: _BrokenStore()..files['photo-1'] = photo.sealed,
      lists: Lists(
        notes: [
          _noteWith([broken.file, photo.file]),
        ],
      ),
    );

    final result = await one.run();

    expect(w.server.files.values.single.bytes, photo.sealed);
    expect(kmUnsentFilesOf(result.state), {'broken'});
    expect(w.server.items[_note]!.revision, 2);
  });

  test('a space keeps its files under names of their own', () async {
    final photo = _attachment('photo-1', 1000);
    final key = kmAttachmentKey('photo-1', scope: _space);
    expect(key, startsWith('s_'));
    expect(kmAttachmentKey('photo-1'), 'photo-1');
    expect(kmAttachmentKey('photo-1', scope: 'personal'), 'photo-1');

    // A file an earlier version stored under the plain id is taken over, and the plain one stays
    final store = FakeFileStore()..files['photo-1'] = photo.sealed;
    expect(await kmReadScopedFile(store, photo.file, scope: _space), photo.sealed);
    expect(store.files.keys, unorderedEquals(['photo-1', key]));

    // An entry that names another file's id, with another key, gets nothing of it
    final other = _attachment('photo-1', 1000);
    final mine = FakeFileStore()..files['photo-1'] = photo.sealed;
    expect(await kmReadScopedFile(mine, other.file, scope: _space), isNull);
    expect(mine.files.keys, ['photo-1']);

    // Back to the vault, for an item moved out of the space
    final moved = FakeFileStore()..files[key] = photo.sealed;
    expect(await kmCopyScopedFile(moved, photo.file, from: _space, to: null), isTrue);
    expect(moved.files['photo-1'], photo.sealed);
    expect(await kmCopyScopedFile(FakeFileStore(), photo.file, from: _space, to: null), isFalse);
  });

  test('a file fetched for a space’s item is stored under the space’s name for it', () async {
    final w = _world();
    final photo = _attachment('photo-1', 1000);
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: FakeFileStore()..files['photo-1'] = photo.sealed,
      lists: Lists(
        notes: [
          _noteWith([photo.file]),
        ],
      ),
    );
    final result = await one.run();
    // The vault holds a file of the same id, which says nothing of the space's
    final store = FakeFileStore()..files['photo-1'] = Uint8List(10);
    final files = KmFiles(store: store, connection: one.connection, server: FakeKlavidorServer.url).forScope(_space);

    expect(await files.download(result.doc, itemIdOf: (id) => id), 1);

    expect(store.files[kmAttachmentKey('photo-1', scope: _space)], photo.sealed);
    expect(store.files['photo-1'], hasLength(10));
  });

  test('a file under an entry’s plain id that is not its file is fetched again', () async {
    final w = _world();
    final photo = _attachment('photo-2', 1000);
    final one = KmPhone(
      w.server,
      clock: w.clock,
      fileStore: FakeFileStore()..files['photo-2'] = photo.sealed,
      lists: Lists(
        notes: [
          _noteWith([photo.file]),
        ],
      ),
    );
    final result = await one.run();
    // A space's file of the same id, under another key, took the plain name before this device had the vault's own
    final store = FakeFileStore()..files['photo-2'] = _attachment('photo-2', 1000).sealed;
    final files = KmFiles(store: store, connection: one.connection, server: FakeKlavidorServer.url);

    expect(await files.download(result.doc, itemIdOf: (id) => id), 1);
    expect(store.files['photo-2'], photo.sealed);
    expect(await files.download(result.doc, itemIdOf: (id) => id), 0);
  });
}
