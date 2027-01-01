/// Making, listing, editing and deleting the account's Sends, over [KmHost] and the Send routes of the server
/// (`docs/plans/add-sends.md`, designs 4 and 5). Every call runs inside [KmHost.withAccount] after
/// [KmHost.requireHome], so Sends live on the home server only, and the account's keys are wiped when it returns.
///
/// Nothing about a Send is kept on the phone: the list is read again each time, and a Send's link is rebuilt from
/// its sealed key when it is asked for. The link key, the payload key and the meta key live only inside a call and
/// are wiped before it returns. The server gets ciphertext, the proof of a password and nothing else.
///
/// On a server that lists `send-2`, a password given to a Send makes it format 2: it protects the contents, reading
/// or changing them asks for it, and the link ends in `/2`. A server without it can only guard the download, and no
/// password is taken until the caller says the person accepted that (`acceptDownloadOnlyPassword`).
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;

import '../../crypto/account/argon2id.dart';
import '../../crypto/account/encoding.dart';
import '../../crypto/account/send.dart';
import '../../models/secure_note.dart' show attachmentSizeLimit;
import '../sync/klavidor/km_account.dart';
import '../sync/klavidor/km_api.dart';
import '../sync/klavidor/km_host.dart';
import '../sync/klavidor/km_models.dart';
import '../sync/klavidor/km_sends_api.dart';
import 'send_link.dart';

/// The largest file a Send is made from, the app's attachment limit.
const sendFileLimit = attachmentSizeLimit;

/// The most days ahead a Send's deletion may be.
const sendMaxDeleteDays = 30;

/// The choices of "Deletes after", in days.
const sendDeleteDayChoices = [1, 2, 3, 7, 14, 30];

/// Why an input was refused before anything was sealed or sent.
enum SendsInvalid {
  /// A Send needs a name.
  noName,

  /// A text Send needs a text.
  noText,

  /// The sealed payload would be over the server's 256 KiB.
  textTooLong,

  /// The sealed meta would be over the server's 16 KiB.
  notesTooLong,

  /// A file over [sendFileLimit].
  fileTooBig,

  /// The deletion isn't 1 to 30 days ahead.
  deletion,

  /// The link would stop working after the Send is deleted, or already has.
  expiry,

  /// An open limit under 1, or under the opens already used.
  maxAccess,

  /// The Send's password is needed, to read it or to change its name, text or password.
  passwordNeeded,

  /// The password of this file Send can't be set, changed or removed, as its file was sealed when it was made: delete
  /// it and make a new one.
  filePassword,

  /// This server keeps a password out of the encryption: it only guards the download. Tell the person, and pass
  /// `acceptDownloadOnlyPassword` once they accept it.
  downloadOnlyPassword,
}

/// An input the service refused.
class SendsInvalidInput implements Exception {
  const SendsInvalidInput(this.reason);

  final SendsInvalid reason;

  @override
  String toString() => 'Send input refused: ${reason.name}';
}

/// The answer to an edit that changes the Send's link was lost, and the Send can't be read to find out whether the change
/// was made: the link may be another one now. Say so, and have the person open the Send and copy its link again.
class SendsLinkUncertain implements Exception {
  const SendsLinkUncertain(this.cause);

  /// The failure that left it open.
  final Object cause;

  @override
  String toString() => 'The link of this Send may have changed: $cause';
}

/// The answer to a change of password was lost, and nothing this device can read says whether it was made: the Send may
/// have the new password, or the old one still. Say so; the link is the same either way.
class SendsPasswordUncertain implements Exception {
  const SendsPasswordUncertain(this.cause);

  /// The failure that left it open.
  final Object cause;

  @override
  String toString() => 'The password of this Send may have changed: $cause';
}

/// A file Send's bytes didn't go up after three tries, and the Send was deleted so none waits closed.
class SendsUploadFailed implements Exception {
  const SendsUploadFailed(this.cause);

  /// The last failure.
  final Object cause;

  @override
  String toString() => 'The file did not go up: $cause';
}

/// What an edit did: the Send as it is now, and its link when the edit changed it.
class SendChange {
  const SendChange(this.send, {this.newLink});

  final KmSend send;

  /// Set when the format changed, so the link shared before no longer opens the Send: show this one to be copied.
  final String? newLink;
}

/// What the New Send sheet gives: a text or a file, and the options.
class NewSend {
  /// A Send of [text].
  NewSend.text({
    required this.name,
    required String this.text,
    this.notes = '',
    this.deleteInDays = 7,
    this.expiresAt,
    this.maxAccess,
    this.password,
    this.hideEmail = false,
    this.acceptDownloadOnlyPassword = false,
  }) : fileBytes = null,
       mime = null;

  /// A Send of the file [bytes], named [name] for the recipient, of media type [mime].
  NewSend.file({
    required this.name,
    required Uint8List bytes,
    required String this.mime,
    this.notes = '',
    this.deleteInDays = 7,
    this.expiresAt,
    this.maxAccess,
    this.password,
    this.hideEmail = false,
    this.acceptDownloadOnlyPassword = false,
  }) : fileBytes = bytes,
       text = null;

  /// The name the recipient sees, and the owner's list shows.
  final String name;

  /// The text of a text Send, else null.
  final String? text;

  /// A file Send's plaintext, else null.
  final Uint8List? fileBytes;

  /// A file's media type, else null.
  final String? mime;

  /// Notes only the owner sees.
  final String notes;

  /// Deleted this many days from now, 1 to [sendMaxDeleteDays].
  final int deleteInDays;

  /// When the link stops working, no later than the deletion; null for never before it.
  final DateTime? expiresAt;

  /// How many times it may be opened, from 1; null for no limit.
  final int? maxAccess;

  /// An optional password. Empty means none. It is never sent: only its proof is.
  final String? password;

  final bool hideEmail;

  /// The person accepted that the password only guards the download, on a server that can do no more.
  final bool acceptDownloadOnlyPassword;

  bool get isFile => fileBytes != null;
}

/// A Send made: the server's answer, and its link. The link holds the key: show it, copy it, share it, and let go.
class MadeSend {
  const MadeSend({required this.send, required this.link});

  final KmSend send;
  final String link;
}

/// What an owner's list shows of a Send, from the DTO alone.
enum SendStatus { active, expired, usedUp, off, waitingForFile }

/// The status of [send] at [now], in the plan's order: off, expired, used up, waiting for its file, else active.
SendStatus sendStatus(KmListedSend send, DateTime now) {
  if (send.disabled) return SendStatus.off;
  final expires = send.expiresAt;
  if (expires != null && !expires.isAfter(now)) return SendStatus.expired;
  final limit = send.maxAccess;
  if (limit != null && send.accessCount >= limit) return SendStatus.usedUp;
  final file = send.file;
  if (file != null && !file.ready) return SendStatus.waitingForFile;
  return SendStatus.active;
}

/// One of the account's Sends in the list: the server's [send] and what the account's own key read of its meta.
class OwnedSend {
  const OwnedSend({required this.send, required this.status, this.meta});

  final KmSend send;
  final SendStatus status;

  /// The owner's name and notes, or null when the meta doesn't open on this phone: "Can't be read on this phone",
  /// with Delete only.
  final SendMeta? meta;

  bool get readable => meta != null;
  bool get isFile => send.kind == sendKindFile;
}

/// What an edit changes. The server replaces every option, so every one is given.
class SendEdit {
  const SendEdit({
    required this.name,
    required this.notes,
    required this.deletionAt,
    this.text,
    this.expiresAt,
    this.maxAccess,
    this.hideEmail = false,
    this.disabled = false,
    this.newPassword,
    this.removePassword = false,
    this.currentPassword,
    this.acceptDownloadOnlyPassword = false,
  });

  /// The new name. A file Send keeps its own.
  final String name;
  final String notes;

  /// The new text of a text Send; null keeps it.
  final String? text;
  final DateTime deletionAt;
  final DateTime? expiresAt;

  /// The open limit, from the opens used; null for none.
  final int? maxAccess;
  final bool hideEmail;
  final bool disabled;

  /// A new password, set or changed; null or empty keeps it.
  final String? newPassword;

  /// Takes the password away. Not together with [newPassword].
  final bool removePassword;

  /// The password a format 2 Send has now, needed to change its name, text or password.
  final String? currentPassword;

  /// The person accepted that [newPassword] only guards the download, on a server that can do no more.
  final bool acceptDownloadOnlyPassword;
}

/// The owner's Sends.
class SendsService {
  SendsService({required this.host, required this.target, this.clock = DateTime.now, this.proofRunner = isolateArgon2id});

  final KmHost host;
  final KlavidorTarget target;
  final DateTime Function() clock;

  /// Runs Argon2id for the password proof, [isolateArgon2id] by default.
  final Argon2idRunner proofRunner;

  Future<T> _run<T>(Future<T> Function(KmConnection connection, KmSendsApi sends, Uint8List itemWrapKey, KmAccount account) action) async {
    host.requireHome(target);
    return host.withAccount(target, (connection, account) async {
      final session = account.openSession();
      try {
        return await action(connection, KmSendsApi(connection.api), session.keys.itemWrapKey, account);
      } finally {
        session.dispose();
      }
    });
  }

  // ─── Making ────────────────────────────────────────────────────────────

  /// The Send whose making got no answer, by what it was made of: looked for before the same is made again.
  ({String input, String id})? _lost;

  /// Makes a Send, and for a file uploads its bytes, then gives the link. A taken id is answered once with a new one.
  /// A file that doesn't go up after three tries is deleted again, and [SendsUploadFailed] says so. When the answer to
  /// the making is lost, the Send is looked for, then or at the next try with the same [input], and not made twice.
  Future<MadeSend> make(NewSend input) async {
    final now = clock();
    _checkNew(input, now);
    final inputKey = _inputKey(input, now);
    return _run((connection, sends, itemWrapKey, account) async {
      final lost = _lost;
      if (lost != null && lost.input == inputKey) {
        final earlier = await _takeLost(connection, sends, itemWrapKey, lost.id);
        _lost = null;
        if (earlier != null) return earlier;
      }
      for (var attempt = 0; ; attempt++) {
        try {
          return await _makeOnce(connection, sends, itemWrapKey, account.keyVersion, input, inputKey, now);
        } on SendsError catch (e) {
          if (e.problem != SendsProblem.taken || attempt > 0) rethrow;
        }
      }
    });
  }

  Future<MadeSend> _makeOnce(
    KmConnection connection,
    KmSendsApi sends,
    Uint8List itemWrapKey,
    int keyVersion,
    NewSend input,
    String inputKey,
    DateTime now,
  ) async {
    final sendId = newSendId();
    final linkKey = newSendLinkKey();
    Uint8List? payloadKey;
    final metaKey = sendMetaKey(itemWrapKey, sendId, keyVersion);
    Uint8List? proof;
    Uint8List? passwordKey;
    var format = sendFormatPlain;
    try {
      final password = input.password;
      if (password != null && password.isNotEmpty) {
        if (await _takesSealedPasswords(connection)) {
          format = sendFormatSealed;
        } else if (!input.acceptDownloadOnlyPassword) {
          throw const SendsInvalidInput(SendsInvalid.downloadOnlyPassword);
        }
        final made = await sendProof(password, linkKey, sendId, runner: proofRunner);
        if (format == sendFormatSealed) {
          passwordKey = made;
          proof = sendProofV2(made);
        } else {
          proof = made;
        }
      }
      payloadKey = passwordKey == null ? sendPayloadKey(linkKey) : sendPayloadKeyV2(linkKey, passwordKey);
      final kind = input.isFile ? sendKindFile : sendKindText;
      final payload = input.isFile
          ? SendPayload.file(name: input.name, mime: input.mime!, size: input.fileBytes!.length)
          : SendPayload.text(name: input.name, text: input.text!);
      final sealedPayload = await sealSendPart(
        sealLabel: format == sendFormatSealed ? SendLabel.payloadV2 : SendLabel.payload,
        key: payloadKey,
        sendId: sendId,
        kind: kind,
        plaintext: payload.encode(),
      );
      if (sealedPayload.length > sendMaxPayloadLength) throw const SendsInvalidInput(SendsInvalid.textTooLong);
      final sealedMeta = await sealSendPart(
        sealLabel: SendLabel.meta,
        key: metaKey,
        sendId: sendId,
        kind: kind,
        plaintext: SendMeta(name: input.name, notes: input.notes).encode(),
      );
      if (sealedMeta.length > sendMaxMetaLength) throw const SendsInvalidInput(SendsInvalid.notesTooLong);
      final sealedKey = await wrapLinkKey(itemWrapKey: itemWrapKey, sendId: sendId, keyVersion: keyVersion, linkKey: linkKey);
      final file = input.isFile ? await sealSendFile(input.fileBytes!, linkKey, passwordKey: passwordKey) : null;
      final request = KmNewSend(
        id: uuidText(sendId),
        kind: kind,
        meta: sealedMeta,
        sealedKey: sealedKey,
        payload: sealedPayload,
        fileSize: file?.length,
        maxAccess: input.maxAccess,
        hideEmail: input.hideEmail,
        expiresAt: input.expiresAt,
        deletionAt: now.add(Duration(days: input.deleteInDays)),
        password: proof,
        format: format,
      );
      KmSend made;
      try {
        made = await connection.call((token) => sends.create(connection.server, token, request));
      } on KmError catch (e) {
        if (e.problem != KmProblem.network) rethrow;
        // The answer may be all that was lost
        _lost = (input: inputKey, id: request.id);
        final MadeSend? earlier;
        try {
          earlier = await _takeLost(connection, sends, itemWrapKey, request.id);
        } on Object {
          throw e;
        }
        _lost = null;
        if (earlier == null) rethrow;
        return earlier;
      }
      if (file != null) {
        made = await _upload(connection, sends, made, file);
      }
      return MadeSend(
        send: made,
        link: sendLink(connection.server, sendId, linkKey, format: format),
      );
    } finally {
      wipe(linkKey);
      if (payloadKey != null) wipe(payloadKey);
      wipe(metaKey);
      if (proof != null) wipe(proof);
      if (passwordKey != null) wipe(passwordKey);
    }
  }

  /// Whether a password given to a Send on this server protects its contents. When it doesn't, say so before the
  /// person sets one: it only guards the download.
  Future<bool> passwordProtectsContents() => _run((connection, sends, itemWrapKey, account) => _takesSealedPasswords(connection));

  /// Whether the server keeps format 2 Sends.
  Future<bool> _takesSealedPasswords(KmConnection connection) async =>
      (await connection.api.config(connection.server)).features.contains('send-2');

  /// The format of [send], whose link key is [linkKey], found from what only this account can check, so a server
  /// can't shorten the link: 2 when its payload doesn't open under the link key alone.
  Future<int> _formatOf(KmSend send, Uint8List linkKey) async {
    if (send.format == sendFormatSealed) return sendFormatSealed;
    final payloadKey = sendPayloadKey(linkKey);
    try {
      await openSendPart(sealLabel: SendLabel.payload, key: payloadKey, sendId: uuidBytes(send.id), kind: send.kind, sealed: send.payload);
      return sendFormatPlain;
    } on CorruptedException {
      return sendFormatSealed;
    } finally {
      wipe(payloadKey);
    }
  }

  /// What is left of the Send [id], whose making got no answer: a text Send is whole and given with its link; a file
  /// Send has no bytes and no address to put them, so it is deleted. Null when there is nothing to give.
  Future<MadeSend?> _takeLost(KmConnection connection, KmSendsApi sends, Uint8List itemWrapKey, String id) async {
    final KmSend found;
    try {
      found = await connection.call((token) => sends.get(connection.server, token, id));
    } on SendsError catch (e) {
      if (e.problem == SendsProblem.notFound) return null;
      rethrow;
    }
    if (found.kind == sendKindFile) {
      await connection.call((token) => sends.delete(connection.server, token, id));
      return null;
    }
    final sendId = uuidBytes(found.id);
    final linkKey = await unwrapLinkKey(itemWrapKey: itemWrapKey, sendId: sendId, sealedKey: found.sealedKey);
    try {
      return MadeSend(
        send: found,
        link: sendLink(connection.server, sendId, linkKey, format: await _formatOf(found, linkKey)),
      );
    } finally {
      wipe(linkKey);
    }
  }

  /// What [input] is made of, to tell a second try of one making from another Send. The expiry is by the hour from
  /// [now], as each try computes its own.
  String _inputKey(NewSend input, DateTime now) {
    String digest(List<int> bytes) => hash.sha256.convert(bytes).toString();
    final password = input.password;
    return jsonEncode([
      input.name,
      input.text,
      input.mime,
      input.notes,
      input.deleteInDays,
      input.maxAccess,
      input.hideEmail,
      if (password != null && password.isNotEmpty) digest(utf8.encode(password)) else null,
      if (input.expiresAt case final expiry?) (expiry.difference(now).inMinutes / 60).round() else null,
      if (input.fileBytes case final bytes?) digest(bytes) else null,
    ]);
  }

  /// Puts a file Send's bytes up, with two more tries, and deletes the Send when they don't go.
  Future<KmSend> _upload(KmConnection connection, KmSendsApi sends, KmSend made, Uint8List file) async {
    final address = made.uploadUrl;
    Object? last;
    if (address != null) {
      for (var attempt = 0; attempt < 3; attempt++) {
        try {
          return await connection.call((token) => sends.upload(connection.server, token, made.id, address, file));
        } on SendsError catch (e) {
          // A file that is in already means an earlier try got through and its answer was lost
          if (e.problem == SendsProblem.alreadyUploaded) {
            return connection.call((token) => sends.get(connection.server, token, made.id));
          }
          last = e;
          break;
        } on KmError catch (e) {
          if (e.problem != KmProblem.network && e.problem != KmProblem.server) rethrow;
          last = e;
        }
      }
    }
    // No Send is left waiting closed for the server's 24-hour purge
    try {
      await connection.call((token) => sends.delete(connection.server, token, made.id));
    } on Object {
      // Best effort: the server purges it itself
    }
    throw SendsUploadFailed(last ?? const FormatException('the server gave no upload address'));
  }

  void _checkNew(NewSend input, DateTime now) {
    if (input.name.trim().isEmpty) throw const SendsInvalidInput(SendsInvalid.noName);
    if (input.isFile) {
      if (input.fileBytes!.length > sendFileLimit) throw const SendsInvalidInput(SendsInvalid.fileTooBig);
    } else if (input.text!.isEmpty) {
      throw const SendsInvalidInput(SendsInvalid.noText);
    }
    if (input.deleteInDays < 1 || input.deleteInDays > sendMaxDeleteDays) {
      throw const SendsInvalidInput(SendsInvalid.deletion);
    }
    final deletion = now.add(Duration(days: input.deleteInDays));
    final expires = input.expiresAt;
    if (expires != null && (expires.isAfter(deletion) || !expires.isAfter(now))) {
      throw const SendsInvalidInput(SendsInvalid.expiry);
    }
    final limit = input.maxAccess;
    if (limit != null && limit < 1) throw const SendsInvalidInput(SendsInvalid.maxAccess);
  }

  // ─── Listing, viewing, linking ─────────────────────────────────────────

  /// The account's Sends, newest first. Each Send's meta is opened with the key its `sealedKey` names; one that
  /// doesn't open is listed with no meta.
  Future<List<OwnedSend>> list() => _run((connection, sends, itemWrapKey, account) async {
    final listed = await connection.call((token) => sends.list(connection.server, token));
    final now = clock();
    return [for (final send in listed) OwnedSend(send: send, status: sendStatus(send, now), meta: await _readMeta(itemWrapKey, send))];
  });

  Future<SendMeta?> _readMeta(Uint8List itemWrapKey, KmSend send) async {
    final metaKey = sendMetaKey(itemWrapKey, uuidBytes(send.id), sealedKeyVersion(send.sealedKey));
    try {
      final plain = await openSendPart(
        sealLabel: SendLabel.meta,
        key: metaKey,
        sendId: uuidBytes(send.id),
        kind: send.kind,
        sealed: send.meta,
      );
      return SendMeta.parse(plain);
    } on CorruptedException {
      return null;
    } on MalformedException {
      return null;
    } finally {
      wipe(metaKey);
    }
  }

  /// The link of [owned], rebuilt from its sealed key. The link holds the key, so it goes to the secret clipboard or
  /// the share sheet and nowhere else.
  Future<String> linkOf(OwnedSend owned) => _run((connection, sends, itemWrapKey, account) async {
    final sendId = uuidBytes(owned.send.id);
    final linkKey = await unwrapLinkKey(itemWrapKey: itemWrapKey, sendId: sendId, sealedKey: owned.send.sealedKey);
    try {
      return sendLink(connection.server, sendId, linkKey, format: await _formatOf(owned.send, linkKey));
    } finally {
      wipe(linkKey);
    }
  });

  /// The text of a text Send, opened from its DTO with the key from its sealed key. It makes no public request, so
  /// it spends no open. A format 2 Send needs its [password]: without it, [SendsInvalidInput] `passwordNeeded`, and
  /// with another, [SendsError] `wrongPassword`.
  Future<SendPayload> view(OwnedSend owned, {String? password}) =>
      _run((connection, sends, itemWrapKey, account) => _readPayload(itemWrapKey, owned.send, password));

  Future<SendPayload> _readPayload(Uint8List itemWrapKey, KmSend send, String? password) async {
    final sendId = uuidBytes(send.id);
    final linkKey = await unwrapLinkKey(itemWrapKey: itemWrapKey, sendId: sendId, sealedKey: send.sealedKey);
    Uint8List? payloadKey;
    try {
      final format = await _formatOf(send, linkKey);
      payloadKey = format == sendFormatSealed ? await _passwordPayloadKey(password, linkKey, sendId) : sendPayloadKey(linkKey);
      return await _openPayload(send, format, payloadKey);
    } finally {
      wipe(linkKey);
      if (payloadKey != null) wipe(payloadKey);
    }
  }

  /// A format 2 Send's payload key, from the [password] it has.
  Future<Uint8List> _passwordPayloadKey(String? password, Uint8List linkKey, Uint8List sendId) async {
    if (password == null || password.isEmpty) throw const SendsInvalidInput(SendsInvalid.passwordNeeded);
    final passwordKey = await sendProof(password, linkKey, sendId, runner: proofRunner);
    try {
      return sendPayloadKeyV2(linkKey, passwordKey);
    } finally {
      wipe(passwordKey);
    }
  }

  /// The payload of [send] under [payloadKey]. A format 2 one that doesn't open is a wrong password.
  Future<SendPayload> _openPayload(KmSend send, int format, Uint8List payloadKey) async {
    try {
      final plain = await openSendPart(
        sealLabel: format == sendFormatSealed ? SendLabel.payloadV2 : SendLabel.payload,
        key: payloadKey,
        sendId: uuidBytes(send.id),
        kind: send.kind,
        sealed: send.payload,
      );
      return SendPayload.parse(plain, send.kind);
    } on CorruptedException {
      if (format != sendFormatSealed) rethrow;
      throw const SendsError(SendsProblem.wrongPassword);
    }
  }

  // ─── Editing and deleting ──────────────────────────────────────────────

  /// Changes [owned]: its meta sealed again with a fresh nonce, a text Send's payload sealed again under the same
  /// link key when its text, name or password changed, every option, and the password (set, changed or removed). The
  /// key, the file and the open count never change.
  ///
  /// A password set or changed on a text Send makes it format 2 on a server that has it, and removing the password
  /// of a format 2 Send makes it format 1. Either changes the link: [SendChange.newLink] is the one to share, and the
  /// old one no longer opens the Send. A format 2 Send needs [SendEdit.currentPassword] to change its name, text or
  /// password. A file Send can't take a password this way, as its file is sealed already.
  Future<SendChange> update(OwnedSend owned, SendEdit edit) async {
    final send = owned.send;
    final now = clock();
    if (edit.name.trim().isEmpty) throw const SendsInvalidInput(SendsInvalid.noName);
    final deletionDays = edit.deletionAt.difference(now);
    if (!edit.deletionAt.isAfter(now) || deletionDays > const Duration(days: sendMaxDeleteDays)) {
      throw const SendsInvalidInput(SendsInvalid.deletion);
    }
    final expires = edit.expiresAt;
    if (expires != null && expires.isAfter(edit.deletionAt)) throw const SendsInvalidInput(SendsInvalid.expiry);
    final limit = edit.maxAccess;
    if (limit != null && (limit < 1 || limit < send.accessCount)) throw const SendsInvalidInput(SendsInvalid.maxAccess);
    if (edit.text != null && edit.text!.isEmpty && !owned.isFile) throw const SendsInvalidInput(SendsInvalid.noText);
    final newPassword = edit.newPassword != null && edit.newPassword!.isNotEmpty ? edit.newPassword : null;
    final removes = newPassword == null && edit.removePassword;
    return _run((connection, sends, itemWrapKey, account) async {
      final sendId = uuidBytes(send.id);
      final version = sealedKeyVersion(send.sealedKey);
      final linkKey = await unwrapLinkKey(itemWrapKey: itemWrapKey, sendId: sendId, sealedKey: send.sealedKey);
      final metaKey = sendMetaKey(itemWrapKey, sendId, version);
      Uint8List? payloadKey;
      Uint8List? nextKey;
      Uint8List? proof;
      try {
        final format = await _formatOf(send, linkKey);
        final seals = newPassword != null && await _takesSealedPasswords(connection);
        if (owned.isFile && ((newPassword != null && (seals || format == sendFormatSealed)) || (removes && format == sendFormatSealed))) {
          throw const SendsInvalidInput(SendsInvalid.filePassword);
        }
        if (newPassword != null && !seals && format == sendFormatPlain && !edit.acceptDownloadOnlyPassword) {
          throw const SendsInvalidInput(SendsInvalid.downloadOnlyPassword);
        }
        final nextFormat = seals ? sendFormatSealed : (removes ? sendFormatPlain : format);
        // A file Send's name is its file's and can't change
        final name = owned.isFile ? (owned.meta?.name ?? edit.name) : edit.name;
        final sealedMeta = await sealSendPart(
          sealLabel: SendLabel.meta,
          key: metaKey,
          sendId: sendId,
          kind: send.kind,
          plaintext: SendMeta(name: name, notes: edit.notes).encode(),
        );
        if (sealedMeta.length > sendMaxMetaLength) throw const SendsInvalidInput(SendsInvalid.notesTooLong);
        // A format 2 Send's payload is only opened when something in it or its key is to change
        final touches = format == sendFormatPlain || newPassword != null || removes || edit.text != null || name != owned.meta?.name;
        Uint8List? sealedPayload;
        if (!owned.isFile && touches) {
          payloadKey = format == sendFormatSealed
              ? await _passwordPayloadKey(edit.currentPassword, linkKey, sendId)
              : sendPayloadKey(linkKey);
          final current = await _openPayload(send, format, payloadKey);
          final text = edit.text ?? current.text!;
          final rekeys = nextFormat != format || (newPassword != null && nextFormat == sendFormatSealed);
          if (newPassword != null) {
            final passwordKey = await sendProof(newPassword, linkKey, sendId, runner: proofRunner);
            try {
              if (nextFormat == sendFormatSealed) {
                proof = sendProofV2(passwordKey);
                nextKey = sendPayloadKeyV2(linkKey, passwordKey);
              } else {
                proof = Uint8List.fromList(passwordKey);
              }
            } finally {
              wipe(passwordKey);
            }
          } else if (rekeys) {
            nextKey = sendPayloadKey(linkKey);
          }
          if (rekeys || text != current.text || name != current.name) {
            sealedPayload = await _sealText(nextKey ?? payloadKey, send, nextFormat, name, text);
          }
        } else if (newPassword != null) {
          // A file Send of format 1, on a server that can do no more
          proof = await sendProof(newPassword, linkKey, sendId, runner: proofRunner);
        }
        // A server that keeps the format is told it with every new payload, so that it can require it
        final names =
            sealedPayload != null &&
            (format == sendFormatSealed || nextFormat == sendFormatSealed || await _takesSealedPasswords(connection));
        final request = KmSendUpdate(
          meta: sealedMeta,
          payload: sealedPayload,
          maxAccess: edit.maxAccess,
          hideEmail: edit.hideEmail,
          disabled: edit.disabled,
          expiresAt: edit.expiresAt,
          deletionAt: edit.deletionAt,
          password: proof,
          removePassword: removes,
          format: names ? nextFormat : null,
          keyVersion: version,
        );
        String? linkAfter(int next) => next == format ? null : sendLink(connection.server, sendId, linkKey, format: next);
        final KmSend updated;
        try {
          updated = await connection.call((token) => sends.update(connection.server, token, send.id, request));
        } on KmError catch (e) {
          // The server keeps the password of this Send as it is: the same answer as the one given before sending
          if (e.slug == 'send-password-fixed') throw const SendsInvalidInput(SendsInvalid.filePassword);
          final passwordChanges = newPassword != null || removes;
          if (e.problem != KmProblem.network || (nextFormat == format && !passwordChanges)) rethrow;
          // The change may have been made and its answer lost, which would leave the person with a link that no longer works,
          // or with a password they don't know is the Send's
          final KmSend now;
          try {
            now = await connection.call((token) => sends.get(connection.server, token, send.id));
          } on Exception {
            throw nextFormat != format ? SendsLinkUncertain(e) : SendsPasswordUncertain(e);
          }
          if (nextFormat != format) {
            if (await _formatOf(now, linkKey) != nextFormat) rethrow;
          } else if (format == sendFormatSealed && nextKey != null) {
            // The payload opens under the new password's key when the change was made
            try {
              await _openPayload(now, format, nextKey);
            } on SendsError {
              throw e;
            }
          } else if (now.hasPassword == send.hasPassword) {
            // A password in the place of another one, or a removal that left one: only the latter says it was not made
            if (removes) rethrow;
            throw SendsPasswordUncertain(e);
          }
          return SendChange(now, newLink: linkAfter(nextFormat));
        }
        return SendChange(updated, newLink: linkAfter(nextFormat));
      } finally {
        wipe(linkKey);
        wipe(metaKey);
        if (payloadKey != null) wipe(payloadKey);
        if (nextKey != null) wipe(nextKey);
        if (proof != null) wipe(proof);
      }
    });
  }

  /// A text Send's payload of [format] under [payloadKey].
  Future<Uint8List> _sealText(Uint8List payloadKey, KmSend send, int format, String name, String text) async {
    final sealed = await sealSendPart(
      sealLabel: format == sendFormatSealed ? SendLabel.payloadV2 : SendLabel.payload,
      key: payloadKey,
      sendId: uuidBytes(send.id),
      kind: send.kind,
      plaintext: SendPayload.text(name: name, text: text).encode(),
    );
    if (sealed.length > sendMaxPayloadLength) throw const SendsInvalidInput(SendsInvalid.textTooLong);
    return sealed;
  }

  /// Deletes [owned] and its file. A Send that is gone already counts as deleted.
  Future<void> delete(OwnedSend owned) => deleteById(owned.send.id);

  /// Deletes the Send [id]. A Send that is gone already counts as deleted.
  Future<void> deleteById(String id) => _run((connection, sends, itemWrapKey, account) {
    return connection.call((token) => sends.delete(connection.server, token, id));
  });
}
