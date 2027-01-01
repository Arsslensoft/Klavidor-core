/// Device approvals, both sides (add-kemlock-server-sync, design 11).
///
/// **An open device approves** ([KmApprovals]). It reads
/// `GET /devices/approvals` while the vault is open (on open, on a nudge, at
/// each sync) and drops requests older than 15 minutes. It computes the
/// five-word phrase of each from the request's one-time `kx1` public key
/// ([approvalPhrase]) and never shows it: the person reads all five words from
/// the new device and types them, and three wrong answers deny the request, as
/// does a request that comes back with another key ([KmApprovalMemory]). The
/// server's own words are a cross-check only: if
/// they differ from the computed ones the server holds another key than the one
/// the words were made from, and the approval stops. Approve asks the owner
/// (`ownerCheckProvider`, always, whatever "Ask before showing a secret" says)
/// and, where the server takes one, a fresh proof ([KmApprovals.needsProof]),
/// seals the root key to the request's key in a sealed box under the
/// `"device-approval"` context, and posts only that blob. Deny posts a refusal
/// and no key.
///
/// **A new device waits for approval** ([KmApprovalFlow]), after SSO or when it
/// has no other way to open the account. It makes a one-time `kx1` key pair,
/// asks, shows its own phrase, polls the request every 2 seconds for up to 15
/// minutes, and opens the answer with its private key. Then it signs in by the
/// device key: a challenge for the approved request, answered with a proof of
/// the same key that made the request, and the account's second step when it has
/// one ([KmApprovalSecondStep]). Nothing in the box says who sealed it, so the
/// account is not to be kept until the person has compared its fingerprint with
/// the approving device's ([KmApprovalCompare]).
///
/// Pure Dart, no Flutter. Time comes in as functions so a fake clock runs a
/// 15-minute wait in no time.
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;

import '../../../core/public_suffix_list.dart';
import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/fingerprint_check.dart';
import '../../../crypto/account/keys.dart';
import '../../../crypto/account/kx1.dart';
import '../../../crypto/account/sealed_box.dart';
import '../../../crypto/account/secret_key.dart';
import 'km_account.dart';
import 'km_api.dart';
import 'km_auth_api.dart';
import 'km_dpop.dart';
import 'km_fresh_proof.dart';
import 'km_marks.dart';
import 'km_passkey.dart' show KmPasskeyAsserter, kmSecurityKeySecondStep;
import 'km_phrase.dart';
import 'km_session.dart';
import 'km_signin.dart';
import 'km_two_step_api.dart';

/// How long a request lives, and how long the new phone waits for an answer.
const approvalLifetime = Duration(minutes: 15);

/// How far this device's clock may be from the server's before a screen says it is wrong.
const approvalClockWarning = Duration(minutes: 5);

/// How often the new phone asks whether its request was answered.
const approvalPollInterval = Duration(seconds: 2);

/// Why an approval stopped. The names are the ends of the `kemlock.approval.problem.*` message ids.
enum KmApprovalIssue {
  /// The owner didn't show it is them: nothing was sealed or sent.
  ownerCheck,

  /// The server's five words aren't the ones this phone computed from the key: the server holds another key
  /// than the one the words were made from. Nothing was sent.
  phraseMismatch,

  /// The server's list gave no public key for the request, so there is nothing to seal to or to compute the
  /// words from: this server can't be approved from here yet.
  noKey,

  /// The request is older than 15 minutes, or the server says it expired.
  expired,

  /// The digits typed aren't the asked groups of the new device's fingerprint: the keys it was given aren't the
  /// account's, or the person mistyped.
  fingerprintMismatch,

  /// The words typed aren't the five the new device shows. [KmApprovalError.triesLeft] says how many answers are left.
  /// Nothing was sent.
  wrongWords,

  /// Three wrong answers: the request was denied.
  tooManyTries,

  /// The request came back with another one-time key than it was first seen with: it was denied.
  keyChanged,

  /// The server wants a fresh proof and got none.
  proofNeeded,

  /// The server didn't take the proof: a wrong, expired or used one. Ask for it again.
  proofRefused,

  /// The account has nothing to prove and the sign-in is more than ten minutes old: sign in again, then approve.
  /// Asking for a code would not help.
  signInAgain,
}

/// An approval that stopped.
class KmApprovalError implements Exception {
  const KmApprovalError(this.issue, {this.triesLeft});

  final KmApprovalIssue issue;

  /// With [KmApprovalIssue.wrongWords], the answers left before the request is denied.
  final int? triesLeft;

  @override
  String toString() => 'KmApprovalError(${issue.name})';
}

/// A pending request as the approving device shows it. It holds neither the words nor the name as it was sent.
class KmPendingApproval {
  /// [phrase] is the one computed from the request's key, and decides whether its name is shown.
  KmPendingApproval({
    required KmApprovalRequest request,
    required this.age,
    required this.serverPhraseAgrees,
    String? phrase,
    this.triesLeft = approvalWordTries,
    this.keyChanged = false,
  }) : _request = request,
       deviceName = phrase == null ? null : approvalDeviceName(request.deviceName, phrase);

  final KmApprovalRequest _request;

  String get id => _request.id;

  /// The kind of app that asks, one of [approvalDeviceKinds]. A screen heads the request with it, and puts [deviceName]
  /// below.
  String get deviceKind => approvalDeviceKind(_request.deviceKind);

  /// The requester's network, cut to its /24 or /48, or empty when the server named none.
  String get ip => approvalNetwork(_request.ip);
  DateTime get createdAt => _request.createdAt;
  DateTime get expiresAt => _request.expiresAt;

  /// Whether the server gave the request's key; without it the request can't be approved from here.
  bool get hasKey => _request.publicKey?.length == Kx1.publicKeyLength;

  /// The name the asking device gave, when it may be shown ([approvalDeviceName]).
  final String? deviceName;
  final Duration age;

  /// Whether the server's words are the ones this device computed from the request's key. False when the server gave
  /// no key. When false the sheet says to deny, and Approve stops.
  final bool serverPhraseAgrees;

  /// The answers left; at 0 the request can only be denied.
  final int triesLeft;

  /// The request came back with another key than it was first seen with, and was denied.
  final bool keyChanged;

  bool get canApprove => serverPhraseAgrees && triesLeft > 0 && !keyChanged;
}

/// Asks the owner to show it is them; true when they did. The host gives `ownerCheckProvider`'s.
typedef KmOwnerCheck = Future<bool> Function(String reason);

/// The extra binding of the device-approval sealed box: the account id (16 bytes) then the approval request's id
/// (16), so an answer can't be replayed onto another request (`docs/crypto.md`, the sealed box's contexts).
Uint8List approvalAad(String accountId, String requestId) => Uint8List.fromList([...uuidBytes(accountId), ...uuidBytes(requestId)]);

/// What a device remembers of a request: the key it first came with, and the wrong answers given.
class KmApprovalSeen {
  const KmApprovalSeen({required this.keyHash, required this.seenAt, this.wrong = 0, this.keyChanged = false});

  factory KmApprovalSeen.fromJson(Map<String, Object?> json) {
    final keyHash = json['keyHash'];
    final seenAt = DateTime.tryParse(json['seenAt'] is String ? json['seenAt']! as String : '');
    final wrong = json['wrong'];
    if (keyHash is! String || seenAt == null || wrong is! int) throw const FormatException('a seen approval request');
    return KmApprovalSeen(keyHash: keyHash, seenAt: seenAt, wrong: wrong, keyChanged: json['keyChanged'] == true);
  }

  /// SHA-256 of the one-time public key, base64url.
  final String keyHash;
  final DateTime seenAt;
  final int wrong;

  /// The request came back with another key than [keyHash]'s. It was denied for that, not for wrong words.
  final bool keyChanged;

  Map<String, Object?> toJson() => {
    'keyHash': keyHash,
    'seenAt': seenAt.toUtc().toIso8601String(),
    'wrong': wrong,
    if (keyChanged) 'keyChanged': true,
  };
}

/// Where the tries of each request and its first key are kept, so they belong to the request and not to a screen. A
/// host whose process is often restarted keeps them in storage. Nothing here is secret. Entries more than a day older
/// than the one written may be dropped.
abstract interface class KmApprovalMemory {
  Future<KmApprovalSeen?> read(String accountId, String requestId);

  Future<void> write(String accountId, String requestId, KmApprovalSeen seen);
}

/// [KmApprovalMemory] in memory.
class MemoryKmApprovalMemory implements KmApprovalMemory {
  static const _kept = Duration(days: 1);

  final _seen = <String, KmApprovalSeen>{};

  @override
  Future<KmApprovalSeen?> read(String accountId, String requestId) async => _seen['$accountId $requestId'];

  @override
  Future<void> write(String accountId, String requestId, KmApprovalSeen seen) async {
    _seen.removeWhere((_, other) => seen.seenAt.difference(other.seenAt) > _kept);
    _seen['$accountId $requestId'] = seen;
  }
}

/// The approving device's side.
class KmApprovals {
  KmApprovals({
    required this.auth,
    required this.connection,
    required this.words,
    required this.account,
    required this.ownerCheck,
    this.clock = DateTime.now,
    KmApprovalMemory? memory,
  }) : memory = memory ?? _appMemory;

  /// Shared by every [KmApprovals] of the running app that is given no other.
  static final _appMemory = MemoryKmApprovalMemory();

  final KmApprovalMemory memory;

  final KmAuthApi auth;
  final KmConnection connection;

  /// EFF's large list, as `wordListProvider` reads it.
  final List<String> words;

  /// The account whose root key is sealed. Not wiped here.
  final KmAccount account;
  final KmOwnerCheck ownerCheck;
  final DateTime Function() clock;

  Uri get _server => connection.server;

  /// How far the server's clock is ahead of this device's, as the last answer said; zero within a minute of it.
  Duration get clockSkew {
    final proofs = connection.api.proofs;
    return proofs is KmDpop ? Duration(seconds: proofs.offsetFor(_server)) : Duration.zero;
  }

  /// Whether this device's clock is wrong enough to say so.
  bool get deviceClockWrong => clockSkew.abs() > approvalClockWarning;

  /// The time by the server's clock, which dates the requests.
  DateTime _serverNow() => clock().add(clockSkew);

  /// The phrase of [request]'s key, or null when the server gave none that is one.
  String? _phraseOf(KmApprovalRequest request) {
    final key = request.publicKey;
    return key == null || key.length != Kx1.publicKeyLength ? null : approvalPhrase(key, words);
  }

  /// What is remembered of [request], whose one-time key is [key]. The first key seen is noted; a request that comes
  /// with another is denied, takes no more answers, and is remembered as changed whatever key it shows afterwards.
  Future<KmApprovalSeen> _note(KmApprovalRequest request, Uint8List key) async {
    final keyHash = b64urlEncode(hash.sha256.convert(key).bytes);
    final known = await memory.read(account.accountId, request.id);
    if (known != null && known.keyHash == keyHash) return known;
    final seen = known == null
        ? KmApprovalSeen(keyHash: keyHash, seenAt: clock())
        : KmApprovalSeen(keyHash: known.keyHash, seenAt: known.seenAt, wrong: approvalWordTries, keyChanged: true);
    await memory.write(account.accountId, request.id, seen);
    if (known != null) await _refuse(request.id);
    return seen;
  }

  Future<void> _refuse(String requestId) async {
    try {
      await connection.call((token) => auth.answerApproval(_server, token, requestId));
    } on KmError {
      // Still listed, and no answer is taken for it any more
    }
  }

  /// The requests to show: open ones under 15 minutes old, newest first.
  Future<List<KmPendingApproval>> pending() async {
    final requests = await connection.call((token) => auth.approvals(_server, token));
    final now = _serverNow();
    final shown = <KmPendingApproval>[];
    for (final request in requests) {
      final age = now.difference(request.createdAt);
      if (age > approvalLifetime || !request.expiresAt.isAfter(now)) continue;
      final phrase = _phraseOf(request);
      final noted = phrase == null ? null : await _note(request, request.publicKey!);
      final wrong = noted?.wrong ?? approvalWordTries;
      shown.add(
        KmPendingApproval(
          request: request,
          age: age < Duration.zero ? Duration.zero : age,
          serverPhraseAgrees: phrase != null && phrasesAgree(phrase, request.phrase),
          phrase: phrase,
          triesLeft: wrong >= approvalWordTries ? 0 : approvalWordTries - wrong,
          keyChanged: noted?.keyChanged ?? false,
        ),
      );
    }
    shown.sort((a, b) => a.age.compareTo(b.age));
    return shown;
  }

  Future<bool> _takesProof() async => (await connection.api.config(_server)).features.contains('approval-proof');

  /// What [approve] wants as its proof, on this server and for this account. Ask before showing a form for one.
  Future<KmProofNeed> needsProof() async {
    if (!await _takesProof()) return KmProofNeed.none;
    final profile = await connection.call<Map<String, Object?>?>(
      (token) => connection.api.call('GET', _server, '/account/profile', token: token),
    );
    return KmTwoStepApi(connection).proofNeed(hasPassword: profile?['hasPassword'] != false, twoStep: profile?['twoStep'] == true);
  }

  /// Approves [pending]: checks the [words] the person typed, all five as the new device shows them, asks the owner,
  /// seals the root key to the request's key and posts the blob with [proof] ([needsProof]). A [KmApprovalError] is
  /// thrown before anything is sent when the key is missing, the words differ, the request is too old or the owner
  /// doesn't show it; the third wrong answer denies the request first. After [KmApprovalIssue.proofNeeded],
  /// [KmApprovalIssue.proofRefused] or [KmApprovalIssue.signInAgain] the request is still there to approve.
  Future<void> approve(KmPendingApproval pending, {required String reason, required List<String> words, KmFreshProof? proof}) async {
    final request = pending._request;
    final key = request.publicKey;
    // Computed again from the key that is sealed to, whatever was listed
    final phrase = _phraseOf(request);
    if (key == null || phrase == null) throw const KmApprovalError(KmApprovalIssue.noKey);
    if (!phrasesAgree(phrase, request.phrase)) throw const KmApprovalError(KmApprovalIssue.phraseMismatch);
    final now = _serverNow();
    if (now.difference(request.createdAt) > approvalLifetime || !request.expiresAt.isAfter(now)) {
      throw const KmApprovalError(KmApprovalIssue.expired);
    }
    final seen = await _note(request, key);
    // Also when this [pending] was listed before the change
    if (seen.keyChanged) throw const KmApprovalError(KmApprovalIssue.keyChanged);
    if (seen.wrong >= approvalWordTries) throw const KmApprovalError(KmApprovalIssue.tooManyTries);
    if (!approvalWordsMatch(phrase, words)) {
      final wrong = seen.wrong + 1;
      await memory.write(account.accountId, request.id, KmApprovalSeen(keyHash: seen.keyHash, seenAt: seen.seenAt, wrong: wrong));
      if (wrong < approvalWordTries) throw KmApprovalError(KmApprovalIssue.wrongWords, triesLeft: approvalWordTries - wrong);
      await _refuse(request.id);
      throw const KmApprovalError(KmApprovalIssue.tooManyTries);
    }
    if (!await ownerCheck(reason)) throw const KmApprovalError(KmApprovalIssue.ownerCheck);
    // A server that lists no such field refuses a request that has one
    final wire = await _takesProof() ? await kmProofWire(proof) : null;
    final sealed = await sealBox(
      key,
      account.rootKey,
      context: SealContext.deviceApproval,
      aad: approvalAad(account.accountId, request.id),
    );
    try {
      await connection.call(
        (token) => auth.answerApproval(_server, token, request.id, sealedKey: sealed, proof: wire),
        replay: !kmCarriesLoginState({'proof': ?wire}),
      );
    } on KmError catch (e) {
      if (e.slug == 'proof-required') throw const KmApprovalError(KmApprovalIssue.proofNeeded);
      if (e.slug == 'proof-refused') throw const KmApprovalError(KmApprovalIssue.proofRefused);
      if (e.slug == 'sign-in-again') throw const KmApprovalError(KmApprovalIssue.signInAgain);
      rethrow;
    }
  }

  /// Denies [pending]: posts a refusal that carries no key, and takes no proof.
  Future<void> deny(KmPendingApproval pending) => connection.call((token) => auth.answerApproval(_server, token, pending.id));
}

/// How a new phone's wait for approval ended.
sealed class KmApprovalOutcome {
  const KmApprovalOutcome();
}

/// Approved: the account is open, and waits for the person to compare its fingerprint.
class KmApproved extends KmApprovalOutcome {
  const KmApproved(this.compare);

  final KmApprovalCompare compare;
}

/// How many groups of the fingerprint's twelve the new device asks to have typed ([KmFingerprintCheck]).
const kmApprovalGroups = fingerprintAskedGroups;

/// An account opened by an approval, before anything of it is kept. The person reads the fingerprint on the approving
/// device and types the groups [asked] names here; nothing is saved or synced until [confirm] returned.
class KmApprovalCompare {
  KmApprovalCompare._(this._signIn, this._session, this._account)
    : _check = KmFingerprintCheck(_account.publicBundle.fingerprintDigits),
      _secretKey = _signIn.accountSecretKey,
      _secretKeyKeyVersion = _signIn.accountSecretKeyVersion,
      _replaceKeptSecretKey = _signIn.replaceKeptSecretKey,
      _secretKeyNotice = _signIn.secretKeyNotice;

  final KmSignIn _signIn;
  final KmSession _session;
  final KmAccount _account;
  final KmFingerprintCheck _check;
  final KmSecretKeyV2? _secretKey;
  final int? _secretKeyKeyVersion;
  final bool _replaceKeptSecretKey;
  final KmSecretKeyNotice? _secretKeyNotice;

  /// The fingerprint of the keys this device was given: 12 groups of 5 digits, separated by spaces. A screen may show the
  /// groups that aren't asked, to compare, and never the [asked] ones: those are read from the approving device.
  String get fingerprint => _check.fingerprint;

  /// The [kmApprovalGroups] groups to type, numbered from 1, distinct and in ascending order, picked here after the keys
  /// arrived.
  List<int> get asked => _check.asked;

  var _done = false;

  /// The signed-in account, when [groups] are the groups of [fingerprint] that [asked] names, in that order. Anything
  /// else ends the session and throws a [KmApprovalError] of [KmApprovalIssue.fingerprintMismatch]. One answer only.
  Future<KmSignedIn> confirm(List<String> groups) async {
    if (_done) throw StateError('the comparison was already answered');
    if (!_check.matches(groups)) {
      await reject();
      throw const KmApprovalError(KmApprovalIssue.fingerprintMismatch);
    }
    _done = true;
    try {
      await kmRaiseKeyMark(_signIn.marks, _account.accountId, _account.publicBundle);
    } catch (_) {
      // Nothing of this sign-in is kept, so its session is of no use to anybody
      _account.wipeSecrets();
      _secretKey?.wipeKey();
      await _endSession(_signIn, _session);
      rethrow;
    }
    return KmSignedIn(
      session: _session,
      account: _account,
      secretKey: _secretKey,
      secretKeyKeyVersion: _secretKeyKeyVersion,
      replaceKeptSecretKey: _replaceKeptSecretKey,
      secretKeyNotice: _secretKeyNotice,
    );
  }

  /// Wipes the keys and ends the session. A server that can't be reached is not an error: nothing was kept here.
  Future<void> reject() async {
    if (_done) return;
    _done = true;
    _account.wipeSecrets();
    _secretKey?.wipeKey();
    await _endSession(_signIn, _session);
  }
}

/// Approved, and the account wants its second step before this device gets a session. Answer it with [answer],
/// [securityKeyWith] or [securityKey]; a wrong code can be tried again. [close] it when it is left.
class KmApprovalSecondStep extends KmApprovalOutcome {
  KmApprovalSecondStep._(this._signIn, this._step, this._root, this._accountId);

  final KmSignIn _signIn;
  final KmSecondStep _step;
  final String _accountId;
  Uint8List? _root;

  List<String> get methods => _step.methods;

  /// The steps the account has that only the web vault answers.
  List<String> get unsupported => _step.unsupported;

  Future<KmApprovalCompare> answer(String method, String code) => _finish(() => _signIn.secondStep(method, code));

  Future<KmApprovalCompare> securityKeyWith(KmPasskeyAsserter asserter, {PublicSuffixList? suffixes}) =>
      _finish(() => kmSecurityKeySecondStep(_signIn, asserter, Uint8List(0), suffixes: suffixes));

  Future<KmPasskeyOptions> securityKeyOptions() => _signIn.securityKeyOptions();

  Future<KmApprovalCompare> securityKey(Map<String, Object?> credential) => _finish(() => _signIn.securityKeyStep(credential));

  Future<void> sendEmailCode() => _signIn.sendEmailCode();

  /// Wipes the key the approval gave.
  void close() {
    final root = _root;
    if (root != null) wipe(root);
    _root = null;
  }

  Future<KmApprovalCompare> _finish(Future<KmSignInStep> Function() send) async {
    if (_root == null) throw StateError('the approval was already used or closed');
    final signed = await send() as KmSignedIn;
    final root = _root;
    _root = null;
    if (root == null) {
      await _endSession(_signIn, signed.session);
      throw StateError('the approval was already used or closed');
    }
    try {
      return await _openApproved(_signIn, signed.session, root, _accountId);
    } finally {
      wipe(root);
    }
  }
}

/// The account of an approved request, from its [root] key, up to the comparison. A failure ends the session.
Future<KmApprovalCompare> _openApproved(KmSignIn signIn, KmSession session, Uint8List root, String accountId) async {
  try {
    if (session.userId != accountId) {
      throw const KmSignInError(KmSignInIssue.unreadable, detail: 'the session is another account’s than the approval');
    }
    // Keys nobody compared yet are not remembered
    final account = await signIn.openApprovedRoot(session, root);
    return KmApprovalCompare._(signIn, session, account);
  } catch (_) {
    await _endSession(signIn, session);
    rethrow;
  }
}

Future<void> _endSession(KmSignIn signIn, KmSession session) async {
  try {
    await signIn.auth.signOutDevice(signIn.server, session.tokens.access, session.deviceId);
  } catch (_) {
    // The session is forgotten with this object either way
  }
}

/// Opens what an approval answered: the sealed root key opens with the one-time [privateKey], the device key signs in
/// for the approved request, and the account opens from the root key, up to the comparison ([KmApproved]). An account
/// with a second step gives [KmApprovalSecondStep] first. [accountId] is the account the box is bound to, as the server
/// answered it or as this device knows it; the session must be that account's. The caller wipes [privateKey].
Future<KmApprovalOutcome> kmOpenApproval(
  KmSignIn signIn, {
  required String requestId,
  required Uint8List privateKey,
  required Uint8List sealedKey,
  required String? accountId,
}) async {
  if (accountId == null || !isUuidText(accountId)) {
    throw const KmSignInError(KmSignInIssue.unreadable, detail: 'the approval is bound to an account this device doesn’t know');
  }
  final Uint8List root;
  try {
    root = await openBox(sealedKey, privateKey, context: SealContext.deviceApproval, aad: approvalAad(accountId, requestId));
  } on MalformedException catch (e) {
    throw KmSignInError(KmSignInIssue.unreadable, detail: e.message);
  } on CorruptedException {
    throw const KmSignInError(KmSignInIssue.unreadable, detail: 'the approval doesn’t open with this device’s key');
  }
  try {
    if (root.length != rootKeyLength) throw const KmSignInError(KmSignInIssue.unreadable, detail: 'the approved key is the wrong size');
    // The device key signs in: a challenge for the approved request, sent back with a proof of the key that asked
    final challenge = await signIn.auth.deviceChallenge(signIn.server, requestId);
    final answer = await signIn.auth.deviceVerify(signIn.server, challenge);
    final step = await signIn.continueWith(answer);
    if (step is KmSecondStep) return KmApprovalSecondStep._(signIn, step, Uint8List.fromList(root), accountId);
    return KmApproved(await _openApproved(signIn, (step as KmSignedIn).session, root, accountId));
  } finally {
    wipe(root);
  }
}

/// An open device denied the request.
class KmApprovalDenied extends KmApprovalOutcome {
  const KmApprovalDenied();
}

/// Nobody answered in 15 minutes, or the server says the request expired or was used: the other ways in are offered.
class KmApprovalTimedOut extends KmApprovalOutcome {
  const KmApprovalTimedOut();
}

/// A new phone's side: one request, from asking to the opened account.
class KmApprovalFlow {
  KmApprovalFlow(
    this.signIn, {
    required this.words,
    this.clock = DateTime.now,
    this.delay = _sleep,
    this.interval = approvalPollInterval,
    this.timeout = approvalLifetime,
    this.accountId,
  });

  final KmSignIn signIn;

  /// The account the request is for, when this phone already knows it (after SSO, from its session). The box is
  /// bound to it, so a phone that doesn't know it takes it from the server's answer (`accountId`).
  final String? accountId;
  final List<String> words;
  final DateTime Function() clock;

  /// Waits between polls; a test's advances its fake clock instead.
  final Future<void> Function(Duration) delay;
  final Duration interval;
  final Duration timeout;

  static Future<void> _sleep(Duration duration) => Future<void>.delayed(duration);

  KmApprovalTicket? _ticket;
  Uint8List? _privateKey;
  String? _phrase;
  var _cancelled = false;

  /// The five words this phone computed from its own one-time key, once [start] ran. Never the server's.
  String? get phrase => _phrase;

  /// The request's id, once [start] ran.
  String? get requestId => _ticket?.id;

  /// Makes the one-time key pair and asks the account's open devices to approve this one. Returns the phrase to
  /// show. A server whose words differ from the computed ones stops the request before anyone is asked to approve.
  Future<String> start(String email) async {
    final pair = await Kx1.generate();
    _privateKey = pair.privateKey;
    final phrase = approvalPhrase(pair.publicKey, words);
    final ticket = await signIn.auth.approvalRequest(signIn.server, email, pair.publicKey, signIn.device);
    if (!phrasesAgree(phrase, ticket.phrase)) {
      close();
      throw const KmApprovalError(KmApprovalIssue.phraseMismatch);
    }
    _ticket = ticket;
    _phrase = phrase;
    return phrase;
  }

  /// The person gives up waiting: [wait] ends at its next turn.
  void cancel() => _cancelled = true;

  /// Polls every [interval] until the request is answered or [timeout] passes. An answer opens the account
  /// ([kmOpenApproval]), which is the person's to compare before anything keeps it.
  Future<KmApprovalOutcome> wait() async {
    final ticket = _ticket;
    if (ticket == null) throw StateError('start the request first');
    final deadline = clock().add(timeout);
    try {
      while (!_cancelled && clock().isBefore(deadline)) {
        final KmApprovalPoll poll;
        try {
          poll = await signIn.auth.approvalPoll(signIn.server, ticket.id);
        } on KmError catch (e) {
          // A hiccup in the connection doesn't end a wait that has minutes left
          if (e.problem != KmProblem.network) rethrow;
          await delay(interval);
          continue;
        }
        switch (poll.status) {
          case 'approved':
            final sealed = poll.sealedKey;
            if (sealed == null) throw const KmSignInError(KmSignInIssue.unreadable, detail: 'approved with no key');
            final known = accountId;
            if (known != null && poll.accountId != null && poll.accountId != known) {
              throw const KmSignInError(KmSignInIssue.unreadable, detail: 'the approval is for another account');
            }
            return await kmOpenApproval(
              signIn,
              requestId: ticket.id,
              privateKey: _privateKey!,
              sealedKey: sealed,
              accountId: poll.accountId ?? known,
            );
          case 'denied':
            return const KmApprovalDenied();
          case 'expired' || 'used':
            return const KmApprovalTimedOut();
        }
        await delay(interval);
      }
      return const KmApprovalTimedOut();
    } finally {
      close();
    }
  }

  /// Wipes the one-time private key.
  void close() {
    final key = _privateKey;
    if (key != null) wipe(key);
    _privateKey = null;
  }
}
