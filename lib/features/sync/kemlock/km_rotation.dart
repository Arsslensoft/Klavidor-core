/// Replacing the account's vault key, its root key, from the app or the extension (`docs/crypto.md` "Rotating the root
/// key"): a new root key and key pair at the next key version, every item sealed again under a fresh item key and
/// staged, every wrap of the old root replaced or dropped, installed at the home in one request, and then the spaces
/// moved to the new keys.
///
/// No interruption loses data or locks the person out:
///
/// - Before the install is sent, the new keys, a new Secret Key and the Recovery Kit are shown where they must be kept
///   and written, sealed, to the vault ([keyKemlockRotation]). Up to there nothing on the server has changed.
/// - An install nobody answered is settled by reading the account's key version and bundle ([KmRotation.resume]). A new
///   try uses the same new keys.
/// - The old private keys stay on the server until every space has moved, so another device can finish
///   ([KmRotation.finishSpaces]).
///
/// Don't run a sync of the vault while this runs; after it, the next sync reads everything again.
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;

import '../../../crypto/account/bundle.dart';
import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/keys.dart';
import '../../../crypto/account/kx1.dart';
import '../../../crypto/account/manifest.dart';
import '../../../crypto/account/password_wrap.dart';
import '../../../crypto/account/prf_wrap.dart';
import '../../../crypto/account/private_keys.dart';
import '../../../crypto/account/recovery_kit.dart';
import '../../../crypto/account/rotation.dart';
import '../../../crypto/account/sealed_box.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../crypto/account/session.dart';
import '../../../crypto/account/sig1.dart';
import '../../../crypto/account/sig2.dart';
import '../../../crypto/bytes.dart';
import '../../spaces/space_head_store.dart' show SpaceAnchors, keySpaceAnchorsSynced, keySpaceHeads;
import 'km_account.dart';
import 'km_account_changes.dart';
import 'km_api.dart';
import 'km_crypto.dart';
import 'km_fresh_proof.dart';
import 'km_host.dart';
import 'km_rotation_api.dart';
import 'km_rotation_items.dart';
import 'km_rotation_spaces.dart';
import 'km_rotation_state.dart';
import 'km_rotation_types.dart';
import 'km_sends_api.dart';
import 'km_session.dart';
import 'km_unreadable.dart';

export 'km_rotation_spaces.dart' show KmRotationSpaceSync;
export 'km_rotation_types.dart';
export 'km_session.dart' show keyKemlockRotation;

/// The server features this reads (`GET /kem/v1/config`).
const _rotationFeature = 'rotation-2';
const _secretKeyFeature = 'secret-key';
const _prfWrapFeature = 'prf-wrap-2';

/// How many times the install is tried again after the server said the account changed.
const _rounds = 5;

/// How many proofs the server may refuse before a rotation stops asking.
const _proofTries = 5;

/// The most items one staging request holds, and the most bytes of them: under the server's 2 MiB body limit.
const _batchItems = 200;
const _batchBytes = 1500000;

enum _Outcome { installed, notInstalled, superseded, wentBack, signIn, unknown }

/// What stops an install the server didn't take: the new keys stay kept, unless [stage] says otherwise.
class _Stopped implements Exception {
  const _Stopped(this.issue, {this.stage = KmRotationStage.notInstalled, this.items = const []});

  final KmRotationIssue? issue;
  final KmRotationStage stage;
  final List<KmRotationItem> items;
}

/// What one run of the install holds.
class _Run {
  _Run({required this.journal, required this.password, required this.secretKey, required this.prompts, required this.report});

  KmRotationJournal journal;
  final String? password;
  final KmHeldSecretKey secretKey;
  final KmRotationPrompts prompts;
  final KmRotationReport? report;

  late KmProfile profile;
  late List<String> features;

  /// The account's Secret Key of version 2 once the rotation is in, or null when it has none.
  Uint8List? secretKeyBytes;

  /// What that copy holds: the Secret Key the account signs in with now.
  Uint8List? sealedCopy;

  /// The vault as last read.
  KmRotationVault? vault;

  /// What is staged: the revision it was made from and the hash of the new ciphertext, by item id.
  final staged = <String, ({int base, Uint8List hash})>{};

  /// The servers that hold copies, as the last plan listed them: what is told when the install's answer is lost.
  var replicas = const <KmRotationReplica>[];

  /// The account is in a space, so the old private keys are kept until it has moved.
  var inSpaces = false;

  void progress(KmRotationPhase phase, [int done = 0, int total = 0]) => report?.call((phase: phase, done: done, total: total));
}

class KmRotation {
  KmRotation({
    required this.connection,
    required this.values,
    required this.changes,
    required this._spaceSync,
    this.saveSecretKey,
    this.onKeys,
    this.clock = DateTime.now,
  });

  /// To the account's home.
  final KmConnection connection;

  /// The open vault's sealed values. A [KmFlushedValues] is waited for.
  final KmVaultValues values;

  /// Over [connection].
  final KmAccountChanges changes;

  /// Keeps a new Secret Key on this device, with the account key version it is of, to be kept beside it; without it,
  /// both go to [KmAccountChanges.pins].
  final Future<void> Function(KmSecretKeyV2 key, int keyVersion)? saveSecretKey;

  /// Told the account's new keys once they are in.
  final Future<void> Function(KmAccount account)? onKeys;
  final DateTime Function() clock;
  final KmRotationSpaceSync _spaceSync;

  late final KmRotationSpaces _spaces = KmRotationSpaces(_spaceSync, members: (space) => _api.members(space));

  KmRotationApi get _api => KmRotationApi(connection);
  Uri get _server => connection.server;

  // ─── What is pending ───────────────────────────────────────────────────

  /// The unfinished rotation this device keeps, if any. Asks no server.
  static Future<KmRotationPending?> pending(KmVaultValues values) async {
    final KmRotationJournal? journal;
    try {
      journal = await _load(values);
    } on FormatException {
      return (fromVersion: 0, toVersion: 0, createdAt: DateTime.fromMillisecondsSinceEpoch(0), unreadable: true, otherAccount: false);
    }
    if (journal == null) return null;
    final signedIn = await _storedAccountId(values);
    return (
      fromVersion: journal.oldAccount.keyVersion,
      toVersion: journal.newAccount.keyVersion,
      createdAt: journal.createdAt,
      unreadable: false,
      otherAccount: signedIn != null && signedIn != journal.oldAccount.accountId,
    );
  }

  /// The new Secret Key of an unfinished rotation: at a sign-in while one is pending, this key is tried first. With
  /// [email], only the one of the account with that address.
  static Future<KmSecretKeyV2?> pendingSecretKey(KmVaultValues values, {String? email}) async {
    final KmRotationJournal? journal;
    try {
      journal = await _load(values);
    } on FormatException {
      return null;
    }
    if (journal == null || (email != null && email.trim().toLowerCase() != journal.email.toLowerCase())) return null;
    return journal.newSecretKey;
  }

  /// Forgets the unfinished rotation, for a person who was told what that means: keys the server may already have taken
  /// are lost with it, and only the new Recovery Kit, password and Secret Key still open the account. For deleting the
  /// account, removing it from the device, and a journal nothing can read. A sign-out or a sign-in again keeps it.
  static Future<void> forget(KmVaultValues values) async {
    values.remove(keyKemlockRotation);
    if (values case final KmFlushedValues store) await store.flush();
  }

  /// Whether shared spaces still wait for new keys after a replacement made because someone may have a copy:
  /// `finishSpaces` (or `resume`) gives them.
  static Future<bool> spaceKeysToReplace(KmVaultValues values) async => await _spaceKeys(values, await _storedAccountId(values)) != null;

  static Future<({Set<String> done, Set<String> ask, Map<String, Map<String, int>> had})?> _spaceKeys(
    KmVaultValues values,
    String? accountId,
  ) async {
    final stored = await values.load(keyKemlockSpaceKeys);
    if (stored is! Map<String, Object?> || stored['v'] != 1 || accountId == null || stored['accountId'] != accountId) return null;
    Set<String> ids(Object? value) => {if (value is List<Object?>) ...value.whereType<String>()};
    return (
      done: ids(stored['done']),
      ask: ids(stored['ask']),
      had: {
        if (stored['had'] case final Map<String, Object?> spaces)
          for (final MapEntry(:key, :value) in spaces.entries)
            if (value is Map<String, Object?>)
              key: {
                for (final MapEntry(key: name, value: version) in value.entries)
                  if (version is int) name: version,
              },
      },
    );
  }

  static Future<KmRotationJournal?> _load(KmVaultValues values) async {
    final stored = await values.load(keyKemlockRotation);
    return stored == null ? null : KmRotationJournal.fromJson(stored);
  }

  static Future<String?> _storedAccountId(KmVaultValues values) async {
    final stored = await values.load(keyKemlockAccount);
    final id = stored is Map<String, Object?> ? stored['accountId'] : null;
    return id is String ? id : null;
  }

  /// The unfinished rotation, when it can be read and is this account's.
  Future<KmRotationJournal?> _kept() async {
    final KmRotationJournal? journal;
    try {
      journal = await _load(values);
    } on FormatException catch (e) {
      throw KmRotationError(KmRotationIssue.unreadableJournal, detail: e.message);
    }
    if (journal == null) return null;
    final signedIn = await _storedAccountId(values);
    if (signedIn != null && signedIn != journal.oldAccount.accountId) throw const KmRotationError(KmRotationIssue.otherAccount);
    return journal;
  }

  Future<void> _flush() async {
    final store = values;
    if (store is KmFlushedValues) await store.flush();
  }

  /// Writes [journal] and waits until it is stored.
  Future<void> _keep(KmRotationJournal journal) async {
    await values.save(keyKemlockRotation, journal.toJson());
    await _flush();
  }

  Future<void> _drop() => forget(values);

  Future<KmAccount> _account() async {
    final stored = await values.load(keyKemlockAccount);
    if (stored is! Map<String, Object?>) {
      throw const KmRotationError(KmRotationIssue.accountChanged, detail: 'this device holds no account keys');
    }
    return KmAccount.fromJson(stored);
  }

  // ─── The plan ──────────────────────────────────────────────────────────

  Future<KmRotationServerPlan> _serverPlan(List<String> features) async {
    try {
      return await _api.plan();
    } on KmError catch (e) {
      if (e.slug == 'rotation-federated') {
        throw KmRotationError(features.contains(_rotationFeature) ? _elsewhere(e) : KmRotationIssue.unsupportedServer, detail: e.message);
      }
      if (e.status == 404) throw KmRotationError(KmRotationIssue.unsupportedServer, detail: e.message);
      rethrow;
    }
  }

  /// What `rotation-federated` is about, which only the server's words say: the account, or a space it is in.
  static KmRotationIssue _elsewhere(KmError e) =>
      (e.message ?? '').startsWith('a space') ? KmRotationIssue.spaceElsewhere : KmRotationIssue.federatedCopy;

  /// What a rotation will touch, and what blocks it.
  Future<KmRotationPlan> plan() => _plan(readItems: true);

  Future<KmRotationPlan> _plan({required bool readItems}) async {
    final account = await _account();
    final features = await _api.features();
    final held = await _serverPlan(features);
    if (held.keyVersion != account.keyVersion || !constantTimeEquals(held.publicBundle, account.publicBundle.bytes)) {
      throw const KmRotationError(KmRotationIssue.accountChanged, detail: 'the account has other keys than this device: sign in again');
    }
    final profile = await changes.profile();
    final keys = await _api.keys();

    final blockers = <KmRotationBlocker>[];
    final reconfirm = <String>[];
    final losing = <String>[];
    if (await pending(values) case final kept?) {
      final issue = kept.unreadable
          ? KmRotationIssue.unreadableJournal
          : kept.otherAccount
          ? KmRotationIssue.otherAccount
          : KmRotationIssue.pending;
      blockers.add((issue: issue, space: null));
    }
    if (held.previousKeys != null) blockers.add((issue: KmRotationIssue.spacesPending, space: null));
    if (held.conflicts > 0) blockers.add((issue: KmRotationIssue.unsyncedVersions, space: null));
    if (held.spaces > 0 || held.recovery.isNotEmpty) {
      if (!features.contains(_rotationFeature)) {
        blockers.add((issue: KmRotationIssue.unsupportedServer, space: null));
      } else {
        blockers.addAll(await _spaces.blockers(await _api.spaces(), account, reconfirm: reconfirm, losing: losing));
      }
    }

    // A new Secret Key signs in with a new password record, so it takes a password
    final canNewSecretKey =
        features.contains(_rotationFeature) && features.contains(_secretKeyFeature) && profile.authProtocolVersion == 1 && held.hasPassword;
    var heldItems = const <KmRotationItem>[];
    final replacingSpaceKeys = await spaceKeysToReplace(values);
    var older = const <KmRotationItem>[];
    var unreadable = const <KmRotationItem>[];
    final unreadableHashes = <String, String>{};
    if (readItems) {
      try {
        final vault = await kmReadRotationVault(connection, values, account, now: clock().millisecondsSinceEpoch);
        final judged = await kmJudgeRotationItems(vault, account, values);
        heldItems = judged.held;
        older = judged.older;
        unreadable = judged.unreadable;
        for (final item in unreadable) {
          unreadableHashes[item.id] = kmServedHash(vault.items[item.id]!);
        }
        for (final (stops, issue) in [
          (vault.siblings && held.conflicts == 0, KmRotationIssue.unsyncedVersions),
          (judged.unlisted || judged.anchorsHeld, KmRotationIssue.syncFirst),
          (judged.lied.isNotEmpty, KmRotationIssue.servedOlderItems),
          (judged.held.isNotEmpty, KmRotationIssue.heldItems),
          (judged.unreadable.isNotEmpty, KmRotationIssue.unreadableItems),
        ]) {
          if (stops) blockers.add((issue: issue, space: null));
        }
      } on KmRotationError catch (e) {
        blockers.add((issue: e.issue, space: null));
      }
    }

    final contacts = <KmRotationContact>[];
    for (final grant in held.emergency) {
      final bundle = await _contactBundle(grant, account.accountId);
      contacts.add((
        grantId: grant.id,
        email: grant.granteeEmail,
        bundle: bundle == null ? null : grant.bundle,
        fingerprint: bundle?.fingerprintDigits,
      ));
    }

    return KmRotationPlan(
      keyVersion: held.keyVersion,
      hasPassword: held.hasPassword,
      secretKeyVersion: profile.secretKeyVersion,
      items: held.items,
      sends: held.sends.length,
      hasKit: held.hasKit,
      passkeys: held.passkeys,
      contacts: contacts,
      asContact: held.asContact,
      recovery: held.recovery.length,
      spaces: held.spaces,
      previousKeys: held.previousKeys != null,
      canNewSecretKey: canNewSecretKey,
      canWrapPasskeys:
          features.contains(_prfWrapFeature) && (profile.secretKeyVersion == 2 || keys.sealedSecretKey != null || canNewSecretKey),
      blockers: blockers,
      conflicts: held.conflicts,
      replicas: [for (final replica in held.replicas) replica.address],
      held: heldItems,
      older: older,
      reconfirmSpaces: reconfirm,
      spaceKeysToReplace: replacingSpaceKeys,
      unreadable: unreadable,
      unreadableHashes: unreadableHashes,
      spacesLosingKeys: losing,
    );
  }

  /// The contact's bundle, when it is well formed, signed by its own key and the account's the grant names.
  Future<KeyBundle?> _contactBundle(KmRotationGrant grant, String me) async {
    final text = grant.bundle;
    final signature = grant.signature;
    if (text == null || signature == null || grant.granteeId == null || grant.granteeId == me) return null;
    try {
      final bundle = KeyBundle.parse(b64urlDecode(text));
      if (uuidText(bundle.accountId) != grant.granteeId || !await verifyBundle(bundle, b64urlDecode(signature))) return null;
      return bundle;
    } on MalformedException {
      return null;
    }
  }

  // ─── A new rotation ────────────────────────────────────────────────────

  /// Replaces the vault key. Until the person said the new Recovery Kit and Secret Key are kept, whatever goes wrong is
  /// thrown and leaves nothing behind. From then on nothing that goes wrong drops the new keys: what stops it comes back in
  /// the result ([KmRotationResult.issue]), and only an install nobody answered is thrown, as
  /// [KmRotationIssue.unconfirmed].
  Future<KmRotationResult> rotate(KmRotationRequest request, KmRotationPrompts prompts, {KmRotationReport? onProgress}) async {
    // One that is kept is never written over, whoever's it is and whether or not it can be read
    if (await _kept() != null) throw const KmRotationError(KmRotationIssue.pending);
    onProgress?.call((phase: KmRotationPhase.plan, done: 0, total: 0));
    // The items are read, and judged, where they are staged
    final checked = await _plan(readItems: false);
    for (final blocker in checked.blockers) {
      if (request.dropConflicts && blocker.issue == KmRotationIssue.unsyncedVersions) continue;
      throw KmRotationError(blocker.issue, detail: blocker.space);
    }
    // Replacing keys that may be copied is offered to people who did not ask to lose a passkey
    if (request.mayBeCopied && checked.passkeys.isNotEmpty && !(await connection.api.config(connection.server)).replacesVaultKeySafely) {
      throw const KmRotationError(KmRotationIssue.unsupportedServer, detail: 'the passkeys that open the vault would be lost');
    }
    if (checked.hasPassword && request.password == null) throw const KmRotationError(KmRotationIssue.passwordRequired);

    final account = await _account();
    // With a copy that may be out, a new Secret Key is not a choice, also for an account with no password, which makes
    // no password record with it
    final makesSecretKey = checked.canNewSecretKey
        ? request.newSecretKey || request.mayBeCopied
        : request.mayBeCopied && !checked.hasPassword && await _takesSecretKey();
    final newSecretKey = makesSecretKey ? KmSecretKeyV2.generate() : null;
    final suite = SigSuite.fromPublicKeyLength(account.sig1PublicKey.length);
    final kx = await Kx1.generate();
    final sig = suite == SigSuite.sig2 ? await Sig2.generate() : await Sig1.generate();
    final next = KmAccount(
      accountId: account.accountId,
      keyVersion: account.keyVersion + 1,
      rootKey: newRootKey(),
      kx1PrivateKey: kx.privateKey,
      sig1PrivateKey: sig.privateKey,
      kx1PublicKey: kx.publicKey,
      sig1PublicKey: sig.publicKey,
      opaqueEnrolled: account.opaqueEnrolled,
      extra: account.extra,
    );
    final run = _Run(
      journal: KmRotationJournal(
        rotationId: b64urlEncode(randomBytes(16)),
        createdAt: clock(),
        oldAccount: account,
        newAccount: next,
        newSecretKey: newSecretKey,
        emergencyKeep: request.emergencyKeep,
        dropConflicts: request.dropConflicts,
        mayBeCopied: request.mayBeCopied,
        goOnWithout: request.goOnWithout,
      ),
      password: request.password,
      secretKey: request.secretKey,
      prompts: prompts,
      report: onProgress,
    );
    await _open(run);
    _refuseWeakerSignIn(run, hasPassword: checked.hasPassword);
    await _refuseOldSecretKey(run);
    // A wrong password stops here, before anything is made or the person is asked to keep a sheet
    if (run.profile.hasPassword) await _prove(run);
    run.journal.email = run.profile.email;

    try {
      final held = await _serverPlan(run.features);
      await _stageItems(run);
      await _sends(run, held);
      await _passkeys(run, held);
      run.journal.kit = request.makeKit || !held.hasPassword
          ? await makeAccountKit(rootKey: next.rootKey, accountId: uuidBytes(next.accountId), keyVersion: next.keyVersion)
          : null;
      // Kept before the sheet is shown, so that a sheet the person kept is never one nothing knows of
      await _keep(run.journal);
      await _confirm(run);
    } on Object {
      // Nothing was sent: nothing is kept of this try
      await _abandonStaged();
      await _drop();
      rethrow;
    }
    return _install(run);
  }

  /// Shows the new Recovery Kit and Secret Key until the person has said once that they are kept.
  Future<void> _confirm(_Run run) async {
    final journal = run.journal;
    if (journal.confirmed) return;
    if (journal.kit != null || journal.newSecretKey != null) {
      if (!await _prompted(() => run.prompts.confirmSaved((kitPieces: journal.kit?.pieces, secretKey: journal.newSecretKey)))) {
        throw const KmRotationError(KmRotationIssue.cancelled);
      }
    }
    journal.confirmed = true;
    try {
      await _keep(journal);
    } on Object {
      // It is written again, and must be, before the install is sent
    }
  }

  Future<void> _abandonStaged() async {
    try {
      await _api.abandon();
    } on KmError {
      // The server forgets staged items on its own
    }
  }

  // ─── An unfinished one ─────────────────────────────────────────────────

  /// Settles the unfinished rotation: finishes it when its keys are in, tries the install again when they aren't (with
  /// the password, for an account that has one).
  Future<KmRotationResult> resume(
    KmRotationPrompts prompts, {
    String? password,
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
    KmRotationReport? onProgress,
  }) async {
    final journal = await _kept();
    if (journal == null) {
      return finishSpaces(prompts, password: password, secretKey: secretKey, onProgress: onProgress);
    }
    final run = _Run(journal: journal, password: password, secretKey: secretKey, prompts: prompts, report: onProgress);
    switch (await _outcome(journal)) {
      case _Outcome.signIn:
        return _result(journal, KmRotationStage.signInNeeded);
      case _Outcome.unknown:
        throw const KmRotationError(KmRotationIssue.unconfirmed, detail: 'the account’s key version could not be read');
      case _Outcome.wentBack:
        throw const KmRotationError(KmRotationIssue.keysWentBack);
      case _Outcome.superseded:
        final taken = await _mayHaveBeenTaken(journal);
        await _drop();
        return _result(journal, KmRotationStage.superseded, mayHaveBeenInstalled: taken);
      case _Outcome.installed:
        // Making the new keys this device's own needs no server; what the spaces need is read if it can be
        try {
          await _open(run);
        } on Object {
          // The spaces then stay for `finishSpaces`
        }
        try {
          run.replicas = (await _api.plan()).replicas;
        } on Object {
          // Only what the screen says of them
        }
        run.inSpaces = true;
        return _finish(run, run.replicas);
      case _Outcome.notInstalled:
        try {
          await _open(run);
          await _refuseOldSecretKey(run);
          if (run.profile.hasPassword && password == null) {
            return _result(journal, KmRotationStage.notInstalled, issue: KmRotationIssue.passwordRequired);
          }
          await _confirm(run);
        } on Object catch (e) {
          final stop = _stop(e);
          if (stop is! _Stopped) throw stop;
          return _result(journal, stop.stage, issue: stop.issue, issueItems: stop.items);
        }
        return _install(run);
    }
  }

  /// Drops the unfinished rotation and answers null, unless its keys are in: then it is finished instead, and the answer
  /// says what a finished rotation says. Once an install was sent, the new keys are dropped only where the server can't
  /// have taken it: not while it serves older keys ([KmRotationIssue.keysWentBack]), nor while a late arrival can't be
  /// ruled out ([KmRotationIssue.unconfirmed]), and keys that another rotation replaced since are answered as
  /// [KmRotationStage.superseded] with [KmRotationResult.mayHaveBeenInstalled]. A journal nothing can read is forgotten.
  Future<KmRotationResult?> abandon() async {
    final KmRotationJournal? journal;
    try {
      journal = await _kept();
    } on KmRotationError catch (e) {
      if (e.issue != KmRotationIssue.unreadableJournal) rethrow;
      await _drop();
      return null;
    }
    if (journal == null) return null;
    // Before the key version is read, so that a request still on its way finds nothing to install
    await _abandonStaged();
    var outcome = await _outcome(journal);
    if (journal.sent && outcome == _Outcome.notInstalled) {
      final blocked = await _blockLateInstall(journal);
      // It may have landed while the list was sent
      outcome = await _outcome(journal);
      if (!blocked && outcome == _Outcome.notInstalled) {
        throw const KmRotationError(KmRotationIssue.unconfirmed, detail: 'a late install could not be ruled out');
      }
    }
    switch (outcome) {
      case _Outcome.installed:
        try {
          await _commit(journal);
        } on Object {
          return _result(journal, KmRotationStage.spacesPending, issue: KmRotationIssue.notStored);
        }
        var spacesLeft = true;
        var owed = journal.mayBeCopied;
        try {
          owed = await spaceKeysToReplace(values);
          spacesLeft = owed || (await _api.plan()).previousKeys != null;
        } on Object {
          // Unknown: `finishSpaces` finds out
        }
        return spacesLeft
            ? _result(journal, KmRotationStage.spacesPending, issue: KmRotationIssue.spacesPending, finishOnThisDevice: owed)
            : _result(journal, KmRotationStage.done);
      case _Outcome.wentBack:
        // Keys the server took may be the only ones that open the account once it is itself again
        if (journal.sent) throw const KmRotationError(KmRotationIssue.keysWentBack);
        await _drop();
        return null;
      case _Outcome.superseded:
        final taken = await _mayHaveBeenTaken(journal);
        await _drop();
        return taken ? _result(journal, KmRotationStage.superseded, mayHaveBeenInstalled: true) : null;
      case _Outcome.notInstalled:
        await _drop();
        return null;
      case _Outcome.signIn || _Outcome.unknown:
        throw const KmRotationError(KmRotationIssue.unconfirmed, detail: 'the account’s key version could not be read');
    }
  }

  /// Whether the server may have taken [journal]'s install before the rotation that superseded it: that one started
  /// above the kept version, so it may have kept what this one made.
  Future<bool> _mayHaveBeenTaken(KmRotationJournal journal) async {
    final held = await _storedKeys(journal.oldAccount.accountId);
    return journal.sent && held != null && held.keyVersion > journal.newAccount.keyVersion;
  }

  /// An install still on its way is refused once the vault's signed list counts as much as the one it carries. Without
  /// staged items to miss, an account with none would otherwise still take it. Answers whether the list does.
  Future<bool> _blockLateInstall(KmRotationJournal journal) async {
    final counter = journal.manifestCounter;
    if (counter == null) return true;
    final old = journal.oldAccount;
    final owner = Owner.user(old.accountId);
    final session = old.openSession();
    try {
      final crypto = old.itemCrypto(session);
      final current = await connection.call((token) => connection.api.manifest(_server, token, owner.toWire()));
      final listed = current == null ? null : await crypto.verifyManifest(current.manifest, current.signature);
      if (listed != null && listed.counter >= counter) return true;
      final signed = await crypto.signManifest(Manifest(owner: owner, counter: counter, entries: listed?.entries ?? const []));
      await connection.call((token) => connection.api.putManifest(_server, token, owner.toWire(), signed.bytes, signed.signature));
      return true;
    } on Object {
      return false;
    } finally {
      session.dispose();
    }
  }

  /// What became of [journal], from the server's key version and bundle and from the keys this device itself has opened.
  /// Only the latter supersede it: another answer of the server is never a reason to drop the new keys.
  Future<_Outcome> _outcome(KmRotationJournal journal) async {
    final held = await _storedKeys(journal.oldAccount.accountId);
    // Opened here since, at a version above the kept one, or at its version with other keys: another rotation's
    if (held != null &&
        (held.keyVersion > journal.newAccount.keyVersion ||
            (held.keyVersion == journal.newAccount.keyVersion &&
                !constantTimeEquals(held.bundle, journal.newAccount.publicBundle.bytes)))) {
      return _Outcome.superseded;
    }
    final KmRotationServerKeys keys;
    try {
      keys = await _api.keys();
    } on KmError catch (e) {
      return e.status == 401 || e.problem == KmProblem.sessionEnded ? _Outcome.signIn : _Outcome.unknown;
    }
    final bundle = keys.publicBundle;
    if (bundle == null) return _Outcome.unknown;
    for (final (account, outcome) in [(journal.newAccount, _Outcome.installed), (journal.oldAccount, _Outcome.notInstalled)]) {
      if (keys.keyVersion == account.keyVersion && constantTimeEquals(bundle, account.publicBundle.bytes)) return outcome;
    }
    // Keys that are neither: newer ones are another rotation's, which a sign-in opens and shows
    return keys.keyVersion > journal.oldAccount.keyVersion ? _Outcome.signIn : _Outcome.wentBack;
  }

  /// The version and bundle of the keys this device holds for [accountId], if it holds any.
  Future<({int keyVersion, Uint8List bundle})?> _storedKeys(String accountId) async {
    final stored = await values.load(keyKemlockAccount);
    if (stored is! Map<String, Object?> || stored['accountId'] != accountId) return null;
    try {
      final account = KmAccount.fromJson(stored);
      final keys = (keyVersion: account.keyVersion, bundle: account.publicBundle.bytes);
      account.wipeSecrets();
      return keys;
    } on FormatException {
      return null;
    } on MalformedException {
      return null;
    }
  }

  /// Reads what a run goes on: the profile, the features and the Secret Key.
  Future<void> _open(_Run run) async {
    run.features = await _api.features();
    run.profile = await changes.profile();
    final keys = await _api.keys();
    final account = keys.keyVersion == run.journal.newAccount.keyVersion ? run.journal.newAccount : run.journal.oldAccount;
    final copy = await _openCopy(account, keys.sealedSecretKey);
    run.sealedCopy = copy;
    // What the server's profile says doesn't decide: a Secret Key known here stays in every wrap of the new root key
    run.secretKeyBytes = run.journal.newSecretKey?.bytes ?? copy ?? run.secretKey.v2?.bytes;
  }

  /// Whether the server takes a sealed copy of a new Secret Key with a new root key.
  Future<bool> _takesSecretKey() async {
    final features = await _api.features();
    return features.contains(_rotationFeature) && features.contains(_secretKeyFeature);
  }

  /// With a copy that may be out, the old Secret Key goes into nothing of the new root key: where no new one was made
  /// and this device knows the account to have one, the run stops, whatever the server's profile says.
  Future<void> _refuseOldSecretKey(_Run run) async {
    if (!run.journal.mayBeCopied || run.journal.newSecretKey != null) return;
    if (run.secretKeyBytes == null && run.secretKey.v1 == null) {
      final pins = changes.pins;
      if (pins == null) return;
      if (await pins.minSecretKeyVersion(_server, run.profile.email) == 0 &&
          await pins.loadSecretKeyV2(_server, run.journal.oldAccount.accountId) == null) {
        return;
      }
    }
    throw const KmRotationError(KmRotationIssue.unsupportedServer, detail: 'no new Secret Key with this server or account');
  }

  /// The Secret Key the server's [sealed] copy holds for [account], or null when there is none or it doesn't open.
  Future<Uint8List?> _openCopy(KmAccount account, Uint8List? sealed) async {
    if (sealed == null) return null;
    final session = account.openSession();
    try {
      return await rotationOpenSecretKey(
        userKey: session.keys.userKey,
        accountId: uuidBytes(account.accountId),
        keyVersion: account.keyVersion,
        sealed: sealed,
      );
    } on CorruptedException {
      return null;
    } on MalformedException {
      return null;
    } finally {
      session.dispose();
    }
  }

  /// The Secret Keys that prove the password. The account's sealed copy, which only its root key opens, is the key it
  /// signs in with now: a key this device holds can be an older one.
  KmHeldSecretKey _current(_Run run) => _proofKeys(run.secretKey, run.sealedCopy);

  KmHeldSecretKey _proofKeys(KmHeldSecretKey held, Uint8List? copy) =>
      KmHeldSecretKey(v1: held.v1, v2: copy == null ? held.v2 : KmSecretKeyV2.fromBytes(copy));

  Future<KmPasswordProof> _prove(
    _Run run, {
    Future<void> Function(Uint8List passwordKey, Uint8List? secretKey, Uint8List exportKey, int secretKeyVersion)? withKeys,
  }) async {
    try {
      return await changes.proveCurrent(run.profile, run.password!, secretKey: _current(run), withKeys: withKeys);
    } on KmAccountError catch (e) {
      switch (e.issue) {
        case KmAccountIssue.wrongPassword:
          throw const KmRotationError(KmRotationIssue.wrongPassword);
        case KmAccountIssue.secretKeyRequired:
          throw const KmRotationError(KmRotationIssue.secretKeyRequired);
        case KmAccountIssue.signInAgain:
          rethrow;
        default:
          throw KmRotationError(_reason(e), detail: e.detail);
      }
    }
  }

  // ─── Items ─────────────────────────────────────────────────────────────

  /// Reads the vault and judges it, then seals again and stages every item under the account's key that isn't staged at
  /// its revision. Nothing is staged while an item is in doubt.
  Future<void> _stageItems(_Run run) async {
    final old = run.journal.oldAccount;
    final next = run.journal.newAccount;
    final vault = run.vault = await kmReadRotationVault(connection, values, old, now: clock().millisecondsSinceEpoch);
    if (vault.siblings && !run.journal.dropConflicts) throw const KmRotationError(KmRotationIssue.unsyncedVersions);
    final judged = await kmJudgeRotationItems(vault, old, values);
    _stopOnItems(judged, run.journal.goOnWithout);
    run.journal.leftBehind = judged.older;
    final todo = [
      for (final item in judged.live)
        if (run.staged[item.id]?.base != item.revision) item,
    ];
    if (todo.isEmpty) return;
    final oldSession = old.openSession();
    final newSession = next.openSession();
    final unreadable = <KmRotationItem>[];
    final batch = <KmWireItem>[];
    var bytes = 0;
    var done = 0;
    run.progress(KmRotationPhase.items, 0, todo.length);
    try {
      final signer = next.itemCrypto(newSession);

      Future<void> send() async {
        if (batch.isEmpty) return;
        final signed = await signer.signWrites(batch);
        await _api.stage({
          'rotationId': run.journal.rotationId,
          'toVersion': next.keyVersion,
          'items': [
            for (final item in signed)
              {
                'id': item.id,
                'baseRevision': item.revision - 1,
                'ciphertext': b64urlEncode(item.ciphertext!),
                'itemKey': b64urlEncode(item.itemKey!),
                'writer': item.writer,
                'writerKeyVersion': item.writerKeyVersion,
                'writeSignature': b64urlEncode(item.writeSignature!),
              },
          ],
        });
        for (final item in signed) {
          run.staged[item.id] = (base: item.revision - 1, hash: Uint8List.fromList(sha256.convert(item.ciphertext!).bytes));
        }
        done += signed.length;
        run.progress(KmRotationPhase.items, done, todo.length);
        batch.clear();
        bytes = 0;
      }

      for (final item in todo) {
        KmWireItem? moved;
        try {
          moved = KmWireItem.of(
            await rotationResealItem(
              item.toKem1(),
              oldItemWrapKey: oldSession.keys.itemWrapKey,
              newItemWrapKey: newSession.keys.itemWrapKey,
              newKeyVersion: next.keyVersion,
              pad: kmPadded,
            ),
          );
        } on CorruptedException {
          moved = await _sealHeld(vault, item, signer);
        } on MalformedException {
          moved = await _sealHeld(vault, item, signer);
        }
        if (moved == null) unreadable.add(kmRotationItem(vault, item));
        if (moved == null || unreadable.isNotEmpty) continue;
        // Base64url of the ciphertext and the item key, and the signature with the rest of the row
        final size = moved.ciphertext!.length * 4 ~/ 3 + 6000;
        if (batch.isNotEmpty && bytes + size > _batchBytes) await send();
        batch.add(moved);
        bytes += size;
        if (batch.length >= _batchItems) await send();
      }
      if (unreadable.isNotEmpty) _stopOn(KmRotationIssue.unreadableItems, unreadable);
      await send();
    } finally {
      oldSession.dispose();
      newSession.dispose();
    }
  }

  /// [item], whose served copy doesn't open, sealed again as its next revision from the entry this device accepted of
  /// exactly that ciphertext; null where it holds none.
  Future<KmWireItem?> _sealHeld(KmRotationVault vault, KmWireItem item, AccountItemCrypto next) async {
    final held = vault.work.items[item.id];
    if (held == null || held.heldSince != null || !kmHoldsContent(held, item)) return null;
    final sealed = await next.sealItem(itemId: item.id, revision: item.revision + 1, kind: item.kind, plaintext: kmPaddedJson(held.entry));
    return KmWireItem(
      id: item.id,
      owner: item.owner,
      kind: item.kind,
      format: item.format,
      revision: item.revision + 1,
      keyVersion: next.keyVersion,
      deleted: false,
      ciphertext: sealed.ciphertext,
      itemKey: sealed.itemKey,
    );
  }

  static Never _stopOn(KmRotationIssue issue, List<KmRotationItem> items) =>
      throw KmRotationError(issue, items: {for (final item in items) item.id}, named: items);

  /// Stops while an item would be sealed again, or left behind, without the person knowing.
  static void _stopOnItems(KmRotationJudged judged, Set<String> goOnWithout) {
    if (judged.unlisted || judged.anchorsHeld) throw const KmRotationError(KmRotationIssue.syncFirst);
    if (judged.lied.isNotEmpty) _stopOn(KmRotationIssue.servedOlderItems, judged.lied);
    if (judged.held.isNotEmpty) _stopOn(KmRotationIssue.heldItems, judged.held);
    if (judged.unreadable.isNotEmpty) _stopOn(KmRotationIssue.unreadableItems, judged.unreadable);
    if (judged.older.any((item) => !goOnWithout.contains(item.id))) _stopOn(KmRotationIssue.olderItems, judged.older);
  }

  // ─── Sends, passkeys, boxes, manifest ──────────────────────────────────

  Future<List<Map<String, Object?>>> _sends(_Run run, KmRotationServerPlan held) async {
    if (held.sends.isEmpty) return const [];
    final sends = await connection.call((token) => KmSendsApi(connection.api).list(_server, token));
    if (!held.sends.every((id) => sends.any((send) => send.id == id))) {
      throw const KmRotationError(KmRotationIssue.unreadableSends, detail: 'a Send of the account is not listed');
    }
    final next = run.journal.newAccount;
    final oldSession = run.journal.oldAccount.openSession();
    final newSession = next.openSession();
    final moved = <Map<String, Object?>>[];
    run.progress(KmRotationPhase.sends, 0, sends.length);
    try {
      for (final send in sends) {
        try {
          final sealed = await rotationResealSend(
            sendId: uuidBytes(send.id),
            kind: send.kind,
            sealedKey: send.sealedKey,
            meta: send.meta,
            oldItemWrapKey: oldSession.keys.itemWrapKey,
            newItemWrapKey: newSession.keys.itemWrapKey,
            newKeyVersion: next.keyVersion,
          );
          moved.add({'id': send.id, 'sealedKey': b64urlEncode(sealed.sealedKey), 'meta': b64urlEncode(sealed.meta)});
        } on CorruptedException {
          throw KmRotationError(KmRotationIssue.unreadableSends, detail: send.id);
        } on MalformedException {
          throw KmRotationError(KmRotationIssue.unreadableSends, detail: send.id);
        }
        run.progress(KmRotationPhase.sends, moved.length, sends.length);
      }
    } finally {
      oldSession.dispose();
      newSession.dispose();
    }
    return moved;
  }

  /// Uses each passkey that has no new wrap yet, once.
  /// The new root key under each passkey's answer and the Secret Key. A copy without the Secret Key is never made: on a
  /// server without `prf-wrap-2`, or an account with no Secret Key, every passkey stops opening the vault, and is named.
  Future<void> _passkeys(_Run run, KmRotationServerPlan held) async {
    final journal = run.journal;
    final next = journal.newAccount;
    final secretKey = run.secretKeyBytes;
    if (secretKey == null || !run.features.contains(_prfWrapFeature)) {
      journal.passkeys.clear();
      return;
    }
    var done = 0;
    for (final passkey in held.passkeys) {
      done++;
      if (journal.passkeys.containsKey(passkey.id) || journal.skippedPasskeys.contains(passkey.id)) continue;
      final ask = run.prompts.passkeyPrf;
      final output = ask == null ? null : await _prompted(() => ask(passkey, prfEvalInput));
      if (output == null) {
        journal.skippedPasskeys.add(passkey.id);
        continue;
      }
      try {
        journal.passkeys[passkey.id] = await rotationPrfWrapV2(
          prfOutput: output,
          secretKey: secretKey,
          credentialId: passkey.credentialId,
          accountId: uuidBytes(next.accountId),
          keyVersion: next.keyVersion,
          rootKey: next.rootKey,
        );
      } finally {
        wipe(output);
      }
      run.progress(KmRotationPhase.passkeys, done, held.passkeys.length);
    }
  }

  /// The new root key sealed to each contact the person compared and each space's recovery key; the rest is dropped.
  Future<Map<String, Object?>> _boxes(_Run run, KmRotationServerPlan held) async {
    final journal = run.journal;
    final next = journal.newAccount;
    final emergency = <Map<String, Object?>>[];
    final dropEmergency = <String>[];
    for (final grant in held.emergency) {
      final kept = journal.emergencyKeep[grant.id];
      final bundle = kept != null && kept == grant.bundle ? await _contactBundle(grant, next.accountId) : null;
      if (bundle == null) {
        dropEmergency.add(grant.id);
        continue;
      }
      final box = await sealBox(bundle.kx1PublicKey, next.rootKey, context: SealContext.emergencyAccess, aad: bundle.accountId);
      emergency.add({'id': grant.id, 'sealedKey': b64urlEncode(box)});
    }
    final recovery = <Map<String, Object?>>[];
    final dropRecovery = <String>[];
    for (final enrolment in held.recovery) {
      final key = await _spaces.recoveryKey(enrolment.space, enrolment.keySeq, journal.oldAccount);
      if (key == null) {
        dropRecovery.add(enrolment.space);
        continue;
      }
      final box = await sealBox(
        Uint8List.fromList(key),
        next.rootKey,
        context: SealContext.accountRecovery,
        aad: concatBytes([uuidBytes(enrolment.space), uuidBytes(next.accountId), u64be(enrolment.keySeq)]),
      );
      recovery.add({'space': enrolment.space, 'keySeq': enrolment.keySeq, 'box': b64urlEncode(box)});
    }
    journal
      ..droppedContacts = dropEmergency.length
      ..droppedRecovery = dropRecovery.length;
    return {'emergency': emergency, 'dropEmergency': dropEmergency, 'recovery': recovery, 'dropRecovery': dropRecovery};
  }

  /// The signed list as the install leaves it, over what the last read of the vault accepted, as a run signs it: what is
  /// held or left behind stays as the list had it, or unlisted.
  Future<Map<String, Object?>> _manifest(_Run run) async {
    final next = run.journal.newAccount;
    final owner = Owner.user(next.accountId);
    final vault = run.vault!;
    final listed = vault.listed;
    final entries = <ManifestEntry>[];
    for (final MapEntry(:key, :value) in vault.work.items.entries) {
      final id = uuidBytes(key);
      final staged = run.staged[key];
      if (value.foreign || value.heldSince != null) {
        if (listed.entryFor(id) case final entry?) entries.add(entry);
      } else if (value.outsideManifest) {
        continue;
      } else if (value.deleted) {
        entries.add(ManifestEntry.forItem(itemId: id, revision: value.revision));
      } else if (staged != null) {
        entries.add(ManifestEntry(itemId: id, revision: staged.base + 1, ciphertextHash: staged.hash, deleted: false));
      } else if (listed.entryFor(id) case final entry?) {
        entries.add(entry);
      }
    }
    for (final entry in listed.entries) {
      if (entry.deleted && !vault.work.items.containsKey(uuidText(entry.itemId))) entries.add(entry);
    }
    final manifest = Manifest(owner: owner, counter: listed.counter + 1, entries: entries);
    run.journal.manifestCounter = manifest.counter;
    final session = next.openSession();
    try {
      final signed = await next.itemCrypto(session).signManifest(manifest);
      return {'manifest': b64urlEncode(signed.bytes), 'signature': b64urlEncode(signed.signature)};
    } finally {
      session.dispose();
    }
  }

  // ─── The install ───────────────────────────────────────────────────────

  /// The whole request of `POST /account/rotation`, made from what the server holds now.
  Future<Map<String, Object?>> _installBody(_Run run, KmRotationServerPlan held) async {
    final journal = run.journal;
    final old = journal.oldAccount;
    final next = journal.newAccount;
    final accountId = uuidBytes(next.accountId);
    final suite = SigSuite.fromPublicKeyLength(next.sig1PublicKey.length);
    _refuseWeakerSignIn(run, hasPassword: held.hasPassword);
    final sends = await _sends(run, held);
    await _passkeys(run, held);
    final boxes = await _boxes(run, held);
    final manifest = await _manifest(run);
    journal.droppedPasskeys = [
      for (final passkey in held.passkeys)
        if (!journal.passkeys.containsKey(passkey.id)) passkey.id,
    ];
    // Every passkey's answer is kept: it isn't asked for again
    await _keep(journal);

    final session = next.openSession();
    final Uint8List sealedPrivate;
    final Uint8List sealedPrevious;
    Uint8List? sealedSecretKey;
    try {
      sealedPrivate = await sealDualPrivateKeys(
        privateKeysKey: session.keys.privateKeysKey,
        accountId: accountId,
        keyVersion: next.keyVersion,
        kx1PrivateKey: next.kx1PrivateKey,
        sigPrivateKey: next.sig1PrivateKey,
        sigSuite: suite,
      );
      // The old pair, under the new root key: what a space's `rekey` is signed with
      sealedPrevious = await sealDualPrivateKeys(
        privateKeysKey: session.keys.privateKeysKey,
        accountId: accountId,
        keyVersion: old.keyVersion,
        kx1PrivateKey: old.kx1PrivateKey,
        sigPrivateKey: old.sig1PrivateKey,
        sigSuite: SigSuite.fromPublicKeyLength(old.sig1PublicKey.length),
      );
      final secretKey = run.secretKeyBytes;
      if (secretKey != null && run.features.contains(_secretKeyFeature)) {
        sealedSecretKey = await rotationSealSecretKey(
          userKey: session.keys.userKey,
          accountId: accountId,
          keyVersion: next.keyVersion,
          secretKey: secretKey,
        );
      }
    } finally {
      session.dispose();
    }

    final listed = [for (final passkey in held.passkeys) passkey.id];
    final kit = journal.kit;
    final body = <String, Object?>{
      'rotationId': journal.rotationId,
      'fromVersion': old.keyVersion,
      'toVersion': next.keyVersion,
      'publicBundle': b64urlEncode(next.publicBundle.bytes),
      'bundleSignature': b64urlEncode(await signBundle(next.publicBundle, next.sig1PrivateKey)),
      'sealedPrivateKeys': b64urlEncode(sealedPrivate),
      'sealedPreviousPrivateKeys': b64urlEncode(sealedPrevious),
      'sealedSecretKey': ?(sealedSecretKey == null ? null : b64urlEncode(sealedSecretKey)),
      if (kit != null) 'kit': {'kitId': kit.kitId, 'wrappedKey': b64urlEncode(kit.wrappedKey)} else if (held.hasKit) 'dropKit': true,
      'passkeys': [
        for (final id in listed)
          if (journal.passkeys[id] case final wrapped?) {'id': id, 'wrappedKey': b64urlEncode(wrapped), 'wrapVersion': 2},
      ],
      'dropPasskeys': [
        for (final id in listed)
          if (!journal.passkeys.containsKey(id)) id,
      ],
      ...boxes,
      'sends': sends,
      'spacesHandled': held.spaces > 0,
      if (journal.dropConflicts && held.conflicts > 0) 'dropConflicts': true,
      'manifest': manifest,
    };

    final copy = run.prompts.deviceCopy;
    if (copy != null && held.deviceCopies.contains(connection.session.deviceId)) {
      final root = copyBytes(next.rootKey);
      final sealed = await copy(root, next.accountId, next.keyVersion);
      wipe(root);
      if (sealed != null) body['deviceCopy'] = {'wrappedKey': b64urlEncode(sealed.wrappedKey), 'protection': sealed.protection};
    }
    return body;
  }

  /// An account this device has seen sign in with a password keeps one: a server that says otherwise gets no rotation,
  /// which would install the new root key with no password wrap.
  void _refuseWeakerSignIn(_Run run, {required bool hasPassword}) {
    if (run.journal.oldAccount.opaqueEnrolled && (!hasPassword || !run.profile.hasPassword)) {
      throw const KmRotationError(KmRotationIssue.weakerSignIn);
    }
  }

  /// Adds the proofs, last: a login state and a challenge are short-lived.
  Future<void> _addProofs(_Run run, Map<String, Object?> body) async {
    final next = run.journal.newAccount;
    final profile = run.profile;
    if (profile.twoStep || !profile.hasPassword) {
      final proof = await _ask(run.prompts, KmRotationProofUse.install);
      if (proof == null) throw const KmRotationError(KmRotationIssue.proofNeeded);
      body['proof'] = proof;
    }
    if (!profile.hasPassword) return;

    final newSecretKey = run.journal.newSecretKey;
    if (newSecretKey != null) {
      // A new password record, so that the old Secret Key stops signing in; it wraps the new root key
      final proved = await _prove(run);
      final credential = await changes.newCredential(
        profile,
        next,
        run.password!,
        secretKey: _current(run),
        provedSecretKeyVersion: proved.secretKeyVersion,
        newSecretKey: newSecretKey,
      );
      body
        ..addAll(proved.body)
        ..addAll(credential);
      return;
    }
    Uint8List? wrapped;
    final needsSecretKey = run.secretKeyBytes != null || (await changes.pins?.minSecretKeyVersion(_server, profile.email) ?? 0) >= 2;
    final proved = await _prove(
      run,
      withKeys: (passwordKey, secretKey, exportKey, version) async {
        // A server that asks for a sign-in without the Secret Key gets no wrap of the new root key
        if (needsSecretKey && version != 2) throw const KmRotationError(KmRotationIssue.weakerSignIn);
        final accountId = uuidBytes(next.accountId);
        wrapped = switch (version) {
          1 => await wrapRootWithPasswordV2(
            passwordKey: passwordKey,
            secretKey: secretKey!,
            exportKey: exportKey,
            accountId: accountId,
            keyVersion: next.keyVersion,
            rootKey: next.rootKey,
          ),
          2 => await wrapRootWithPasswordV3(
            passwordKey: passwordKey,
            secretKey: secretKey!,
            exportKey: exportKey,
            accountId: accountId,
            keyVersion: next.keyVersion,
            rootKey: next.rootKey,
          ),
          _ => await wrapRootWithPassword(
            masterKey: passwordKey,
            exportKey: exportKey,
            accountId: accountId,
            keyVersion: next.keyVersion,
            rootKey: next.rootKey,
          ),
        };
      },
    );
    final wrap = wrapped;
    if (wrap == null) throw const KmRotationError(KmRotationIssue.unsupportedServer, detail: 'no key to wrap the new root key under');
    body
      ..addAll(proved.body)
      ..['wrappedRootKey'] = b64urlEncode(wrap);
  }

  /// Sends the install for the kept keys and makes them this device's once they are in.
  Future<KmRotationResult> _install(_Run run) async {
    final List<KmRotationReplica> replicas;
    try {
      replicas = await _installRounds(run);
    } on _Stopped catch (stop) {
      return _result(
        run.journal,
        stop.stage,
        issue: stop.issue,
        issueItems: stop.items,
        mayHaveBeenInstalled: stop.stage == KmRotationStage.superseded && await _mayHaveBeenTaken(run.journal),
      );
    }
    return _finish(run, replicas);
  }

  /// Installs, reading the account again each time the server says it changed and asking the proof again each time the
  /// server doesn't take it. Answers the replicas still to reach. Everything else that stops it is a [_Stopped], but an
  /// install nobody answered, which is [KmRotationIssue.unconfirmed].
  Future<List<KmRotationReplica>> _installRounds(_Run run) async {
    var rounds = 0;
    var incomplete = 0;
    var refused = 0;
    var renewed = false;
    Map<String, Object?>? prepared;
    while (true) {
      final Map<String, Object?> body;
      try {
        if (prepared == null) {
          if (rounds++ >= _rounds) throw const _Stopped(KmRotationIssue.accountChanged);
          final held = await _serverPlan(run.features);
          if (held.keyVersion != run.journal.oldAccount.keyVersion) return await _settle(run);
          if (held.previousKeys != null) throw const _Stopped(KmRotationIssue.spacesPending);
          run.inSpaces = held.spaces > 0;
          run.replicas = held.replicas;
          await _stageItems(run);
          prepared = await _installBody(run, held);
        }
        body = Map.of(prepared);
        await _addProofs(run, body);
        run.journal.sent = true;
        await _keep(run.journal);
      } on Object catch (e) {
        throw _stop(e);
      }
      run.progress(KmRotationPhase.install);
      try {
        return await _api.install(body);
      } on Object catch (e) {
        final error = e is KmError ? e : null;
        final _Outcome outcome;
        try {
          outcome = await _outcome(run.journal);
        } on Object {
          throw KmRotationError(KmRotationIssue.unconfirmed, detail: '$e');
        }
        if (outcome == _Outcome.installed) return run.replicas;
        if (outcome == _Outcome.signIn) throw const _Stopped(null, stage: KmRotationStage.signInNeeded);
        // The access token ran out meanwhile, and reading the keys renewed it: sent once more
        final ranOut = error != null && error.invalidToken && !renewed;
        // Only the server's refusal says it didn't take the request ([kmNothingWritten])
        if (error == null || !(ranOut || kmNothingWritten(error)) || outcome == _Outcome.unknown) {
          throw KmRotationError(KmRotationIssue.unconfirmed, detail: '$e');
        }
        if (outcome == _Outcome.superseded) {
          await _drop();
          throw const _Stopped(null, stage: KmRotationStage.superseded);
        }
        if (outcome == _Outcome.wentBack) throw const _Stopped(KmRotationIssue.keysWentBack);
        if (ranOut) {
          renewed = true;
          continue;
        }
        if (_proofWasRefused(error, body)) {
          if (++refused >= _proofTries) throw const _Stopped(KmRotationIssue.proofRefused);
          run.prompts.proofRefused?.call(KmRotationProofUse.install);
          continue;
        }
        switch (error.slug) {
          case 'rotation-incomplete':
            // Staged rows the server dropped look like items that changed: the second time, everything is staged again
            if (++incomplete > 1) run.staged.clear();
            prepared = null;
          case 'stale-manifest' || 'account-changed' || 'rotation-stale-version':
            prepared = null;
          case 'rotation-spaces-pending':
            throw const _Stopped(KmRotationIssue.spacesPending);
          case 'rotation-conflicts':
            throw const _Stopped(KmRotationIssue.unsyncedVersions);
          case 'rotation-federated':
            throw _Stopped(_elsewhere(error));
          case 'rotation-unsupported-items':
            throw const _Stopped(KmRotationIssue.unreadableItems);
          default:
            throw _stop(error);
        }
      }
    }
  }

  /// The account no longer has the key version the install starts from: what became of the kept keys.
  Future<List<KmRotationReplica>> _settle(_Run run) async {
    switch (await _outcome(run.journal)) {
      case _Outcome.installed:
        return run.replicas;
      case _Outcome.superseded:
        await _drop();
        throw const _Stopped(null, stage: KmRotationStage.superseded);
      case _Outcome.signIn:
        throw const _Stopped(null, stage: KmRotationStage.signInNeeded);
      case _Outcome.wentBack:
        throw const _Stopped(KmRotationIssue.keysWentBack);
      case _Outcome.notInstalled || _Outcome.unknown:
        throw const KmRotationError(KmRotationIssue.unconfirmed, detail: 'the account’s key version is in doubt');
    }
  }

  /// Whether the server refused [error]'s request for the proof [body] carried: a wrong or spent code, key answer or
  /// password proof. A session or a DPoP proof that isn't taken says nothing of the person's.
  bool _proofWasRefused(KmError error, Map<String, Object?> body) {
    if (error.slug == 'proof-refused' || error.slug == 'proof-required') return true;
    if (!kmNothingWritten(error)) return false;
    final carried = body.containsKey('proof') || body.containsKey('loginState');
    if (error.status == 401) return carried;
    // A server from before `proof-refused` answers a wrong code as it answers any request it can't read
    return carried && error.status == 400 && error.slug == 'invalid-request';
  }

  /// The [_Stopped] that [error], met while nothing was out, stops the install with. An answer nobody can give stays as
  /// it is.
  Exception _stop(Object error) {
    if (error is _Stopped) return error;
    if (error is KmRotationError) {
      return error.issue == KmRotationIssue.unconfirmed ? error : _Stopped(error.issue, items: error.named);
    }
    if (error is KmError && (error.problem == KmProblem.sessionEnded || error.slug == 'sign-in-again') ||
        error is KmAccountError && error.issue == KmAccountIssue.signInAgain) {
      return const _Stopped(null, stage: KmRotationStage.signInNeeded);
    }
    return _Stopped(_reason(error));
  }

  /// [error] as the screen has words for it.
  KmRotationIssue _reason(Object error) => switch (error) {
    KmRotationError(:final issue) => issue,
    KmAccountError(issue: KmAccountIssue.wrongPassword) => KmRotationIssue.wrongPassword,
    KmAccountError(issue: KmAccountIssue.secretKeyRequired) => KmRotationIssue.secretKeyRequired,
    KmAccountError(issue: KmAccountIssue.proofNeeded) => KmRotationIssue.proofNeeded,
    KmAccountError(issue: KmAccountIssue.downgrade) => KmRotationIssue.weakerSignIn,
    KmAccountError(issue: KmAccountIssue.proofRefused) => KmRotationIssue.proofRefused,
    KmAccountError(issue: KmAccountIssue.signInAgain) => KmRotationIssue.signInAgain,
    KmAccountError(issue: KmAccountIssue.serverKeyUnknown) => KmRotationIssue.serverKeyUnknown,
    KmAccountError() => KmRotationIssue.unsupportedServer,
    KmError(problem: KmProblem.sessionEnded) || KmError(slug: 'sign-in-again') => KmRotationIssue.signInAgain,
    KmError(slug: 'account-busy') => KmRotationIssue.accountBusy,
    KmError(problem: KmProblem.rateLimited) => KmRotationIssue.tooManyTries,
    KmError(problem: KmProblem.network) => KmRotationIssue.unreachable,
    _ => KmRotationIssue.failed,
  };

  /// What the person's prompt answered; whatever it threw is a cancel.
  Future<T> _prompted<T>(Future<T> Function() prompt) async {
    try {
      return await prompt();
    } on KmError {
      rethrow;
    } on KmAccountError {
      rethrow;
    } on Object catch (e) {
      throw KmRotationError(KmRotationIssue.cancelled, detail: '$e');
    }
  }

  /// The proof as it goes on the wire, or null when the person gave none.
  Future<Object?> _ask(KmRotationPrompts prompts, KmRotationProofUse use) => _prompted(() async => kmProofWire(await prompts.proof(use)));

  // ─── Once the new keys are in ──────────────────────────────────────────

  /// Makes [journal]'s new keys this device's own, and only then forgets the journal. Running it again is harmless.
  Future<void> _commit(KmRotationJournal journal) async {
    await kmKeepAccount(values, journal.newAccount);
    await _flush();
    final secretKey = journal.newSecretKey;
    final accountId = journal.newAccount.accountId;
    final keyVersion = journal.newAccount.keyVersion;
    final pins = changes.pins;
    if (secretKey != null) {
      final save = saveSecretKey;
      if (save != null) {
        await save(secretKey, keyVersion);
      } else {
        await pins?.saveSecretKeyV2(_server, accountId, secretKey);
        await pins?.saveSecretKeyKeyVersion(_server, accountId, keyVersion);
      }
      // From here on this address signs in with a Secret Key, whatever a server says
      await pins?.pinSecretKeyVersion(_server, journal.email, 2);
    } else if (pins != null && await pins.loadSecretKeyV2(_server, accountId) != null) {
      // The key stayed, so it is of the new keys too. One kept at an older version than the keys just replaced may be a
      // former one: a sign-in compares it with the account's copy
      if ((await pins.secretKeyKeyVersion(_server, accountId) ?? 1) == journal.oldAccount.keyVersion) {
        await pins.saveSecretKeyKeyVersion(_server, accountId, keyVersion);
      }
    }
    // The keys that still open what stayed behind
    await kmKeepLeftBehind(values, journal.oldAccount, [for (final item in journal.leftBehind) item.id]);
    if (journal.mayBeCopied) {
      await values.save(keyKemlockSpaceKeys, {
        'v': 1,
        'accountId': journal.newAccount.accountId,
        'done': <String>[],
        'ask': <String>[],
        'had': <String, Object?>{},
      });
    }
    await onKeys?.call(journal.newAccount);
    // Every item is at a new revision: the next sync reads them all
    final store = kmCacheStore(values);
    final cache = await store.read();
    cache.cursor = null;
    await store.write(cache);
    await _drop();
  }

  /// The new keys are in: nothing from here on throws.
  Future<KmRotationResult> _finish(_Run run, List<KmRotationReplica> replicas) async {
    final journal = run.journal;
    try {
      await _commit(journal);
    } on Object {
      return _result(journal, KmRotationStage.spacesPending, replicas: replicas, issue: KmRotationIssue.notStored);
    }
    final pending = <String, KmRotationSpaceIssue>{};
    var losing = const <String>[];
    var reconfirm = const <String>[];
    var ask = const <String>[];
    KmRotationIssue? issue;
    // The new Secret Key is now the account's, and a proof takes it
    final secretKey = journal.newSecretKey;
    final current = secretKey == null ? _current(run) : KmHeldSecretKey(v1: run.secretKey.v1, v2: secretKey);
    if (run.inSpaces) {
      try {
        final held = await _api.plan();
        if (held.previousKeys != null) {
          final moved = await _moveSpaces(
            journal.oldAccount,
            journal.newAccount,
            run.prompts,
            password: run.password,
            secretKey: current,
            report: run.report,
            expected: held.spaces,
          );
          _addPending(pending, moved.pending);
          losing = moved.losing;
          reconfirm = moved.reconfirm;
          issue = moved.issue;
        }
      } on Object catch (e) {
        issue = _reason(e);
      }
    }
    var owed = false;
    try {
      final replaced = await _replaceSpaceKeys(journal.newAccount, report: run.report);
      ask = replaced.ask;
      _addPending(pending, replaced.pending);
      owed = replaced.pending.isNotEmpty;
      if (owed) issue ??= KmRotationIssue.spacesPending;
    } on Object catch (e) {
      owed = true;
      issue ??= _reason(e);
    }
    run.progress(KmRotationPhase.done);
    // The keys that are no longer the account's don't stay in memory
    journal.oldAccount.wipeSecrets();
    return _result(
      journal,
      issue == null ? KmRotationStage.done : KmRotationStage.spacesPending,
      replicas: replicas,
      spaceIssues: [...pending.values],
      spacesLosingKeys: losing,
      reconfirmSpaces: reconfirm,
      spacesToAsk: ask,
      finishOnThisDevice: owed,
      issue: issue,
    );
  }

  /// One reason for each space; items that don't open are what a person can act on, so they are the one said.
  static void _addPending(Map<String, KmRotationSpaceIssue> pending, List<KmRotationSpaceIssue> more) {
    for (final issue in more) {
      if (issue.reason == KmRotationSpaceReason.unreadableItems) {
        pending[issue.space] = issue;
      } else {
        pending.putIfAbsent(issue.space, () => issue);
      }
    }
  }

  /// Gives the shared spaces new keys, when this account's may have been copied and that isn't done yet.
  Future<({List<KmRotationSpaceIssue> pending, List<String> ask})> _replaceSpaceKeys(KmAccount account, {KmRotationReport? report}) async {
    final kept = await _spaceKeys(values, account.accountId);
    if (kept == null) return (pending: const <KmRotationSpaceIssue>[], ask: const <String>[]);
    Future<void> keep() async {
      await values.save(keyKemlockSpaceKeys, {
        'v': 1,
        'accountId': account.accountId,
        'done': [...kept.done],
        'ask': [...kept.ask],
        'had': kept.had,
      });
      await _flush();
    }

    final spaces = [
      for (final space in await _api.spaces())
        if (!kept.done.contains(space.id)) space,
    ];
    final replaced = await _spaces.replace(
      spaces,
      account,
      had: kept.had,
      keep: keep,
      onBatch: (done, total) => report?.call((phase: KmRotationPhase.spaces, done: done, total: total)),
    );
    kept.done.addAll(replaced.done);
    kept.done.addAll(replaced.ask);
    kept.ask.addAll(replaced.ask);
    if (replaced.pending.isEmpty) {
      values.remove(keyKemlockSpaceKeys);
      await _flush();
    } else {
      await keep();
    }
    return (pending: replaced.pending, ask: [...kept.ask]);
  }

  /// The spaces this device has a history of.
  Future<Set<String>> _knownSpaces() async {
    final known = <String>{};
    for (final key in const [keySpaceHeads, keySpaceAnchorsSynced]) {
      try {
        known.addAll(SpaceAnchors.fromJson(await values.load(key)).anchors.keys);
      } on MalformedException {
        // Written by a newer version: the server's list is what there is
      }
    }
    return known;
  }

  /// Moves the spaces and, once none needs the old keys, has the server delete them. [issue] is null when it did.
  /// [expected] is how many spaces the server's plan counts.
  Future<({List<KmRotationSpaceIssue> pending, List<String> losing, List<String> reconfirm, KmRotationIssue? issue})> _moveSpaces(
    KmAccount old,
    KmAccount next,
    KmRotationPrompts prompts, {
    required String? password,
    required KmHeldSecretKey secretKey,
    required int expected,
    KmRotationReport? report,
  }) async {
    final served = await _api.spaces();
    final listed = {for (final space in served) space.id};
    final spaces = [...served];
    // A space this device knows and the server left out still needs the old keys
    for (final id in await _knownSpaces()) {
      if (!listed.contains(id) && await _spaces.isMember(id, old)) spaces.add((id: id, state: 'confirmed', chained: true));
    }
    report?.call((phase: KmRotationPhase.spaces, done: 0, total: spaces.length));
    final (:pending, :losing) = await _spaces.move(
      spaces,
      oldAccount: old,
      newAccount: next,
      onSpace: (done) => report?.call((phase: KmRotationPhase.spaces, done: done, total: spaces.length)),
    );
    final waiting = {for (final space in pending) space.space};
    final reconfirm = [
      for (final space in served)
        if (space.state == 'confirmed' && !space.chained && !waiting.contains(space.id)) space.id,
    ];
    ({List<KmRotationSpaceIssue> pending, List<String> losing, List<String> reconfirm, KmRotationIssue? issue}) moved(
      KmRotationIssue? issue,
    ) => (pending: pending, losing: losing, reconfirm: reconfirm, issue: issue);
    if (pending.isNotEmpty) return moved(KmRotationIssue.spacesPending);
    // The server counts the memberships it has to list
    final shown = served.where((space) => space.state == 'confirmed' || space.state == 'accepted').length;
    if (shown < expected) return moved(KmRotationIssue.spaceUnchecked);
    final profile = await changes.profile();
    var refused = 0;
    while (true) {
      final body = <String, Object?>{};
      if (profile.twoStep || !profile.hasPassword) {
        final proof = await _ask(prompts, KmRotationProofUse.previousKeys);
        if (proof == null) return moved(KmRotationIssue.proofNeeded);
        body['proof'] = proof;
      }
      if (profile.hasPassword) {
        if (password == null) return moved(KmRotationIssue.passwordRequired);
        body.addAll((await changes.proveCurrent(profile, password, secretKey: secretKey)).body);
      }
      try {
        await _api.deletePreviousKeys(body);
        return moved(null);
      } on KmError catch (e) {
        if (!_proofWasRefused(e, body)) rethrow;
        if (++refused >= _proofTries) return moved(KmRotationIssue.proofRefused);
        prompts.proofRefused?.call(KmRotationProofUse.previousKeys);
      }
    }
  }

  /// Finishes the spaces of a rotation made earlier, on this device or another, with the previous keys the server keeps,
  /// and the new space keys still owed. Once those are known, what stops it comes back in the result.
  Future<KmRotationResult> finishSpaces(
    KmRotationPrompts prompts, {
    String? password,
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
    KmRotationReport? onProgress,
  }) async {
    if (await _kept() != null) throw const KmRotationError(KmRotationIssue.pending);
    final account = await _account();
    final held = await _serverPlan(await _api.features());
    if (held.keyVersion != account.keyVersion || !constantTimeEquals(held.publicBundle, account.publicBundle.bytes)) {
      throw const KmRotationError(KmRotationIssue.accountChanged, detail: 'the account has other keys than this device: sign in again');
    }
    final previous = held.previousKeys;
    if (previous == null && !await spaceKeysToReplace(values)) {
      return KmRotationResult(stage: KmRotationStage.done, keyVersion: account.keyVersion);
    }
    final pending = <String, KmRotationSpaceIssue>{};
    var losing = const <String>[];
    var reconfirm = const <String>[];
    var ask = const <String>[];
    KmRotationIssue? issue;
    if (previous != null) {
      final profile = await changes.profile();
      if (profile.hasPassword && password == null) throw const KmRotationError(KmRotationIssue.passwordRequired);
      KmAccount? old;
      try {
        // The rotation may have been another device's, with a new Secret Key this one doesn't hold
        final current = _proofKeys(secretKey, await _openCopy(account, (await _api.keys()).sealedSecretKey));
        old = await _previousAccount(account, previous.keyVersion, previous.sealed);
        final moved = await _moveSpaces(
          old,
          account,
          prompts,
          password: password,
          secretKey: current,
          report: onProgress,
          expected: held.spaces,
        );
        _addPending(pending, moved.pending);
        losing = moved.losing;
        reconfirm = moved.reconfirm;
        issue = moved.issue;
      } on Object catch (e) {
        issue = _reason(e);
      } finally {
        old?.wipeSecrets();
      }
    }
    var owed = false;
    try {
      final replaced = await _replaceSpaceKeys(account, report: onProgress);
      ask = replaced.ask;
      _addPending(pending, replaced.pending);
      owed = replaced.pending.isNotEmpty;
      if (owed) issue ??= KmRotationIssue.spacesPending;
    } on Object catch (e) {
      owed = true;
      issue ??= _reason(e);
    }
    return KmRotationResult(
      stage: issue == null ? KmRotationStage.done : KmRotationStage.spacesPending,
      keyVersion: account.keyVersion,
      fingerprint: account.publicBundle.fingerprintDigits,
      pendingSpaces: [...pending.keys],
      spaceIssues: [...pending.values],
      spacesLosingKeys: losing,
      reconfirmSpaces: reconfirm,
      spacesToAsk: ask,
      finishOnThisDevice: owed,
      issue: issue,
    );
  }

  /// The account with the key pair it had at [keyVersion], from the copy sealed under its current root key.
  Future<KmAccount> _previousAccount(KmAccount account, int keyVersion, Uint8List sealed) async {
    final AccountSession session = account.openSession();
    try {
      final keys = await openDualPrivateKeys(
        privateKeysKey: session.keys.privateKeysKey,
        accountId: uuidBytes(account.accountId),
        keyVersion: keyVersion,
        sealed: sealed,
      );
      return KmAccount(
        accountId: account.accountId,
        keyVersion: keyVersion,
        rootKey: copyBytes(account.rootKey),
        kx1PrivateKey: keys.kx1PrivateKey,
        sig1PrivateKey: keys.sigPrivateKey,
        kx1PublicKey: await Kx1.publicKeyOf(keys.kx1PrivateKey),
        sig1PublicKey: await DualSig.publicKeyOf(keys.sigPrivateKey, keys.sigSuite),
      );
    } on CorruptedException {
      throw const KmRotationError(KmRotationIssue.accountChanged, detail: 'the previous keys don’t open');
    } on MalformedException {
      throw const KmRotationError(KmRotationIssue.accountChanged, detail: 'the previous keys don’t open');
    } finally {
      session.dispose();
    }
  }

  KmRotationResult _result(
    KmRotationJournal journal,
    KmRotationStage stage, {
    List<KmRotationReplica> replicas = const [],
    List<KmRotationSpaceIssue> spaceIssues = const [],
    List<String> spacesLosingKeys = const [],
    List<String> reconfirmSpaces = const [],
    List<String> spacesToAsk = const [],
    KmRotationIssue? issue,
    List<KmRotationItem> issueItems = const [],
    bool mayHaveBeenInstalled = false,
    bool finishOnThisDevice = false,
  }) {
    final inPlace = stage == KmRotationStage.done || stage == KmRotationStage.spacesPending;
    final account = inPlace ? journal.newAccount : journal.oldAccount;
    return KmRotationResult(
      stage: stage,
      keyVersion: account.keyVersion,
      fingerprint: inPlace ? account.publicBundle.fingerprintDigits : null,
      kitPieces: inPlace ? journal.kit?.pieces : null,
      newSecretKey: inPlace ? journal.newSecretKey : null,
      droppedPasskeys: inPlace ? journal.droppedPasskeys : const [],
      droppedContacts: inPlace ? journal.droppedContacts : 0,
      droppedRecovery: inPlace ? journal.droppedRecovery : 0,
      replicasPending: [for (final replica in replicas) replica.address],
      replicasKeepingOldCopies: [
        for (final replica in replicas)
          if (replica.keepsOldCopies) replica.address,
      ],
      pendingSpaces: [for (final issue in spaceIssues) issue.space],
      spaceIssues: spaceIssues,
      spacesLosingKeys: spacesLosingKeys,
      reconfirmSpaces: reconfirmSpaces,
      spacesToAsk: spacesToAsk,
      issue: issue,
      issueItems: issueItems,
      leftBehind: inPlace ? journal.leftBehind : const [],
      mayHaveBeenInstalled: mayHaveBeenInstalled,
      finishOnThisDevice: finishOnThisDevice,
    );
  }
}
