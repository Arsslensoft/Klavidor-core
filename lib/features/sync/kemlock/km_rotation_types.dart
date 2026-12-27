/// What a replacement of the account's vault key (the root key) takes and answers, for the app's and the extension's
/// screens. The engine is `km_rotation.dart`.
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../../../crypto/account/secret_key.dart';
import 'km_account_changes.dart' show KmHeldSecretKey;
import 'km_fresh_proof.dart';

/// Why a rotation stopped, or why it can't start ([KmRotationBlocker]).
enum KmRotationIssue {
  /// An unfinished rotation exists: resume it or abandon it first.
  pending,

  /// The server can't do what was asked.
  unsupportedServer,

  /// This account is a copy on a replica: replace the vault key at its home.
  federatedCopy,

  /// An earlier rotation's spaces aren't finished: finish them first.
  spacesPending,

  /// An old space without a signed history that nobody else can confirm this account in again: move its items to a new
  /// space first.
  spaceWithoutChain,

  /// Open the space and compare its fingerprint first.
  spaceNotCompared,

  /// The space waits for new keys: sync it, or ask an owner, first.
  spaceKeysPending,

  /// The space records an older key of this account: ask an owner to confirm you again.
  spaceOlderKeys,

  /// Versions of an item written apart wait to be merged: sync first, or drop them ([KmRotationRequest.dropConflicts]).
  unsyncedVersions,

  /// The server served items older than the signed list. Nothing changed.
  servedOlderItems,

  /// Items that don't open ([KmRotationError.items]). Nothing changed.
  unreadableItems,

  /// A Send that doesn't open. Nothing changed.
  unreadableSends,

  /// The signed list doesn't verify. Nothing changed.
  manifestUnreadable,

  secretKeyRequired,
  wrongPassword,
  passwordRequired,
  proofNeeded,
  cancelled,

  /// The account kept changing under the rotation: nothing changed.
  accountChanged,

  /// The new keys were sent and nothing answered: resume.
  unconfirmed,

  /// The code, the key's answer or the password proof wasn't taken, several times over.
  proofRefused,

  /// The server said to wait: try again later.
  tooManyTries,

  /// The server couldn't be reached before the new keys were sent.
  unreachable,

  /// The server is busy with another change to the account (`account-busy`): try again in a minute.
  accountBusy,

  /// Something else stopped it before the new keys were sent: try again.
  failed,

  /// The new keys are in use and this device couldn't keep them yet: finish (`KmRotation.resume`).
  notStored,

  /// The server serves older keys than the ones this rotation started from. The new keys stay kept: keep the Recovery Kit
  /// and Emergency Sheet of this try.
  keysWentBack,

  /// The unfinished rotation this device keeps is another account's: sign in to it, or forget it (`KmRotation.forget`).
  otherAccount,

  /// The unfinished rotation was kept by a newer version, or is damaged.
  unreadableJournal,

  /// This device has seen no signed list of the vault yet: sync once first.
  syncFirst,

  /// Items a sync holds back ([KmRotationPlan.held]): keep or delete each first.
  heldItems,

  /// Items the server has under an older key ([KmRotationPlan.older]), which stay behind unless the person says to go on
  /// without them ([KmRotationRequest.goOnWithout]).
  olderItems,

  /// The server asks for a sign-in without the Secret Key this account has: nothing was wrapped.
  weakerSignIn,

  /// A space this device has a history of is served without one, or not at all.
  spaceUnchecked,

  /// The account is in a space held on another server, which can't be moved from here.
  spaceElsewhere,

  /// The sign-in is too old for a step that asks for nothing else: sign in again, then finish.
  signInAgain,

  /// This device holds no identity key of the server from an earlier sign-in, so it derives nothing from the password:
  /// sign in again on this device.
  serverKeyUnknown,
}

/// An item of the vault, named when this device has opened it before.
typedef KmRotationItem = ({String id, String kind, String? name, int revision});

class KmRotationError implements Exception {
  const KmRotationError(this.issue, {this.detail, this.items = const {}, this.named = const []});

  final KmRotationIssue issue;

  /// For logs; a space's id for a space's issue.
  final String? detail;

  /// The ids of the items of [KmRotationIssue.unreadableItems], [KmRotationIssue.heldItems], [KmRotationIssue.olderItems]
  /// and [KmRotationIssue.servedOlderItems].
  final Set<String> items;

  /// [items] with their kinds and, where this device knows them, their names.
  final List<KmRotationItem> named;

  @override
  String toString() => 'KmRotationError(${issue.name}${detail != null ? ': $detail' : ''})';
}

typedef KmRotationBlocker = ({KmRotationIssue issue, String? space});

/// A passkey that opens the vault, which the rotation has to use once.
typedef KmRotationPasskey = ({String id, Uint8List credentialId});

/// An emergency contact. [bundle] and [fingerprint] are null when the contact's keys can't be checked: the contact is
/// then removed by the rotation and confirmed again later. [email] is empty when it is unknown.
typedef KmRotationContact = ({String grantId, String email, String? bundle, String? fingerprint});

/// What a rotation will touch, and what blocks it.
class KmRotationPlan {
  const KmRotationPlan({
    required this.keyVersion,
    required this.hasPassword,
    required this.secretKeyVersion,
    required this.items,
    required this.sends,
    required this.hasKit,
    this.passkeys = const [],
    this.contacts = const [],
    this.asContact = 0,
    this.recovery = 0,
    this.spaces = 0,
    this.previousKeys = false,
    this.canNewSecretKey = false,
    this.canWrapPasskeys = true,
    this.blockers = const [],
    this.conflicts = 0,
    this.replicas = const [],
    this.held = const [],
    this.older = const [],
    this.reconfirmSpaces = const [],
    this.spaceKeysToReplace = false,
    this.unreadable = const [],
    this.unreadableHashes = const {},
    this.spacesLosingKeys = const [],
  });

  final int keyVersion;
  final bool hasPassword;
  final int secretKeyVersion;
  final int items;
  final int sends;
  final bool hasKit;
  final List<KmRotationPasskey> passkeys;
  final List<KmRotationContact> contacts;

  /// Grants in which this account is the contact: they wait for their grantor's new confirmation.
  final int asContact;
  final int recovery;
  final int spaces;

  /// An earlier rotation's spaces wait to be finished (`KmRotation.finishSpaces`).
  final bool previousKeys;
  final bool canNewSecretKey;

  /// False when the passkeys' vault unlock can't be kept: it takes a server with `prf-wrap-2` and an account with a
  /// Secret Key (asking for a new Secret Key keeps them, on such a server).
  final bool canWrapPasskeys;
  final List<KmRotationBlocker> blockers;

  /// Items with versions written apart. Above 0, [blockers] holds [KmRotationIssue.unsyncedVersions].
  final int conflicts;

  /// The other servers that hold copies, which get the new keys after the install.
  final List<String> replicas;

  /// Items a sync holds back: nothing vouches for them. Above none, [blockers] holds [KmRotationIssue.heldItems].
  final List<KmRotationItem> held;

  /// Items under an older key, which can't be sealed again: they are left behind only when the person says so
  /// ([KmRotationRequest.goOnWithout]).
  final List<KmRotationItem> older;

  /// Old spaces without a signed history, where another owner or admin has to confirm this account again afterwards.
  final List<String> reconfirmSpaces;

  /// Shared spaces still wait for new keys from an earlier replacement: `KmRotation.finishSpaces` does it.
  final bool spaceKeysToReplace;

  /// Items that don't open: each is deleted (`KmHost.deleteUnreadable`, with its revision and its hash of
  /// [unreadableHashes]) before the key can be replaced. Above none, [blockers] holds [KmRotationIssue.unreadableItems].
  final List<KmRotationItem> unreadable;

  /// The hash of what the server serves for each of [unreadable], by item id.
  final Map<String, String> unreadableHashes;

  /// Spaces with a key this account would not open any more until an owner or admin replaces it: the key, or the space
  /// key, waits to be replaced, so it is not sealed to the new keys.
  final List<String> spacesLosingKeys;
}

/// What the person asked for.
class KmRotationRequest {
  const KmRotationRequest({
    this.password,
    this.secretKey = const KmHeldSecretKey(),
    this.newSecretKey = true,
    this.mayBeCopied = false,
    this.makeKit = true,
    this.emergencyKeep = const {},
    this.dropConflicts = false,
    this.goOnWithout = const {},
  });

  /// Null only for an account with no password.
  final String? password;

  /// The Secret Key this device holds now, if any.
  final KmHeldSecretKey secretKey;

  /// Make a new Secret Key too, where the server and the account allow it ([KmRotationPlan.canNewSecretKey]). On unless
  /// the person switches it off, and always on with [mayBeCopied].
  final bool newSecretKey;

  /// Someone may have a copy: the person says so, or an old passkey copy opened the vault. The new Secret Key is then not
  /// their choice, an account with no password gets one too, and the keys of the shared spaces this account may replace
  /// are replaced after the install. Where no new Secret Key can be made for an account that has one, nothing is replaced
  /// ([KmRotationIssue.unsupportedServer]).
  final bool mayBeCopied;

  /// Make a new Recovery Kit. An account with no password always gets one.
  final bool makeKit;

  /// Grant id to the bundle ([KmRotationContact.bundle]) the person compared. Every other contact is removed.
  final Map<String, String> emergencyKeep;

  /// Drop the versions written apart that wait to be merged, keeping each item as this account has it.
  final bool dropConflicts;

  /// Ids of [KmRotationPlan.older] the person was shown and goes on without.
  final Set<String> goOnWithout;
}

/// What a proof is asked for.
enum KmRotationProofUse { install, previousKeys }

/// What to show the person before anything changes, to keep.
typedef KmRotationToSave = ({List<String>? kitPieces, KmSecretKeyV2? secretKey});

/// The questions a rotation asks while it runs.
class KmRotationPrompts {
  const KmRotationPrompts({required this.proof, required this.confirmSaved, this.passkeyPrf, this.deviceCopy, this.proofRefused});

  /// Told that the server didn't take the proof; [proof] is asked again next.
  final void Function(KmRotationProofUse use)? proofRefused;

  /// Asked right before a request that needs it; null answers none. With a second step: a code or a key's answer; with no
  /// password: a passkey's or security key's answer ([KmFreshProof.webauthn]). May be asked more than once.
  final Future<KmFreshProof?> Function(KmRotationProofUse use) proof;

  /// Show the new Recovery Kit pieces and the new Secret Key sheet; true once the person typed a piece, or the key's last
  /// group, back. False cancels, and nothing is changed.
  final Future<bool> Function(KmRotationToSave save) confirmSaved;

  /// The PRF output of this passkey (`eval.first` is [prfInput]), or null to skip it: its vault unlock is then removed.
  final Future<Uint8List?> Function(KmRotationPasskey passkey, Uint8List prfInput)? passkeyPrf;

  /// This device's trusted copy of the new root key (`sealRootForTrustedDevice`); null drops the copy.
  final Future<({Uint8List wrappedKey, String protection})?> Function(Uint8List rootKey, String accountId, int keyVersion)? deviceCopy;
}

enum KmRotationStage {
  /// Finished.
  done,

  /// The new keys are in and something is left to do ([KmRotationResult.issue]): spaces wait for
  /// `KmRotation.finishSpaces`, later and on any device, or ([KmRotationIssue.notStored]) this device for `resume`.
  spacesPending,

  /// The server still has the old key ([KmRotationResult.issue] says why): `resume` tries again with the same new keys,
  /// `abandon` drops them.
  notInstalled,

  /// The session ended: sign in again, then `resume`.
  signInNeeded,

  /// This device has opened newer keys of the account, made by another rotation; the unfinished one was dropped.
  superseded,
}

class KmRotationResult {
  const KmRotationResult({
    required this.stage,
    required this.keyVersion,
    this.fingerprint,
    this.kitPieces,
    this.newSecretKey,
    this.droppedPasskeys = const [],
    this.droppedContacts = 0,
    this.droppedRecovery = 0,
    this.replicasPending = const [],
    this.replicasKeepingOldCopies = const [],
    this.pendingSpaces = const [],
    this.issue,
    this.issueItems = const [],
    this.leftBehind = const [],
    this.reconfirmSpaces = const [],
    this.spacesToAsk = const [],
    this.mayHaveBeenInstalled = false,
    this.spaceIssues = const [],
    this.spacesLosingKeys = const [],
    this.finishOnThisDevice = false,
  });

  final KmRotationStage stage;
  final int keyVersion;

  /// The new keys' fingerprint digits.
  final String? fingerprint;
  final List<String>? kitPieces;
  final KmSecretKeyV2? newSecretKey;

  /// Ids of passkeys whose vault unlock was removed: offer to add it again.
  final List<String> droppedPasskeys;
  final int droppedContacts;
  final int droppedRecovery;

  /// Servers that still hold old copies.
  final List<String> replicasPending;

  /// Those of [replicasPending] that keep them until the server is updated.
  final List<String> replicasKeepingOldCopies;

  /// Spaces still to move to the new keys.
  final List<String> pendingSpaces;

  /// Why it stopped short, for [KmRotationStage.notInstalled] and [KmRotationStage.spacesPending].
  final KmRotationIssue? issue;

  /// The items [issue] is about.
  final List<KmRotationItem> issueItems;

  /// Items under an older key that stayed behind, as the person chose.
  final List<KmRotationItem> leftBehind;

  /// Old spaces where another owner or admin has to confirm this account again.
  final List<String> reconfirmSpaces;

  /// Shared spaces whose keys may have been copied and this account can't replace: an owner of each has to.
  final List<String> spacesToAsk;

  /// With [KmRotationStage.superseded]: the server may have taken this try's keys before they were replaced again, so
  /// the Emergency Sheet made for it may hold the account's Secret Key. Say to keep it, and to destroy nothing.
  final bool mayHaveBeenInstalled;

  /// Why each of [pendingSpaces] still waits.
  final List<KmRotationSpaceIssue> spaceIssues;

  /// Spaces with a key this account no longer opens: an owner or admin of each has to replace it.
  final List<String> spacesLosingKeys;

  /// Shared spaces still wait for new keys after a copy, and only this device knows it: say to finish on this one.
  final bool finishOnThisDevice;
}

/// Why a space still waits after a replacement.
enum KmRotationSpaceReason {
  /// Items of it don't open ([KmRotationSpaceIssue.items]): delete each (`KmSpaceSync.deleteUnreadable`), then finish.
  unreadableItems,

  /// Members that a restore of the server brought back: remove or keep them in the space, then finish.
  membersReturned,

  /// Its history or its copy didn't check out, or its fingerprint isn't compared: open and sync it, then finish.
  needsSync,

  /// It records an older key of this account: ask an owner to confirm you again.
  olderKeys,

  /// A key only this account holds waits to be replaced: replace it in the space, then finish.
  keysMarked,

  /// Its server couldn't be reached.
  unreachable,

  /// Something else: finish again.
  failed,
}

/// A space of [KmRotationResult.pendingSpaces]; [items] holds ids for [KmRotationSpaceReason.unreadableItems] only.
typedef KmRotationSpaceIssue = ({String space, KmRotationSpaceReason reason, List<String> items});

enum KmRotationPhase { plan, items, sends, passkeys, install, spaces, done }

typedef KmRotationProgress = ({KmRotationPhase phase, int done, int total});

typedef KmRotationReport = void Function(KmRotationProgress progress);

/// An unfinished rotation this device keeps. [unreadable]: kept by a newer version or damaged, and only to be forgotten
/// (the versions are then 0). [otherAccount]: of another account than the one signed in here.
typedef KmRotationPending = ({int fromVersion, int toVersion, DateTime createdAt, bool unreadable, bool otherAccount});
