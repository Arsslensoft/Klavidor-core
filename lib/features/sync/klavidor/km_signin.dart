/// Signing in to a Klavidor Server, step by step, as data. [KmSignIn] is one
/// sign-in attempt: each call returns a [KmSignInStep] that a sheet draws and
/// a test reads.
///
/// 1. [KmSignIn.ways]: `GET /config` on the typed address (it must be a
///    Klavidor Server that speaks `v1`), then `POST /auth/methods`.
/// 2. One of:
///    - [KmSignIn.password]: `POST /auth/prelogin` first, so the server's keys
///      are checked and the master key exists before anything is sent, with the
///      Argon2id settings held to fixed bounds before any work; then one request
///      for both OPAQUE protocols (`/kem/v2/auth/sign-in/{start,finish}`,
///      `docs/opaque2-pq-spec.md` section 4). The export key and the master key
///      open the root key, and an account still on `opaque1` moves to `opaque2`
///      when the server offers it.
///    - [KmSignIn.continueWith], for the answer of a passkey or of SSO.
/// 3. [KmSignIn.secondStep] when the server owes one: an authenticator code, an email code ([KmSignIn.sendEmailCode]
///    mails it), a security key ([KmSignIn.securityKeyOptions] and [KmSignIn.securityKeyStep]) or the account's
///    recovery code, which every account has and which is always offered. Duo and a YubiKey OTP are not supported by the server.
///
/// Which key derivation a password sign-in uses is this device's own decision: with a Secret Key held for the account or
/// typed in the form, the one for that key; without one, the password alone. What the server's prelogin says about a
/// Secret Key is not read.
///
/// 4. The account opens by the password, by [KmSignIn.openWithTrust], by a
///    passkey's PRF output ([KmSignIn.openWithPrf]) or by an approval's root
///    key ([KmSignIn.openWithRoot]). An account that single sign-on made, and
///    that has no keys yet, has none of these to open with: this device makes
///    its keys and its trusted-device copy of the root key with
///    [KmSignIn.enrolKeys], which opens it at once.
///
/// Pure Dart, no Flutter.
library;

import 'dart:async';
import 'dart:typed_data';

import '../../../crypto/account/argon2id.dart';
import '../../../crypto/account/bundle.dart';
import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/fingerprint_check.dart';
import '../../../crypto/account/keys.dart';
import '../../../crypto/account/kx1.dart';
import '../../../crypto/account/password_wrap.dart';
import '../../../crypto/account/prf_wrap.dart';
import '../../../crypto/account/private_keys.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../crypto/account/secret_key_copy.dart';
import '../../../crypto/account/sig1.dart';
import '../../../crypto/account/sig2.dart';
import '../../../crypto/bytes.dart' show constantTimeEquals;
import '../../../crypto/opaque/opaque2_client.dart';
import '../../../crypto/opaque/opaque_client.dart';
import '../../../crypto/opaque/opaque_messages.dart';
import '../../../crypto/opaque/sign_in_macs.dart';
import 'km_account.dart';
import 'km_account_changes.dart' show KmAccountError;
import 'km_api.dart';
import 'km_auth_api.dart';
import 'km_device_key.dart' show jwkThumbprint;
import 'km_device_proof.dart';
import 'km_dpop.dart';
import 'km_marks.dart';
import 'km_session.dart';
import 'km_trust.dart';

/// Why a sign-in stopped. The names are the ends of the `klavidor.signin.*` message ids where a sheet says them.
enum KmSignInIssue {
  /// "Wrong email or password." No lockout, and nothing says which.
  wrongPassword,

  /// The server answered with a weaker protocol or key version than this phone saw for the account before;
  /// nothing derived from the password was sent. The sheet points to the server's address.
  downgrade,

  /// The person compared the fingerprint of the keys a passkey's old copy gave, and it didn't match: the session was
  /// ended and nothing was kept.
  fingerprintMismatch,

  /// The server's identity key is not the one this device remembers for the address, or the server couldn't prove it
  /// holds the one it names. Nothing is remembered, and any session just made is dropped.
  serverChanged,

  /// The server's keys kept changing, or it refused the request twice as one it couldn't read: try again later.
  tryAgainLater,

  /// The root key in hand came from a copy of another key version than the keys the server answered
  /// ([KmSignIn.openWithRoot]). Nothing was opened.
  otherKeyVersion,

  /// The server's key-derivation cost is outside the bounds Klavidor holds it to. Stopped before any work.
  kdfBounds,

  /// The second step asked for is one the phone can't answer (an old account's Duo or YubiKey OTP, which the server no
  /// longer supports): use another method or the account's recovery code, which the phone always offers.
  webVaultOnly,

  /// The phone has no way in the account offers: no password, no passkey, no SSO.
  noWay,

  /// The account's keys don't open or aren't the account's own.
  unreadable,

  /// The account has no keys yet and this phone must make them, but it has no hardware key to hold the copy of the
  /// root key that opens the account here again, and a software key would keep that copy no safer than the vault.
  noDeviceKey,

  /// The person closed the browser sheet: the phone is still signed out.
  cancelled,

  /// The browser sheet couldn't be opened, or the redirect wasn't this sign-in's or carried the provider's error.
  ssoFailed,

  /// The server doesn't speak what this version needs for this step (a route or a field the server lacks).
  unsupported,

  /// A space the account belongs to requires single sign-on, and the server said so once the person had proved who
  /// they are, whichever way they signed in: "Sign in with SSO instead." [KmSignInError.detail] names the space.
  ssoRequired,

  /// This device has used a Secret Key for the account before and holds none now: prompt the user to enter or scan it
  /// from their Emergency Sheet. Nothing was sent.
  secretKeyRequired,

  /// The sign-in re-keyed the account's OPAQUE record, which ends every session of the account, this device's too, and this device has
  /// no new one (the answer carried none, or was lost or unreadable after the request went out): sign in again. The record is
  /// re-keyed or the write is unknown, and a second sign-in does the re-key only if it is still due.
  signInAgain,

  /// The sign-in took too long between two of its steps (400 `challenge-expired`): start again from the first, the password or
  /// the passkey. Nothing was wrong with what was typed. An older server answers a late second step as a wrong code.
  challengeExpired,

  /// The server knows no sign-in passkey like the one used: it was removed, or is an account's second step only.
  passkeyRejected,

  // What follows the server says only once the person has proved who they are, or the provider has: none is a wrong password.

  /// An administrator disabled the account (403 `account-disabled`).
  accountDisabled,

  /// The account was deleted, and the server's grace period before it is erased runs (403 `account-being-deleted`).
  accountBeingDeleted,

  /// The address of a new account isn't confirmed yet (403 `email-not-confirmed`): open the link in the mail. Signing in again
  /// after five minutes sends a new one.
  emailNotConfirmed,

  /// The server has no single sign-on (404 `sso-not-configured`).
  ssoNotConfigured,

  /// The server refused the provider's token (401 `sso-token-refused`): an administrator checks the settings.
  ssoTokenRefused,

  /// The provider doesn't say the address is verified (403 `sso-email-not-verified`).
  ssoEmailNotVerified,

  /// The address's domain isn't proven to the server (403 `sso-domain-not-verified`).
  ssoDomainNotVerified,

  /// An account with the address exists, and the server doesn't link single sign-on to it (403 `sso-linking-off`).
  ssoLinkingOff,

  /// There is no account for the person, and the server makes none from single sign-on (403 `sso-no-account`).
  ssoNoAccount,
}

/// The issue each reason of the server is, by the slug of its problem.
const _refusals = {
  'challenge-expired': KmSignInIssue.challengeExpired,
  'account-disabled': KmSignInIssue.accountDisabled,
  'account-being-deleted': KmSignInIssue.accountBeingDeleted,
  'email-not-confirmed': KmSignInIssue.emailNotConfirmed,
  'sso-state-invalid': KmSignInIssue.ssoFailed,
  'sso-provider-failed': KmSignInIssue.ssoFailed,
  'sso-not-configured': KmSignInIssue.ssoNotConfigured,
  'sso-token-refused': KmSignInIssue.ssoTokenRefused,
  'sso-email-not-verified': KmSignInIssue.ssoEmailNotVerified,
  'sso-domain-not-verified': KmSignInIssue.ssoDomainNotVerified,
  'sso-linking-off': KmSignInIssue.ssoLinkingOff,
  'sso-no-account': KmSignInIssue.ssoNoAccount,
};

/// What a sheet or a test makes of [error]: a server's `sso-required` answer as the [KmSignInIssue.ssoRequired] it
/// means, a refusal whose reason the server names as the issue of that name, and anything else as it is.
Object kmSignInFailure(Object error) => switch (error) {
  KmError(problem: KmProblem.ssoRequired, :final spaceId) => KmSignInError(KmSignInIssue.ssoRequired, detail: spaceId),
  KmError(:final slug) when _refusals.containsKey(slug) => KmSignInError(_refusals[slug]!),
  _ => error,
};

/// A password sign-in the server refused at its last step: for the reason it names, else because the password is wrong.
KmSignInError _refused(KmError error) => switch (kmSignInFailure(error)) {
  final KmSignInError failure => failure,
  _ => const KmSignInError(KmSignInIssue.wrongPassword),
};

/// A sign-in that stopped.
class KmSignInError implements Exception {
  const KmSignInError(
    this.issue, {
    this.detail,
    this.secretKeyMayBeMissing = false,
    this.usedHeldSecretKey = false,
    this.offerServerRestored = false,
  });

  final KmSignInIssue issue;

  /// For [KmSignInIssue.wrongPassword] of a sign-in that used no Secret Key: either the password is wrong, or the account
  /// has a Secret Key that has to be entered. The server doesn't say which.
  final bool secretKeyMayBeMissing;

  /// For [KmSignInIssue.wrongPassword] of a sign-in that used the Secret Key this device keeps: the password is wrong, or
  /// the key was replaced on another device. The screen says so and offers the field for another key.
  final bool usedHeldSecretKey;

  /// For [KmSignInIssue.wrongPassword] on a device that only signs in with `opaque2` here: a server restored from a backup
  /// refuses it the same way, so the screen offers "Server was restored".
  final bool offerServerRestored;

  /// What stopped it, for logs: the methods named, the cost refused.
  final String? detail;

  @override
  String toString() => 'KmSignInError(${issue.name}${detail != null ? ': $detail' : ''})';
}

/// The OPAQUE messages as bytes, the seam tests put a fake server's in place of the real client behind.
abstract interface class KmOpaque {
  /// KE1 for the 32-byte master key; [state] goes to [finish].
  ({Uint8List request, Object state}) start(Uint8List masterKey);

  /// KE3, the 64-byte export key and the session key from the server's KE2. A wrong password, a changed server key and an
  /// unknown account all throw an [OpaqueException] of kind authentication. The caller wipes both keys.
  ({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey}) finish(Object state, Uint8List response);

  /// The blinded registration request for the master key.
  ({Uint8List request, Object state}) registerStart(Uint8List masterKey);

  /// The record to store and the export key, from the server's registration response.
  ({Uint8List upload, Uint8List exportKey}) registerFinish(Object state, Uint8List response);
}

/// [KmOpaque] over `lib/crypto/opaque`'s client.
class OpaqueKmOpaque implements KmOpaque {
  OpaqueKmOpaque([OpaqueClient? client]) : _client = client ?? OpaqueClient();

  final OpaqueClient _client;

  @override
  ({Uint8List request, Object state}) start(Uint8List masterKey) {
    final ke1 = _client.generateKe1(masterKey);
    return (request: ke1.ke1.bytes, state: ke1.state);
  }

  @override
  ({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey}) finish(Object state, Uint8List response) {
    final Ke2 ke2;
    try {
      ke2 = Ke2.parse(response);
    } on MalformedException catch (e) {
      throw OpaqueException(OpaqueFailure.protocol, e.message);
    }
    final ke3 = _client.generateKe3(state as OpaqueLoginState, ke2);
    return (finalization: ke3.ke3.bytes, exportKey: ke3.exportKey, sessionKey: ke3.sessionKey);
  }

  @override
  ({Uint8List request, Object state}) registerStart(Uint8List masterKey) {
    final registration = _client.createRegistrationRequest(masterKey);
    return (request: registration.request.bytes, state: registration.state);
  }

  @override
  ({Uint8List upload, Uint8List exportKey}) registerFinish(Object state, Uint8List response) {
    final RegistrationResponse parsed;
    try {
      parsed = RegistrationResponse.parse(response);
    } on MalformedException catch (e) {
      throw OpaqueException(OpaqueFailure.protocol, e.message);
    }
    final done = _client.finalizeRegistrationRequest(state as OpaqueRegistrationState, parsed);
    return (upload: done.record.bytes, exportKey: done.exportKey);
  }
}

/// The `opaque2` messages as bytes, allowing tests to inject fakes or run [Opaque2Client].
abstract interface class KmOpaque2 {
  Future<({Uint8List request, Object state})> start(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  });

  /// The client's MAC, the export key and the session key; the caller wipes both keys.
  Future<({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey})> finish(
    Object state,
    Uint8List authSecret,
    Uint8List response,
  );

  Future<({Uint8List request, Object state})> registerStart(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  });

  Future<({Uint8List upload, Uint8List exportKey})> registerFinish(Object state, Uint8List authSecret, Uint8List response);
}

/// [KmOpaque2] over `lib/crypto/opaque/opaque2_client.dart`.
class Opaque2KmOpaque2 implements KmOpaque2 {
  const Opaque2KmOpaque2([this._client = const Opaque2Client()]);

  final Opaque2Client _client;

  @override
  Future<({Uint8List request, Object state})> start(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async {
    final res = await _client.loginStart(
      authSecret: authSecret,
      credentialId: credentialId,
      epoch: epoch,
      serverKx1Public: serverKx1Public,
    );
    return (request: res.request, state: res.state);
  }

  @override
  Future<({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey})> finish(
    Object state,
    Uint8List authSecret,
    Uint8List response,
  ) async {
    final res = await _client.loginFinish(state: state as Opaque2LoginState, authSecret: authSecret, response: response);
    return (finalization: res.clientMac, exportKey: res.exportKey, sessionKey: res.sessionKey);
  }

  @override
  Future<({Uint8List request, Object state})> registerStart(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async {
    final res = await _client.registrationStart(
      authSecret: authSecret,
      credentialId: credentialId,
      epoch: epoch,
      serverKx1Public: serverKx1Public,
    );
    return (request: res.request, state: res.state);
  }

  @override
  Future<({Uint8List upload, Uint8List exportKey})> registerFinish(Object state, Uint8List authSecret, Uint8List response) async {
    final res = await _client.registrationFinish(state: state as Opaque2RegistrationState, authSecret: authSecret, response: response);
    return (upload: res.record, exportKey: res.exportKey);
  }
}

/// The fixed bounds the server's Argon2id settings are held to before any work (Amethystora's, in the design):
/// 3 to 10 passes, 64 to 1,024 MiB and 4 to 16 lanes, over a 16-byte salt. The floor is what every account is made
/// with (`Argon2idSettings()`), so no account has less.
void checkArgon2Bounds(Argon2idSettings settings, Uint8List salt) {
  final ok =
      settings.iterations >= 3 &&
      settings.iterations <= 10 &&
      settings.memoryKiB >= 64 * 1024 &&
      settings.memoryKiB <= 1024 * 1024 &&
      settings.parallelism >= 4 &&
      settings.parallelism <= 16 &&
      salt.length == Argon2idSettings.saltLength;
  if (!ok) throw KmSignInError(KmSignInIssue.kdfBounds, detail: '$settings, salt ${salt.length} bytes');
}

/// The checks of a server's keys before anything derived from a password is made (`docs/opaque2-pq-spec.md`, 4.3), for a
/// sign-in or a sign-up on a server with `signIn: 2`. [remembered] is the identity key this device keeps for the server.
/// Answers the identity key the server names. Keys that are not as the protocol has them are [KmSignInIssue.unreadable],
/// another identity key than the remembered one [KmSignInIssue.serverChanged].
Future<Uint8List> kmCheckServerKeys(KmPrelogin prelogin, {Uint8List? remembered}) async {
  KmSignInError unreadable(String detail) => KmSignInError(KmSignInIssue.unreadable, detail: detail);
  final identity = prelogin.serverIdentityPublic;
  final keys = prelogin.serverKeys;
  if (keys.isEmpty || keys.length > 8) throw unreadable('${keys.length} server keys');
  var previous = 0x100000000;
  for (final key in keys) {
    if (key.epoch < 1 || key.epoch >= previous) throw unreadable('the server keys are out of order');
    if (key.kx1Public.length != Kx1.publicKeyLength || key.signature.length != Sig2.signatureLength) {
      throw unreadable('a server key of the wrong length');
    }
    previous = key.epoch;
  }
  if (prelogin.opaqueEpoch != keys.first.epoch) throw unreadable('the active epoch is not the first server key');
  if (identity == null || identity.length != Sig2.publicKeyLength) throw unreadable('no server identity key');
  if (remembered != null && !constantTimeEquals(remembered, identity)) {
    throw const KmSignInError(KmSignInIssue.serverChanged, detail: 'another identity key than the one remembered');
  }
  for (final key in keys) {
    final signed = await verifyOpaque2ServerKey(
      epoch: key.epoch,
      serverKx1Public: key.kx1Public,
      signature: key.signature,
      identityPublicKey: identity,
    );
    if (!signed) throw unreadable('a server key the identity key did not sign');
  }
  return identity;
}

/// The account's recovery code as a second step (`POST /auth/two-factor/recovery`). The server takes it whatever
/// second-step methods the account has, so it is never in the list the server gives; the phone adds it to every
/// [KmSecondStep.methods].
const kmRecoveryStep = 'recovery';

/// The second-step methods the phone answers: an authenticator code, an emailed code, a security key and the
/// recovery code.
const kmAnswerableSecondSteps = {'totp', 'email', 'webauthn', kmRecoveryStep};

/// A step of the sign-in.
sealed class KmSignInStep {
  const KmSignInStep();
}

/// The server owes a second step. [methods] are those the phone can answer, in the order the server gave them, with
/// the recovery code ([kmRecoveryStep]) last: it is always there, so an account that offers nothing else the phone can
/// answer (or, with mail off, offers nothing at all) can still sign in. [unsupported] are the other methods the account
/// has, which the sheet names.
class KmSecondStep extends KmSignInStep {
  const KmSecondStep({required this.methods, this.unsupported = const []});

  /// The second step the server owes, from the [offered] methods it listed: those the phone answers, then the recovery
  /// code, and the rest as [unsupported].
  factory KmSecondStep.of(Iterable<String> offered) {
    final methods = <String>[];
    final others = <String>[];
    for (final method in offered) {
      if (method == kmRecoveryStep) continue;
      final into = kmAnswerableSecondSteps.contains(method) ? methods : others;
      if (!into.contains(method)) into.add(method);
    }
    return KmSecondStep(methods: [...methods, kmRecoveryStep], unsupported: others);
  }

  final List<String> methods;
  final List<String> unsupported;
}

/// Signed in. [account] is null when the account isn't open yet (SSO, or a passkey without PRF): open it
/// with the trusted-device copy, an approval or the password, or, when it has no keys yet, make them
/// ([KmSignIn.enrolKeys]).
class KmSignedIn extends KmSignInStep {
  const KmSignedIn({
    required this.session,
    this.account,
    this.newAccount = false,
    this.mfaViaSso = false,
    this.secretKey,
    this.secretKeyKeyVersion,
    this.replaceKeptSecretKey = false,
    this.secretKeyNotice,
    this.passkeyNotice,
    this.replaceVaultKey = false,
  });

  /// Set by a passkey sign-in that did not open the account, or has something left to say about its copy.
  final KmPasskeyNotice? passkeyNotice;

  /// An old copy of the root key, which opens without the Secret Key, opened the account, whether or not it could be
  /// replaced: note it, and offer to replace the vault key.
  final bool replaceVaultKey;

  /// The account's Secret Key, when the account was opened and this sign-in proved one: the one the password or a
  /// passkey's copy used, else the server's sealed copy. A key only held or typed, that opened nothing and is not the
  /// copy, is not handed back. The host keeps it, sealed with the sync credentials, and pins version 2 for the address
  /// ([replaceKeptSecretKey]).
  final KmSecretKeyV2? secretKey;

  /// Whether [secretKey] goes over a key the host already keeps for this account: it was used, or is the one held, or
  /// replaced it. When false the host saves it only if it keeps none.
  final bool replaceKeptSecretKey;

  /// With [secretKey]: the account key version to keep beside it, and to give the next [KmSignIn.secretKeyKeyVersion].
  final int? secretKeyKeyVersion;

  /// Set when the server's copy of the Secret Key is not what it should be: tell the person.
  final KmSecretKeyNotice? secretKeyNotice;

  final KmSession session;
  final KmAccount? account;

  /// This sign-in made the account (SSO): this device makes its keys ([KmSignIn.enrolKeys]).
  final bool newAccount;

  /// The provider did multi-factor authentication, so Klavidor's own second step was skipped.
  final bool mfaViaSso;
}

/// What the server's sealed copy of the Secret Key says about the key this device holds.
enum KmSecretKeyNotice {
  /// The copy doesn't open with the account's root key. The held key stays.
  copyUnreadable,

  /// The copy is of another key than the one this sign-in was given, at the key version that one is kept at. A kept key
  /// stays.
  copyDiffers,

  /// The account's keys are of a higher version than the held key was kept at, and the copy is another key: the key was
  /// replaced on another device. The new one is the one handed out, to go over the old.
  replaced,

  /// Only from a passkey's enrolment: the account's keys were replaced since this vault was opened, so no copy of them
  /// was made for the passkey.
  otherKeyVersion,
}

/// What the person answers when an old passkey copy has to be compared ([KmPasskeyPrompts.fingerprint]).
sealed class KmFingerprintAnswer {
  const KmFingerprintAnswer();
}

/// The groups asked, as read from another of the person's devices or a Recovery Kit.
final class KmTypedGroups extends KmFingerprintAnswer {
  const KmTypedGroups(this.groups);

  final List<String> groups;
}

/// The person has no other signed-in device, no Recovery Kit and no password, read the warning and goes on all the same:
/// someone who controlled this server could have prepared the copy. Taken only for an account with no password.
final class KmNothingToCompare extends KmFingerprintAnswer {
  const KmNothingToCompare();
}

/// What only the person can give while a passkey opens the account. Each may be asked once.
abstract interface class KmPasskeyPrompts {
  /// This device holds no Secret Key that opens the passkey's copy: the person types or scans it. Null to leave the
  /// account to be opened another way.
  Future<KmSecretKeyV2?> secretKey();

  /// The passkey's copy is of the old kind and the account's keys are not ones this device has seen: the person types
  /// the groups [check] asks of the fingerprint another of their devices shows ([KmTypedGroups]). Null to leave it.
  ///
  /// With [mayHaveNothing], which is so for an account with no password, the screen also offers "I have nothing to
  /// compare with", never as the default. It then says in plain words that someone who controlled this server could
  /// have prepared this copy, and to go on only if this is the person's own server or they trust who runs it, and
  /// answers [KmNothingToCompare] only if they do.
  Future<KmFingerprintAnswer?> fingerprint(KmFingerprintCheck check, {required bool mayHaveNothing});

  /// This device has seen a newer copy of this passkey than the old one served, which is refused. True when the person
  /// takes the refusal back after the same kind of warning, as after restoring their server from a backup; the copy is
  /// then compared like any old one.
  Future<bool> takeBackRefusal();

  /// An account with no password gets a Secret Key: show the Emergency Sheet of [key] and answer true once the person
  /// typed its last group.
  Future<bool> keepNewSecretKey(KmSecretKeyV2 key);
}

/// Why a passkey signed in without opening the account, or what is left to do after it opened it.
enum KmPasskeyNotice {
  /// Not opened: the copy needs the Secret Key, and this device has none.
  secretKeyNeeded,

  /// Not opened: the Secret Key held or typed doesn't open the copy.
  secretKeyWrong,

  /// Not opened: an old copy, and the fingerprint was not compared.
  fingerprintNotChecked,

  /// Not opened: an old copy of a passkey this device has seen hold a new one.
  oldCopyRefused,

  /// Not opened: a copy this version doesn't know.
  unknownCopy,

  /// Not opened: the passkey's copy is of another key version than the account's keys.
  otherKeyVersion,

  /// Opened. The old copy stays until the account has a Secret Key this device holds: add one in Security.
  upgradeNeedsSecretKey,

  /// Opened. The server does not hold the new Secret Key whose sheet was just kept: that sheet is of no use.
  newSecretKeyNotSaved,

  /// Opened. There is no telling whether the server took the new Secret Key whose sheet was just kept: keep the sheet
  /// until the next sign-in shows whether it is the account's.
  newSecretKeyUnconfirmed,

  /// Opened, and the old copy could not be replaced.
  copyNotReplaced,
}

/// What a passkey's copy gave ([KmSignIn.openWithPasskey]): the open account, or why it isn't, and whether the person
/// is to be offered a new vault key because an old copy was in use until now.
typedef KmPasskeyOpened = ({KmAccount? account, KmPasskeyNotice? notice, bool replaceVaultKey});

/// The key version of the first keys an account has.
const _firstKeyVersion = 1;

enum _Route { opaque, external }

/// One sign-in attempt to one server, as one device. Stateful between its steps: it holds the master key and
/// export key while a second step is owed, and wipes them when the sign-in ends.
class KmSignIn {
  KmSignIn({
    required this.api,
    required this.server,
    required this.device,
    required this.opaque,
    this.opaque2 = const Opaque2KmOpaque2(),
    this.deviceKey,
    this.secretKey,
    this.secretKeyV2,
    this.secretKeyKeyVersion,
    this.secretKeyAccountId,
    this.minSecretKeyVersion = 0,
    this.rememberSecretKeyVersion,
    this.minAuthProtocolVersion = 1,
    this.rememberAuthProtocolVersion,
    this.pinnedOpaque2ServerKey,
    this.rememberOpaque2ServerKey,
    this.marks,
    this.argon2 = isolateArgon2id,
    this.clock = DateTime.now,
    this.pause = _pause,
  }) : auth = KmAuthApi(api, clock: clock);

  static Future<void> _pause(Duration wait) => Future<void>.delayed(wait);

  /// How a sign-in waits before it repeats a request the server was too busy for.
  final Future<void> Function(Duration wait) pause;

  final KmApi api;
  final KmAuthApi auth;
  final Uri server;

  /// What this device says about itself.
  final KmDeviceInfo device;
  final KmOpaque opaque;
  final KmOpaque2 opaque2;

  /// How the session finds the device key again (`DeviceKeyChoice.reference`).
  final Map<String, Object?>? deviceKey;

  /// Optional 128-bit client Secret Key (`sk1`) held on this device for 2SKD (`v2`) accounts.
  final KmSecretKey? secretKey;

  /// Optional 256-bit client Secret Key (`sk2`) held on this device for PQ 2SKD (`v3`) accounts.
  final KmSecretKeyV2? secretKeyV2;

  /// The account key version this device keeps beside [secretKeyV2]; null when it kept none, which counts as the first.
  final int? secretKeyKeyVersion;

  /// The account [secretKeyV2] is kept for: the key is ignored for any other. Null when the host can't say.
  final String? secretKeyAccountId;

  /// The held key, unless it is kept for another account than [accountId].
  KmSecretKeyV2? _heldKeyFor(String accountId) {
    final owner = secretKeyAccountId;
    return owner == null || owner.toLowerCase() == accountId.toLowerCase() ? secretKeyV2 : null;
  }

  /// Highest `secretKeyVersion` this device has previously verified for `(server, email)`. A sign-in that has no key
  /// of at least that version stops with [KmSignInIssue.secretKeyRequired] before anything is sent: the password alone
  /// is never tried again for an account that had a Secret Key here.
  final int minSecretKeyVersion;

  /// Called once a `v2`/`v3` (2SKD) OPAQUE server proof verifies, pinning `minSecretKeyVersion` locally.
  final Future<void> Function(int version)? rememberSecretKeyVersion;

  /// The protocol pin for `(server, email)`: `2` once this device proved an `opaque2` sign-in there, else `1`. A pinned
  /// device never sends an `opaque1` request.
  final int minAuthProtocolVersion;

  /// Sets the protocol pin, once an `opaque2` sign-in was proved: by the server's identity proof, or by a move.
  final Future<void> Function(int version)? rememberAuthProtocolVersion;

  /// The server's 2,624-byte `sig2` identity public key as this device remembers it for the address, or null. A server
  /// that names another one stops the sign-in ([KmSignInIssue.serverChanged]).
  final Uint8List? pinnedOpaque2ServerKey;

  /// Keeps the server's identity key, once a sign-in proved the server holds it and none was kept.
  final Future<void> Function(Uint8List identityKey)? rememberOpaque2ServerKey;

  /// What this device has seen of accounts before. With it, a server that answers older keys than this device has
  /// seen stops the sign-in ([KmKeysWentBack]) before anything of the account is read or written.
  final KmMarks? marks;

  final Argon2idRunner argon2;

  final DateTime Function() clock;

  _Route? _route;
  String? _email;
  String? _challenge;
  Uint8List? _masterKey;
  Uint8List? _authSecret;
  Uint8List? _activeSecretKeyBytes;
  int _secretKeyVersion = 0;
  KmSecretKeyV2? _accountSecretKey;
  int? _accountSecretKeyVersion;
  var _replaceKeptSecretKey = false;
  KmSecretKeyNotice? _secretKeyNotice;

  /// The protocol, and for `opaque2` the epoch, this sign-in finished with.
  int _signedProtocol = 1;
  int? _signedEpoch;

  /// The server's keys as this sign-in checked them, newest first.
  List<KmServerKey> _serverKeys = const [];

  /// The identity key the server proved in this sign-in.
  Uint8List? _identity;

  /// What a move needs, from the finish to the move's end: the move key and the grant.
  Uint8List? _moveKey;
  String? _moveGrant;
  int? _rekeyOpaqueEpoch;
  Uint8List? _exportKey;
  Set<String>? _features;
  String? _domain;
  var _opaqueVerified = false;
  var _secondStepOwed = false;
  var _newAccount = false;
  var _mfaViaSso = false;

  /// The domain the server says it is for (its passkeys' relying party), once [ways] ran.
  String? get domain => _domain;

  // ─── The ways in ───────────────────────────────────────────────────────

  /// Reads the server's config (a server that isn't a Klavidor Server, or doesn't speak `v1`, throws an
  /// `address` [KmError]) and the ways in [email] has. The answer is the same for an unknown email.
  Future<KmMethods> ways(String email) async {
    final config = await api.config(server);
    _features = config.features.toSet();
    _domain = config.domain;
    return auth.methods(server, email);
  }

  /// Whether the server lists [feature] in its config. Before the config was read, everything is allowed.
  bool _has(String feature) => _features?.contains(feature) ?? true;

  /// Whether the config was read and lists [feature]: what a field a server must know to take is sent on.
  bool _lists(String feature) => _features?.contains(feature) ?? false;

  /// The account's Secret Key, once the account was opened and one was proved ([KmSignedIn.secretKey]).
  KmSecretKeyV2? get accountSecretKey => _accountSecretKey;

  /// The account key version to keep beside [accountSecretKey].
  int? get accountSecretKeyVersion => _accountSecretKeyVersion;

  /// Whether [accountSecretKey] goes over a key already kept ([KmSignedIn.replaceKeptSecretKey]).
  bool get replaceKeptSecretKey => _replaceKeptSecretKey;

  /// What is wrong with the server's copy of the Secret Key, once the account was opened.
  KmSecretKeyNotice? get secretKeyNotice => _secretKeyNotice;

  /// The account's keys, from `GET /account/keys` when the server lists `account-keys`.
  Future<KmAccountMaterial> _material(KmSession session) {
    if (!_has('account-keys')) throw const KmSignInError(KmSignInIssue.unsupported, detail: 'the server has no account-keys');
    return auth.accountKeys(server, session.tokens.access);
  }

  /// [_material], stopped before it is used when it is behind what this device has seen ([KmKeysWentBack]). The keys
  /// aren't proved to be the account's here: opening them does that, and only then is the mark raised.
  Future<KmAccountMaterial> _checkedMaterial(KmSession session) async {
    final material = await _material(session);
    final bytes = material.publicBundle;
    // Refused before anything of the account is written: keys with no bundle can't be held to what was seen
    if (bytes == null || bytes.isEmpty) throw const KmSignInError(KmSignInIssue.unreadable, detail: 'no key bundle');
    if (marks != null) {
      final KeyBundle bundle;
      try {
        bundle = KeyBundle.parse(bytes);
      } on MalformedException catch (e) {
        throw KmSignInError(KmSignInIssue.unreadable, detail: e.message);
      }
      await kmCheckKeyMark(marks, session.userId, bundle);
    }
    return material;
  }

  // ─── The password ──────────────────────────────────────────────────────

  /// Signs in with the master password. The server answers the same for every email (prelogin and the ways in),
  /// so a wrong password and an unknown account look alike: OPAQUE's server proof doesn't verify. [withoutSecretKey] leaves
  /// the held keys out, for a person who said the server was restored to a time when the account had none; the pin of
  /// [minSecretKeyVersion] still applies.
  Future<KmSignInStep> password(
    String email,
    String password, {
    KmSecretKey? secretKey,
    KmSecretKeyV2? secretKeyV2,
    bool withoutSecretKey = false,
  }) async {
    _email = email.trim();
    _accountSecretKey = null;
    _accountSecretKeyVersion = null;
    _replaceKeptSecretKey = false;
    _secretKeyNotice = null;
    _dropMove();
    // Whether the key used is the one this device keeps, not one typed now
    final held = !withoutSecretKey && secretKeyV2 == null && secretKey == null && (this.secretKeyV2 != null || this.secretKey != null);
    // Which derivation to use is this device's decision, from the key typed in or held; never the server's. A typed
    // `KL1-` key is not overridden by a held `KL2-` one
    final chosenSk2 = withoutSecretKey ? null : secretKeyV2 ?? (secretKey != null ? null : this.secretKeyV2);
    final chosenSk1 = withoutSecretKey || chosenSk2 != null ? null : secretKey ?? this.secretKey;
    final version = chosenSk2 != null
        ? 2
        : chosenSk1 != null
        ? 1
        : 0;
    if (version < minSecretKeyVersion) throw const KmSignInError(KmSignInIssue.secretKeyRequired);
    final typed = _Typed(password: password, version: version, secretKey: chosenSk2?.bytes ?? chosenSk1?.bytes, held: held);

    var keysChanged = false;
    var finishLost = false;
    var noEndpoint = false;
    for (;;) {
      final prelogin = await auth.prelogin(server, _email!);
      if (prelogin.signIn != 2 || noEndpoint) return _signInOlder(prelogin, typed);
      final identity = await kmCheckServerKeys(prelogin, remembered: pinnedOpaque2ServerKey);
      final secret = await _derive(prelogin, typed);
      if (secret == null) throw _wrongPassword(typed);
      try {
        return await _signInBoth(prelogin, identity, secret, typed);
      } on _StartOver catch (again) {
        switch (again.why) {
          case _Again.keysChanged:
            if (keysChanged) throw const KmSignInError(KmSignInIssue.tryAgainLater, detail: 'the server’s keys keep changing');
            keysChanged = true;
          case _Again.noEndpoint:
            noEndpoint = true;
          case _Again.finishLost:
            if (finishLost) {
              Error.throwWithStackTrace(again.error ?? const KmSignInError(KmSignInIssue.tryAgainLater), again.stack ?? StackTrace.current);
            }
            finishLost = true;
        }
      }
    }
  }

  KmSignInError _wrongPassword(_Typed typed) => KmSignInError(
    KmSignInIssue.wrongPassword,
    secretKeyMayBeMissing: typed.version == 0,
    usedHeldSecretKey: typed.held,
    offerServerRestored: minAuthProtocolVersion >= 2,
  );

  /// The password input of every OPAQUE part: the auth secret of [typed]'s Secret Key, else the master key. Null when
  /// prelogin gives no Argon2id settings. A try over with the same settings and salt derives nothing again.
  Future<Uint8List?> _derive(KmPrelogin prelogin, _Typed typed) async {
    final settings = prelogin.settings;
    final salt = prelogin.salt;
    if (settings == null || salt == null) return null;
    checkArgon2Bounds(settings, salt);
    final of = '${settings.memoryKiB}/${settings.iterations}/${settings.parallelism}/${b64urlEncode(salt)}';
    if (typed.derivedFor != of || _masterKey == null) {
      final masterKey = await deriveMasterKey(typed.password, salt, settings: settings, runner: argon2);
      for (final old in [_masterKey, _authSecret, _activeSecretKeyBytes]) {
        if (old != null) wipe(old);
      }
      _masterKey = masterKey;
      _secretKeyVersion = typed.version;
      final secretKeyBytes = typed.secretKey;
      _activeSecretKeyBytes = secretKeyBytes == null ? null : Uint8List.fromList(secretKeyBytes);
      _authSecret = switch (typed.version) {
        2 => derive2skdAuthSecretV3(passwordKey: masterKey, secretKey: _activeSecretKeyBytes!, salt: salt),
        1 => derive2skdAuthSecret(passwordKey: masterKey, secretKey: _activeSecretKeyBytes!, salt: salt),
        _ => null,
      };
      typed.derivedFor = of;
    }
    return _passwordInput;
  }

  Uint8List? get _passwordInput => _secretKeyVersion >= 1 ? _authSecret : _masterKey;

  /// Pins the Secret Key version this sign-in used, once the server proved it knows the record made with it: whatever
  /// goes wrong later, the password alone is not tried for this address again.
  Future<void> _pinSecretKeyVersion() async {
    if (_secretKeyVersion >= 1) await rememberSecretKeyVersion?.call(_secretKeyVersion);
  }

  /// The thumbprint of the key the DPoP proofs are made with, which `deviceMac` ties the tokens to.
  String get _jkt {
    final proofs = api.proofs;
    if (proofs is! KmDpop) throw const KmSignInError(KmSignInIssue.unsupported, detail: 'no device key for DPoP');
    return jwkThumbprint(proofs.key.publicJwk);
  }

  /// [send], repeated twice at most while the server is busy writing the account's keys (503 `account-busy`), which it
  /// refuses before it spends anything of the request.
  Future<T> _whenFree<T>(Future<T> Function() send) async {
    for (var tries = 0; ; tries++) {
      try {
        return await send();
      } on KmError catch (e) {
        if (e.slug != 'account-busy' || tries >= 2) rethrow;
        await pause(Duration(seconds: (e.retryAfter ?? 2).clamp(1, 10)));
      }
    }
  }

  /// One request for both protocols (4.4 and 4.6): a part for each offered epoch of `opaque2`, and an `opaque1` one
  /// unless this device is pinned. Only the part that finishes is sent on, and only the answer with the server's proof
  /// is used.
  Future<KmSignInStep> _signInBoth(KmPrelogin prelogin, Uint8List identity, Uint8List secret, _Typed typed) async {
    final email = _email!;
    final jkt = _jkt;
    final credentialId = opaque2CredentialId(email);
    ({Uint8List request, Object state})? older;
    final parts = <({int epoch, Uint8List request, Object state})>[];
    final KmSignInStart started;
    ({int protocol, int epoch, Uint8List finalization, Uint8List exportKey, Uint8List sessionKey})? done;
    try {
      if (minAuthProtocolVersion < 2) older = opaque.start(secret);
      for (final key in prelogin.serverKeys) {
        final part = await opaque2.start(secret, credentialId: credentialId, epoch: key.epoch, serverKx1Public: key.kx1Public);
        parts.add((epoch: key.epoch, request: part.request, state: part.state));
      }
      try {
        started = await _whenFree(
          () => auth.signInStart(
            server,
            email,
            opaque1Request: older?.request,
            attempts: [for (final part in parts) KmSignInAttempt(part.request)],
          ),
        );
      } on KmError catch (e) {
        if (e.slug == 'sign-in-keys-changed') throw const _StartOver(_Again.keysChanged);
        if (e.status == 404 || e.status == 405) throw const _StartOver(_Again.noEndpoint);
        rethrow;
      }
      var fits = (started.opaque1Response != null) == (older != null) && started.answers.length == parts.length;
      for (var i = 0; fits && i < parts.length; i++) {
        fits = started.answers[i].epoch == parts[i].epoch;
      }
      if (!fits) throw const KmSignInError(KmSignInIssue.unreadable, detail: 'the answers are not of the attempts');
      // The newest epoch first, then `opaque1`: the first that finishes is the account's
      for (var i = 0; i < parts.length && done == null; i++) {
        try {
          final finished = await opaque2.finish(parts[i].state, secret, started.answers[i].response);
          done = (
            protocol: 2,
            epoch: parts[i].epoch,
            finalization: finished.finalization,
            exportKey: finished.exportKey,
            sessionKey: finished.sessionKey,
          );
        } on OpaqueException {
          // Not the account's part
        }
      }
      final first = started.opaque1Response;
      if (done == null && older != null && first != null) {
        try {
          final finished = opaque.finish(older.state, first);
          done = (
            protocol: 1,
            epoch: 0,
            finalization: finished.finalization,
            exportKey: finished.exportKey,
            sessionKey: finished.sessionKey,
          );
        } on OpaqueException {
          // A wrong password, or an account with no record
        }
      }
    } finally {
      if (older != null) _disposeOpaqueState(older.state);
      for (final part in parts) {
        _disposeOpaqueState(part.state);
      }
    }
    final finished = done;
    if (finished == null) {
      close();
      throw _wrongPassword(typed);
    }

    var keptExportKey = false;
    try {
      final KmSignInAnswer answer;
      final deviceMac = kmDeviceMac(finished.sessionKey, jkt);
      try {
        answer = await _whenFree(
          () => auth.signInFinish(
            server,
            email,
            loginState: started.loginState,
            protocol: finished.protocol,
            epoch: finished.protocol == 2 ? finished.epoch : null,
            finalization: finished.finalization,
            deviceMac: deviceMac,
            device: device,
          ),
        );
      } on KmError catch (e, stack) {
        // The login state may have run out, or is spent on a request whose answer was lost: from prelogin, once
        if (e.status == 400 && e.slug == 'invalid-request') throw const _StartOver(_Again.finishLost);
        if (e.problem == KmProblem.network && !e.handshakeFailed) throw _StartOver(_Again.finishLost, e, stack);
        if (e.problem == KmProblem.auth) {
          final refused = _refused(e);
          if (refused.issue == KmSignInIssue.wrongPassword) {
            // The password had proved right before the finish was sent, so the account changed since: another device moved
            // it, or replaced its password. From prelogin, once
            throw _StartOver(
              _Again.finishLost,
              KmSignInError(KmSignInIssue.wrongPassword, offerServerRestored: minAuthProtocolVersion >= 2),
              stack,
            );
          }
          throw refused;
        }
        rethrow;
      }

      // Before the tokens or a second step are used: the server proves it holds the identity key it named
      final proof = answer.identity;
      if (proof == null ||
          !verifyKmServerIdentity(finished.protocol, finished.sessionKey, proof.publicKey, proof.mac) ||
          !constantTimeEquals(proof.publicKey, identity)) {
        final grant = answer.grant;
        // A device id this phone sent is its own device, which a sign-out would end for good
        if (grant != null && device.id == null) {
          unawaited(auth.signOutDevice(server, grant.tokens.access, grant.deviceId).then((_) {}, onError: (Object _) {}));
        }
        close();
        throw const KmSignInError(KmSignInIssue.serverChanged, detail: 'the server did not prove its identity key');
      }
      if (pinnedOpaque2ServerKey == null) await rememberOpaque2ServerKey?.call(proof.publicKey);
      if (finished.protocol == 2) await rememberAuthProtocolVersion?.call(2);
      await _pinSecretKeyVersion();

      if (_exportKey != null) wipe(_exportKey!);
      _exportKey = finished.exportKey;
      keptExportKey = true;
      _opaqueVerified = true;
      _route = _Route.opaque;
      _signedProtocol = finished.protocol;
      _signedEpoch = finished.protocol == 2 ? finished.epoch : null;
      _serverKeys = prelogin.serverKeys;
      _identity = proof.publicKey;
      // Kept over a second step, whose answer then brings the grant
      _moveKey = kmMoveKey(finished.sessionKey);
      return await _afterAnswer(answer);
    } finally {
      wipe(finished.sessionKey);
      if (!keptExportKey) wipe(finished.exportKey);
    }
  }

  /// A server without `signIn: 2` (4.11). A device with no protocol pin signs in with `opaque1` as before and remembers
  /// no identity key or pin. A pinned device never does: it takes `opaque2`'s own login, only while the server names and
  /// signs the key with the identity this device remembers, and changes nothing it remembers.
  Future<KmSignInStep> _signInOlder(KmPrelogin prelogin, _Typed typed) async {
    KmServerKey? key;
    if (minAuthProtocolVersion >= 2) {
      const downgrade = KmSignInError(KmSignInIssue.downgrade, detail: 'the server no longer signs in with opaque2');
      final identity = prelogin.serverIdentityPublic;
      final kx1Public = prelogin.serverKx1Public;
      final signature = prelogin.serverKx1Sig;
      final remembered = pinnedOpaque2ServerKey;
      if (identity == null ||
          remembered == null ||
          kx1Public == null ||
          signature == null ||
          kx1Public.length != Kx1.publicKeyLength ||
          signature.length != Sig2.signatureLength) {
        throw downgrade;
      }
      if (!constantTimeEquals(remembered, identity)) {
        throw const KmSignInError(KmSignInIssue.serverChanged, detail: 'another identity key than the one remembered');
      }
      final signed = await verifyOpaque2ServerKey(
        epoch: prelogin.opaqueEpoch,
        serverKx1Public: kx1Public,
        signature: signature,
        identityPublicKey: remembered,
      );
      if (!signed) throw downgrade;
      key = KmServerKey(epoch: prelogin.opaqueEpoch, kx1Public: kx1Public, signature: signature);
    }
    final secret = await _derive(prelogin, typed);
    if (secret == null) throw _wrongPassword(typed);
    _serverKeys = key == null ? const [] : [key];
    try {
      return await (key == null ? _opaqueWith(secret) : _opaque2With(secret, key));
    } on _NoOpaqueRecord {
      close();
      throw _wrongPassword(typed);
    }
  }

  /// KE1, KE2, KE3 with [secret], then the answer. An OPAQUE server proof that doesn't verify is a
  /// [_NoOpaqueRecord]: a wrong password, an account with no record or a server that isn't the one registered.
  Future<KmSignInStep> _opaqueWith(Uint8List secret) async {
    final email = _email!;
    final started = opaque.start(secret);
    final ({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey}) finished;
    final ({String loginState, Uint8List response}) first;
    try {
      first = await auth.opaqueStart(server, email, started.request);
      try {
        finished = opaque.finish(started.state, first.response);
      } on OpaqueException catch (e) {
        if (e.failure == OpaqueFailure.authentication) throw const _NoOpaqueRecord();
        throw KmSignInError(KmSignInIssue.unsupported, detail: e.message);
      }
    } finally {
      _disposeOpaqueState(started.state);
    }
    wipe(finished.sessionKey);
    if (_exportKey != null) wipe(_exportKey!);
    _exportKey = finished.exportKey;
    _opaqueVerified = true;
    await _pinSecretKeyVersion();
    _route = _Route.opaque;
    _signedProtocol = 1;
    _signedEpoch = null;
    final KmSignInAnswer answer;
    try {
      answer = await auth.opaqueFinish(server, email, first.loginState, finished.finalization, device);
    } on KmError catch (e) {
      if (e.problem == KmProblem.auth) throw _refused(e);
      rethrow;
    }
    return _afterAnswer(answer);
  }

  /// `opaque2`'s own login (`/kem/v2/auth/login/{start,finish}`), for a pinned device on a server without `signIn: 2`,
  /// which takes no `deviceMac` and proves no identity.
  Future<KmSignInStep> _opaque2With(Uint8List secret, KmServerKey key) async {
    final email = _email!;
    final started = await opaque2.start(secret, credentialId: opaque2CredentialId(email), epoch: key.epoch, serverKx1Public: key.kx1Public);
    final ({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey}) finished;
    final ({String loginState, Uint8List response}) first;
    try {
      first = await auth.opaque2LoginStart(server, email, started.request);
      try {
        finished = await opaque2.finish(started.state, secret, first.response);
      } on OpaqueException catch (e) {
        if (e.failure == OpaqueFailure.authentication) throw const _NoOpaqueRecord();
        throw KmSignInError(KmSignInIssue.unsupported, detail: e.message);
      }
    } finally {
      _disposeOpaqueState(started.state);
    }
    wipe(finished.sessionKey);
    if (_exportKey != null) wipe(_exportKey!);
    _exportKey = finished.exportKey;
    _opaqueVerified = true;
    _route = _Route.opaque;
    _signedProtocol = 2;
    _signedEpoch = key.epoch;
    final KmSignInAnswer answer;
    try {
      answer = await auth.opaque2LoginFinish(server, email, first.loginState, finished.finalization, device);
    } on KmError catch (e) {
      if (e.problem == KmProblem.auth) throw _refused(e);
      rethrow;
    }
    return _afterAnswer(answer);
  }

  // ─── Passkeys and SSO ──────────────────────────────────────────────────

  /// Goes on from the answer of a passkey or SSO sign-in: tokens, or a second step. The account isn't open
  /// after it.
  Future<KmSignInStep> continueWith(KmSignInAnswer answer, {String? email}) {
    _route = _Route.external;
    _dropMove();
    if (email != null) _email = email.trim();
    return _afterAnswer(answer);
  }

  // ─── A second step ─────────────────────────────────────────────────────

  /// The options of the account's security keys, for the sign-in that owes its second step. The key is asked with them, and
  /// [securityKeyStep] sends its answer.
  Future<KmPasskeyOptions> securityKeyOptions() async {
    final challenge = _challenge;
    if (challenge == null) throw StateError('no second step is owed');
    return _inTime(() => auth.securityKeyOptions(server, challenge));
  }

  /// Answers the second step with the security key's credential (`PublicKeyCredential.toJSON()`).
  Future<KmSignInStep> securityKeyStep(Map<String, Object?> credential) async {
    final challenge = _challenge;
    if (challenge == null) throw StateError('no second step is owed');
    final grant = await _inTime(() => auth.securityKeyStep(server, challenge, credential));
    _challenge = null;
    return _afterGrant(grant);
  }

  /// Mails the code of the email second step, for the sign-in that owes one. A second request mails a new code.
  Future<void> sendEmailCode() async {
    final challenge = _challenge;
    if (challenge == null) throw StateError('no second step is owed');
    await _inTime(() => auth.sendEmailCode(server, challenge));
  }

  /// Answers the second step with [code]: an authenticator code, an email code, the account's recovery code, or a
  /// security key's assertion as the sheet encodes it.
  Future<KmSignInStep> secondStep(String method, String code) async {
    if (!kmAnswerableSecondSteps.contains(method)) throw KmSignInError(KmSignInIssue.webVaultOnly, detail: method);
    final challenge = _challenge;
    if (challenge == null) throw StateError('no second step is owed');
    final grant = await _inTime(() => auth.twoFactor(server, challenge, method, code));
    _challenge = null;
    return _afterGrant(grant);
  }

  /// A request that carries the second step's challenge, one that came too late said as [KmSignInIssue.challengeExpired].
  Future<T> _inTime<T>(Future<T> Function() request) async {
    try {
      return await request();
    } on KmError catch (e) {
      if (e.slug != 'challenge-expired') rethrow;
      throw const KmSignInError(KmSignInIssue.challengeExpired);
    }
  }

  Future<KmSignInStep> _afterAnswer(KmSignInAnswer answer) async {
    _newAccount = answer.newAccount;
    _mfaViaSso = answer.mfaViaSso;
    _rekeyOpaqueEpoch = answer.rekeyOpaqueEpoch;
    _moveGrant = answer.moveGrant;
    final grant = answer.grant;
    // A second step owed means one is on: the lazy re-key would need a proof of it
    _secondStepOwed = grant == null;
    if (grant != null) return _afterGrant(grant);
    // Whatever the server listed (nothing at all, with mail off and no other method), the recovery code answers
    _challenge = answer.challenge;
    return KmSecondStep.of(answer.methods);
  }

  Future<KmSignInStep> _afterGrant(KmGrant grant) async {
    final session = kmWithSecondKey(
      KmSession(userId: grant.userId, deviceId: grant.deviceId, tokens: grant.tokens, deviceKey: deviceKey),
      api.proofs,
    );
    try {
      final KmSignInStep step;
      if (_route == _Route.opaque) {
        final opened = await _openWithPassword(session, grant.moveGrant ?? _moveGrant);
        step = KmSignedIn(
          session: opened.session,
          account: opened.account,
          newAccount: _newAccount,
          mfaViaSso: _mfaViaSso,
          secretKey: _accountSecretKey,
          secretKeyKeyVersion: _accountSecretKeyVersion,
          replaceKeptSecretKey: _replaceKeptSecretKey,
          secretKeyNotice: _secretKeyNotice,
        );
      } else {
        step = KmSignedIn(session: session, newAccount: _newAccount, mfaViaSso: _mfaViaSso);
      }
      if (step is KmSignedIn) close();
      return step;
    } catch (e) {
      // Where what the server holds stopped it, the session nobody gets is ended there too
      if (e is KmKeysWentBack || (e is KmSignInError && e.issue == KmSignInIssue.unreadable)) {
        try {
          await auth.signOutDevice(server, session.tokens.access, session.deviceId);
        } on Object {
          // The session is forgotten here either way
        }
      }
      close();
      rethrow;
    }
  }

  /// The root key under the master key and the export key, then the account, with the session to go on with: the one given,
  /// or the new one the lazy OPAQUE re-key made (it ends every session of the account, this one's too), or the one a move
  /// renewed. With [moveGrant], the account then moves to `opaque2`.
  Future<({KmAccount account, KmSession session})> _openWithPassword(KmSession session, String? moveGrant) async {
    final material = await _checkedMaterial(session);
    final wrapped = material.wrappedRootKey;
    if (wrapped == null) throw const KmSignInError(KmSignInIssue.unreadable, detail: 'no wrapped root key');
    final followed = await _followRecord(material);
    final Uint8List root;
    try {
      root = await _unwrapRoot(_exportKey!, session.userId, material.keyVersion, wrapped);
    } on CorruptedException {
      throw const KmSignInError(KmSignInIssue.unreadable, detail: 'the root key doesn’t open');
    } on MalformedException catch (e) {
      throw KmSignInError(KmSignInIssue.unreadable, detail: e.message);
    }
    KmAccount? account;
    var taken = false;
    try {
      // Opened, so checked, before anything of the account is written
      account = await _open(
        session.userId,
        root,
        material,
        opaqueEnrolled: true,
        provedSecretKey: _secretKeyVersion == 2 ? _activeSecretKeyBytes : null,
      );
      var current = session;
      if (!followed && moveGrant == null && _rekeyOpaqueEpoch != null && _signedProtocol == 1 && _has('opaque-epochs')) {
        current = await _rekeyEpochIfNeeded(session, root, material.keyVersion) ?? session;
      }
      // The password just proved this key, and the server keeps no copy for the other devices yet
      if (_secretKeyVersion == 2 && material.sealedSecretKey == null && _lists('secret-key')) {
        await _keepSecretKeyCopy(current, account);
      }
      if (!followed && moveGrant != null) current = await _move(current, root, material.keyVersion, moveGrant);
      taken = true;
      return (account: account, session: current);
    } finally {
      _dropMove();
      wipe(root);
      if (!taken) account?.wipeSecrets();
    }
  }

  Future<Uint8List> _unwrapRoot(Uint8List exportKey, String accountId, int keyVersion, Uint8List wrapped) => switch (_secretKeyVersion) {
    2 => unwrapRootWithPasswordV3(
      passwordKey: _masterKey!,
      secretKey: _activeSecretKeyBytes!,
      exportKey: exportKey,
      accountId: uuidBytes(accountId),
      keyVersion: keyVersion,
      wrapped: wrapped,
    ),
    1 => unwrapRootWithPasswordV2(
      passwordKey: _masterKey!,
      secretKey: _activeSecretKeyBytes!,
      exportKey: exportKey,
      accountId: uuidBytes(accountId),
      keyVersion: keyVersion,
      wrapped: wrapped,
    ),
    _ => unwrapRootWithPassword(
      masterKey: _masterKey!,
      exportKey: exportKey,
      accountId: uuidBytes(accountId),
      keyVersion: keyVersion,
      wrapped: wrapped,
    ),
  };

  Future<Uint8List> _wrapRoot(Uint8List exportKey, String accountId, int keyVersion, Uint8List root) => switch (_secretKeyVersion) {
    2 => wrapRootWithPasswordV3(
      passwordKey: _masterKey!,
      secretKey: _activeSecretKeyBytes!,
      exportKey: exportKey,
      accountId: uuidBytes(accountId),
      keyVersion: keyVersion,
      rootKey: root,
    ),
    1 => wrapRootWithPasswordV2(
      passwordKey: _masterKey!,
      secretKey: _activeSecretKeyBytes!,
      exportKey: exportKey,
      accountId: uuidBytes(accountId),
      keyVersion: keyVersion,
      rootKey: root,
    ),
    _ => wrapRootWithPassword(
      masterKey: _masterKey!,
      exportKey: exportKey,
      accountId: uuidBytes(accountId),
      keyVersion: keyVersion,
      rootKey: root,
    ),
  };

  /// Another device moved the account, or its epoch, between this sign-in and the answer with its keys: the wrap is then of
  /// the new record. One login of that record, finished here and never sent, gives the export key that opens it (4.9).
  /// True when that was needed.
  Future<bool> _followRecord(KmAccountMaterial material) async {
    final protocol = material.authProtocolVersion;
    if (protocol == null) return false;
    if (protocol == _signedProtocol && (protocol != 2 || material.opaqueEpoch == _signedEpoch)) return false;
    if (protocol < minAuthProtocolVersion || protocol < _signedProtocol) {
      throw const KmSignInError(KmSignInIssue.downgrade, detail: 'the account’s keys name an older sign-in');
    }
    const again = KmSignInError(KmSignInIssue.signInAgain, detail: 'the account moved to another sign-in: sign in again');
    final secret = _passwordInput;
    final key = protocol == 2 ? _serverKeys.where((key) => key.epoch == material.opaqueEpoch).firstOrNull : null;
    if (secret == null || (protocol != 1 && key == null)) throw again;
    Object? state;
    try {
      final ({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey}) finished;
      if (key == null) {
        final started = opaque.start(secret);
        state = started.state;
        final first = await auth.opaqueStart(server, _email!, started.request);
        finished = opaque.finish(started.state, first.response);
      } else {
        final started = await opaque2.start(
          secret,
          credentialId: opaque2CredentialId(_email!),
          epoch: key.epoch,
          serverKx1Public: key.kx1Public,
        );
        state = started.state;
        final first = await auth.opaque2LoginStart(server, _email!, started.request);
        finished = await opaque2.finish(started.state, secret, first.response);
      }
      wipe(finished.sessionKey);
      if (_exportKey != null) wipe(_exportKey!);
      _exportKey = finished.exportKey;
      return true;
    } on Object {
      throw again;
    } finally {
      if (state != null) _disposeOpaqueState(state);
    }
  }

  /// Moves the account to `opaque2`, or to the server's active epoch, after a password sign-in the server gave a [grant]
  /// for (4.10). The new record and wrap are proved by a trial sign-in, and the wrap sent is opened to the same root key,
  /// before the server is told to keep them. Best effort: whatever fails, nothing is said and the account works as
  /// before. Answers the session to go on with.
  Future<KmSession> _move(KmSession session, Uint8List root, int keyVersion, String grant) async {
    final moveKey = _moveKey;
    final secret = _passwordInput;
    final key = _serverKeys.firstOrNull;
    // Only to a key the identity proved in this very sign-in signed: [kmCheckServerKeys] verified it under that key
    if (_identity == null || moveKey == null || secret == null || key == null) return session;
    final connection = KmConnection(api: api, server: server, session: session, save: (_) async {}, clock: clock);
    final states = <Object>[];
    final secrets = <Uint8List>[];
    try {
      final credentialId = opaque2CredentialId(_email!);
      final registration = await opaque2.registerStart(
        secret,
        credentialId: credentialId,
        epoch: key.epoch,
        serverKx1Public: key.kx1Public,
      );
      states.add(registration.state);
      final started = await connection.call((token) => auth.accountMoveStart(server, token, grant, registration.request));
      if (started.epoch != key.epoch) return connection.session;
      final record = await opaque2.registerFinish(registration.state, secret, started.response);
      secrets.add(record.exportKey);
      final wrapped = await _wrapRoot(record.exportKey, session.userId, keyVersion, root);
      final trial = await opaque2.start(secret, credentialId: credentialId, epoch: key.epoch, serverKx1Public: key.kx1Public);
      states.add(trial.state);
      final proved = await connection.call(
        (token) => auth.accountMoveProve(
          server,
          token,
          ticket: started.ticket,
          upload: record.upload,
          wrappedRootKey: wrapped,
          keyVersion: keyVersion,
          loginRequest: trial.request,
          recordMac: kmRecordMac(
            moveKey: moveKey,
            epoch: key.epoch,
            keyVersion: keyVersion,
            upload: record.upload,
            wrappedRootKey: wrapped,
          ),
        ),
      );
      final finished = await opaque2.finish(trial.state, secret, proved.loginResponse);
      secrets
        ..add(finished.exportKey)
        ..add(finished.sessionKey);
      final opened = await _unwrapRoot(finished.exportKey, session.userId, keyVersion, wrapped);
      secrets.add(opened);
      if (!constantTimeEquals(opened, root)) return connection.session;
      Future<void> commit() =>
          connection.call((token) => auth.accountMoveCommit(server, token, pending: proved.pending, finalization: finished.finalization));
      try {
        await commit();
      } on KmError catch (e) {
        // No answer: the same commit once more, which the server answers again if it had kept the record
        if (e.problem != KmProblem.network) rethrow;
        await commit();
      }
      await rememberAuthProtocolVersion?.call(2);
    } on Object {
      // Nothing is said: the next sign-in may bring a new grant
    } finally {
      states.forEach(_disposeOpaqueState);
      secrets.forEach(wipe);
    }
    return connection.session;
  }

  void _dropMove() {
    if (_moveKey != null) wipe(_moveKey!);
    _moveKey = null;
    _moveGrant = null;
  }

  /// Re-keys the account's OPAQUE record under the server's active epoch, with the password this sign-in holds. The server wants the
  /// password proved again for it (a second OPAQUE login, made right before the write, with the same DPoP key), and a proof of the
  /// second step when one is on, which only the person can give: with a second step owed in this sign-in the re-key is skipped. The
  /// write ends every session of the account, this one's too, so the session to go on with is returned (null: nothing was re-keyed,
  /// keep the one in hand). Best effort: whatever fails, the sign-in goes on and the vault opens. Only when the write was made and the
  /// server gave no new tokens, or the finish was sent and its answer is lost or unreadable (a network or parse failure, or a 5xx, which
  /// the server may have written before) and the session in hand is dead, is the sign-in ended with [KmSignInIssue.signInAgain]. A
  /// refusal of the finish (a 4xx) wrote nothing, and the session in hand stays good. After an answer that does not say, the old token
  /// is tried once ([_sessionEnded]): a 401 says the write was made, any other answer that nothing was, and the re-key is skipped (a
  /// server that fails the finish every time then never keeps the person from opening the vault).
  Future<KmSession?> _rekeyEpochIfNeeded(KmSession session, Uint8List root, int keyVersion) async {
    // No proof of a second step can be made without asking the person
    if (_secondStepOwed) return null;
    final secret = _secretKeyVersion >= 1 ? _authSecret : _masterKey;
    if (secret == null) return null;
    final reg = opaque.registerStart(secret);
    var ended = false;
    var sent = false;
    var ambiguous = false;
    KmSession? renewed;
    try {
      final started = await auth.opaqueEpochStart(server, session.tokens.access, reg.request);
      // Nothing to re-key: the record is under the active epoch already
      if (started == null) return null;
      final finished = opaque.registerFinish(reg.state, started.response);
      final exportKey = finished.exportKey;
      final Uint8List rewrapped;
      try {
        // The same wrap as the sign-in opens the root key with, by the Secret Key version (an sk2 account is `v3`)
        rewrapped = await _wrapRoot(exportKey, session.userId, keyVersion, root);
      } finally {
        wipe(exportKey);
      }
      // The login state is made last: it is single use and short-lived
      final again = await _proveAgain(secret);
      sent = true;
      final done = await auth.opaqueEpochFinish(
        server,
        session.tokens.access,
        loginState: again.loginState,
        finalization: again.finalization,
        upload: finished.upload,
        wrappedRootKey: rewrapped,
        ticket: started.ticket,
      );
      final tokens = done.tokens;
      if (tokens == null) {
        ended = true;
      } else {
        renewed = session.withTokens(tokens.tokens);
      }
    } on Object catch (e) {
      // Lazy OPRF epoch migration is best-effort during sign-in; failure never blocks vault unlock. Once the finish went out, though, an
      // answer that is lost, unreadable or a server error does not say the write was not made, and a write ends this session: only the
      // server's own refusal (a 4xx) leaves the session in hand good.
      ambiguous = sent && !kmNothingWritten(e);
    } finally {
      _disposeOpaqueState(reg.state);
    }
    if (ambiguous) ended = await _sessionEnded(session);
    if (ended) {
      throw const KmSignInError(KmSignInIssue.signInAgain, detail: 'the re-key ended the session and gave no new one: sign in again');
    }
    return renewed;
  }

  /// Whether the server ended [session]: one authenticated call with its access token, which a write of the re-key answers with a 401
  /// (it ends every session of the account). Any other answer, or none, is not known to be an end: the session stays in use.
  Future<bool> _sessionEnded(KmSession session) async {
    try {
      await auth.accountKeys(server, session.tokens.access);
      return false;
    } on KmError catch (e) {
      return e.status == 401;
    } on Object {
      return false;
    }
  }

  /// A fresh OPAQUE login with [secret], the last two messages of it, as the proof of the password again.
  Future<({String loginState, Uint8List finalization})> _proveAgain(Uint8List secret) async {
    final started = opaque.start(secret);
    try {
      final first = await auth.opaqueStart(server, _email!, started.request);
      final finished = opaque.finish(started.state, first.response);
      wipe(finished.exportKey);
      wipe(finished.sessionKey);
      return (loginState: first.loginState, finalization: finished.finalization);
    } finally {
      _disposeOpaqueState(started.state);
    }
  }

  /// A bundle, its signature and the sealed private keys for an account that has none yet.
  Future<Map<String, Object?>> _newKeys(String accountId, Uint8List root, int keyVersion) async {
    final kx1 = await Kx1.generate();
    final sig1 = await Sig1.generate();
    final bundle = KeyBundle(
      accountId: uuidBytes(accountId),
      keyVersion: keyVersion,
      kx1PublicKey: kx1.publicKey,
      sig1PublicKey: sig1.publicKey,
    );
    final keys = AccountKeys.fromRoot(root);
    try {
      return {
        'publicBundle': b64urlEncode(bundle.bytes),
        'bundleSignature': b64urlEncode(await signBundle(bundle, sig1.privateKey)),
        'sealedPrivateKeys': b64urlEncode(
          await sealPrivateKeys(
            privateKeysKey: keys.privateKeysKey,
            accountId: uuidBytes(accountId),
            keyVersion: keyVersion,
            kx1PrivateKey: kx1.privateKey,
            sig1PrivateKey: sig1.privateKey,
          ),
        ),
      };
    } finally {
      keys.dispose();
      wipe(kx1.privateKey);
      wipe(sig1.privateKey);
    }
  }

  // ─── Opening an account that signed in without opening ─────────────────

  /// Opens the account from [root], which came from a copy made at [keyVersion] (a Recovery Kit's record says it). Keys
  /// of another version are [KmSignInIssue.otherKeyVersion]. The caller wipes [root]. With [remember] false the keys
  /// are not marked as seen.
  Future<KmAccount> openWithRoot(KmSession session, Uint8List root, {required int keyVersion, bool remember = true}) async {
    final material = await _checkedMaterial(session);
    if (material.keyVersion != keyVersion) throw const KmSignInError(KmSignInIssue.otherKeyVersion);
    return _open(session.userId, root, material, opaqueEnrolled: _opaqueVerified, remember: remember);
  }

  /// Opens the account from a root key an approval gave, which names no version: the person compares the fingerprint
  /// before anything keeps it, and raises the mark then ([kmRaiseKeyMark]). Only for that ([kmOpenApproval]).
  Future<KmAccount> openApprovedRoot(KmSession session, Uint8List root) async {
    final material = await _checkedMaterial(session);
    return _open(session.userId, root, material, opaqueEnrolled: _opaqueVerified, remember: false);
  }

  /// Opens the account with this phone's trusted-device key, or returns null when the phone is not trusted
  /// (no copy, or no key for it) so the sign-in goes on to an approval or the password. A copy the phone
  /// can't open throws a [KmTrustUnreadable]. [mayMove] says whether the trust's copy may move ([KmTrust.openAfterSso]).
  Future<KmAccount?> openWithTrust(KmSession session, KmTrust trust, String tag, {Future<bool> Function()? mayMove}) async {
    final material = await _checkedMaterial(session);
    final root = await trust.openAfterSso(
      api: api,
      server: server,
      token: session.tokens.access,
      tag: tag,
      accountId: uuidBytes(session.userId),
      deviceId: uuidBytes(session.deviceId),
      keyVersion: material.keyVersion,
      mayMove: mayMove,
    );
    if (root == null) return null;
    try {
      return await _open(session.userId, root, material, opaqueEnrolled: _opaqueVerified);
    } finally {
      wipe(root);
    }
  }

  /// Opens the account with a passkey's PRF output and the copy of the root key the server answered the sign-in
  /// with ([wrap]), or returns null when it can't ([openWithPasskey] says why).
  Future<KmAccount?> openWithPrf(
    KmSession session,
    Uint8List prfOutput,
    Uint8List credentialId,
    KmPrfWrap wrap, {
    String? passkeyId,
    KmPasskeyPrompts? prompts,
  }) async => (await openWithPasskey(session, prfOutput, credentialId, wrap, passkeyId: passkeyId, prompts: prompts)).account;

  /// Opens the account with a passkey's PRF output and its copy of the root key.
  ///
  /// A version 2 copy opens with the Secret Key too: the one held, else the one [prompts] gets from the person.
  ///
  /// A version 1 copy opens with the PRF output alone: the account is taken only when its keys are the ones this device
  /// has seen ([marks]), or once the person compared their fingerprint. It is then replaced by a version 2 copy ([passkeyId]
  /// names the passkey), and a device that has seen a passkey hold a version 2 copy never opens an older one of it.
  /// Nothing to open with is not an error: the account stays to be opened another way.
  Future<KmPasskeyOpened> openWithPasskey(
    KmSession session,
    Uint8List prfOutput,
    Uint8List credentialId,
    KmPrfWrap wrap, {
    String? passkeyId,
    KmPasskeyPrompts? prompts,
  }) async {
    KmPasskeyOpened closed(KmPasskeyNotice? notice) => (account: null, notice: notice, replaceVaultKey: false);
    _accountSecretKey = null;
    _accountSecretKeyVersion = null;
    _replaceKeptSecretKey = false;
    _secretKeyNotice = null;
    // Seen, whether or not it opens here: an older copy of this passkey is not opened after it
    if (wrap.wrapVersion == prfWrapVersion) await marks?.notePrfWrap2(credentialId);
    final material = await _checkedMaterial(session);
    if (wrap.keyVersion != material.keyVersion) return closed(KmPasskeyNotice.otherKeyVersion);
    return switch (wrap.wrapVersion) {
      1 => _openOldCopy(session, material, prfOutput, credentialId, wrap, passkeyId, prompts),
      prfWrapVersion => _openCopy(session, material, prfOutput, credentialId, wrap, prompts),
      _ => Future.value(closed(KmPasskeyNotice.unknownCopy)),
    };
  }

  Future<KmPasskeyOpened> _openCopy(
    KmSession session,
    KmAccountMaterial material,
    Uint8List prfOutput,
    Uint8List credentialId,
    KmPrfWrap wrap,
    KmPasskeyPrompts? prompts,
  ) async {
    Future<Uint8List?> openedBy(KmSecretKeyV2 key) async {
      try {
        return await unwrapRootWithPrfV2(
          prfOutput: prfOutput,
          secretKey: key.bytes,
          credentialId: credentialId,
          accountId: uuidBytes(session.userId),
          keyVersion: wrap.keyVersion,
          wrapped: wrap.wrapped,
        );
      } on CorruptedException {
        return null;
      } on MalformedException catch (e) {
        throw KmSignInError(KmSignInIssue.unreadable, detail: e.message);
      }
    }

    final held = _heldKeyFor(session.userId);
    var used = held;
    KmSecretKeyV2? typed;
    Uint8List? root;
    try {
      root = held == null ? null : await openedBy(held);
      var tried = held != null;
      if (root == null && prompts != null) {
        typed = await prompts.secretKey();
        if (typed != null) {
          tried = true;
          used = typed;
          root = await openedBy(typed);
        }
      }
      if (root == null) {
        return (account: null, notice: tried ? KmPasskeyNotice.secretKeyWrong : KmPasskeyNotice.secretKeyNeeded, replaceVaultKey: false);
      }
      final account = await _open(session.userId, root, material, opaqueEnrolled: _opaqueVerified, provedSecretKey: used!.bytes);
      return (account: account, notice: null, replaceVaultKey: false);
    } finally {
      if (root != null) wipe(root);
      if (typed != null && !identical(typed, held)) typed.wipeKey();
    }
  }

  Future<KmPasskeyOpened> _openOldCopy(
    KmSession session,
    KmAccountMaterial material,
    Uint8List prfOutput,
    Uint8List credentialId,
    KmPrfWrap wrap,
    String? passkeyId,
    KmPasskeyPrompts? prompts,
  ) async {
    // Refused once a newer copy of this passkey was seen, unless the person takes that back. What guards an old copy
    // below still does
    if (await marks?.sawPrfWrap2(credentialId) ?? false) {
      if (!(await prompts?.takeBackRefusal() ?? false)) {
        return (account: null, notice: KmPasskeyNotice.oldCopyRefused, replaceVaultKey: false);
      }
    }
    final Uint8List root;
    try {
      root = await unwrapRootWithPrf(
        prfOutput: prfOutput,
        credentialId: credentialId,
        accountId: uuidBytes(session.userId),
        keyVersion: wrap.keyVersion,
        wrapped: wrap.wrapped,
      );
    } on CorruptedException {
      throw const KmSignInError(KmSignInIssue.unreadable, detail: 'the PRF wrap doesn’t open');
    } on MalformedException catch (e) {
      throw KmSignInError(KmSignInIssue.unreadable, detail: e.message);
    }
    KmAccount? account;
    var taken = false;
    try {
      // Read before the account is opened: opening it must not be what makes its keys known
      final known = await marks?.keyMark(session.userId);
      // The mark is not raised until the keys are the pinned ones or the person compared them
      account = await _open(session.userId, root, material, opaqueEnrolled: _opaqueVerified, remember: false);
      final bundle = account.publicBundle;
      final pinned = known != null && known.keyVersion == bundle.keyVersion && known.fingerprint == bundle.fingerprintDigits;
      if (!pinned) {
        final check = KmFingerprintCheck(bundle.fingerprintDigits);
        final mayHaveNothing = prompts != null && await _hasNoPassword(session);
        final answer = await prompts?.fingerprint(check, mayHaveNothing: mayHaveNothing);
        final unchecked = mayHaveNothing && answer is KmNothingToCompare;
        if (!unchecked && answer is! KmTypedGroups) {
          _forgetSecretKey();
          return (account: null, notice: KmPasskeyNotice.fingerprintNotChecked, replaceVaultKey: false);
        }
        if (answer is KmTypedGroups && !check.matches(answer.groups)) {
          _forgetSecretKey();
          try {
            await auth.signOutDevice(server, session.tokens.access, session.deviceId);
          } on KmError {
            // The session is dropped here either way
          }
          throw const KmSignInError(KmSignInIssue.fingerprintMismatch);
        }
      }
      await kmRaiseKeyMark(marks, session.userId, bundle);
      final notice = await _replaceOldCopy(session, account, material, prfOutput, credentialId, passkeyId, prompts);
      taken = true;
      // The old copy opened the account, so the vault key is to be replaced whatever became of the copy
      return (account: account, notice: notice, replaceVaultKey: true);
    } finally {
      wipe(root);
      if (!taken) account?.wipeSecrets();
    }
  }

  /// Replaces the passkey's version 1 copy by a version 2 one, under the account's Secret Key. An account with no
  /// password and no key gets a key first. A server without `prf-wrap-2` keeps the old copy.
  Future<KmPasskeyNotice?> _replaceOldCopy(
    KmSession session,
    KmAccount account,
    KmAccountMaterial material,
    Uint8List prfOutput,
    Uint8List credentialId,
    String? passkeyId,
    KmPasskeyPrompts? prompts,
  ) async {
    const kept = KmPasskeyNotice.copyNotReplaced;
    const needsKey = KmPasskeyNotice.upgradeNeedsSecretKey;
    try {
      _features ??= (await api.config(server)).features.toSet();
      if (!_lists('prf-wrap-2')) return null;
      if (passkeyId == null) return kept;
      final profile = await api.call('GET', server, '/account/profile', token: session.tokens.access);
      final hasPassword = profile?['hasPassword'] != false;
      // A password whose record takes no Secret Key: a key of the passkey's alone would reach none of the other devices
      if (hasPassword && (profile?['secretKeyVersion'] ?? 0) == 0) return needsKey;
      // Where the key held and the server's copy disagree, nothing is made or sent with either
      if (_secretKeyNotice == KmSecretKeyNotice.copyDiffers || _secretKeyNotice == KmSecretKeyNotice.copyUnreadable) return needsKey;
      // Only a proved key makes a copy; a passwordless account that has none, not even on the server, gets a new one
      var key = _accountSecretKey;
      if (key == null) {
        if (hasPassword || prompts == null || material.sealedSecretKey != null || !_lists('secret-key')) return needsKey;
        key = KmSecretKeyV2.generate();
        if (!await prompts.keepNewSecretKey(key)) {
          key.wipeKey();
          return needsKey;
        }
        final sealed = await sealSecretKey(
          rootKey: account.rootKey,
          accountId: uuidBytes(account.accountId),
          keyVersion: account.keyVersion,
          secretKey: key,
        );
        try {
          await auth.setSecretKeyCopy(server, session.tokens.access, sealed, account.keyVersion);
        } on KmError catch (e) {
          // Only the answer may be lost, and the person has the sheet of this key: ask what the server holds. A server
          // that holds none yet may still be writing it, unless it refused the request
          final saved = await _serverHasCopy(session, account, key);
          if (saved != true) {
            key.wipeKey();
            return saved == null || !kmNothingWritten(e) ? KmPasskeyNotice.newSecretKeyUnconfirmed : KmPasskeyNotice.newSecretKeyNotSaved;
          }
        }
        _accountSecretKey = key;
        _accountSecretKeyVersion = account.keyVersion;
        _replaceKeptSecretKey = true;
      }
      final wrapped = await wrapRootWithPrfV2(
        prfOutput: prfOutput,
        secretKey: key.bytes,
        credentialId: credentialId,
        accountId: uuidBytes(account.accountId),
        keyVersion: account.keyVersion,
        rootKey: account.rootKey,
      );
      await auth.setPasskeyPrf(server, session.tokens.access, passkeyId, wrapped, account.keyVersion, wrapVersion: prfWrapVersion);
      await marks?.notePrfWrap2(credentialId);
      return null;
    } on KmError {
      // The account is open; a later sign-in with the passkey tries again
      return kept;
    } on KmAccountError {
      return kept;
    }
  }

  /// Whether the server's profile says the account has no password; false when local pins or held keys
  /// prove the account has a password, or when the server can't be asked.
  ///
  /// The pins and the `KL1-` key are the typed address's, and a passkey may sign in another account: they say nothing
  /// of an account that is not [secretKeyAccountId]. Where the host can't say which that is, they count.
  Future<bool> _hasNoPassword(KmSession session) async {
    final owner = secretKeyAccountId;
    final mayBeTyped = owner == null || owner.toLowerCase() == session.userId.toLowerCase();
    if (mayBeTyped && (minSecretKeyVersion > 0 || minAuthProtocolVersion > 1 || secretKey != null)) return false;
    if (_heldKeyFor(session.userId) != null) return false;
    try {
      final profile = await api.call('GET', server, '/account/profile', token: session.tokens.access);
      return profile?['hasPassword'] == false;
    } on KmError {
      return false;
    }
  }

  /// Whether the server's sealed copy is of [key]; null when that can't be asked.
  Future<bool?> _serverHasCopy(KmSession session, KmAccount account, KmSecretKeyV2 key) async {
    try {
      final sealed = (await auth.accountKeys(server, session.tokens.access)).sealedSecretKey;
      if (sealed == null) return false;
      final copy = await openSecretKey(
        rootKey: account.rootKey,
        accountId: uuidBytes(account.accountId),
        keyVersion: account.keyVersion,
        sealed: sealed,
      );
      final same = copy == key;
      copy.wipeKey();
      return same;
    } on KmError {
      return null;
    } on CorruptedException {
      return false;
    } on MalformedException {
      return false;
    }
  }

  /// Makes the first keys of an account that has none, on this phone, and opens the account with them. A first
  /// single sign-on sign-in makes the account with key version 0 and no key material ([newAccount] says so, which
  /// saves asking), and this device is the one to make its keys: a fresh root key, the bundle, its signature and the
  /// sealed private keys at key version 1, and this phone's trusted-device copy of the root key, all sent to
  /// `POST /account/keys/enrol` (`crypto.md`, "Keys of an account that has no password"). The account has no
  /// password and no other device yet, so the copy is how this phone opens it again, and it is part of the
  /// enrolment, not the optional "Trust this phone".
  ///
  /// Without [newAccount] the server is asked for the account's keys first, so a first device that was killed
  /// before it enrolled (the server answers 404) is enrolled at its next sign-in.
  ///
  /// Returns null when the account has keys, because the server says so or answers 409 to the enrolment: another
  /// device enrolled first. Nothing of this phone's is kept then, and the sign-in goes on as for any account with
  /// keys, by this phone's copy, an approval or the password. A phone with no hardware key can't hold the copy and
  /// throws [KmSignInIssue.noDeviceKey]. The root key and the private keys are wiped before this returns.
  Future<KmAccount?> enrolKeys(KmSession session, KmTrust trust, String tag, {bool newAccount = false}) async {
    if (!_has('account-keys')) {
      throw const KmSignInError(KmSignInIssue.unsupported, detail: 'the server has no account-keys');
    }
    // A key under [tag] may be of an earlier try whose answer was lost: what became of that is read first
    if ((!newAccount || await trust.holdsKey(tag)) && await _holdsKeys(session)) {
      return null;
    }
    // First keys for an account this device has seen with keys would replace them
    final known = await marks?.keyMark(session.userId);
    if (known != null && known.keyVersion > 0) {
      throw KmKeysWentBack(
        accountId: session.userId,
        known: known,
        served: const KmKeyMark(keyVersion: 0, fingerprint: ''),
      );
    }
    final root = newRootKey();
    // Made beside a key an earlier try left, never over it: its copy may still be on its way
    final slot = await trust.freeSlot(tag);
    try {
      final Uint8List copy;
      try {
        copy = await trust.seal(
          tag: slot,
          rootKey: root,
          accountId: uuidBytes(session.userId),
          deviceId: uuidBytes(session.deviceId),
          keyVersion: _firstKeyVersion,
        );
      } on KmTrustUnavailable {
        throw const KmSignInError(KmSignInIssue.noDeviceKey);
      }
      final keys = await _newKeys(session.userId, root, _firstKeyVersion);
      int version;
      try {
        version = await auth.enrolKeys(server, session.tokens.access, keys, copy, trust.wrapper.protection);
      } catch (e) {
        // Only the server's refusal says nothing was stored, and then the key that would have opened the copy is of
        // no use. Anything else ([kmNothingWritten]) may come after the server stored the keys, and this phone's copy is
        // then the only way into an account with no password and no other device: the key stays, so the next sign-in
        // finds the account with keys and opens it with the copy
        if (!kmNothingWritten(e)) rethrow;
        // "It has keys already" may be said of these very keys, stored by the request's first sending
        if (e is KmError && e.problem == KmProblem.stale) {
          final held = (await _material(session)).publicBundle;
          if (held == null || b64urlEncode(held) != keys['publicBundle']) {
            await trust.wrapper.delete(slot);
            return null;
          }
          version = _firstKeyVersion;
        } else {
          await trust.wrapper.delete(slot);
          rethrow;
        }
      }
      // The server holds these keys, so no other try's copy can still be stored
      await trust.dropSpare(tag, slot);
      if (version != _firstKeyVersion) {
        throw KmSignInError(KmSignInIssue.unsupported, detail: 'the keys were stored at key version $version');
      }
      return await _open(session.userId, root, await _material(session), opaqueEnrolled: _opaqueVerified);
    } finally {
      wipe(root);
    }
  }

  /// Whether the account has keys, or the server would refuse to enrol them (a key version above 0). Only a 404 is
  /// an account with none yet: the server answers keys once they exist, so key version 0 with no bundle is an answer
  /// it never gives, and it is refused rather than taken as a reason to make new keys.
  Future<bool> _holdsKeys(KmSession session) async {
    try {
      final material = await _material(session);
      if (!material.hasKeys && material.keyVersion == 0) {
        throw const KmSignInError(KmSignInIssue.unreadable, detail: 'the server answered keys with none in them');
      }
      return true;
    } on KmError catch (e) {
      if (e.problem == KmProblem.server && e.status == 404) {
        return false;
      }
      rethrow;
    }
  }

  /// "Trust this phone": keeps a copy of the root key on the server that only this phone's hardware opens, so
  /// turning sync off and on again with SSO opens the account without an approval.
  Future<void> trustThisPhone(KmSession session, KmAccount account, KmTrust trust, String tag) => trust.trust(
    api: api,
    server: server,
    token: session.tokens.access,
    tag: tag,
    rootKey: account.rootKey,
    accountId: uuidBytes(account.accountId),
    deviceId: uuidBytes(session.deviceId),
    keyVersion: account.keyVersion,
  );

  Future<KmAccount> _open(
    String accountId,
    Uint8List root,
    KmAccountMaterial material, {
    required bool opaqueEnrolled,
    bool remember = true,
    Uint8List? provedSecretKey,
  }) async {
    final KmAccount account;
    try {
      account = await openKmAccount(
        accountId: accountId,
        rootKey: root,
        material: material,
        opaqueEnrolled: opaqueEnrolled,
        marks: remember ? marks : null,
      );
    } on KmAccountUnreadable catch (e) {
      throw KmSignInError(KmSignInIssue.unreadable, detail: e.reason);
    }
    await _readSecretKeyCopy(account, material, provedSecretKey);
    return account;
  }

  void _forgetSecretKey() {
    _accountSecretKey?.wipeKey();
    _accountSecretKey = null;
    _accountSecretKeyVersion = null;
    _replaceKeptSecretKey = false;
    _secretKeyNotice = null;
  }

  /// Sets [accountSecretKey] from the key this sign-in holds and the server's sealed copy, and only ever to a proved
  /// key. [proved] just opened the account (by the password, or a passkey's copy): it is the account's, and stays
  /// whatever the copy says. A held or typed key that opened nothing is the account's only when it is the copy; else the
  /// copy is what is handed out, to go over the held key when the account's keys are of a higher version than that was
  /// kept at (a replacement made on another device), and otherwise only where none is kept.
  Future<void> _readSecretKeyCopy(KmAccount account, KmAccountMaterial material, Uint8List? proved) async {
    final used = proved ?? _heldKeyFor(account.accountId)?.bytes;
    final given = used == null ? null : KmSecretKeyV2.fromBytes(used);
    _secretKeyNotice = null;
    _accountSecretKey = null;
    _accountSecretKeyVersion = null;
    _replaceKeptSecretKey = false;

    void take(KmSecretKeyV2 key, {required bool replaces}) {
      _accountSecretKey = key;
      _accountSecretKeyVersion = account.keyVersion;
      _replaceKeptSecretKey = replaces;
    }

    if (proved != null) take(given!, replaces: true);
    final sealed = material.sealedSecretKey;
    KmSecretKeyV2? copy;
    if (sealed != null) {
      try {
        copy = await openSecretKey(
          rootKey: account.rootKey,
          accountId: uuidBytes(account.accountId),
          keyVersion: account.keyVersion,
          sealed: sealed,
        );
      } on CorruptedException {
        _secretKeyNotice = KmSecretKeyNotice.copyUnreadable;
      } on MalformedException {
        _secretKeyNotice = KmSecretKeyNotice.copyUnreadable;
      }
    }
    if (copy == null) {
      if (proved == null) given?.wipeKey();
    } else if (given != null && given == copy) {
      copy.wipeKey();
      take(given, replaces: true);
    } else if (proved != null) {
      _secretKeyNotice = KmSecretKeyNotice.copyDiffers;
      copy.wipeKey();
    } else {
      var replaces = false;
      if (given != null) {
        replaces = account.keyVersion > (secretKeyKeyVersion ?? _firstKeyVersion);
        _secretKeyNotice = replaces ? KmSecretKeyNotice.replaced : KmSecretKeyNotice.copyDiffers;
        given.wipeKey();
      }
      take(copy, replaces: replaces);
    }
  }

  /// Sends the server the sealed copy of the Secret Key, for the person's other devices. Best effort: the sign-in goes
  /// on whatever happens, and a later one sends it.
  Future<void> _keepSecretKeyCopy(KmSession session, KmAccount account) async {
    final key = _accountSecretKey;
    if (key == null) return;
    try {
      final sealed = await sealSecretKey(
        rootKey: account.rootKey,
        accountId: uuidBytes(account.accountId),
        keyVersion: account.keyVersion,
        secretKey: key,
      );
      await auth.setSecretKeyCopy(server, session.tokens.access, sealed, account.keyVersion);
    } on KmError {
      // The copy is a convenience of the other devices
    }
  }

  /// Wipes the master key and export key, and forgets the password. Called when the sign-in ends, however it does.
  void close() {
    for (final key in [_masterKey, _authSecret, _activeSecretKeyBytes, _exportKey]) {
      if (key != null) wipe(key);
    }
    _masterKey = null;
    _authSecret = null;
    _activeSecretKeyBytes = null;
    _secretKeyVersion = 0;
    _signedProtocol = 1;
    _signedEpoch = null;
    _serverKeys = const [];
    _identity = null;
    _dropMove();
    _rekeyOpaqueEpoch = null;
    _secondStepOwed = false;
    _exportKey = null;
    _challenge = null;
  }
}

/// What the person gave a password sign-in, kept over a try again.
class _Typed {
  _Typed({required this.password, required this.version, required this.secretKey, required this.held});

  final String password;

  /// The Secret Key version used: 0 for none.
  final int version;
  final Uint8List? secretKey;

  /// Whether the key is the one this device keeps.
  final bool held;

  /// The settings and salt the master key was last derived with.
  String? derivedFor;
}

enum _Again { keysChanged, noEndpoint, finishLost }

/// A combined sign-in to be made again from prelogin.
class _StartOver implements Exception {
  const _StartOver(this.why, [this.error, this.stack]);

  final _Again why;
  final Object? error;
  final StackTrace? stack;
}

void _disposeOpaqueState(Object state) {
  if (state is OpaqueLoginState) {
    state.dispose();
  } else if (state is OpaqueRegistrationState) {
    state.dispose();
  } else if (state is Opaque2LoginState) {
    state.dispose();
  } else if (state is Opaque2RegistrationState) {
    state.dispose();
  }
}

/// OPAQUE's server proof didn't verify: a wrong password, an account with no record, or another server.
class _NoOpaqueRecord implements Exception {
  const _NoOpaqueRecord();
}
