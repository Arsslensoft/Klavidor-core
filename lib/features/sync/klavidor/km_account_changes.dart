/// What a signed-in account changes about itself: the name, the master password, the sign-in address, and erasing
/// the account (`docs/crypto.md` "Changing the master password and the sign-in address",
/// `crates/klavidor-api-kem/src/routes/profile.rs` and `account.rs`). The routes need the password proved again, as
/// the last two messages of a fresh OPAQUE login made with the same device key, so a stolen access token alone
/// changes nothing.
///
/// The root key stays: it is wrapped again under the new master key (and the account's Secret Key, for an account
/// that has one) and a new OPAQUE record is registered. Which derivation a proof uses is this device's decision, from
/// the Secret Key it holds; what prelogin says about one is not read. Nothing derived from a password is kept: every key made here
/// is wiped before a call returns.
///
/// Both protocols are handled, whichever the account uses: its protocol and epoch are read from a fresh profile before
/// each proof and each new record, since another device may have moved the account (`docs/opaque2-pq-spec.md`, 4.9). An
/// `opaque1` account proves the password as the last two messages of `/auth/opaque/*`. An `opaque2` account does it over
/// `/kem/v2/auth/login/*` (the 3-KEM exchange, with the server's `kx1` key of the account's epoch checked against its
/// `sig2` identity key before anything derived from the password is sent), and registers its new record at the server's
/// active epoch. Neither changes the account's protocol: an `opaque1` account is moved only by a sign-in, and `opaque2`
/// never goes back (the server refuses it).
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../../../crypto/account/argon2id.dart';
import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/first_password.dart';
import '../../../crypto/account/kx1.dart';
import '../../../crypto/account/password_wrap.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../crypto/account/secret_key_copy.dart';
import '../../../crypto/account/sig1.dart';
import '../../../crypto/account/sig2.dart';
import '../../../crypto/bytes.dart';
import '../../../crypto/opaque/opaque2_client.dart';
import '../../../crypto/opaque/opaque_client.dart';
import '../../../models/json.dart';
import 'km_account.dart';
import 'km_api.dart';
import 'km_auth_api.dart';
import 'km_fresh_proof.dart';
import 'km_password_rule.dart';
import 'km_secret_key_store.dart';
import 'km_session.dart';
import 'km_signin.dart' show KmOpaque, KmOpaque2, Opaque2KmOpaque2, checkArgon2Bounds;
import 'km_two_step_api.dart' show KmTwoStepApi;

/// Why an account change stopped. The names are the ends of the `klavidor.acct.problem.*` message ids.
enum KmAccountIssue {
  /// The current master password was not it.
  wrongPassword,

  /// The account has a Secret Key and this phone holds none: enter it first.
  secretKeyRequired,

  /// The new password is too short or too easy to guess ([kmNewPasswordAllowed]). Nothing was sent.
  weakPassword,

  /// The account has a Secret Key already, another one than the key given.
  otherSecretKey,

  /// The server's copy of the Secret Key doesn't open with the account's root key.
  secretKeyUnreadable,

  /// The account's protocol is one this version doesn't know, or the server lacks a route.
  unsupported,

  /// The server answered with a lower protocol than the account uses, or with an `opaque2` key that is not the one its
  /// `sig2` identity vouches for: not the server the account was made on, or one rolled back. Nothing derived from the
  /// password was sent.
  downgrade,

  /// The server names another identity key than the one this device remembers for it. Nothing derived from the password
  /// was sent.
  serverChanged,

  /// The server didn't take the fresh proof: a wrong, expired or used one. Not a wrong password.
  proofRefused,

  /// A step the server needs a fresh proof for was given none.
  proofNeeded,

  /// The account has nothing to prove and the sign-in is more than ten minutes old: sign in again, then retry. Asking
  /// for a code would not help.
  signInAgain,

  /// The change was sent and nothing says it was refused ([kmNothingWritten]): it may have been made, and with it the old
  /// password and this device's session ended. The new password is to be tried first, and a new Secret Key is kept.
  unconfirmed,
}

/// A password proof ([body], the last two messages of a fresh OPAQUE login as `{loginState, finalization}`) and the Secret Key
/// version it was made with: a new record must be made at no lower one (`newCredential`), or a server that answers the profile
/// with a lower version than the proof used would strip the Secret Key off the account.
typedef KmPasswordProof = ({Map<String, Object?> body, int secretKeyVersion});

/// An account change that stopped.
class KmAccountError implements Exception {
  const KmAccountError(this.issue, {this.detail});

  final KmAccountIssue issue;
  final String? detail;

  @override
  String toString() => 'KmAccountError(${issue.name}${detail == null ? '' : ': $detail'})';
}

/// `GET /kem/v1/account/profile`.
class KmProfile {
  const KmProfile({
    required this.userId,
    required this.email,
    this.name,
    this.sso = false,
    this.hasPassword = true,
    this.canSetFirstPassword = false,
    this.pendingEmail,
    this.twoStep = false,
    this.mail = false,
    this.secretKeyVersion = 0,
    this.opaqueEpoch = 1,
    this.authProtocolVersion = 1,
    this.allowWebVault = true,
    this.allowDeviceRequests,
  });

  factory KmProfile.fromJson(Map<String, Object?> json) {
    final userId = json['userId'];
    final email = json['email'];
    if (userId is! String || email is! String) throw const FormatException('a profile names its user and email');
    return KmProfile(
      userId: userId,
      email: email,
      name: asOptionalString(json['name']),
      sso: json['sso'] == true,
      hasPassword: json['hasPassword'] != false,
      canSetFirstPassword: json['canSetFirstPassword'] == true,
      pendingEmail: asOptionalString(json['pendingEmail']),
      twoStep: json['twoStep'] == true,
      mail: json['mail'] == true,
      secretKeyVersion: asInt(json['secretKeyVersion']) ?? 0,
      opaqueEpoch: asInt(json['opaqueEpoch']) ?? 1,
      authProtocolVersion: asInt(json['authProtocolVersion']) ?? 1,
      allowWebVault: json['allowWebVault'] != false,
      allowDeviceRequests: json['allowDeviceRequests'] is bool ? json['allowDeviceRequests']! as bool : null,
    );
  }

  final String userId;

  /// The address the account signs in with.
  final String email;
  final String? name;

  /// A single sign-on identity is linked: the name and the address are the provider's.
  final bool sso;

  /// The account has a master password to change.
  final bool hasPassword;

  /// The account has none at this server and may be given its first ([KmAccountChanges.setFirstPassword]): this server
  /// took it over from another one.
  final bool canSetFirstPassword;

  /// The address a link was mailed to, while it can still be opened.
  final String? pendingEmail;

  /// A second step is on: a change asks a fresh proof of it beside the password.
  final bool twoStep;

  /// The server can send mail, which a new sign-in address needs.
  final bool mail;

  /// `0` password only, `1` Secret Key `KL1-`, `2` Secret Key `KL2-`.
  final int secretKeyVersion;
  final int opaqueEpoch;

  /// `1` = `opaque1`, `2` = `opaque2`.
  final int authProtocolVersion;
  final bool allowWebVault;

  /// Whether a new device may ask this account's devices to approve it. Null on a server without the setting.
  final bool? allowDeviceRequests;

  /// Whether the account holds a Secret Key this phone must have to prove the password.
  bool get hasSecretKey => secretKeyVersion >= 1;
}

/// A sign-in address change that waits for its link.
class KmEmailChange {
  const KmEmailChange({required this.pendingEmail, required this.expiresAt});

  final String pendingEmail;
  final DateTime? expiresAt;
}

/// The Secret Key an account's password work needs, as the phone holds it: [v1] for `secretKeyVersion` 1, [v2] for 2.
class KmHeldSecretKey {
  const KmHeldSecretKey({this.v1, this.v2});

  final KmSecretKey? v1;
  final KmSecretKeyV2? v2;

  /// The `secretKeyVersion` a proof with these keys uses: 2 or 1 by the key held, 0 with none.
  int get version => v2 != null
      ? 2
      : v1 != null
      ? 1
      : 0;

  /// Wipes the key bytes this holds. Call it when the work that needed the keys is done (in a `finally`): the keys are loaded
  /// from the vault for one change and must not stay in memory after it.
  void wipeKeys() {
    v1?.wipeKey();
    v2?.wipeKey();
  }

  /// The key bytes for [version], or null for a password-only account. A missing key is a
  /// [KmAccountIssue.secretKeyRequired] error.
  Uint8List? bytesFor(int version) {
    switch (version) {
      case 0:
        return null;
      case 1:
        final key = v1;
        if (key == null) throw const KmAccountError(KmAccountIssue.secretKeyRequired);
        return key.bytes;
      case 2:
        final key = v2;
        if (key == null) throw const KmAccountError(KmAccountIssue.secretKeyRequired);
        return key.bytes;
      default:
        throw KmAccountError(KmAccountIssue.unsupported, detail: 'secretKeyVersion $version');
    }
  }
}

/// The account's own changes, over a [KmConnection] (which renews the access token and keeps each new session).
class KmAccountChanges {
  KmAccountChanges({
    required this.connection,
    required this.opaque,
    this.opaque2 = const Opaque2KmOpaque2(),
    this.pinnedOpaque2ServerKey,
    this.loadPinnedOpaque2ServerKey,
    this.pins,
    this.argon2 = isolateArgon2id,
    this.clock = DateTime.now,
  });

  final KmConnection connection;
  final KmOpaque opaque;

  /// The `opaque2` messages, for accounts with `authProtocolVersion` 2.
  final KmOpaque2 opaque2;

  /// The 2,624-byte `sig2` identity key of the server as this device remembers it. A server that advertises another is
  /// refused as [KmAccountIssue.serverChanged]. Without one, a proof takes the advertised key (the envelope proves it),
  /// and a new record only the very key such a proof just held.
  final Uint8List? pinnedOpaque2ServerKey;

  /// Reads that key for a server when [pinnedOpaque2ServerKey] is not given, for a caller that keeps it in an async store
  /// (what the first proved sign-in leaves).
  final Future<Uint8List?> Function(Uri server)? loadPinnedOpaque2ServerKey;

  /// The downgrade pins this phone keeps for the account (the highest `secretKeyVersion` and `authProtocolVersion` it saw
  /// verified, by server and address). With them, a proof or a new record at a lower version than a pin is refused as a
  /// [KmAccountIssue.downgrade], whatever the server says; without them only the profile and the prelogin are compared.
  final KmSecretKeyStore? pins;
  final Argon2idRunner argon2;
  final DateTime Function() clock;

  KmApi get _api => connection.api;
  Uri get _server => connection.server;

  /// What the last [proveCurrent] used: the account's protocol, and for `opaque2` the key its envelope held.
  int? _provedProtocol;
  ({int epoch, Uint8List kx1Public})? _provedServerKey;

  Future<Map<String, Object?>> _call(String method, String route, {Object? body, bool once = false}) async =>
      (await connection.call<Map<String, Object?>?>(
        (token) => _api.call(method, _server, route, token: token, body: body),
        // A proof of the password is a one-time login state: a 401 for it is a wrong password, never a token to renew and
        // ask again. [once] is for a write whose 401 doesn't say that it wasn't made
        replay: !once && !kmCarriesLoginState(body),
      ))!;

  /// Ends a write of the account's password or Secret Key that failed with [error]: returns where the write is seen to
  /// have been made all the same, else throws what [_writeError] says. "The account moved on" (409) may be the answer to
  /// the request's own first sending, so the keys are read before anything is taken to be void: [made] says whether they
  /// are what was sent.
  Future<void> _settleWrite(Object error, bool Function(KmAccountMaterial keys) made) async {
    if (error is KmError && error.status == 409) {
      final KmAccountMaterial keys;
      try {
        keys = KmAccountMaterial.fromJson(await _call('GET', '/account/keys'));
      } on Object catch (e) {
        throw KmAccountError(KmAccountIssue.unconfirmed, detail: 'the keys could not be read: $e');
      }
      if (made(keys)) return;
    }
    throw _writeError(error);
  }

  /// Whether [held], as the server answers it, is what was [sent].
  static bool _holds(Uint8List? held, Uint8List sent) => held != null && constantTimeEquals(held, sent);

  /// What a write of the account's password or Secret Key that failed with [error] throws: [KmAccountIssue.unconfirmed]
  /// unless the server refused it, and then the refusal as a screen names it.
  Object _writeError(Object error) {
    if (error is! KmError || !kmNothingWritten(error)) {
      return KmAccountError(KmAccountIssue.unconfirmed, detail: 'the change may have been made: $error');
    }
    return _proofError(error) ?? _wrongPassword(error) ?? error;
  }

  /// The profile.
  Future<KmProfile> profile() async {
    try {
      return KmProfile.fromJson(await _call('GET', '/account/profile'));
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  /// Sets the display name; a blank name clears it (at most 100 characters).
  Future<void> rename(String name) async {
    await _call('PATCH', '/account/profile', body: {'name': name.trim()});
  }

  /// Mails the one-time code that proves the owner (`POST /account/two-factor/proof`): what a change takes beside
  /// the password when a second step is on, and the email step's only proof.
  Future<void> mailProofCode() async {
    await _call('POST', '/account/two-factor/proof');
  }

  // ─── Proving the password, and making the next record ──────────────────

  /// The lowest `secretKeyVersion` a proof or a record may use for [profile]'s account: the profile's own and this phone's pin.
  Future<int> _minSecretKeyVersion(KmProfile profile) async {
    final pinned = await pins?.minSecretKeyVersion(_server, profile.email) ?? 0;
    return pinned > profile.secretKeyVersion ? pinned : profile.secretKeyVersion;
  }

  /// The account's protocol ([_protocolOf]), refused as a downgrade when it is lower than this phone's pin for the address.
  Future<int> _checkedProtocol(KmProfile profile) async {
    final protocol = _protocolOf(profile);
    final pinned = await pins?.minAuthProtocolVersion(_server, profile.email) ?? 1;
    if (protocol < pinned) {
      throw KmAccountError(KmAccountIssue.downgrade, detail: 'the profile says authProtocolVersion $protocol, this phone saw $pinned');
    }
    return protocol;
  }

  /// The last two messages of a fresh OPAQUE login for [profile]'s account, as `{loginState, finalization}` ([KmPasswordProof.body]),
  /// with the Secret Key version they were made with. The protocol and epoch are read anew from the server's profile.
  ///
  /// [withKeys] is lent the keys the proof made, the password key, the Secret Key it used and the export key, for a wrap of
  /// a new root key under the same password (a rotation). They are wiped once it returns.
  Future<KmPasswordProof> proveCurrent(
    KmProfile profile,
    String password, {
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
    Future<void> Function(Uint8List passwordKey, Uint8List? secretKey, Uint8List exportKey, int secretKeyVersion)? withKeys,
  }) async {
    // A protocol this version does not know is not asked about at all
    _protocolOf(profile);
    // Read anew: another device may have moved the account since [profile] was
    final now = await this.profile();
    final protocol = await _checkedProtocol(now);
    if (protocol < profile.authProtocolVersion) {
      throw KmAccountError(KmAccountIssue.downgrade, detail: 'the profile says authProtocolVersion $protocol now');
    }
    // An account the profile or a pin says has a Secret Key needs it held here before anything is derived from the password
    final version = secretKey.version;
    if (version < await _minSecretKeyVersion(profile) || version < now.secretKeyVersion) {
      throw const KmAccountError(KmAccountIssue.secretKeyRequired);
    }
    final auth = KmAuthApi(_api, clock: clock);
    final prelogin = await auth.prelogin(_server, profile.email);
    final serverKey = protocol == 2 ? await _accountServerKey(prelogin, now.opaqueEpoch) : null;
    final settings = prelogin.settings;
    final salt = prelogin.salt;
    if (settings == null || salt == null) throw const KmAccountError(KmAccountIssue.wrongPassword);
    checkArgon2Bounds(settings, salt);
    final sk = secretKey.bytesFor(version);
    final masterKey = await deriveMasterKey(password, salt, settings: settings, runner: argon2);
    Uint8List? authSecret;
    try {
      authSecret = switch (version) {
        1 => derive2skdAuthSecret(passwordKey: masterKey, secretKey: sk!, salt: salt),
        2 => derive2skdAuthSecretV3(passwordKey: masterKey, secretKey: sk!, salt: salt),
        _ => masterKey,
      };
      if (serverKey != null) {
        final body = await _proveOpaque2(
          auth,
          profile,
          authSecret,
          serverKey,
          withExportKey: withKeys == null ? null : (exportKey) => withKeys(masterKey, sk, exportKey, version),
        );
        _provedServerKey = serverKey;
        _provedProtocol = protocol;
        await _remember(profile, version, protocol);
        return (body: body, secretKeyVersion: version);
      }
      final started = opaque.start(authSecret);
      try {
        final first = await auth.opaqueStart(_server, profile.email, started.request);
        final ({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey}) finished;
        try {
          finished = opaque.finish(started.state, first.response);
        } on OpaqueException catch (e) {
          if (e.failure == OpaqueFailure.authentication) throw const KmAccountError(KmAccountIssue.wrongPassword);
          throw KmAccountError(KmAccountIssue.unsupported, detail: e.message);
        }
        wipe(finished.sessionKey);
        try {
          await withKeys?.call(masterKey, sk, finished.exportKey, version);
        } finally {
          wipe(finished.exportKey);
        }
        _provedServerKey = null;
        _provedProtocol = protocol;
        await _remember(profile, version, protocol);
        return (body: {'loginState': first.loginState, 'finalization': b64urlEncode(finished.finalization)}, secretKeyVersion: version);
      } finally {
        final state = started.state;
        if (state is OpaqueLoginState) state.dispose();
      }
    } finally {
      if (authSecret != null && !identical(authSecret, masterKey)) wipe(authSecret);
      wipe(masterKey);
    }
  }

  /// Pins what a verified proof used, as a sign-in does: the server proved the password record (its OPAQUE answer verified).
  Future<void> _remember(KmProfile profile, int secretKeyVersion, int protocol) async {
    final store = pins;
    if (store == null) return;
    await store.pinSecretKeyVersion(_server, profile.email, secretKeyVersion);
    await store.pinAuthProtocolVersion(_server, profile.email, protocol);
  }

  /// The account's protocol, or an [KmAccountIssue.unsupported] error for one this version doesn't know.
  int _protocolOf(KmProfile profile) {
    final protocol = profile.authProtocolVersion;
    if (protocol != 1 && protocol != 2) throw KmAccountError(KmAccountIssue.unsupported, detail: 'authProtocolVersion $protocol');
    return protocol;
  }

  KmConfig? _configRead;

  Future<KmConfig> _config() async => _configRead ??= await _api.config(_server);

  /// Whether the server lists [feature]: what a field a server must know to take is sent on.
  Future<bool> _lists(String feature) async => (await _config()).features.contains(feature);

  /// The identity key [prelogin]'s keys are checked against: the one this device remembers for the server, else the one the
  /// server advertises. An advertised key other than the remembered one is [KmAccountIssue.serverChanged].
  Future<({Uint8List key, bool remembered})> _identityKey(KmPrelogin prelogin) async {
    final advertised = prelogin.serverIdentityPublic ?? (await _config()).opaque2IdentityKey;
    final remembered = pinnedOpaque2ServerKey ?? await loadPinnedOpaque2ServerKey?.call(_server);
    if (remembered != null) {
      if (advertised != null && !constantTimeEquals(remembered, advertised)) {
        throw const KmAccountError(KmAccountIssue.serverChanged);
      }
      return (key: remembered, remembered: true);
    }
    if (advertised == null || advertised.length != Sig2.publicKeyLength) {
      throw const KmAccountError(KmAccountIssue.downgrade, detail: 'the server names no identity key');
    }
    return (key: advertised, remembered: false);
  }

  /// [kx1Public] of [epoch], once [signature] verifies under [identity]; else a [KmAccountIssue.downgrade] error, before any
  /// password-derived value leaves.
  Future<({int epoch, Uint8List kx1Public})> _signedKey(Uint8List identity, int epoch, Uint8List? kx1Public, Uint8List? signature) async {
    KmAccountError refuse(String why) => KmAccountError(KmAccountIssue.downgrade, detail: why);
    if (kx1Public == null || signature == null || kx1Public.length != Kx1.publicKeyLength || signature.length != Sig2.signatureLength) {
      throw refuse('missing or malformed opaque2 server key in prelogin');
    }
    final ok = await verifyOpaque2ServerKey(epoch: epoch, serverKx1Public: kx1Public, signature: signature, identityPublicKey: identity);
    if (!ok) throw refuse('the server key is not signed by its identity key');
    return (epoch: epoch, kx1Public: kx1Public);
  }

  /// The key of the account's own [epoch], for a proof: from `serverKeys`, or from prelogin's own members on a server
  /// without them. An epoch the server doesn't offer is [KmAccountIssue.signInAgain].
  Future<({int epoch, Uint8List kx1Public})> _accountServerKey(KmPrelogin prelogin, int epoch) async {
    const again = KmAccountError(KmAccountIssue.signInAgain, detail: 'the server no longer offers the account’s epoch');
    final identity = await _identityKey(prelogin);
    if (prelogin.signIn == 2) {
      final entry = prelogin.serverKeys.where((key) => key.epoch == epoch).firstOrNull;
      if (entry == null) throw again;
      return _signedKey(identity.key, epoch, entry.kx1Public, entry.signature);
    }
    if (prelogin.opaqueEpoch != epoch) throw again;
    return _signedKey(identity.key, epoch, prelogin.serverKx1Public, prelogin.serverKx1Sig);
  }

  /// The `opaque2` login of [profile]'s account, as far as the server needs it for a re-check: Msg 1 over
  /// `/kem/v2/auth/login/start` (the state is bound to this device's DPoP key, as the server's check wants), then the
  /// client's MAC, which is the proof. The session key and the export key it makes are wiped.
  Future<Map<String, Object?>> _proveOpaque2(
    KmAuthApi auth,
    KmProfile profile,
    Uint8List authSecret,
    ({int epoch, Uint8List kx1Public}) serverKey, {
    Future<void> Function(Uint8List exportKey)? withExportKey,
  }) async {
    final started = await opaque2.start(
      authSecret,
      credentialId: opaque2CredentialId(profile.email),
      epoch: serverKey.epoch,
      serverKx1Public: serverKey.kx1Public,
    );
    try {
      final first = await auth.opaque2LoginStart(_server, profile.email, started.request);
      final ({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey}) finished;
      try {
        finished = await opaque2.finish(started.state, authSecret, first.response);
      } on OpaqueException catch (e) {
        if (e.failure == OpaqueFailure.authentication) throw const KmAccountError(KmAccountIssue.wrongPassword);
        throw KmAccountError(KmAccountIssue.unsupported, detail: e.message);
      }
      wipe(finished.sessionKey);
      try {
        await withExportKey?.call(finished.exportKey);
      } finally {
        wipe(finished.exportKey);
      }
      return {'loginState': first.loginState, 'finalization': b64urlEncode(finished.finalization)};
    } finally {
      _disposeState(started.state);
    }
  }

  /// The key a new `opaque2` record is registered to: the server's **active** epoch's, signed by the identity key this device
  /// remembers, or, without one, the very key the proof just before held (else [KmAccountIssue.signInAgain]). A
  /// [firstPassword] has no proof before it, and takes the advertised key, as a sign-up does.
  Future<({int epoch, Uint8List kx1Public})> _activeServerKey(String email, {required bool firstPassword}) async {
    final auth = KmAuthApi(_api, clock: clock);
    var prelogin = await auth.prelogin(_server, email);
    final KmServerKey? entry;
    if (prelogin.signIn == 2) {
      entry = prelogin.serverKeys.firstOrNull;
      if (entry == null || entry.epoch != prelogin.opaqueEpoch) {
        throw const KmAccountError(KmAccountIssue.downgrade, detail: 'the server names no key of its active epoch');
      }
    } else {
      // A server without `serverKeys` answers an account with its own epoch, and an address with no account with the
      // active one, which is how a sign-up learns it
      final probe = '${randomBytes(12).map((b) => b.toRadixString(16).padLeft(2, '0')).join()}@kemlock.invalid';
      prelogin = await auth.prelogin(_server, probe);
      entry = null;
    }
    final identity = await _identityKey(prelogin);
    final key = await _signedKey(
      identity.key,
      entry?.epoch ?? prelogin.opaqueEpoch,
      entry?.kx1Public ?? prelogin.serverKx1Public,
      entry?.signature ?? prelogin.serverKx1Sig,
    );
    if (!identity.remembered && !firstPassword) {
      final proved = _provedServerKey;
      if (proved == null || proved.epoch != key.epoch || !constantTimeEquals(proved.kx1Public, key.kx1Public)) {
        throw const KmAccountError(KmAccountIssue.signInAgain, detail: 'nothing vouches for the key of the active epoch');
      }
    }
    return key;
  }

  void _disposeState(Object state) {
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

  /// The record that replaces the account's password record: a master key from [password] and a fresh salt, OPAQUE
  /// registered again (under [email] when the address is changing), the registration's ticket, and the open root key
  /// wrapped under the new keys. Returns `{ticket, upload, kdf, wrappedRootKey}`, with `authProtocolVersion` 2 for an
  /// `opaque2` account (the server keeps the protocol the account has, and says so when it is sent). The Secret Key is
  /// the account's own ([secretKey]), or [newSecretKey] to add one or replace it. With a `KL2-` key and a server that
  /// lists `secret-key`, `sealedSecretKey` is the copy of it under the root key.
  Future<Map<String, Object?>> newCredential(
    KmProfile profile,
    KmAccount account,
    String password, {
    String? email,
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
    int provedSecretKeyVersion = 0,
    KmSecretKeyV2? newSecretKey,
  }) => _credential(
    '/account/credentials/start',
    profile,
    account,
    password,
    email: email,
    secretKey: secretKey,
    provedSecretKeyVersion: provedSecretKeyVersion,
    newSecretKey: newSecretKey,
  );

  /// [newCredential], with its registration started at [route].
  Future<Map<String, Object?>> _credential(
    String route,
    KmProfile profile,
    KmAccount account,
    String password, {
    String? email,
    required KmHeldSecretKey secretKey,
    int provedSecretKeyVersion = 0,
    KmSecretKeyV2? newSecretKey,
  }) async {
    // The new record keeps the protocol the password was just proved under, else the one the server's profile says now
    final protocol = _provedProtocol ?? await _checkedProtocol(await this.profile());
    const settings = Argon2idSettings();
    // The new record keeps the Secret Key the password was just proved with, and no lower one than the phone pinned: a profile
    // that says less than either is a server taking the Secret Key off the account
    final pinned = await pins?.minSecretKeyVersion(_server, profile.email) ?? 0;
    final kept = [provedSecretKeyVersion, pinned, profile.secretKeyVersion].reduce((a, b) => a > b ? a : b);
    // A new `KL2-` key takes nothing off the account, whatever the profile says
    if (newSecretKey == null && profile.secretKeyVersion < kept) {
      throw KmAccountError(
        KmAccountIssue.downgrade,
        detail:
            'the profile says secretKeyVersion ${profile.secretKeyVersion}, the proof used $provedSecretKeyVersion and this phone saw $pinned',
      );
    }
    final version = newSecretKey != null ? 2 : kept;
    final salt = randomBytes(Argon2idSettings.saltLength);
    final sk = newSecretKey?.bytes ?? secretKey.bytesFor(version);
    // The key the server keeps a sealed copy of, when it takes one
    final copied = version == 2 && await _lists('secret-key') ? newSecretKey ?? secretKey.v2 : null;
    // Asked before Argon2id: a server whose key doesn't verify gets nothing derived from the password
    final serverKey = protocol == 2 ? await _activeServerKey(profile.email, firstPassword: route == '/account/password/first/start') : null;
    final passwordKey = await deriveMasterKey(password, salt, settings: settings, runner: argon2);
    Uint8List? authSecret;
    Uint8List? exportKey;
    Object? state;
    try {
      authSecret = switch (version) {
        1 => derive2skdAuthSecret(passwordKey: passwordKey, secretKey: sk!, salt: salt),
        2 => derive2skdAuthSecretV3(passwordKey: passwordKey, secretKey: sk!, salt: salt),
        _ => passwordKey,
      };
      final Uint8List request;
      if (serverKey != null) {
        final first = await opaque2.registerStart(
          authSecret,
          credentialId: opaque2CredentialId(email ?? profile.email),
          epoch: serverKey.epoch,
          serverKx1Public: serverKey.kx1Public,
        );
        request = first.request;
        state = first.state;
      } else {
        final first = opaque.registerStart(authSecret);
        request = first.request;
        state = first.state;
      }
      final started = await _call(
        'POST',
        route,
        body: {'request': b64urlEncode(request), 'email': ?email, if (protocol == 2) 'authProtocolVersion': 2},
      );
      final response = started['response'];
      final ticket = started['ticket'];
      if (response is! String || ticket is! String) {
        throw const KmError(KmProblem.server, message: 'a credentials start answer');
      }
      final ({Uint8List upload, Uint8List exportKey}) second;
      if (serverKey != null) {
        try {
          second = await opaque2.registerFinish(state, authSecret, b64urlDecode(response));
        } on OpaqueException catch (e) {
          // The sealed answer is bound to the address it was made for: one that does not open is a server that is not the
          // one the key was checked for, or the server's own answer for an address another account holds
          throw KmError(KmProblem.server, message: 'the opaque2 registration answer did not verify: ${e.message}');
        }
      } else {
        second = opaque.registerFinish(state, b64urlDecode(response));
      }
      exportKey = second.exportKey;
      final accountId = uuidBytes(account.accountId);
      final wrapped = switch (version) {
        1 => await wrapRootWithPasswordV2(
          passwordKey: passwordKey,
          secretKey: sk!,
          exportKey: exportKey,
          accountId: accountId,
          keyVersion: account.keyVersion,
          rootKey: account.rootKey,
        ),
        2 => await wrapRootWithPasswordV3(
          passwordKey: passwordKey,
          secretKey: sk!,
          exportKey: exportKey,
          accountId: accountId,
          keyVersion: account.keyVersion,
          rootKey: account.rootKey,
        ),
        _ => await wrapRootWithPassword(
          masterKey: passwordKey,
          exportKey: exportKey,
          accountId: accountId,
          keyVersion: account.keyVersion,
          rootKey: account.rootKey,
        ),
      };
      final sealedSecretKey = copied == null
          ? null
          : await sealSecretKey(rootKey: account.rootKey, accountId: accountId, keyVersion: account.keyVersion, secretKey: copied);
      return {
        'ticket': ticket,
        'upload': b64urlEncode(second.upload),
        'kdf': {
          'memoryKib': settings.memoryKiB,
          'iterations': settings.iterations,
          'parallelism': settings.parallelism,
          'salt': b64urlEncode(salt),
        },
        'wrappedRootKey': b64urlEncode(wrapped),
        if (version >= 1) 'secretKeyVersion': version,
        if (sealedSecretKey != null) 'sealedSecretKey': b64urlEncode(sealedSecretKey),
        if (protocol == 2) 'authProtocolVersion': 2,
      };
    } finally {
      if (state != null) _disposeState(state);
      if (authSecret != null && !identical(authSecret, passwordKey)) wipe(authSecret);
      if (exportKey != null) wipe(exportKey);
      wipe(passwordKey);
    }
  }

  // ─── The changes ───────────────────────────────────────────────────────

  /// Changes the master password. With [signOutOthers] every other device's session ends, and the answer carries this
  /// device's new tokens, which are kept before this returns (the old ones stopped working with the others). [proof] is
  /// a fresh code of the second step, needed when the account has one on. A [next] other than [current] has to pass
  /// [kmNewPasswordAllowed] with [strength].
  ///
  /// With [newSecretKey] an account with no `KL2-` key gets that one; with [next] the same as [current], that is all
  /// that changes. An account that has one keeps it: another key comes only with a new vault key (a rotation), and here
  /// it is [KmAccountIssue.otherSecretKey]. Keep the new key only once this returned. After
  /// [KmAccountIssue.unconfirmed], the profile says whether it was taken (`secretKeyVersion` 2).
  Future<void> changePassword({
    required KmProfile profile,
    required KmAccount account,
    required String current,
    required String next,
    required KmPasswordStrength strength,
    bool signOutOthers = true,
    String? proof,
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
    KmSecretKeyV2? newSecretKey,
  }) async {
    if (next != current) _checkNewPassword(profile, next, strength);
    _needsProof(profile, proof);
    const hasOne = KmAccountError(KmAccountIssue.otherSecretKey, detail: 'the account has a Secret Key already');
    // Said before anything is asked, by the profile and this phone's pin; the proof says it too, below
    if (newSecretKey != null && await _minSecretKeyVersion(profile) >= 2) throw hasOne;
    final reauth = await proveCurrent(profile, current, secretKey: secretKey);
    if (newSecretKey != null && reauth.secretKeyVersion >= 2) throw hasOne;
    final credential = await newCredential(
      profile,
      account,
      next,
      secretKey: secretKey,
      provedSecretKeyVersion: reauth.secretKeyVersion,
      newSecretKey: newSecretKey,
    );
    final body = {...reauth.body, ...credential, 'signOutOthers': signOutOthers, 'proof': ?_proofOf(proof)};
    await connection.renewIfDue();
    try {
      await connection.callReplacing<Map<String, Object?>?>(
        (token) => _api.call('PUT', _server, '/account/password', token: token, body: body),
        tokensOf: (answer) => switch (answer?['tokens']) {
          final Map<String, Object?> tokens => KmTokens.fromResponse(tokens, clock().millisecondsSinceEpoch),
          _ => null,
        },
      );
    } on Object catch (e) {
      await _settleWrite(e, (keys) => _holds(keys.wrappedRootKey, b64urlDecode(credential['wrappedRootKey']! as String)));
    }
  }

  /// Gives an account that has no password at this server its first one ([KmProfile.canSetFirstPassword]). There is no
  /// password to prove, so the account proves itself with [passkey], a passkey's or security key's answer
  /// (`KmFreshProof.webauthn`, or `KmFreshProof.later` making one), when it has either; else with a signature by its own
  /// signing key over this request, which the server takes only from a device that may sign in by its key. The two are
  /// never sent together. `KmTwoStepApi.proofWebauthnOptions` answers whether there is a passkey or security key to ask.
  /// An account with a second step on and neither is refused here as [KmAccountIssue.proofNeeded]: it adds a passkey with
  /// that step first. [KmAccountIssue.unconfirmed] means the password may have been set.
  ///
  /// The account gets a Secret Key with its password: [secretKey] is a new one the person was shown the sheet of, or
  /// the one the account has already: the one [accountSecretKey] answers, else [heldSecretKey], the one this device
  /// keeps (null when it keeps none). Another is [KmAccountIssue.otherSecretKey].
  Future<void> setFirstPassword({
    required KmProfile profile,
    required KmAccount account,
    required String password,
    required KmPasswordStrength strength,
    required KmSecretKeyV2 secretKey,
    required KmSecretKeyV2? heldSecretKey,
    KmFreshProof? passkey,
  }) async {
    _checkNewPassword(profile, password, strength);
    if (profile.twoStep && passkey == null) throw const KmAccountError(KmAccountIssue.proofNeeded);
    KmSecretKeyV2? existing;
    try {
      existing = await accountSecretKey(account);
    } on KmAccountError catch (e) {
      // A copy that doesn't open is replaced by this request's
      if (e.issue != KmAccountIssue.secretKeyUnreadable) rethrow;
    }
    final has = existing ?? heldSecretKey;
    final same = has == null || has == secretKey;
    existing?.wipeKey();
    if (!same) throw const KmAccountError(KmAccountIssue.otherSecretKey);
    final credential = await _credential(
      '/account/password/first/start',
      profile,
      account,
      password,
      secretKey: const KmHeldSecretKey(),
      newSecretKey: secretKey,
    );
    final Map<String, Object?> proved;
    if (passkey == null) {
      proved = {'keyProof': await _keyProof(account, credential)};
    } else {
      // Made now, after the slow work above: its challenge is short-lived
      final answer = await kmProofWire(passkey);
      if (answer == null) throw const KmAccountError(KmAccountIssue.proofNeeded);
      proved = {'proof': answer};
    }
    await connection.renewIfDue();
    try {
      await _call('POST', '/account/password/first', body: {...credential, ...proved}, once: true);
    } on Object catch (e) {
      await _settleWrite(e, (keys) => _holds(keys.wrappedRootKey, b64urlDecode(credential['wrappedRootKey']! as String)));
    }
  }

  // ─── The Secret Key's sealed copy ──────────────────────────────────────

  /// The account's Secret Key from the server's sealed copy, or null when the server keeps none. A copy that doesn't
  /// open with the account's root key is [KmAccountIssue.secretKeyUnreadable]. The caller wipes the key.
  Future<KmSecretKeyV2?> accountSecretKey(KmAccount account) async {
    final KmAccountMaterial material;
    try {
      material = KmAccountMaterial.fromJson(await _call('GET', '/account/keys'));
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
    final sealed = material.sealedSecretKey;
    if (sealed == null) return null;
    try {
      return await openSecretKey(
        rootKey: account.rootKey,
        accountId: uuidBytes(account.accountId),
        keyVersion: account.keyVersion,
        sealed: sealed,
      );
    } on CorruptedException {
      throw const KmAccountError(KmAccountIssue.secretKeyUnreadable);
    } on MalformedException catch (e) {
      throw KmAccountError(KmAccountIssue.secretKeyUnreadable, detail: e.message);
    }
  }

  /// What a change that takes a fresh proof wants from the account [profile] is of: [KmProofNeed.proof], or
  /// [KmProofNeed.recentSignIn] for an account with nothing to prove.
  Future<KmProofNeed> proofNeed(KmProfile profile) =>
      KmTwoStepApi(connection).proofNeed(hasPassword: profile.hasPassword, twoStep: profile.twoStep);

  /// Turns sign-in requests from new devices on or off. Turning on takes a fresh [proof] ([proofNeed]); turning off
  /// takes none. [KmAccountIssue.unsupported] on a server without the setting.
  Future<void> setAllowDeviceRequests(bool allow, {KmFreshProof? proof}) async {
    if (!await _lists('approval-proof')) {
      throw const KmAccountError(KmAccountIssue.unsupported, detail: 'the server has no such setting');
    }
    final wire = allow ? await kmProofWire(proof) : null;
    try {
      await connection.call(
        (token) => _api.call('PATCH', _server, '/account/profile', token: token, body: {'allowDeviceRequests': allow, 'proof': ?wire}),
        replay: !kmCarriesLoginState({'proof': ?wire}),
      );
    } on KmError catch (e) {
      throw _proofError(e) ?? e;
    }
  }

  KmAccountError? _proofError(KmError e) => switch (e.slug) {
    'proof-required' => const KmAccountError(KmAccountIssue.proofNeeded),
    'proof-refused' => const KmAccountError(KmAccountIssue.proofRefused),
    'sign-in-again' => const KmAccountError(KmAccountIssue.signInAgain),
    _ => null,
  };

  /// Gives the server the sealed copy of [secretKey] (`PUT /account/secret-key`): how an account with no password gets a
  /// Secret Key, and how one with a password gets a missing copy. A copy of another key is never replaced here
  /// ([KmAccountIssue.otherSecretKey]); the same key is left as it is. A copy that doesn't open is replaced, with a
  /// [proof], on an account with no password. On one with a password the server takes that proof only with a change of
  /// password: [changePassword] to the same password repairs the copy. [KmAccountIssue.unsupported] on a server that
  /// keeps no copies.
  Future<void> saveSecretKeyCopy(KmAccount account, KmSecretKeyV2 secretKey, {KmFreshProof? proof}) async {
    if (!await _lists('secret-key')) {
      throw const KmAccountError(KmAccountIssue.unsupported, detail: 'the server keeps no Secret Key copy');
    }
    KmSecretKeyV2? existing;
    try {
      existing = await accountSecretKey(account);
    } on KmAccountError catch (e) {
      if (e.issue != KmAccountIssue.secretKeyUnreadable) rethrow;
    }
    if (existing != null) {
      final same = existing == secretKey;
      existing.wipeKey();
      if (!same) throw const KmAccountError(KmAccountIssue.otherSecretKey);
      return;
    }
    final sealed = await sealSecretKey(
      rootKey: account.rootKey,
      accountId: uuidBytes(account.accountId),
      keyVersion: account.keyVersion,
      secretKey: secretKey,
    );
    final wire = await kmProofWire(proof);
    await connection.renewIfDue();
    try {
      await connection.call(
        (token) => KmAuthApi(_api, clock: clock).setSecretKeyCopy(_server, token, sealed, account.keyVersion, proof: wire),
        replay: false,
      );
    } on Object catch (e) {
      await _settleWrite(e, (keys) => _holds(keys.sealedSecretKey, sealed));
    }
  }

  /// The signature of [account]'s signing key over what [credential] carries, as `keyProof`.
  Future<String> _keyProof(KmAccount account, Map<String, Object?> credential) async {
    final kdf = credential['kdf']! as Map<String, Object?>;
    final Uint8List message;
    try {
      message = firstPasswordMessage(
        ticket: b64urlDecode(credential['ticket']! as String),
        upload: b64urlDecode(credential['upload']! as String),
        wrappedRootKey: b64urlDecode(credential['wrappedRootKey']! as String),
        salt: b64urlDecode(kdf['salt']! as String),
        memoryKib: kdf['memoryKib']! as int,
        iterations: kdf['iterations']! as int,
        parallelism: kdf['parallelism']! as int,
        // Left out of the request where they are these
        secretKeyVersion: credential['secretKeyVersion'] as int? ?? 0,
        authProtocolVersion: credential['authProtocolVersion'] as int? ?? 1,
      );
    } on MalformedException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
    final signature = await DualSig.sign(
      account.sig1PrivateKey,
      message,
      context: SignContext.firstPassword,
      suite: SigSuite.fromPublicKeyLength(account.sig1PublicKey.length),
    );
    return b64urlEncode(signature);
  }

  /// Asks to change the sign-in address to [newEmail]: the server mails a link to it and changes nothing until it is
  /// opened. The password stays; its record is made again because OPAQUE binds the record to the address.
  Future<KmEmailChange> requestEmailChange({
    required KmProfile profile,
    required KmAccount account,
    required String newEmail,
    required String current,
    String? proof,
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
  }) async {
    _needsProof(profile, proof);
    final email = newEmail.trim().toLowerCase();
    final reauth = await proveCurrent(profile, current, secretKey: secretKey);
    final credential = await newCredential(
      profile,
      account,
      current,
      email: email,
      secretKey: secretKey,
      provedSecretKeyVersion: reauth.secretKeyVersion,
    );
    await connection.renewIfDue();
    final Map<String, Object?> answer;
    try {
      answer = await _call('POST', '/account/email', body: {...reauth.body, ...credential, 'email': email, 'proof': ?_proofOf(proof)});
    } on KmError catch (e) {
      // Unless the server refused it, the change may be waiting all the same. The link of an earlier one may still be
      // opened then, so its address stays held
      if (!kmNothingWritten(e)) await _holdAddress(profile, email, reauth.secretKeyVersion, replaces: false);
      throw _proofError(e) ?? _wrongPassword(e) ?? e;
    }
    await _holdAddress(profile, email, reauth.secretKeyVersion);
    return KmEmailChange(
      pendingEmail: asString(answer['pendingEmail'], email),
      expiresAt: DateTime.tryParse(asString(answer['expiresAt'])),
    );
  }

  /// Takes back the address change that waits for its link.
  Future<void> cancelEmailChange() async {
    String? waiting;
    if (pins != null) {
      try {
        waiting = (await profile()).pendingEmail;
      } on KmError {
        // The change is taken back all the same; its address stays held
      }
    }
    await _call('DELETE', '/account/email');
    if (waiting != null) await pins?.dropAddressChangePins(_server, waiting);
  }

  /// Holds the new address [email] to what the proof used, from the time the change is asked for: the link may be opened
  /// on another device. Where the server [replaces] a change of [profile]'s that waited for another address with this one,
  /// that address is let go.
  Future<void> _holdAddress(KmProfile profile, String email, int secretKeyVersion, {bool replaces = true}) async {
    final before = replaces ? profile.pendingEmail : null;
    if (before != null && before.trim().toLowerCase() != email) await pins?.dropAddressChangePins(_server, before);
    await pins?.pinAddressChange(
      _server,
      email,
      secretKeyVersion: secretKeyVersion,
      authProtocolVersion: _provedProtocol ?? _protocolOf(profile),
    );
  }

  /// Opens the link of an address change (`POST /account/email/confirm`); no session is needed, so any device does it.
  /// Returns the address the account signs in with now. The server ends every session then.
  static Future<String> confirmEmail(KmApi api, Uri server, String token) async {
    final answer = await api.call('POST', server, '/account/email/confirm', body: {'token': token.trim()}, proof: false);
    return asString(answer?['email']);
  }

  /// Erases the account (`DELETE /account`): the password again, and a fresh [proof] of the second step when one is on.
  /// The server answers 204 when the account is gone, or 202 when the admin gave deleted accounts a grace period.
  Future<void> deleteAccount({
    required KmProfile profile,
    required String password,
    String? proof,
    KmHeldSecretKey secretKey = const KmHeldSecretKey(),
  }) async {
    _needsProof(profile, proof);
    final reauth = await proveCurrent(profile, password, secretKey: secretKey);
    try {
      await _call('DELETE', '/account', body: {...reauth.body, 'proof': ?_proofOf(proof)});
    } on KmError catch (e) {
      throw _proofError(e) ?? _wrongPassword(e) ?? e;
    }
  }

  void _checkNewPassword(KmProfile profile, String password, KmPasswordStrength strength) {
    final inputs = [profile.email, profile.name ?? '', _server.host];
    if (!kmNewPasswordAllowed(password, strength: strength, userInputs: inputs)) {
      throw const KmAccountError(KmAccountIssue.weakPassword);
    }
  }

  void _needsProof(KmProfile profile, String? proof) {
    if (profile.twoStep && (proof == null || proof.trim().isEmpty)) throw const KmAccountError(KmAccountIssue.proofNeeded);
  }

  String? _proofOf(String? proof) => proof == null || proof.trim().isEmpty ? null : proof.trim();

  KmAccountError? _wrongPassword(KmError e) =>
      e.problem == KmProblem.auth && e.status == 401 ? const KmAccountError(KmAccountIssue.wrongPassword) : null;
}
