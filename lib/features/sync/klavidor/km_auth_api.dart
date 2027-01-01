/// The Klavidor API's routes for signing in, approving devices and listing
/// them, over [KmApi.call] (so they share its limits: no redirect, a body cap,
/// a timeout, a DPoP proof on every request). Shapes are the server's where it
/// has the route (`test/fixtures/klavidor/README.md`), and the plan's where it
/// has not; each such route says so.
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';
import 'dart:typed_data';

import '../../../crypto/account/argon2id.dart';
import '../../../crypto/account/encoding.dart';
import '../../../crypto/opaque/opaque2_client.dart' show opaque2LoginRequestLength;
import '../../../models/json.dart';
import 'km_account_changes.dart' show KmAccountError, KmAccountIssue;
import 'km_api.dart';
import 'km_fresh_proof.dart';
import 'km_session.dart';

/// What a device says about itself when it signs in or asks for approval: the server's `DeviceDto`, which refuses
/// a member it doesn't list (`deny_unknown_fields`). The push token is not one: it goes to
/// [KmAuthApi.registerPushToken] once the device is signed in.
class KmDeviceInfo {
  const KmDeviceInfo({required this.name, required this.kind, this.id, this.deviceType});

  /// The device id this phone kept from an earlier sign-in, null on the first.
  final String? id;

  /// "Klavidor on Pixel 9".
  final String name;

  /// `kemlock-android` or `kemlock-ios`.
  final String kind;

  /// With kind `kemlock-browser`: the browser, by its number (2 Chrome, 3 Firefox, 4 Opera, 5
  /// Edge, 20 Safari). The server refuses it with any other kind, so only the browser extension
  /// sets it. Klavidor Server before the release that accepts 4 and 20 refuses them, so the
  /// extension leaves it out for Opera and Safari: the device's name already says the browser.
  final int? deviceType;

  Map<String, Object?> toJson() => {'id': ?id, 'name': name, 'kind': kind, 'deviceType': ?deviceType};
}

/// How the server reaches this phone, and the service that gave it: `apns` on iOS (the token is the APNs device token),
/// or `unifiedpush` on Android (the token is the URL of the UnifiedPush endpoint the person's distributor gave: `https`
/// on port 443 or 8443, 512 characters at most). The nudges carry a type and nothing else, or nothing at all. [keys] are
/// the UnifiedPush endpoint's, when the phone has them.
typedef KmPushToken = ({String kind, String token, KmPushKeys? keys});

/// The Web Push keys of a UnifiedPush endpoint (RFC 8291), each in base64url without padding: the phone's P-256 public
/// key and its authentication secret. The server seals the type of each push with them, so the distributor can't read it.
typedef KmPushKeys = ({String p256dh, String auth});

/// The ways in an email has, from `POST /auth/methods`: `password`, and `sso` when the account's space has a provider.
/// The provider's name and "Require SSO" are the plan's shape; the server answers neither.
class KmMethods {
  const KmMethods({required this.methods, this.ssoProvider, this.ssoRequired = false});

  factory KmMethods.fromJson(Map<String, Object?> json) => KmMethods(
    methods: asStrings(json['methods']) ?? const [],
    ssoProvider: json['sso'] is Map<String, Object?> ? asOptionalString((json['sso']! as Map<String, Object?>)['providerName']) : null,
    ssoRequired: json['ssoRequired'] == true,
  );

  final List<String> methods;

  /// What the company's provider is called, for "Continue with Example Co SSO".
  final String? ssoProvider;

  /// What the server says of a space's "Require SSO". It is no policy: the app reads the policy from the space's verified
  /// chain (`SpacePolicies.requiresSso`) and offers SSO alone from that, never from this flag.
  final bool ssoRequired;

  bool get password => methods.contains('password');
  bool get sso => methods.contains('sso');

  /// Passkeys are discoverable: the server names no account in its options, so it cannot list one for an email,
  /// and offers a sign-in with one on every server. A person with none gets the authenticator's own refusal.
  bool get passkey => true;
}

/// What `POST /auth/prelogin` says: the Argon2id settings and salt for OPAQUE (`crypto.md` "Master key"), the same
/// shape for an unknown email.
class KmPrelogin {
  const KmPrelogin({
    this.settings,
    this.salt,
    this.secretKeyVersion = 0,
    this.opaqueEpoch = 1,
    this.authProtocolVersion = 1,
    this.oprfSuite,
    this.serverKx1Public,
    this.serverKx1Sig,
    this.serverIdentityPublic,
    this.signIn,
    this.serverKeys = const [],
  });

  factory KmPrelogin.fromJson(Map<String, Object?> json) {
    final kdf = json['kdf'];
    Argon2idSettings? settings;
    Uint8List? salt;
    if (kdf is Map<String, Object?>) {
      final memory = asInt(kdf['memoryKib']);
      final iterations = asInt(kdf['iterations']);
      final parallelism = asInt(kdf['parallelism']);
      final saltText = kdf['salt'];
      if (memory == null || iterations == null || parallelism == null || saltText is! String) {
        throw const FormatException('the Argon2id settings are incomplete');
      }
      try {
        salt = b64urlDecode(saltText);
      } on MalformedException catch (e) {
        throw FormatException(e.message);
      }
      settings = Argon2idSettings(memoryKiB: memory, iterations: iterations, parallelism: parallelism);
    }
    Uint8List? optBytes(String key) {
      final raw = json[key];
      if (raw == null) return null;
      if (raw is! String) throw FormatException('$key must be base64url');
      try {
        return b64urlDecode(raw);
      } on MalformedException catch (e) {
        throw FormatException(e.message);
      }
    }

    final skVersion = asInt(json['secretKeyVersion']) ?? 0;
    final epoch = asInt(json['opaqueEpoch']) ?? 1;
    final authVersion = asInt(json['authProtocolVersion']) ?? 1;
    final oprfSuite = asInt(json['oprfSuite']);
    return KmPrelogin(
      settings: settings,
      salt: salt,
      secretKeyVersion: skVersion,
      opaqueEpoch: epoch,
      authProtocolVersion: authVersion,
      oprfSuite: oprfSuite,
      serverKx1Public: optBytes('serverKx1Public'),
      serverKx1Sig: optBytes('serverKx1Sig'),
      serverIdentityPublic: optBytes('serverIdentityPublic'),
      signIn: asInt(json['signIn']),
      serverKeys: _serverKeys(json['serverKeys']),
    );
  }

  /// The entries of `serverKeys`; none when any entry is not one, which the checks before a sign-in refuse.
  static List<KmServerKey> _serverKeys(Object? json) {
    if (json is! List<Object?>) return const [];
    try {
      return [for (final entry in json) KmServerKey.fromJson(entry)];
    } on FormatException {
      return const [];
    }
  }

  /// The Argon2id settings OPAQUE's master key takes, or null when the account has no OPAQUE record.
  final Argon2idSettings? settings;
  final Uint8List? salt;

  /// `0` = `v1` password-only, `1` = `v2` 2SKD (`sk1`), `2` = `v3` PQ 2SKD (`sk2`).
  final int secretKeyVersion;

  /// Server OPRF / `opaque2` epoch (`opaque_epochs.epoch`).
  final int opaqueEpoch;

  /// `1` = `opaque1` (OPAQUE-3DH), `2` = `opaque2` (3-KEM PQ AKE + tunneled OPRF).
  final int authProtocolVersion;

  /// OPRF suite id (`1` = `ristretto255-SHA512`) when `authProtocolVersion == 2`.
  final int? oprfSuite;

  /// Server static `kx1` public key (`1,600` B) for the active `opaqueEpoch` when `authProtocolVersion == 2`.
  final Uint8List? serverKx1Public;

  /// `sig2` signature (`4,691` B) pinning `(opaqueEpoch, serverKx1Public)` under `"opaque2-server-key"`.
  final Uint8List? serverKx1Sig;

  /// The server's long-term `sig2` public key (`2,624` B), as it advertises it.
  final Uint8List? serverIdentityPublic;

  /// `2` where the server takes one sign-in request for both protocols (`docs/opaque2-pq-spec.md`, 4.3).
  final int? signIn;

  /// The keys of every live epoch, newest first, where [signIn] is `2`.
  final List<KmServerKey> serverKeys;

  /// Whether the server says this account signs in through OPAQUE.
  bool get opaque => settings != null;
}

/// One entry of prelogin's `serverKeys`: the `kx1` key of a live epoch and the server identity's signature of it.
class KmServerKey {
  const KmServerKey({required this.epoch, required this.kx1Public, required this.signature});

  factory KmServerKey.fromJson(Object? json) {
    if (json is! Map<String, Object?>) throw const FormatException('a server key is an object');
    final epoch = json['epoch'];
    final key = json['kx1Public'];
    final signature = json['signature'];
    if (epoch is! int || key is! String || signature is! String) throw const FormatException('a server key');
    try {
      return KmServerKey(epoch: epoch, kx1Public: b64urlDecode(key), signature: b64urlDecode(signature));
    } on MalformedException catch (e) {
      throw FormatException(e.message);
    }
  }

  final int epoch;
  final Uint8List kx1Public;
  final Uint8List signature;
}

/// One entry of the `attempts` of a sign-in start: an `opaque2` login request (3,296 bytes, `docs/opaque2-pq-spec.md`
/// 4.2), sent as its members.
class KmSignInAttempt {
  KmSignInAttempt(this.request) {
    requireLength(request, opaque2LoginRequestLength, 'an opaque2 login request');
  }

  final Uint8List request;

  int get epoch => (request[0] << 24) | (request[1] << 16) | (request[2] << 8) | request[3];

  Map<String, Object?> toJson() => {
    'epoch': epoch,
    'clientNonce': b64urlEncode(request.sublist(4, 36)),
    'ctS': b64urlEncode(request.sublist(36, 1636)),
    'ephCPk': b64urlEncode(request.sublist(1636, 3236)),
    'sealedOprfReq': b64urlEncode(request.sublist(3236)),
  };
}

/// What `POST /kem/v2/auth/sign-in/start` answers: the sealed state, the `opaque1` answer when one was asked for, and one
/// `opaque2` answer for each attempt, each as the 3,608-byte login response of 4.2.
typedef KmSignInStart = ({String loginState, Uint8List? opaque1Response, List<({int epoch, Uint8List response})> answers});

/// The server's proof of its long-term key, beside a sign-in answer.
typedef KmServerIdentity = ({Uint8List publicKey, Uint8List mac});

/// The tokens a sign-in gives, with the account and device they belong to.
class KmGrant {
  const KmGrant({required this.tokens, required this.userId, required this.deviceId, this.moveGrant});

  /// Reads a token answer. A body without tokens, or without the ids, is a [FormatException].
  factory KmGrant.fromJson(Map<String, Object?> json, int now) {
    final userId = json['userId'];
    final deviceId = json['deviceId'];
    if (userId is! String || deviceId is! String) throw const FormatException('a token answer names its user and device');
    return KmGrant(
      tokens: KmTokens.fromResponse(json, now),
      userId: userId,
      deviceId: deviceId,
      moveGrant: asOptionalString(json['moveGrant']),
    );
  }

  final KmTokens tokens;
  final String userId;
  final String deviceId;

  /// With a password sign-in's tokens, when the account can move to the stronger sign-in now.
  final String? moveGrant;
}

/// A sign-in's answer: tokens, or the second step the account owes (`status` `signed_in` or `two_factor_required`).
class KmSignInAnswer {
  const KmSignInAnswer({
    this.grant,
    this.challenge,
    this.methods = const [],
    this.newAccount = false,
    this.mfaViaSso = false,
    this.rekeyOpaqueEpoch,
    this.identity,
    this.moveGrant,
  });

  factory KmSignInAnswer.fromJson(Map<String, Object?> json, int now) {
    final status = json['status'];
    final tokens = json['tokens'];
    final rekeyEpoch = asInt(json['rekeyOpaqueEpoch']);
    final identity = _identity(json['identity']);
    if (status == 'signed_in' && tokens is Map<String, Object?>) {
      final grant = KmGrant.fromJson(tokens, now);
      return KmSignInAnswer(
        grant: grant,
        newAccount: json['newAccount'] == true,
        mfaViaSso: json['mfaViaSso'] == true,
        rekeyOpaqueEpoch: rekeyEpoch,
        identity: identity,
        moveGrant: asOptionalString(json['moveGrant']) ?? grant.moveGrant,
      );
    }
    final challenge = json['challenge'];
    if (status == 'two_factor_required' && challenge is String) {
      return KmSignInAnswer(
        challenge: challenge,
        methods: asStrings(json['methods']) ?? const [],
        newAccount: json['newAccount'] == true,
        mfaViaSso: json['mfaViaSso'] == true,
        rekeyOpaqueEpoch: rekeyEpoch,
        identity: identity,
      );
    }
    throw FormatException('a sign-in answer with status $status');
  }

  /// The `identity` member, or null when it is missing or isn't two base64url values: a client that needs it refuses the
  /// sign-in.
  static KmServerIdentity? _identity(Object? json) {
    if (json is! Map<String, Object?>) return null;
    final publicKey = json['publicKey'];
    final mac = json['mac'];
    if (publicKey is! String || mac is! String) return null;
    try {
      return (publicKey: b64urlDecode(publicKey), mac: b64urlDecode(mac));
    } on MalformedException {
      return null;
    }
  }

  /// Set when the sign-in is done.
  final KmGrant? grant;

  /// Set when a second step is owed: send it back with the code.
  final String? challenge;

  /// The second-step methods the account has (`totp`, `webauthn`, `email`, `duo`, …).
  final List<String> methods;

  /// This sign-in made the account (SSO): its device makes the keys.
  final bool newAccount;

  /// The provider did multi-factor authentication, so Klavidor's own second step was skipped.
  final bool mfaViaSso;

  /// Target active OPRF epoch when the account's `opaque_record` needs background migration.
  final int? rekeyOpaqueEpoch;

  /// The server's proof of its identity key, on a password sign-in of `/kem/v2/auth/`.
  final KmServerIdentity? identity;

  /// With tokens: the grant to move the account to the stronger sign-in.
  final String? moveGrant;

  bool get needsSecondStep => grant == null;
}

/// What the server holds of an account's keys, for opening it after sign-in: `GET /kem/v1/account/keys`. It has no
/// PRF wraps: a passkey sign-in answers with the one for its own credential ([KmPasskeyGrant.prf]).
class KmAccountMaterial {
  const KmAccountMaterial({
    required this.keyVersion,
    this.wrappedRootKey,
    this.publicBundle,
    this.bundleSignature,
    this.sealedPrivateKeys,
    this.sealedSecretKey,
    this.authProtocolVersion,
    this.opaqueEpoch,
  });

  factory KmAccountMaterial.fromJson(Map<String, Object?> json) {
    Uint8List? bytes(String name) {
      final value = json[name];
      if (value == null) {
        return null;
      }
      if (value is! String) {
        throw FormatException('$name is base64url');
      }
      try {
        return b64urlDecode(value);
      } on MalformedException catch (e) {
        throw FormatException(e.message);
      }
    }

    // A copy that can't even be read is one that doesn't open, which the person is told: it never stops a sign-in
    Uint8List? sealedSecretKey;
    try {
      sealedSecretKey = bytes('sealedSecretKey');
    } on FormatException {
      sealedSecretKey = Uint8List(0);
    }

    return KmAccountMaterial(
      keyVersion: asInt(json['keyVersion']) ?? 1,
      wrappedRootKey: bytes('wrappedRootKey'),
      publicBundle: bytes('publicBundle'),
      bundleSignature: bytes('bundleSignature'),
      sealedPrivateKeys: bytes('sealedPrivateKeys'),
      sealedSecretKey: sealedSecretKey,
      authProtocolVersion: asInt(json['authProtocolVersion']),
      opaqueEpoch: asInt(json['opaqueEpoch']),
    );
  }

  final int keyVersion;

  /// The protocol and epoch of the password record [wrappedRootKey] goes with; null on a server that doesn't say.
  final int? authProtocolVersion;
  final int? opaqueEpoch;

  /// The root key under the master key and the OPAQUE export key (`crypto.md` "The password wrap").
  final Uint8List? wrappedRootKey;
  final Uint8List? publicBundle;
  final Uint8List? bundleSignature;
  final Uint8List? sealedPrivateKeys;

  /// The account's Secret Key sealed under the root key (`sealSecretKey`), when the server keeps a copy.
  final Uint8List? sealedSecretKey;

  /// Whether the account has a key bundle at all. An SSO account has none before its first device makes its keys,
  /// and the server leaves those fields empty.
  bool get hasKeys => (publicBundle?.isNotEmpty ?? false) && (sealedPrivateKeys?.isNotEmpty ?? false);
}

/// A passkey sign-in's options, from `POST /auth/passkey/options`: WebAuthn's request options and the server's
/// sealed challenge, which goes back with the answer. The credentials are discoverable: no account is named, and
/// the allow list is empty, so the authenticator offers its own credential for the server.
class KmPasskeyOptions {
  const KmPasskeyOptions({
    required this.sealedChallenge,
    required this.challenge,
    required this.rpId,
    this.credentialIds = const [],
    this.userVerification = 'required',
  });

  factory KmPasskeyOptions.fromJson(Map<String, Object?> json) {
    final sealed = json['challenge'];
    final wrapped = json['options'];
    if (sealed is! String || sealed.isEmpty || wrapped is! Map<String, Object?>) {
      throw const FormatException('passkey options');
    }
    return KmPasskeyOptions.fromRequestOptions(wrapped, sealedChallenge: sealed);
  }

  /// Reads WebAuthn request options (`options` as returned by the server, with or without a `publicKey` wrapper), with an
  /// optional [sealedChallenge] (empty for account-side proof options, whose challenge is kept on the server).
  factory KmPasskeyOptions.fromRequestOptions(Map<String, Object?> wrapped, {String sealedChallenge = ''}) {
    // The options of a browser are `publicKey`'s members, or those inside `publicKey`
    final inner = wrapped['publicKey'];
    final options = inner is Map<String, Object?> ? inner : wrapped;
    final challenge = options['challenge'];
    final rpId = options['rpId'];
    if (challenge is! String || rpId is! String || rpId.isEmpty) {
      throw const FormatException('passkey options');
    }
    final allowed = options['allowCredentials'];
    final verification = options['userVerification'];
    try {
      return KmPasskeyOptions(
        sealedChallenge: sealedChallenge,
        challenge: b64urlDecode(challenge),
        rpId: rpId,
        credentialIds: [
          if (allowed is List<Object?>)
            for (final credential in allowed.whereType<Map<String, Object?>>())
              if (credential['id'] is String) b64urlDecode(credential['id']! as String),
        ],
        userVerification: verification is String ? verification : 'required',
      );
    } on MalformedException catch (e) {
      throw FormatException(e.message);
    }
  }

  /// The server's sealed challenge, sent back unread to `/auth/passkey/verify` within five minutes.
  final String sealedChallenge;

  /// The WebAuthn challenge the authenticator signs.
  final Uint8List challenge;
  final String rpId;

  /// The credentials the authenticator may use; empty for a discoverable credential.
  final List<Uint8List> credentialIds;

  /// WebAuthn's `userVerification`, `required` as the server asks it.
  final String userVerification;
}

/// A passkey's copy of the root key, wrapped under its PRF output (`crypto.md` "The passkey PRF wrap"), for the
/// account's key version.
class KmPrfWrap {
  const KmPrfWrap({required this.wrapped, required this.keyVersion, this.wrapVersion = 1});

  final Uint8List wrapped;
  final int keyVersion;

  /// 1: opened by the PRF output alone. 2: by the PRF output and the account's Secret Key. A server that names none
  /// keeps version 1.
  final int wrapVersion;
}

/// What `POST /auth/passkey/verify` answers: tokens, which passkey signed in, and its PRF copy of the root key
/// when it has one for the account's current key version (without it the sign-in opens no vault).
class KmPasskeyGrant {
  const KmPasskeyGrant({required this.grant, required this.passkeyId, required this.keyVersion, this.prf});

  factory KmPasskeyGrant.fromJson(Map<String, Object?> json, int now) {
    final tokens = json['tokens'];
    final passkeyId = json['passkeyId'];
    final keyVersion = json['keyVersion'];
    final prf = json['prf'];
    if (tokens is! Map<String, Object?> || passkeyId is! String || !isKmPathId(passkeyId) || keyVersion is! int) {
      throw const FormatException('a passkey sign-in answer');
    }
    KmPrfWrap? wrap;
    if (prf != null) {
      final wrapped = prf is Map<String, Object?> ? prf['wrappedKey'] : null;
      final version = prf is Map<String, Object?> ? prf['keyVersion'] : null;
      final format = prf is Map<String, Object?> ? prf['wrapVersion'] ?? json['wrapVersion'] ?? 1 : null;
      if (wrapped is! String || version is! int || format is! int) {
        throw const FormatException('a PRF copy');
      }
      try {
        wrap = KmPrfWrap(wrapped: b64urlDecode(wrapped), keyVersion: version, wrapVersion: format);
      } on MalformedException catch (e) {
        throw FormatException(e.message);
      }
    }
    return KmPasskeyGrant(grant: KmGrant.fromJson(tokens, now), passkeyId: passkeyId, keyVersion: keyVersion, prf: wrap);
  }

  final KmGrant grant;

  /// The id of the passkey on the account.
  final String passkeyId;

  /// The account's key version now.
  final int keyVersion;

  /// The PRF copy of the root key for [keyVersion], or null.
  final KmPrfWrap? prf;
}

/// One of the account's passkeys, from `GET /kem/v1/account/passkeys`.
class KmAccountPasskey {
  const KmAccountPasskey({required this.id, required this.name, required this.prf, this.prfKeyVersion, this.wrapVersion});

  factory KmAccountPasskey.fromJson(Object? json) {
    if (json is! Map<String, Object?>) {
      throw const FormatException('a passkey is an object');
    }
    final id = json['id'];
    final prf = json['prf'];
    if (id is! String || !isUuidText(id) || prf is! bool) {
      throw const FormatException('a passkey');
    }
    return KmAccountPasskey(
      id: id,
      name: asString(json['name']),
      prf: prf,
      prfKeyVersion: asInt(json['prfKeyVersion']),
      wrapVersion: asInt(json['wrapVersion']),
    );
  }

  final String id;
  final String name;

  /// Whether the passkey holds a PRF copy of the root key.
  final bool prf;

  /// The key version of that copy.
  final int? prfKeyVersion;

  /// The version of that copy ([KmPrfWrap.wrapVersion]), when the server says it.
  final int? wrapVersion;
}

/// A request for approval as the new device sees its answer.
class KmApprovalTicket {
  const KmApprovalTicket({required this.id, required this.phrase, required this.expiresAt});

  final String id;

  /// The server's five words: a cross-check, never shown.
  final String phrase;
  final DateTime expiresAt;
}

/// How a request stands, as the new device polls it.
class KmApprovalPoll {
  const KmApprovalPoll({required this.status, this.sealedKey, this.accountId});

  /// `pending`, `approved`, `denied`, `expired` or `used`.
  final String status;

  /// With `approved`: the root key sealed to the request's one-time key, bound to the account id and the request id.
  final Uint8List? sealedKey;

  /// The account the key opens, which the box is bound to: the server answers it with `approved` only.
  final String? accountId;
}

/// A pending request on an open device.
class KmApprovalRequest {
  const KmApprovalRequest({
    required this.id,
    required this.deviceName,
    required this.deviceKind,
    required this.ip,
    required this.phrase,
    required this.createdAt,
    required this.expiresAt,
    this.publicKey,
  });

  factory KmApprovalRequest.fromJson(Map<String, Object?> json) {
    final id = json['id'];
    final created = DateTime.tryParse(asString(json['createdAt']));
    final expires = DateTime.tryParse(asString(json['expiresAt']));
    if (id is! String || !isUuidText(id) || created == null || expires == null) throw const FormatException('an approval request');
    // The request's one-time `kx1` public key, base64url, 1,600 bytes: the phrase is computed from it here
    final key = json['publicKey'];
    Uint8List? publicKey;
    if (key is String) {
      try {
        publicKey = b64urlDecode(key);
      } on MalformedException catch (e) {
        throw FormatException(e.message);
      }
    }
    return KmApprovalRequest(
      id: id,
      deviceName: asString(json['deviceName']),
      deviceKind: asString(json['deviceKind'], 'other'),
      ip: asString(json['ip']),
      phrase: asString(json['phrase']),
      createdAt: created,
      expiresAt: expires,
      publicKey: publicKey,
    );
  }

  final String id;
  final String deviceName;
  final String deviceKind;

  /// The requester's address, cut to its /24 or /48.
  final String ip;

  /// The server's five words: a cross-check only.
  final String phrase;
  final DateTime createdAt;
  final DateTime expiresAt;

  /// The request's one-time `kx1` public key, 1,600 bytes. The server's list doesn't return it yet (it
  /// returns only its own `phrase`), so an approving phone has nothing to seal to or to compute the words
  /// from; the client is written to a `publicKey` member of each request.
  final Uint8List? publicKey;
}

/// One of the account's devices with its last use, as `GET /kem/v1/devices` lists them.
class KmDevice {
  const KmDevice({
    required this.id,
    required this.name,
    required this.kind,
    this.createdAt,
    this.lastSeen,
    this.current = false,
    this.trusted = false,
    this.approvedBy,
  });

  factory KmDevice.fromJson(Map<String, Object?> json) {
    final id = json['id'];
    if (id is! String) throw const FormatException('a device');
    return KmDevice(
      id: id,
      name: asString(json['name']),
      kind: asString(json['kind'], 'other'),
      createdAt: DateTime.tryParse(asString(json['createdAt'])),
      lastSeen: DateTime.tryParse(asString(json['lastSeenAt'])),
      current: json['current'] == true,
      trusted: json['trusted'] == true,
      approvedBy: asOptionalString(json['approvedBy']),
    );
  }

  final String id;
  final String name;
  final String kind;
  final DateTime? createdAt;

  /// Its last request.
  final DateTime? lastSeen;

  /// This phone.
  final bool current;

  /// Whether the server holds a trusted-device copy for it.
  final bool trusted;

  /// The id of the device that approved this one's sign-in, when one did: an unknown pair is signed out together.
  final String? approvedBy;
}

/// The sign-in and device routes.
class KmAuthApi {
  KmAuthApi(this.api, {this.clock = DateTime.now});

  final KmApi api;
  final DateTime Function() clock;

  int get _now => clock().millisecondsSinceEpoch;

  Future<KmMethods> methods(Uri server, String email) async =>
      KmMethods.fromJson((await api.call('POST', server, '/auth/methods', body: {'email': email.trim()}, proof: false))!);

  Future<KmPrelogin> prelogin(Uri server, String email) async {
    final json = (await api.call('POST', server, '/auth/prelogin', body: {'email': email.trim()}, proof: false))!;
    try {
      return KmPrelogin.fromJson(json);
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  /// A request that names the device: [request] gets its `device` member, which says what this build supports where the
  /// server takes that ([KmApi.withClientFeatures]).
  Future<Map<String, Object?>> _asDevice(
    Uri server,
    KmDeviceInfo device,
    Future<Map<String, Object?>?> Function(Map<String, Object?> device) request,
  ) => api.withClientFeatures(server, (features) async => (await request({...device.toJson(), ...features}))!);

  // ─── OPAQUE ────────────────────────────────────────────────────────────

  /// The first message: KE1 in, `{response, loginState}` out. The login state is bound to the DPoP key.
  Future<({Uint8List response, String loginState})> opaqueStart(Uri server, String email, Uint8List request) async {
    final json = (await api.call('POST', server, '/auth/opaque/start', body: {'email': email.trim(), 'request': b64urlEncode(request)}))!;
    final response = json['response'];
    final state = json['loginState'];
    if (response is! String || state is! String) throw const KmError(KmProblem.server, message: 'an OPAQUE start answer');
    return (response: _bytes(response), loginState: state);
  }

  /// The last message: KE3 and the device. A wrong password is a 401 `auth` error.
  Future<KmSignInAnswer> opaqueFinish(Uri server, String email, String loginState, Uint8List finalization, KmDeviceInfo device) async {
    final json = await _asDevice(
      server,
      device,
      (named) => api.call(
        'POST',
        server,
        '/auth/opaque/finish',
        body: {'email': email.trim(), 'loginState': loginState, 'finalization': b64urlEncode(finalization), 'device': named},
      ),
    );
    return _answer(json);
  }

  // ─── opaque2 (`/kem/v2/auth/*`) ─────────────────────────────────────────

  /// `POST /kem/v2/auth/register/start`: the `opaque2` registration request (1,664 bytes) for [epoch]; answers the epoch
  /// the server made its 60-byte answer under.
  Future<({int epoch, Uint8List response})> opaque2RegisterStart(
    Uri server,
    String email,
    Uint8List request, {
    required int epoch,
    String? inviteToken,
  }) async {
    final json = (await api.call(
      'POST',
      server,
      '/kem/v2/auth/register/start',
      body: {'email': email.trim(), 'epoch': epoch, 'request': b64urlEncode(request), 'inviteToken': ?inviteToken},
      root: true,
      proof: false,
    ))!;
    final response = json['response'];
    final answered = asInt(json['epoch']);
    if (response is! String || answered == null) {
      throw const KmError(KmProblem.server, message: 'an opaque2 register start answer');
    }
    return (epoch: answered, response: _bytes(response));
  }

  /// `POST /kem/v2/auth/register/finish`: stores the account. Answers `{userId, admin, emailConfirmationRequired?}` and
  /// no tokens: the client signs in next.
  Future<Map<String, Object?>> opaque2RegisterFinish(Uri server, Map<String, Object?> body) async =>
      (await api.call('POST', server, '/kem/v2/auth/register/finish', body: body, root: true, proof: false))!;

  // ─── One request for both protocols (`docs/opaque2-pq-spec.md`, 4.4 and 4.6) ───

  /// `POST /kem/v2/auth/sign-in/start`: [opaque1Request] (left out by a device that only uses `opaque2`) and one
  /// [attempts] entry for each offered epoch.
  Future<KmSignInStart> signInStart(Uri server, String email, {Uint8List? opaque1Request, required List<KmSignInAttempt> attempts}) async {
    final json = (await api.call(
      'POST',
      server,
      '/kem/v2/auth/sign-in/start',
      body: {
        'email': email.trim(),
        if (opaque1Request != null) 'opaque1Request': b64urlEncode(opaque1Request),
        'attempts': [for (final attempt in attempts) attempt.toJson()],
      },
      root: true,
    ))!;
    final state = json['loginState'];
    final first = json['opaque1Response'];
    final answers = json['answers'];
    if (state is! String || (first != null && first is! String) || answers is! List<Object?>) {
      throw const KmError(KmProblem.server, message: 'a sign-in start answer');
    }
    return (
      loginState: state,
      opaque1Response: first is String ? _bytes(first) : null,
      answers: [for (final answer in answers) _signInAnswerPart(answer)],
    );
  }

  /// One entry of `answers`, put together as the login response of 4.2.
  ({int epoch, Uint8List response}) _signInAnswerPart(Object? json) {
    if (json is Map<String, Object?>) {
      final epoch = asInt(json['epoch']);
      if (epoch != null) {
        Uint8List part(String name, int length) {
          final value = json[name];
          final bytes = value is String ? _bytes(value) : null;
          if (bytes == null || bytes.length != length) throw KmError(KmProblem.server, message: 'a sign-in answer: $name');
          return bytes;
        }

        return (
          epoch: epoch,
          response: Uint8List.fromList([
            ...part('serverNonce', 32),
            ...part('ctE', 1600),
            ...part('ctC', 1600),
            ...part('sealedOprfAndEnvelope', 312),
            ...part('serverMac', 64),
          ]),
        );
      }
    }
    throw const KmError(KmProblem.server, message: 'a sign-in answer');
  }

  /// `POST /kem/v2/auth/sign-in/finish`: the part that finished, the device's MAC, and the device. [epoch] goes with
  /// [protocol] 2 only. A wrong password is a 401 `auth` error.
  Future<KmSignInAnswer> signInFinish(
    Uri server,
    String email, {
    required String loginState,
    required int protocol,
    int? epoch,
    required Uint8List finalization,
    required Uint8List deviceMac,
    required KmDeviceInfo device,
  }) async {
    final json = await _asDevice(
      server,
      device,
      (named) => api.call(
        'POST',
        server,
        '/kem/v2/auth/sign-in/finish',
        body: {
          'email': email.trim(),
          'loginState': loginState,
          'protocol': protocol,
          'epoch': ?epoch,
          'finalization': b64urlEncode(finalization),
          'deviceMac': b64urlEncode(deviceMac),
          'device': named,
        },
        root: true,
      ),
    );
    return _answer(json);
  }

  // ─── Moving an account to `opaque2` (4.10) ───

  /// `POST /kem/v2/account/sign-in/start`: the sign-in's [grant] and an `opaque2` registration request.
  Future<({int epoch, Uint8List response, String ticket})> accountMoveStart(
    Uri server,
    String token,
    String grant,
    Uint8List request,
  ) async {
    final json = (await api.call(
      'POST',
      server,
      '/kem/v2/account/sign-in/start',
      token: token,
      body: {'grant': grant, 'request': b64urlEncode(request)},
      root: true,
    ))!;
    final epoch = asInt(json['epoch']);
    final response = json['response'];
    final ticket = json['ticket'];
    if (epoch == null || response is! String || ticket is! String) {
      throw const KmError(KmProblem.server, message: 'an account move start answer');
    }
    return (epoch: epoch, response: _bytes(response), ticket: ticket);
  }

  /// `POST /kem/v2/account/sign-in/prove`: the new record and wrap, their MAC and a trial login against them. Nothing is
  /// stored by it.
  Future<({String pending, Uint8List loginResponse})> accountMoveProve(
    Uri server,
    String token, {
    required String ticket,
    required Uint8List upload,
    required Uint8List wrappedRootKey,
    required int keyVersion,
    required Uint8List loginRequest,
    required Uint8List recordMac,
  }) async {
    final json = (await api.call(
      'POST',
      server,
      '/kem/v2/account/sign-in/prove',
      token: token,
      body: {
        'ticket': ticket,
        'upload': b64urlEncode(upload),
        'wrappedRootKey': b64urlEncode(wrappedRootKey),
        'keyVersion': keyVersion,
        'loginRequest': b64urlEncode(loginRequest),
        'recordMac': b64urlEncode(recordMac),
      },
      root: true,
    ))!;
    final pending = json['pending'];
    final response = json['loginResponse'];
    if (pending is! String || response is! String) throw const KmError(KmProblem.server, message: 'an account move proof answer');
    return (pending: pending, loginResponse: _bytes(response));
  }

  /// `POST /kem/v2/account/sign-in/commit` (204): the server writes what the trial proved. It may be sent again.
  Future<void> accountMoveCommit(Uri server, String token, {required String pending, required Uint8List finalization}) async {
    await api.call(
      'POST',
      server,
      '/kem/v2/account/sign-in/commit',
      token: token,
      body: {'pending': pending, 'finalization': b64urlEncode(finalization)},
      root: true,
    );
  }

  /// `POST /kem/v2/auth/login/start`: 3-KEM AKE Msg 1 (`3,296` bytes) in, `{response, loginState}` out.
  Future<({Uint8List response, String loginState})> opaque2LoginStart(Uri server, String email, Uint8List request) async {
    final json = (await api.call(
      'POST',
      server,
      '/kem/v2/auth/login/start',
      body: {'email': email.trim(), 'request': b64urlEncode(request)},
      root: true,
    ))!;
    final response = json['response'];
    final state = json['loginState'];
    if (response is! String || state is! String) {
      throw const KmError(KmProblem.server, message: 'an opaque2 login start answer');
    }
    return (response: _bytes(response), loginState: state);
  }

  /// `POST /kem/v2/auth/login/finish`: 64-byte `clientMac` (`finalization`) + device info. Only for a server without
  /// `signIn: 2` (4.11), which takes no `deviceMac`.
  Future<KmSignInAnswer> opaque2LoginFinish(
    Uri server,
    String email,
    String loginState,
    Uint8List finalization,
    KmDeviceInfo device,
  ) async {
    final json = await _asDevice(
      server,
      device,
      (named) => api.call(
        'POST',
        server,
        '/kem/v2/auth/login/finish',
        body: {'email': email.trim(), 'loginState': loginState, 'finalization': b64urlEncode(finalization), 'device': named},
        root: true,
      ),
    );
    return _answer(json);
  }

  /// The answer to a second step, with the code. Each method has its route: `totp` answers at `/auth/two-factor`, an
  /// emailed code at `/auth/two-factor/email`, and the account's recovery code at `/auth/two-factor/recovery`, which
  /// turns every method of the account off and is spent.
  Future<KmGrant> twoFactor(Uri server, String challenge, String method, String code) async {
    if (method == 'webauthn') {
      // A security key's answer is a credential, not a code: [code] is its JSON
      final Object? credential;
      try {
        credential = jsonDecode(code);
      } on FormatException {
        throw const KmError(KmProblem.auth, message: 'a security key answer that is not JSON');
      }
      if (credential is! Map<String, Object?>) throw const KmError(KmProblem.auth, message: 'a security key answer that is no object');
      return securityKeyStep(server, challenge, credential);
    }
    final route = switch (method) {
      'email' => '/auth/two-factor/email',
      'recovery' => '/auth/two-factor/recovery',
      _ => null,
    };
    final json = (await api.call(
      'POST',
      server,
      route ?? '/auth/two-factor',
      body: {'challenge': challenge, if (route == null) 'method': method, 'code': code},
    ))!;
    return _grant(json);
  }

  /// The request options for the account's security keys (`POST /auth/two-factor/webauthn/options`), for a sign-in that owes
  /// its second step. The sealed [challenge] is the one the password step gave, sent back with the key's answer.
  Future<KmPasskeyOptions> securityKeyOptions(Uri server, String challenge) async {
    final json = (await api.call('POST', server, '/auth/two-factor/webauthn/options', body: {'challenge': challenge}))!;
    try {
      return KmPasskeyOptions.fromJson({'challenge': challenge, 'options': json['options']});
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  /// The security key's answer, `PublicKeyCredential.toJSON()` as the server wants it (`POST /auth/two-factor/webauthn`).
  Future<KmGrant> securityKeyStep(Uri server, String challenge, Map<String, Object?> credential) async {
    final json = (await api.call(
      'POST',
      server,
      '/auth/two-factor/webauthn',
      body: {'challenge': challenge, 'credential': kmCredentialWithoutPrfResults(credential)},
    ))!;
    return _grant(json);
  }

  /// Mails the code of the email second step to the address the account set up (`POST /auth/two-factor/email/send`),
  /// for the sign-in that owes it. Answers 204.
  Future<void> sendEmailCode(Uri server, String challenge) async {
    await api.call('POST', server, '/auth/two-factor/email/send', body: {'challenge': challenge});
  }

  // ─── Keys ──────────────────────────────────────────────────────────────

  /// The account's key material, for opening it: `GET /kem/v1/account/keys`.
  Future<KmAccountMaterial> accountKeys(Uri server, String token) async {
    final json = (await api.call('GET', server, '/account/keys', token: token))!;
    try {
      return KmAccountMaterial.fromJson(json);
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    } on MalformedException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  /// `PUT /kem/v1/account/secret-key`: the sealed copy of the account's Secret Key, made for [keyVersion]. The server
  /// wants a fresh [proof] (as it goes on the wire) when the copy replaces one. Only for a server that lists
  /// `secret-key`.
  Future<void> setSecretKeyCopy(Uri server, String token, Uint8List sealed, int keyVersion, {Object? proof}) async {
    await api.call(
      'PUT',
      server,
      '/account/secret-key',
      token: token,
      body: {'sealedSecretKey': b64urlEncode(sealed), 'keyVersion': keyVersion, 'proof': ?proof},
    );
  }

  /// `POST /kem/v1/account/keys/enrol`: the first keys of an account that has none, made by this device, with this
  /// device's copy of the root key ([deviceCopy], held under [protection]). [keys] is `publicBundle`,
  /// `bundleSignature` and `sealedPrivateKeys`, base64url, for key version 1. Answers the key version, 1. A 409 (a
  /// [KmProblem.stale] error) says the account has keys already, and nothing was changed.
  Future<int> enrolKeys(Uri server, String token, Map<String, Object?> keys, Uint8List deviceCopy, String protection) async {
    final json = (await api.call(
      'POST',
      server,
      '/account/keys/enrol',
      token: token,
      body: {
        ...keys,
        'deviceCopy': {'wrappedKey': b64urlEncode(deviceCopy), 'protection': protection},
      },
    ))!;
    final version = asInt(json['keyVersion']);
    if (version == null) throw const KmError(KmProblem.server, message: 'an enrol answer with no key version');
    return version;
  }

  // ─── Passkeys ──────────────────────────────────────────────────────────

  /// The options for a sign-in with a discoverable passkey: no email and no body, a proof of the device key, which
  /// binds the challenge so that only this key may answer it.
  Future<KmPasskeyOptions> passkeyOptions(Uri server) async {
    final json = (await api.call('POST', server, '/auth/passkey/options'))!;
    try {
      return KmPasskeyOptions.fromJson(json);
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  /// The authenticator's answer for tokens: the sealed [challenge] of [passkeyOptions] and [credential], the
  /// browser's `PublicKeyCredential.toJSON()` (`kmPasskeyCredential` writes it, with no PRF output in it). A
  /// challenge is good once, right answer or wrong; "Require SSO" answers a 403.
  Future<KmPasskeyGrant> passkeyVerify(Uri server, String challenge, Map<String, Object?> credential, KmDeviceInfo device) async {
    final json = await _asDevice(
      server,
      device,
      (named) => api.call(
        'POST',
        server,
        '/auth/passkey/verify',
        body: {'challenge': challenge, 'credential': kmCredentialWithoutPrfResults(credential), 'device': named},
      ),
    );
    try {
      return KmPasskeyGrant.fromJson(json, _now);
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  /// The account's passkeys (at most five), and whether each holds a PRF copy of the root key.
  Future<List<KmAccountPasskey>> accountPasskeys(Uri server, String token) async {
    final json = (await api.call('GET', server, '/account/passkeys', token: token))!;
    final list = json['passkeys'];
    if (list is! List<Object?>) {
      throw const KmError(KmProblem.server, message: 'a passkeys answer');
    }
    try {
      return [for (final passkey in list) KmAccountPasskey.fromJson(passkey)];
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  /// Stores the PRF copy of the root key of a passkey: [wrapped] is 92 bytes (400 otherwise) and [keyVersion] must be the account's
  /// current one (409 `key-version-stale` otherwise). A fresh [proof] is required whenever the passkey already has a PRF copy (replacing
  /// it could lock the owner out of unlocking with it) or the account has a master password or a second step on (the master password
  /// while no second step is on, else that step or a mailed code), else the server answers 400. Only an account with neither a master
  /// password nor a second step on may store a first copy without a [proof]. A version 1 copy is replaced without one
  /// by a session that same passkey made in the last ten minutes. [wrapVersion] is 2 for the copies made now, sent only
  /// to a server that lists `prf-wrap-2`.
  Future<void> setPasskeyPrf(
    Uri server,
    String token,
    String passkeyId,
    Uint8List wrapped,
    int keyVersion, {
    KmFreshProof? proof,
    int? wrapVersion,
  }) async {
    final safePasskeyId = kmPathSegment(passkeyId, label: 'passkeyId');
    final body = {
      'wrappedKey': b64urlEncode(wrapped),
      'keyVersion': keyVersion,
      'wrapVersion': ?wrapVersion,
      'proof': ?await kmProofWire(proof),
    };
    try {
      await api.call('PUT', server, '/account/passkeys/$safePasskeyId/prf', token: token, body: body);
    } on KmError catch (e) {
      // Said as an account change's problem: a screen asks for a proof, or to sign in again
      if (e.slug == 'proof-required') throw const KmAccountError(KmAccountIssue.proofNeeded);
      if (e.slug == 'proof-refused') throw const KmAccountError(KmAccountIssue.proofRefused);
      if (e.slug == 'sign-in-again') throw const KmAccountError(KmAccountIssue.signInAgain);
      rethrow;
    }
  }

  // ─── SSO ───────────────────────────────────────────────────────────────

  /// Starts SSO: the PKCE [challenge] (the base64url SHA-256 of a verifier the phone keeps) and its own
  /// [state], 16 to 256 URL-safe characters, with a proof of the device key, which the server binds the
  /// flow to. Returns the provider's address to open in the system browser.
  ///
  /// The browser extension also gives its own [redirect] (`https://<id>.chromiumapp.org/`, where the browser's identity API
  /// ends the trip) and its device [kind], `kemlock-browser`, which the server needs to allow that address.
  Future<({String url, String providerName})> ssoStart(Uri server, String challenge, String state, {String? redirect, String? kind}) async {
    final json = (await api.call(
      'POST',
      server,
      '/auth/sso/start',
      body: {'challenge': challenge, 'state': state, 'redirect': ?redirect, 'kind': ?kind},
    ))!;
    final url = json['authorizationUrl'];
    if (url is! String) throw const KmError(KmProblem.server, message: 'an SSO start answer');
    return (url: url, providerName: asString(json['providerName']));
  }

  /// Ends SSO: the one-time [code] from the redirect and the PKCE [verifier], with a proof of the same key.
  Future<KmSignInAnswer> ssoFinish(Uri server, String code, String verifier, KmDeviceInfo device) async {
    final json = await _asDevice(
      server,
      device,
      (named) => api.call('POST', server, '/auth/sso/finish', body: {'code': code, 'verifier': verifier, 'device': named}),
    );
    return _answer(json);
  }

  // ─── A new device asks to be approved ──────────────────────────────────

  /// Asks the account's open devices to approve this one, with its one-time `kx1` [publicKey].
  Future<KmApprovalTicket> approvalRequest(Uri server, String email, Uint8List publicKey, KmDeviceInfo device) async {
    final json = await _asDevice(
      server,
      device,
      (named) => api.call(
        'POST',
        server,
        '/auth/device/request',
        body: {'email': email.trim(), 'publicKey': b64urlEncode(publicKey), 'device': named},
      ),
    );
    final id = json['requestId'];
    final expires = DateTime.tryParse(asString(json['expiresAt']));
    if (id is! String || !isKmPathId(id) || expires == null) throw const KmError(KmProblem.server, message: 'an approval answer');
    return KmApprovalTicket(id: id, phrase: asString(json['phrase']), expiresAt: expires);
  }

  /// How the request stands. Signed with the key that made it.
  Future<KmApprovalPoll> approvalPoll(Uri server, String id) async {
    final safeId = kmPathSegment(id, label: 'requestId');
    final json = (await api.call('GET', server, '/auth/device/request/$safeId'))!;
    final sealed = json['sealedKey'];
    return KmApprovalPoll(
      status: asString(json['status']),
      sealedKey: sealed is String ? _bytes(sealed) : null,
      accountId: asOptionalString(json['accountId']),
    );
  }

  /// A challenge for an approved request: sent back to [deviceVerify] within five minutes with a proof of the same key.
  Future<String> deviceChallenge(Uri server, String requestId) async {
    final json = (await api.call('POST', server, '/auth/device/challenge', body: {'requestId': requestId}))!;
    final challenge = json['challenge'];
    if (challenge is! String) throw const KmError(KmProblem.server, message: 'a device challenge');
    return challenge;
  }

  /// The tokens of an approved device, or the second step the account owes before it gets any.
  Future<KmSignInAnswer> deviceVerify(Uri server, String challenge) async {
    final json = (await api.call('POST', server, '/auth/device/verify', body: {'challenge': challenge}))!;
    if (json['status'] == null) return KmSignInAnswer(grant: _grant(json));
    try {
      return KmSignInAnswer.fromJson(json, _now);
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  // ─── A replica signs this device in with its key (`/auth/device-key`, for a vault copied from its home) ──

  /// A challenge for this device on a replica, which holds the device's registration copied from the home and
  /// knows it by its key: the request is signed with that key, and a device it doesn't know, or another key, is a 401.
  /// A server with no federation answers 404, and one that holds the account itself refuses with a 401: this route
  /// is for copies.
  Future<String> replicaChallenge(Uri server, String deviceId) async {
    final json = (await api.call('POST', server, '/auth/device-key/challenge', body: {'deviceId': deviceId}))!;
    final challenge = json['challenge'];
    if (challenge is! String) throw const KmError(KmProblem.server, message: 'a replica challenge');
    return challenge;
  }

  Future<KmGrant> replicaVerify(Uri server, String challenge) async =>
      _grant((await api.call('POST', server, '/auth/device-key/verify', body: {'challenge': challenge}))!);

  // ─── An open device answers, and lists devices ─────────────────────────

  Future<List<KmApprovalRequest>> approvals(Uri server, String token) async {
    final json = (await api.call('GET', server, '/devices/approvals', token: token))!;
    final list = json['approvals'];
    if (list is! List<Object?>) throw const KmError(KmProblem.server, message: 'an approvals answer');
    try {
      return [for (final request in list) KmApprovalRequest.fromJson(request as Map<String, Object?>)];
    } on Object catch (e) {
      throw KmError(KmProblem.server, message: '$e');
    }
  }

  /// Approves with the root key sealed to the request's key, or denies when [sealedKey] is null. An approval takes a
  /// fresh [proof] on a server that lists `approval-proof`, as [kmProofWire] writes it.
  Future<void> answerApproval(Uri server, String token, String id, {Uint8List? sealedKey, Object? proof}) async {
    final safeId = kmPathSegment(id, label: 'approvalId');
    await api.call(
      'POST',
      server,
      '/devices/approvals/$safeId',
      token: token,
      body: {
        'decision': sealedKey == null ? 'deny' : 'approve',
        'sealedKey': ?(sealedKey == null ? null : b64urlEncode(sealedKey)),
        'proof': ?proof,
      },
    );
  }

  /// The account's devices with each API's last use.
  Future<List<KmDevice>> devices(Uri server, String token) async {
    final json = (await api.call('GET', server, '/devices', token: token))!;
    final list = json['devices'];
    if (list is! List<Object?>) throw const KmError(KmProblem.server, message: 'a devices answer');
    try {
      return [for (final device in list) KmDevice.fromJson(device as Map<String, Object?>)];
    } on Object catch (e) {
      throw KmError(KmProblem.server, message: '$e');
    }
  }

  /// Gives the server this device's push token, `POST /devices/push-token` (the server's `PushTokenRequest`: `kind`
  /// `apns` or `unifiedpush`, and a token of 1 to 512 characters with no whitespace; for `unifiedpush`, `p256dh` and
  /// `auth` when the phone has the endpoint's keys). Answers 204.
  Future<void> registerPushToken(Uri server, String accessToken, KmPushToken push) async {
    await api.call(
      'POST',
      server,
      '/devices/push-token',
      token: accessToken,
      body: {'kind': push.kind, 'token': push.token, 'p256dh': ?push.keys?.p256dh, 'auth': ?push.keys?.auth},
    );
  }

  /// Takes this device's push token back, `DELETE /devices/push-token`. Answers 204, also when there was none.
  Future<void> unregisterPushToken(Uri server, String accessToken) async {
    await api.call('DELETE', server, '/devices/push-token', token: accessToken);
  }

  /// Ends [deviceId]'s session and deletes its key copy. A device the server no longer has is signed out already, so a
  /// loop over a list read earlier goes on past it.
  Future<void> signOutDevice(Uri server, String token, String deviceId) async {
    try {
      await api.call('POST', server, '/devices/sign-out', token: token, body: {'deviceId': deviceId});
    } on KmError catch (e) {
      if (e.status != 404 || e.slug != 'not-found') rethrow;
    }
  }

  // ─── Post-breach resilience (OPRF epoch re-key, passwordless) ──

  /// `POST /kem/v1/account/opaque-epoch/start`: starts lazy OPAQUE re-registration under the server's active epoch. Null when there is
  /// nothing to re-key (409 `opaque-epoch-current`: the record is under the active epoch already, or the account has no password).
  Future<({int epoch, Uint8List response, String ticket})?> opaqueEpochStart(Uri server, String token, Uint8List request) async {
    final Map<String, Object?> json;
    try {
      json = (await api.call('POST', server, '/account/opaque-epoch/start', token: token, body: {'request': b64urlEncode(request)}))!;
    } on KmError catch (e) {
      if (e.status == 409 && e.slug == 'opaque-epoch-current') return null;
      rethrow;
    }
    final epoch = asInt(json['epoch']);
    final response = json['response'];
    final ticket = json['ticket'];
    if (epoch == null || response is! String || ticket is! String) {
      throw const KmError(KmProblem.server, message: 'an opaque-epoch start answer');
    }
    return (epoch: epoch, response: _bytes(response), ticket: ticket);
  }

  /// `PUT /kem/v1/account/opaque-epoch/finish`: commits the re-keyed OPAQUE record and wrapped root key. [loginState] and [finalization]
  /// are the password proved again (a fresh OPAQUE login made after `start`, with the same DPoP key as this request); [proof] is a
  /// proof of the second step, required exactly when one is on, and never the password kind. The write ends every session of the
  /// account, this one included: the answer's `tokens` are this device's new ones (same DPoP key) and replace the old, or null when
  /// the device must sign in again. A 409 `opaque-epoch-current` or `account-changed` is thrown as it is.
  Future<({int epoch, KmGrant? tokens})> opaqueEpochFinish(
    Uri server,
    String token, {
    required String loginState,
    required Uint8List finalization,
    KmFreshProof? proof,
    required Uint8List upload,
    required Uint8List wrappedRootKey,
    required String ticket,
  }) async {
    final json = (await api.call(
      'PUT',
      server,
      '/account/opaque-epoch/finish',
      token: token,
      body: {
        'loginState': loginState,
        'finalization': b64urlEncode(finalization),
        'proof': ?await kmProofWire(proof),
        'upload': b64urlEncode(upload),
        'wrappedRootKey': b64urlEncode(wrappedRootKey),
        'ticket': ticket,
      },
    ))!;
    final epoch = asInt(json['epoch']);
    if (epoch == null) throw const KmError(KmProblem.server, message: 'an opaque-epoch finish answer');
    final tokens = json['tokens'];
    return (epoch: epoch, tokens: tokens is Map<String, Object?> ? _grant(tokens) : null);
  }

  /// `DELETE /kem/v1/account/password`: removes the master password (requires 2+ PRF passkeys and a current Recovery Kit).
  Future<KmGrant?> removePassword(Uri server, String token, Map<String, Object?> body) async {
    final json = (await api.call('DELETE', server, '/account/password', token: token, body: body))!;
    final tokens = json['tokens'];
    return tokens is Map<String, Object?> ? _grant(tokens) : null;
  }

  KmSignInAnswer _answer(Map<String, Object?> json) {
    try {
      return KmSignInAnswer.fromJson(json, _now);
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  KmGrant _grant(Map<String, Object?> json) {
    try {
      return KmGrant.fromJson(json, _now);
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  Uint8List _bytes(String text) {
    try {
      return b64urlDecode(text);
    } on MalformedException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }
}
