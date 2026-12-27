/// Making an account on a Klavidor Server, from a phone or the browser extension (`docs/crypto.md` "Master key" and
/// "The root key", and the web vault's `registerAccount`): the master key from the password, OPAQUE's registration in
/// two requests, a new root key wrapped under the password and the account's Secret Key, and the account's key pairs,
/// bundle and sealed private keys, all sent by `POST /kem/v1/accounts/register/finish`. The password goes nowhere but
/// into the key derivation, and the Secret Key only into it and into the copy sealed under the root key.
///
/// Every new account has a Secret Key, made on the device. The caller makes it, shows the person the Emergency Sheet
/// and has them type its last group (`KmSecretKeyV2.matchesLastGroup`) before registering, and keeps it once the
/// registration answered.
///
/// The server's policy decides who may register: with sign-ups closed (`signupsAllowed` false in `GET /config`) only an
/// address that holds an invitation token registers (a 403 otherwise), and a server that verifies new addresses holds
/// the account back until its mailed link is opened (`emailConfirmationRequired`), which [resendKmConfirmation] asks
/// again.
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../../../core/ids.dart';
import '../../../crypto/account/argon2id.dart';
import '../../../crypto/account/bundle.dart';
import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/keys.dart';
import '../../../crypto/account/kx1.dart';
import '../../../crypto/account/password_wrap.dart';
import '../../../crypto/account/private_keys.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../crypto/account/secret_key_copy.dart';
import '../../../crypto/account/sig1.dart';
import '../../../crypto/bytes.dart';
import '../../../models/json.dart';
import 'km_api.dart';
import 'km_password_rule.dart';
import 'km_signin.dart' show KmOpaque, OpaqueKmOpaque;

export 'km_password_rule.dart';

/// Why a registration stopped, as the sheet says it.
enum KmRegisterIssue {
  /// Sign-ups are closed and no invitation was given (403).
  signupsClosed,

  /// The address has an account already (409).
  accountExists,

  /// The server refused the body (400 or 422): an address it won't take, or a token that is no good.
  refused,

  /// The password is too short or too easy to guess ([kmNewPasswordAllowed]). Nothing was sent.
  weakPassword,
}

/// A registration that stopped for a reason the person can act on.
class KmRegisterError implements Exception {
  const KmRegisterError(this.issue, {this.sent = false});

  final KmRegisterIssue issue;

  /// The request that makes the account had gone out. It may have been sent twice, by a browser or a proxy, and this
  /// answer be to the second: the account may then be this one, so its Secret Key and its sheet are kept.
  final bool sent;

  @override
  String toString() => 'KmRegisterError(${issue.name})';
}

/// What the server answers a finished registration with.
typedef KmRegistered = ({String userId, bool admin, bool confirmationRequired});

/// What `GET /config` says about registering: whether sign-ups are open to anyone. A server that doesn't say is taken
/// as open: its registration answers 403 when it isn't.
Future<bool> kmSignupsOpen(KmApi api, Uri server) async {
  final config = await api.call('GET', server, '/config', proof: false);
  return config?['signupsAllowed'] != false;
}

/// A bundle, its signature and the sealed private keys of a new account, as a registration sends them.
Future<Map<String, Object?>> newKmAccountKeys(String accountId, Uint8List root, int keyVersion) async {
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

/// Registers an account on [server], with [secretKey] as its Secret Key. [strength] scores the password. [inviteToken] is the token of an invitation link, which lets an invited address
/// register while sign-ups are closed. Throws a [KmRegisterError] for the answers a person can act on, and the server's
/// [KmError] for the rest.
Future<KmRegistered> registerKmAccount({
  required KmApi api,
  required Uri server,
  required String email,
  required String name,
  required String password,
  required KmSecretKeyV2 secretKey,
  required KmPasswordStrength strength,
  String? inviteToken,
  KmOpaque? opaque,
  Argon2idRunner argon2 = isolateArgon2id,
  String Function()? newId,
}) async {
  final userId = (newId ?? newUuid)();
  final protocol = opaque ?? OpaqueKmOpaque();
  const settings = Argon2idSettings();
  final salt = randomBytes(Argon2idSettings.saltLength);
  final address = email.trim();
  if (!kmNewPasswordAllowed(password, strength: strength, userInputs: [address, name.trim(), server.host])) {
    throw const KmRegisterError(KmRegisterIssue.weakPassword);
  }
  final masterKey = await deriveMasterKey(password, salt, settings: settings, runner: argon2);
  Uint8List? exportKey;
  Uint8List? root;
  Uint8List? authSecret;
  try {
    authSecret = derive2skdAuthSecretV3(passwordKey: masterKey, secretKey: secretKey.bytes, salt: salt);
    final first = protocol.registerStart(authSecret);
    final started = await _guard(
      () => api.call(
        'POST',
        server,
        '/accounts/register/start',
        body: {'email': address, 'request': b64urlEncode(first.request), 'inviteToken': ?inviteToken},
        proof: false,
      ),
    );
    final response = started?['response'];
    if (response is! String) throw const KmError(KmProblem.server, message: 'a registration answer');
    // The server key this answer was made under, sent back so a finish under another one is refused
    final epoch = asInt(started?['opaqueEpoch']);
    final second = protocol.registerFinish(first.state, b64urlDecode(response));
    exportKey = second.exportKey;
    root = newRootKey();
    final wrapped = await wrapRootWithPasswordV3(
      passwordKey: masterKey,
      secretKey: secretKey.bytes,
      exportKey: exportKey,
      accountId: uuidBytes(userId),
      keyVersion: 1,
      rootKey: root,
    );
    // A server that doesn't list the feature refuses the member: it keeps no copy, and the person types the key
    final features = (await api.call('GET', server, '/config', proof: false))?['features'];
    final sealedSecretKey = features is List<Object?> && features.contains('secret-key')
        ? await sealSecretKey(rootKey: root, accountId: uuidBytes(userId), keyVersion: 1, secretKey: secretKey)
        : null;
    final done = await _guard(
      () async => api.call(
        'POST',
        server,
        '/accounts/register/finish',
        body: {
          'userId': userId,
          'email': address,
          if (name.trim().isNotEmpty) 'name': name.trim(),
          'upload': b64urlEncode(second.upload),
          'kdf': {
            'memoryKib': settings.memoryKiB,
            'iterations': settings.iterations,
            'parallelism': settings.parallelism,
            'salt': b64urlEncode(salt),
          },
          ...await newKmAccountKeys(userId, root!, 1),
          'wrappedRootKey': b64urlEncode(wrapped),
          'secretKeyVersion': 2,
          if (sealedSecretKey != null) 'sealedSecretKey': b64urlEncode(sealedSecretKey),
          'inviteToken': ?inviteToken,
          // Only when the server named it: an older one refuses a field it doesn't know
          'opaqueEpoch': ?epoch,
        },
        proof: false,
      ),
      sent: true,
    );
    return (
      userId: (done?['userId'] as String?) ?? userId,
      admin: done?['admin'] == true,
      confirmationRequired: done?['emailConfirmationRequired'] == true,
    );
  } finally {
    wipe(masterKey);
    if (authSecret != null) wipe(authSecret);
    if (exportKey != null) wipe(exportKey);
    if (root != null) wipe(root);
  }
}

/// Mails a new confirmation link to a new account's address (`POST /accounts/confirm-email/resend`). The server answers
/// 202 whatever the address is, so it says nothing about who has an account.
Future<void> resendKmConfirmation(KmApi api, Uri server, String email) async {
  await api.call('POST', server, '/accounts/confirm-email/resend', body: {'email': email.trim()}, proof: false);
}

Future<T> _guard<T>(Future<T> Function() request, {bool sent = false}) async {
  try {
    return await request();
  } on KmError catch (e) {
    final issue = switch (e.status) {
      403 => KmRegisterIssue.signupsClosed,
      409 => KmRegisterIssue.accountExists,
      400 || 422 => KmRegisterIssue.refused,
      _ => null,
    };
    if (issue == null || e.problem == KmProblem.rateLimited) rethrow;
    throw KmRegisterError(issue, sent: sent);
  }
}
