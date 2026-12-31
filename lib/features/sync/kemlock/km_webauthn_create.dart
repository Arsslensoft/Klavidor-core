/// Adding a security key or an account passkey from a client that is not a page of the server (the phone app, the browser
/// extension): WebAuthn binds a new credential to the origin of the page that makes it, so the server's own connector page,
/// `GET /kem/v1/webauthn` with `mode=create`, makes it, in the system's auth session, and hands `{state, credential, prf?}` back
/// to an address the page allows. The app's is `kemlock://sso`, the page answers it in the QUERY (`?epk=&result=&state=`), the callback
/// the native sheets already read for single sign-on; the extension's gets the fragment (`docs/self-hosting.md` of the server).
///
/// On Android any app can claim the `kemlock` scheme and so read that callback, and the answer holds the attestation and the PRF
/// output that opens the vault. So the answer is SEALED: the app makes a one-time ECDH P-256 key pair per request ([KmConnectorKey]),
/// puts its public key in the request (`rk`), and the page, which refuses the app's callback without it, encrypts the whole answer to
/// it: ECDH P-256 of the page's one-time key (`epk`, sent in the clear) and `rk`, HKDF-SHA-256 with salt `epk || rk` and info
/// `kemlock-webauthn-result-v1`, AES-256-GCM with the `state` as additional data, `result` being the 12-byte nonce and the ciphertext
/// with its tag. Only this app opens it; another app that reads the callback holds `epk`, a sealed blob and the state, nothing more.
///
/// P-256 alone would not hold against a quantum computer and a callback that was kept, so a server that lists
/// [kmConnectorSeal2Feature] is asked for the second seal: the request also names `v=2` and `rs`, 32 random bytes that only the
/// fragment holds, the HKDF input is the ECDH secret followed by them, the info is `kemlock-webauthn-result-v2`, and the answer says
/// `v=2`. A request for the second seal takes no other answer. A server without the feature is asked as before.
///
/// - [kmCreationAddress] is the page's address for a request, and [kmReadCreationAnswer] opens what comes back to a callback.
/// - [KmPasskeyCreator] is what a client implements: open the address, wait for the callback, and read it.
/// - [KmWebauthnEnrol] runs the routes: for a security key `POST /account/two-factor/webauthn` (options) then `.../confirm`, for a
///   passkey `POST /account/passkeys/options` then `POST /account/passkeys`, with the PRF wrap of the root key when the authenticator
///   gave a PRF output. The wrap takes the account's Secret Key too: without one, or on a server that lists no `prf-wrap-2`, no PRF
///   is asked and the passkey only signs in. The PRF output is wiped as soon as it has wrapped the key, and it is never in the
///   credential that is sent.
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';
import 'dart:typed_data';

import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/prf_wrap.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../crypto/account/secret_key_copy.dart';
import '../../../crypto/aes_gcm.dart';
import '../../../crypto/bytes.dart';
import '../../../crypto/hkdf.dart';
import '../../../crypto/p256.dart';
import '../../../models/json.dart';
import 'km_account.dart';
import 'km_api.dart';
import 'km_auth_api.dart' show KmAuthApi;
import 'km_fresh_proof.dart';
import 'km_marks.dart';
import 'km_passkey.dart' show kmPrfCopy;
import 'km_signin.dart' show KmSecretKeyNotice;
import 'km_two_step_api.dart';

/// The connector page's path on the server.
const kmConnectorPath = '/kem/v1/webauthn';

/// The app's callback, which the page accepts as exact text.
const kmConnectorCallback = 'kemlock://sso';

/// What the connector page's answer is sealed under (HKDF info).
const kmConnectorSealInfo = 'kemlock-webauthn-result-v1';

/// What the second seal is under (HKDF info): the ECDH secret followed by the request's one-time secret.
const kmConnectorSealInfo2 = 'kemlock-webauthn-result-v2';

/// What a server lists when its connector page takes the second seal.
const kmConnectorSeal2Feature = 'webauthn-seal-2';

/// One request's one-time key pair for the page's sealed answer, and its one-time secret when the answer is to be under the second
/// seal. The private half stays here: make one per request, give it to [kmCreationAddress], open the answer with
/// [kmReadCreationAnswer], then [wipeKey] it.
class KmConnectorKey {
  /// [seal2] for a server that lists [kmConnectorSeal2Feature].
  KmConnectorKey({bool seal2 = false}) : _pair = newP256KeyPair(), _secret = seal2 ? randomBytes(32) : null;

  /// A key from a given pair and secret, for tests that know what the page would have sealed to.
  KmConnectorKey.fromPair(P256KeyPair pair, {this._secret}) : _pair = pair;

  final P256KeyPair _pair;

  /// The second seal's secret (`rs`); null for the first seal.
  final Uint8List? _secret;

  /// Whether the answer must be under the second seal.
  bool get seal2 => _secret != null;

  /// The public key as the page takes it in `rk`: base64url of the 65-byte uncompressed point.
  String get publicText => b64urlEncode(_pair.point);

  /// The secret as the page takes it in `rs`, base64url; null for the first seal. It goes in the address's fragment and nowhere else.
  String? get secretText {
    final secret = _secret;
    return secret == null ? null : b64urlEncode(secret);
  }

  /// The answer the page sealed to this key (`epk`, and `result` as nonce then ciphertext and tag, both base64url) for [state], or a
  /// [KmWebauthnError] when it does not open: not sealed to this key, for another request, or changed on the way.
  Future<Uint8List> open(String epk, String result, String state) async {
    Uint8List? shared;
    Uint8List? material;
    Uint8List? key;
    try {
      final point = b64urlDecode(epk);
      final sealed = b64urlDecode(result);
      // A nonce, and at least the tag after it
      if (point.length != 65 || point[0] != 4 || sealed.length < 12 + 16) {
        throw const KmWebauthnError(KmWebauthnIssue.failed, 'a malformed sealed answer');
      }
      shared = p256SharedSecret(_pair.d, point);
      final secret = _secret;
      material = secret == null ? shared : concatBytes([shared, secret]);
      key = hkdfSha256(
        material,
        salt: concatBytes([point, _pair.point]),
        info: utf8.encode(secret == null ? kmConnectorSealInfo : kmConnectorSealInfo2),
      );
      return await aesGcmDecrypt(key, sealed.sublist(0, 12), sealed.sublist(12), aad: utf8.encode(state));
    } on KmWebauthnError {
      rethrow;
    } catch (_) {
      throw const KmWebauthnError(KmWebauthnIssue.failed, 'the answer did not open');
    } finally {
      if (shared != null) wipe(shared);
      if (material != null) wipe(material);
      if (key != null) wipe(key);
    }
  }

  /// Forgets the private half and the secret.
  void wipeKey() {
    wipe(_pair.d);
    final secret = _secret;
    if (secret != null) wipe(secret);
  }
}

/// A credential the connector page made: `PublicKeyCredential.toJSON()` of it, and the PRF output when asked for and given.
typedef KmNewCredential = ({Map<String, Object?> credential, Uint8List? prfOutput});

/// Why making a credential stopped, other than the person dismissing the prompt.
enum KmWebauthnIssue {
  /// The page or the authenticator can't do it here (no security key reachable, no passkey provider).
  unavailable,

  /// The page refused the request (options for another relying party, a mode it does not know).
  invalid,

  /// The page answered with an assertion or nothing that is a new credential, or in the clear: a server whose connector page can't
  /// make credentials, or seal its answer, yet.
  connectorOld,

  /// The authenticator already holds a credential for this account (the page's `exists`: the creation options excluded it).
  exists,

  /// The callback was not this request's own, or was not an answer.
  failed,
}

class KmWebauthnError implements Exception {
  const KmWebauthnError(this.issue, [this.detail]);

  final KmWebauthnIssue issue;
  final String? detail;

  @override
  String toString() => 'KmWebauthnError(${issue.name}${detail != null ? ': $detail' : ''})';
}

/// Opens the connector page for [asked] and returns the credential it made, or null when the person dismissed the prompt or closed
/// the sheet. [seal2] when the server lists [kmConnectorSeal2Feature]: the request asks for the second seal, and only an answer under
/// it is taken. Throws a [KmWebauthnError].
abstract interface class KmPasskeyCreator {
  Future<KmNewCredential?> create(Map<String, Object?> options, Uri server, {required bool prf, required bool seal2});
}

String _text(List<int> bytes) => b64urlEncode(bytes);

/// Where the server's signed options travel beside the options a creator is given.
const _connector = 'connector';

/// The connector page's address for making a credential from [options] (the server's `PublicKeyCredentialCreationOptions`, binary
/// values base64url, with or without a `publicKey` wrapper). The request is in the fragment, which no server sees. [prf] false asks for
/// a security key (`prf=0`), true for a passkey that may open the vault. The page answers [redirect], the app's `kemlock://sso`, sealed
/// to [key]'s public half (`rk`), without which the page does nothing for that address, and, for a [key] made for the second seal,
/// to its secret too (`v=2`, `rs`). The address then holds a secret: never log it or put it in an error.
///
/// Options the server signed for the page (the `connector` member [KmWebauthnEnrol] adds beside them) are sent exactly as signed, with
/// their signature (`sig`): the page takes no others, and only for five minutes.
Uri kmCreationAddress(
  Uri server,
  Map<String, Object?> options,
  String state, {
  required bool prf,
  required KmConnectorKey key,
  String redirect = kmConnectorCallback,
}) {
  if (server.scheme != 'https' || server.host.isEmpty) throw const KmError(KmProblem.insecure);
  final inner = options['publicKey'] is Map<String, Object?> ? options['publicKey']! as Map<String, Object?> : options;
  final signed = options[_connector];
  final (String encoded, String? signature) = switch (signed) {
    {'options': final String options, 'signature': final String signature} => (options, signature),
    _ => (_text(utf8.encode(jsonEncode({...inner, 'timeout': 120000}))), null),
  };
  final secret = key.secretText;
  final fragment = Uri(
    queryParameters: {
      'options': encoded,
      'sig': ?signature,
      'state': state,
      'redirect': redirect,
      'rk': key.publicText,
      if (secret != null) ...{'v': '2', 'rs': secret},
      'mode': 'create',
      if (!prf) 'prf': '0',
    },
  ).query;
  return Uri.parse('${server.origin}$kmConnectorPath#$fragment');
}

/// What the callback [redirect] carries for the request that made [state] and [key]: the credential and PRF output, null when the
/// person cancelled on the page. The answer is opened with [key] (it is sealed, see above). A redirect that is not for [state] (in the
/// query and in the answer), is not sealed to [key] (a page too old to seal, or to seal as [key] asked, throws
/// [KmWebauthnIssue.connectorOld]), or is not an answer, throws.
Future<KmNewCredential?> kmReadCreationAnswer(Uri redirect, String state, KmConnectorKey key) async {
  bool same(String? got) => constantTimeEquals(Uint8List.fromList(utf8.encode(got ?? '')), Uint8List.fromList(utf8.encode(state)));
  if (!same(redirect.queryParameters['state'])) throw const KmWebauthnError(KmWebauthnIssue.failed, 'the callback is for another request');
  final result = redirect.queryParameters['result'];
  if (result == null || result.isEmpty) throw const KmWebauthnError(KmWebauthnIssue.failed, 'no answer');
  final epk = redirect.queryParameters['epk'];
  // A page that does not seal ignored `rk` and answered in the clear: nothing in that is trusted or read
  if (epk == null || epk.isEmpty) throw const KmWebauthnError(KmWebauthnIssue.connectorOld, 'an answer that is not sealed');
  // Only the seal the request asked for is read: never the first in place of the second
  final version = redirect.queryParameters['v'];
  if (version != (key.seal2 ? '2' : null)) {
    throw KmWebauthnError(version == null ? KmWebauthnIssue.connectorOld : KmWebauthnIssue.failed, 'an answer under another seal');
  }
  final plain = await key.open(epk, result, state);
  final Object? body;
  try {
    body = jsonDecode(utf8.decode(plain));
  } on FormatException {
    throw const KmWebauthnError(KmWebauthnIssue.failed, 'an unreadable answer');
  }
  if (body is! Map<String, Object?> || !same(body['state'] is String ? body['state']! as String : '')) {
    throw const KmWebauthnError(KmWebauthnIssue.failed, 'an answer for another request');
  }
  final error = body['error'];
  if (error is String) {
    return switch (error) {
      'cancelled' => null,
      'invalid' => throw const KmWebauthnError(KmWebauthnIssue.invalid),
      'unavailable' => throw const KmWebauthnError(KmWebauthnIssue.unavailable),
      'exists' => throw const KmWebauthnError(KmWebauthnIssue.exists),
      _ => throw KmWebauthnError(KmWebauthnIssue.failed, error),
    };
  }
  final credential = body['credential'];
  final response = credential is Map<String, Object?> ? credential['response'] : null;
  // An assertion is what a connector page of before this feature answers: no credential to store in it
  if (credential is! Map<String, Object?> ||
      credential['rawId'] is! String ||
      response is! Map<String, Object?> ||
      response['attestationObject'] is! String ||
      response['clientDataJSON'] is! String) {
    throw const KmWebauthnError(KmWebauthnIssue.connectorOld);
  }
  final prf = body['prf'];
  Uint8List? output;
  if (prf is String) {
    try {
      output = b64urlDecode(prf);
    } on FormatException {
      throw const KmWebauthnError(KmWebauthnIssue.failed, 'an unreadable PRF output');
    }
  }
  return (credential: credential, prfOutput: output);
}

/// Adds a security key or an account passkey to the open account, over [connection] and the opened [account] (whose root key a
/// passkey's PRF output wraps).
class KmWebauthnEnrol {
  KmWebauthnEnrol({required this.connection, required this.account, required this.creator, this.secretKey, this.marks});

  final KmConnection connection;
  final KmAccount account;

  /// The account's Secret Key. Without it a passkey is added with no copy of the root key: an account that has none
  /// gets one first (a password change that adds it, or `KmAccountChanges.saveSecretKeyCopy` for one with no password).
  final KmSecretKeyV2? secretKey;
  final KmPasskeyCreator creator;

  /// Where a passkey that got a copy of the root key is noted, so that an older copy of it is not opened later.
  final KmMarks? marks;

  KmSecretKeyNotice? _secretKeyNotice;

  /// After [addPasskey]: why no copy was made, when the server's sealed copy says [secretKey] may not be the account's, or
  /// the account's keys were replaced since this vault was opened.
  KmSecretKeyNotice? get secretKeyNotice => _secretKeyNotice;

  /// Whether a copy of the root key may be made with [key]: the server's sealed copy, when it has one, is of that key,
  /// and the account's keys are still of this version.
  Future<bool> _mayCopy(KmSecretKeyV2 key) async {
    final material = await connection.call((token) => KmAuthApi(connection.api).accountKeys(connection.server, token));
    if (material.keyVersion != account.keyVersion) {
      _secretKeyNotice = KmSecretKeyNotice.otherKeyVersion;
      return false;
    }
    final sealed = material.sealedSecretKey;
    if (sealed == null) return true;
    final KmSecretKeyV2 copy;
    try {
      copy = await openSecretKey(
        rootKey: account.rootKey,
        accountId: uuidBytes(account.accountId),
        keyVersion: account.keyVersion,
        sealed: sealed,
      );
    } on CorruptedException {
      _secretKeyNotice = KmSecretKeyNotice.copyUnreadable;
      return false;
    } on MalformedException {
      _secretKeyNotice = KmSecretKeyNotice.copyUnreadable;
      return false;
    }
    final same = copy == key;
    copy.wipeKey();
    if (!same) _secretKeyNotice = KmSecretKeyNotice.copyDiffers;
    return same;
  }

  /// What the server lists, read before the page is opened: which seal to ask for is never guessed, so a server that can't say
  /// opens no page.
  Future<List<String>> _features() async => (await connection.api.config(connection.server)).features;

  Future<Map<String, Object?>> _call(String method, String route, {Object? body}) async {
    final json = await connection.call(
      (token) => connection.api.call(method, connection.server, route, token: token, body: body),
      // A password proof is a one-time login state: a 401 for it is not a token to renew and ask again
      replay: !kmCarriesLoginState(body),
    );
    return json ?? (throw const KmError(KmProblem.server, message: 'an answer with no body'));
  }

  Map<String, Object?> _optionsOf(Map<String, Object?> answer) {
    final options = answer['options'];
    if (options is! Map<String, Object?>) throw const KmError(KmProblem.server, message: 'an answer with no options');
    final signed = answer[_connector];
    return signed == null ? options : {...options, _connector: signed};
  }

  /// Makes a security key and turns it on as a second step. [proof] is the fresh proof, always (the password while no second step is
  /// on, else an authenticator code, the mailed code, the recovery code or a key's answer); only an account with nothing to prove
  /// with may leave it out. It is resolved after the key was touched, so give a [KmFreshProof.later] for a password proof, whose login
  /// state is short-lived. Returns the account's keys afterwards. Null when the person dismissed the prompt: nothing was stored.
  Future<List<KmSecurityKey>?> addSecurityKey(String name, {KmFreshProof? proof}) async {
    const factor = '/account/two-factor/webauthn';
    final options = _optionsOf(await _call('POST', factor));
    final seal2 = (await _features()).contains(kmConnectorSeal2Feature);
    final made = await creator.create(options, connection.server, prf: false, seal2: seal2);
    if (made == null) return null;
    // A security key needs no PRF output: if the page gave one, it goes nowhere
    final unused = made.prfOutput;
    if (unused != null) wipe(unused);
    final answer = await _call(
      'POST',
      '$factor/confirm',
      body: {'name': name.trim(), 'credential': kmCredentialWithoutPrfResults(made.credential), 'proof': ?await kmProofWire(proof)},
    );
    final keys = answer['keys'];
    return [
      if (keys is List<Object?>)
        for (final key in keys.whereType<Map<String, Object?>>()) KmSecurityKey(slot: asInt(key['id']) ?? 0, name: asString(key['name'])),
    ];
  }

  /// Makes a passkey and stores it. With a [secretKey] and a server that lists `prf-wrap-2`, an authenticator that gives a PRF output
  /// also stores a wrap of the open account's root key, which opens the vault at sign-in; otherwise the passkey only proves who is
  /// asking. Null when the person dismissed the
  /// prompt. [proof] is the fresh proof, always, as for [addSecurityKey], and is resolved after the PRF wrap is made, right before the
  /// request; a wrong one leaves the registration alive for five minutes, so a caller may ask again with a new proof.
  Future<KmPasskeyRow?> addPasskey(String name, {KmFreshProof? proof}) async {
    const passkeys = '/account/passkeys';
    final options = _optionsOf(await _call('POST', '$passkeys/options'));
    final key = secretKey;
    _secretKeyNotice = null;
    final features = await _features();
    final copies = key != null && features.contains('prf-wrap-2') && await _mayCopy(key);
    final made = await creator.create(options, connection.server, prf: copies, seal2: features.contains(kmConnectorSeal2Feature));
    if (made == null) return null;
    final output = made.prfOutput;
    try {
      Map<String, Object?>? prf;
      final rawId = made.credential['rawId'];
      if (copies && output != null && output.length == prfOutputLength && rawId is String) {
        prf = await kmPrfCopy(account: account, prfOutput: output, credentialId: b64urlDecode(rawId), secretKey: key);
      }
      final answer = await _call(
        'POST',
        passkeys,
        body: {
          'name': name.trim(),
          'credential': kmCredentialWithoutPrfResults(made.credential),
          'prf': ?prf,
          'proof': ?await kmProofWire(proof),
        },
      );
      if (prf != null) await marks?.notePrfWrap2(b64urlDecode(rawId! as String));
      return KmPasskeyRow.fromJson(answer);
    } finally {
      if (output != null) wipe(output);
    }
  }
}
