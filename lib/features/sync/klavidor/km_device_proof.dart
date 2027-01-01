/// The second device key (`docs/crypto.md` of Klavidor Server, "Device proofs: DPoP and the second device key"): an
/// ML-DSA-87 key that signs beside the DPoP proof wherever the first key alone would start or renew a session, or hand
/// the vault to another device. P-256 and Ed25519 are what a quantum computer would break.
///
/// - [kmDeviceProofMessage] is what it signs: the purpose, the DPoP proof of the very request and the subject.
/// - [kmDeviceProofAsk] is the one table of the routes that take it.
/// - [KmSecondKeyStore] is where a client keeps the key of one DPoP key; it goes in [KmDpop.second].
/// - [kmSendWithDeviceProof] sends such a request and does what each of the server's answers asks, each at most once.
/// - A session remembers the hash of the key the server last took ([kmWithSecondKey]). If that key is then gone, the
///   session is over ([kmDeviceKeyLost]): the person signs in again, with both keys new.
///
/// `KmApi` does all of this for a [KmDpop] that has a store, and only with a server whose config lists
/// [kmDeviceProofFeature]. Pure Dart, no Flutter.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import '../../../crypto/account/encoding.dart';
import '../../../crypto/bytes.dart' show randomBytes;
import '../../../crypto/keccak.dart';
import '../../../crypto/ml_dsa_provider.dart';
import 'km_api.dart' show KmError, KmProblem, KmProofs;
import 'km_device_key.dart';
import 'km_dpop.dart';
import 'km_session.dart';

/// The server feature, and what a client that does this names in `clientFeatures`.
const kmDeviceProofFeature = 'device-proof-2';

/// The server has a second key for this device and no proof came. The session goes on.
const kmDeviceProofRequired = 'device-proof-required';

/// The signature didn't verify.
const kmDeviceProofInvalid = 'device-proof-invalid';

/// A valid proof by another key than the server holds.
const kmDeviceProofMismatch = 'device-proof-mismatch';

/// The `reason` of the `sessionEnded` [KmError] when a device key is gone: the person signs in again.
const kmDeviceKeyLost = 'device-key-lost';

/// The slug of the [KmError] when the second key can't sign just now. The session stands: try later.
const kmDeviceKeyBusy = 'device-key-busy';

/// The slug of the [KmError] when it could not sign [kmDeviceKeyBusyTries] times in a row: a new sign-in, which makes a
/// new key, is offered. The session stands.
const kmDeviceKeyStuck = 'device-key-stuck';

/// How many times in a row a busy key is only tried again later.
const kmDeviceKeyBusyTries = 5;

/// The member of a session ([KmSession.extra]) that holds the hash of the second key the server last answered tokens to.
const kmSecondKeyMember = 'secondKey';

const _label = 'kemlock/v1/device-proof';

/// What a signature of the second key is for.
enum KmDeviceProofPurpose {
  signIn(1),
  refresh(2),
  deviceKeySignIn(3),
  approval(4);

  const KmDeviceProofPurpose(this.number);

  /// The byte the signed message carries.
  final int number;
}

/// The 88 bytes a second key signs: the label, the purpose, SHA3-256 of the DPoP proof as sent and SHA3-256 of the
/// [subject]'s raw bytes.
Uint8List kmDeviceProofMessage(KmDeviceProofPurpose purpose, String dpopProof, List<int> subject) =>
    Uint8List.fromList([...ascii.encode(_label), purpose.number, ...sha3_256(ascii.encode(dpopProof)), ...sha3_256(subject)]);

/// What the server stores of a second key: SHA3-256 of its public half, base64url here.
String kmSecondKeyHash(List<int> publicKey) => b64urlEncode(sha3_256(publicKey));

/// An ML-DSA-87 key that signs beside a DPoP key, wherever it lives.
abstract interface class KmPqDeviceKey {
  /// The public key, the raw 2592 bytes of FIPS 204.
  Future<Uint8List> publicKey();

  /// A signature of [message] (4627 bytes), pure ML-DSA-87 with an empty context.
  Future<Uint8List> sign(Uint8List message);

  /// One of [DeviceKeyProtection].
  String get protection;
}

/// A second key from its 32-byte seed, signed with by [mlDsa]. The seed is only as safe as where the client keeps it.
class KmSoftwarePqDeviceKey implements KmPqDeviceKey {
  KmSoftwarePqDeviceKey(this.seed, {this.protection = DeviceKeyProtection.software}) {
    if (seed.length != seedLength) throw const MalformedException('a second key seed is 32 bytes');
  }

  static const seedLength = 32;

  /// A new seed from the platform's secure random source.
  static Uint8List newSeed() => randomBytes(seedLength);

  final Uint8List seed;

  @override
  final String protection;

  var _wiped = false;

  /// Overwrites the seed, once the key has signed what it was opened for. It signs nothing after that.
  void wipe() {
    _wiped = true;
    seed.fillRange(0, seed.length, 0);
  }

  Uint8List? _public;

  @override
  Future<Uint8List> publicKey() async => _public ??= mlDsa.publicKeyFromSeed(MlDsaLevel.l87, _whole());

  @override
  Future<Uint8List> sign(Uint8List message) async => mlDsa.sign(MlDsaLevel.l87, _whole(), message);

  Uint8List _whole() => _wiped ? (throw StateError('the second key was wiped')) : seed;
}

/// The second key of one DPoP key, as a client stores it. All that shares the DPoP key (tabs, isolates, connections)
/// shares this one, and it is deleted with the DPoP key.
abstract interface class KmSecondKeyStore {
  /// The stored key; null when there is none, or it is gone for good. Throws [KmSecondKeyBusy] when it can't be used
  /// just now.
  Future<KmPqDeviceKey?> read();

  /// The stored key, or else a new one, saved before it is answered so that nothing is sent of a key that isn't kept:
  /// the first one saved wins, and what is answered is what is stored. Null when none can be saved. Throws
  /// [KmSecondKeyBusy] as [read] does.
  Future<KmPqDeviceKey?> readOrMake();
}

/// The second key can't be read or used just now: the phone is locked, or its security chip is busy.
class KmSecondKeyBusy implements Exception {
  const KmSecondKeyBusy([this.message]);

  final String? message;

  @override
  String toString() => 'KmSecondKeyBusy(${message ?? ''})';
}

/// The key is there no longer: found out when it was asked to sign. An enrolled device signs in again.
class KmSecondKeyGone implements Exception {
  const KmSecondKeyGone([this.message]);

  final String? message;

  @override
  String toString() => 'KmSecondKeyGone(${message ?? ''})';
}

/// What a request asks of the second key: the purpose, and the raw bytes of its subject.
typedef KmDeviceProofAsk = ({KmDeviceProofPurpose purpose, Uint8List subject});

/// The routes that end a step of a sign-in, and the member of the body that holds the subject.
const _signInRoutes = <String, List<String>>{
  '/kem/v1/auth/opaque/finish': ['loginState'],
  '/kem/v2/auth/login/finish': ['loginStateToken', 'loginState'],
  '/kem/v2/auth/sign-in/finish': ['loginState'],
  '/kem/v1/auth/passkey/verify': ['challenge'],
  '/kem/v1/auth/sso/finish': ['code'],
  '/kem/v1/auth/device/verify': ['challenge'],
  '/kem/v1/auth/two-factor': ['challenge'],
  '/kem/v1/auth/two-factor/email': ['challenge'],
  '/kem/v1/auth/two-factor/webauthn': ['challenge'],
  '/kem/v1/auth/two-factor/recovery': ['challenge'],
};

final _approvalRoute = RegExp(r'^/kem/v1/devices/approvals/([^/]+)$');

/// What a [method] request to [route] (from `/kem/`) with [body] asks of the second key; null when it takes no proof.
/// Every subject is the decoded bytes, never the text.
KmDeviceProofAsk? kmDeviceProofAsk(String method, String route, Object? body) {
  if (method != 'POST' || body is! Map<String, Object?>) return null;
  KmDeviceProofAsk? ask(KmDeviceProofPurpose purpose, List<String> members) {
    for (final member in members) {
      final subject = _decoded(body[member]);
      if (subject != null) return (purpose: purpose, subject: subject);
    }
    return null;
  }

  if (_signInRoutes[route] case final members?) return ask(KmDeviceProofPurpose.signIn, members);
  if (route == '/kem/v1/auth/token') return ask(KmDeviceProofPurpose.refresh, const ['refreshToken']);
  if (route == '/kem/v1/auth/device-key/verify') return ask(KmDeviceProofPurpose.deviceKeySignIn, const ['challenge']);
  final approval = _approvalRoute.firstMatch(route);
  final sealed = _decoded(body['sealedKey']);
  if (approval == null || body['decision'] != 'approve' || sealed == null) return null;
  try {
    final id = uuidBytes(approval[1]!.toLowerCase());
    return (purpose: KmDeviceProofPurpose.approval, subject: Uint8List.fromList([...id, ...sealed]));
  } on MalformedException {
    return null;
  }
}

Uint8List? _decoded(Object? value) {
  if (value is! String || value.isEmpty) return null;
  try {
    return b64urlDecode(value);
  } on MalformedException {
    return null;
  }
}

/// Tells [proofs] which second key [session] was enrolled with, so that a key that is gone or replaced is noticed
/// before anything is sent.
void kmKnowSecondKey(KmProofs? proofs, KmSession session) {
  final hash = session.extra[kmSecondKeyMember];
  if (proofs is KmDpop && hash is String) proofs.secondKeyHash = hash;
}

/// [session] with the hash of the second key the server answered tokens to ([KmDpop.secondKeyHash]), to be saved with
/// it.
KmSession kmWithSecondKey(KmSession session, KmProofs? proofs) {
  final hash = proofs is KmDpop ? proofs.secondKeyHash : null;
  if (hash == null || session.extra[kmSecondKeyMember] == hash) return session;
  return KmSession(
    userId: session.userId,
    deviceId: session.deviceId,
    tokens: session.tokens,
    deviceKey: session.deviceKey,
    extra: {...session.extra, kmSecondKeyMember: hash},
  );
}

KmError _lost() => const KmError(KmProblem.sessionEnded, reason: kmDeviceKeyLost);

/// How often in a row each DPoP key's second key could not sign, by the DPoP public key.
final _busyRuns = <String, int>{};

KmError _busy(KmDpop dpop) {
  final who = '${dpop.key.publicJwk['x']}';
  final runs = _busyRuns[who] = (_busyRuns[who] ?? 0) + 1;
  final slug = runs < kmDeviceKeyBusyTries ? kmDeviceKeyBusy : kmDeviceKeyStuck;
  return KmError(KmProblem.server, slug: slug, message: 'the device key can not be used just now');
}

/// The keys [_store] opened for one request, so that their seeds are wiped after it.
class _OpenedKeys implements KmSecondKeyStore {
  _OpenedKeys(this._store);

  final KmSecondKeyStore _store;
  final _keys = <KmPqDeviceKey>[];

  @override
  Future<KmPqDeviceKey?> read() async => _kept(await _store.read());

  @override
  Future<KmPqDeviceKey?> readOrMake() async => _kept(await _store.readOrMake());

  KmPqDeviceKey? _kept(KmPqDeviceKey? key) {
    if (key != null) _keys.add(key);
    return key;
  }

  void wipe() {
    for (final key in _keys) {
      if (key is KmSoftwarePqDeviceKey) key.wipe();
    }
  }
}

/// Sends one request of a route that takes the second proof. [listed] says whether the server's config lists the
/// feature, read again with `reread`. [send] sends the request once; what it is given makes the members to add to the
/// body from the DPoP proof of that very sending, and is null to send none.
///
/// Each repeat happens at most once, and no repeat starts another round. A refusal about the second proof is thrown
/// as a `server` [KmError] with status 401 and its slug, never as `auth`: the session and the password are not what was
/// refused.
Future<http.Response> kmSendWithDeviceProof(
  KmDpop dpop,
  KmSecondKeyStore store,
  KmDeviceProofAsk ask, {
  required Future<bool> Function({bool reread}) listed,
  required Future<http.Response> Function(Future<Map<String, Object?>> Function(String dpopProof)? second) send,
}) async {
  final opened = _OpenedKeys(store);
  try {
    return await _sendProven(dpop, opened, ask, listed: listed, send: send);
  } finally {
    opened.wipe();
  }
}

Future<http.Response> _sendProven(
  KmDpop dpop,
  KmSecondKeyStore store,
  KmDeviceProofAsk ask, {
  required Future<bool> Function({bool reread}) listed,
  required Future<http.Response> Function(Future<Map<String, Object?>> Function(String dpopProof)? second) send,
}) async {
  final purpose = ask.purpose;
  // The hash of the key the last sending carried a proof of
  String? sent;
  // Whether the server said it holds a second key for this device
  var required = false;

  Future<http.Response> attempt(KmPqDeviceKey? key) {
    sent = null;
    if (key == null) return send(null);
    return send((dpopProof) async {
      try {
        final publicKey = await key.publicKey();
        final signature = await key.sign(kmDeviceProofMessage(purpose, dpopProof, ask.subject));
        sent = kmSecondKeyHash(publicKey);
        _busyRuns.remove('${dpop.key.publicJwk['x']}');
        return {
          'deviceProof': {'publicKey': b64urlEncode(publicKey), 'signature': b64urlEncode(signature)},
        };
      } on KmSecondKeyGone {
        // The same as a key that can't be opened: an enrolled device signs in again, any other sends no proof
        if (purpose != KmDeviceProofPurpose.signIn && (required || dpop.secondKeyHash != null)) throw _lost();
        return const <String, Object?>{};
      } catch (error) {
        // A sign-in without it lowers the device to one key and ends nothing; a refresh is never sent without a proof
        // because the signing failed
        final optional = purpose == KmDeviceProofPurpose.signIn || (purpose != KmDeviceProofPurpose.refresh && dpop.secondKeyHash == null);
        if (optional) return const <String, Object?>{};
        throw _busy(dpop);
      }
    });
  }

  var key = await listed() ? await _keyFor(dpop, store, purpose) : null;
  var response = await attempt(key);
  var changedMind = false;
  var signedAgain = false;
  while (true) {
    final status = response.statusCode;
    final slug = _slugOf(response);
    if (status == 400 && slug == 'invalid-request' && sent != null && !changedMind) {
      // A server that doesn't know the member, such as one put back to an older version
      changedMind = true;
      await listed(reread: true);
      response = await attempt(key = null);
    } else if (status == 401 && slug == kmDeviceProofRequired && sent == null && !changedMind && await listed(reread: true)) {
      changedMind = true;
      final KmPqDeviceKey? held;
      try {
        held = await store.read();
      } on KmSecondKeyBusy {
        throw _busy(dpop);
      }
      // The server has a key and this device has none: any new one would be refused
      if (held == null) throw _lost();
      required = true;
      response = await attempt(key = held);
    } else if (status == 401 && slug == kmDeviceProofInvalid && sent != null && !signedAgain) {
      signedAgain = true;
      response = await attempt(key);
    } else {
      break;
    }
  }

  final slug = _slugOf(response);
  if (response.statusCode == 401 && (slug == kmDeviceProofRequired || slug == kmDeviceProofInvalid || slug == kmDeviceProofMismatch)) {
    final detail = _jsonOf(response)?['detail'];
    throw KmError(KmProblem.server, status: 401, slug: slug, message: detail is String ? detail : null);
  }
  // Remembered where the server stores or confirms it: at a sign-in and a refresh that gave tokens. A replica's answer
  // says nothing about what the account's server holds
  final stores = purpose == KmDeviceProofPurpose.signIn || purpose == KmDeviceProofPurpose.refresh;
  if (stores && sent != null && response.statusCode >= 200 && response.statusCode < 300 && _gaveTokens(_jsonOf(response))) {
    dpop.secondKeyHash = sent;
  }
  return response;
}

/// Whether [answer] gave out tokens: a password or SSO sign-in's holds them under `tokens`, a refresh's and a second
/// step's is the tokens themselves.
bool _gaveTokens(Map<String, Object?>? answer) {
  final tokens = answer?['tokens'] ?? answer;
  return tokens is Map<String, Object?> && tokens['refreshToken'] is String;
}

/// The key to sign [purpose] with, made where the text has it made. Null to send no proof.
Future<KmPqDeviceKey?> _keyFor(KmDpop dpop, KmSecondKeyStore store, KmDeviceProofPurpose purpose) async {
  final enrolled = purpose == KmDeviceProofPurpose.signIn ? null : dpop.secondKeyHash;
  try {
    if (purpose == KmDeviceProofPurpose.signIn) return await store.readOrMake();
    if (enrolled == null) {
      // Only a refresh enrols a device, so only a refresh makes a key
      return await (purpose == KmDeviceProofPurpose.refresh ? store.readOrMake() : store.read());
    }
    final key = await store.read();
    // Never a new key in place of the one the server has: that would end the session on the server too
    if (key == null || kmSecondKeyHash(await key.publicKey()) != enrolled) throw _lost();
    return key;
  } on KmError {
    rethrow;
  } catch (error) {
    // Not enrolled: a key that can't be made or saved is not used, and the request goes without a proof
    if (enrolled == null) return null;
    throw _busy(dpop);
  }
}

Map<String, Object?>? _jsonOf(http.Response response) {
  try {
    final value = jsonDecode(utf8.decode(response.bodyBytes, allowMalformed: true));
    return value is Map<String, Object?> ? value : null;
  } on FormatException {
    return null;
  }
}

String? _slugOf(http.Response response) {
  if (response.statusCode < 400) return null;
  final type = _jsonOf(response)?['type'];
  const prefix = 'urn:kemlock:problem:';
  return type is String && type.startsWith(prefix) ? type.substring(prefix.length) : null;
}
