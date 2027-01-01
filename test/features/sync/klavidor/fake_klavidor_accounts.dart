import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;
import 'package:klavidor_core/crypto/account/argon2id.dart';
import 'package:klavidor_core/crypto/account/bundle.dart';
import 'package:klavidor_core/crypto/account/encoding.dart';
import 'package:klavidor_core/crypto/account/keys.dart';
import 'package:klavidor_core/crypto/account/kx1.dart';
import 'package:klavidor_core/crypto/account/password_wrap.dart';
import 'package:klavidor_core/crypto/account/private_keys.dart';
import 'package:klavidor_core/crypto/account/secret_key.dart';
import 'package:klavidor_core/crypto/account/sig1.dart';
import 'package:klavidor_core/crypto/account/sig2.dart';
import 'package:klavidor_core/crypto/bytes.dart';
import 'package:klavidor_core/crypto/opaque/opaque2_client.dart' show opaque2ServerKeySigningInput;
import 'package:klavidor_core/crypto/opaque/opaque_client.dart';
import 'package:klavidor_core/crypto/opaque/sign_in_macs.dart';
import 'package:klavidor_core/features/sync/klavidor/km_phrase.dart';
import 'package:klavidor_core/features/sync/klavidor/km_signin.dart';

import 'fake_klavidor_server.dart';

/// Argon2id for tests: a SHA-256 in its place, so a sign-in takes no time. The settings still reach it.
Future<Uint8List> cheapArgon2(Uint8List password, Uint8List salt, Argon2idSettings settings) async =>
    Uint8List.fromList(sha256.convert([...password, ...salt, settings.iterations]).bytes);

/// The 16-byte salt the fake server keeps.
final fakeSalt = Uint8List.fromList(List.generate(16, (i) => i + 1));

/// The members of the server's `DeviceDto`.
const _deviceMembers = {'id', 'name', 'kind', 'clientFeatures'};

/// OPAQUE as bytes with no group arithmetic: the server's record is a hash of the master key, and the messages are hashes of
/// the record, so a wrong password fails at the phone's check of the server's proof, as the real client's does, and a server
/// that doesn't hold the record gives an answer nothing verifies.
class FakeKmOpaque implements KmOpaque {
  static Uint8List _hash(String label, List<int> data) => Uint8List.fromList(sha256.convert([...utf8.encode(label), ...data]).bytes);

  /// What the server stores for [masterKey].
  static Uint8List record(Uint8List masterKey) => _hash('record', masterKey);

  /// The server's answer to a login for [record].
  static Uint8List response(Uint8List record) => _hash('response', record);

  /// The client's last message for [record].
  static Uint8List finalization(Uint8List record) => _hash('finalization', record);

  /// The export key of [masterKey]: 64 bytes.
  static Uint8List exportKey(Uint8List masterKey) => Uint8List.fromList(sha512.convert([...utf8.encode('export'), ...masterKey]).bytes);

  /// The session key of a sign-in against [record], 64 bytes: the client and the server both make it.
  static Uint8List sessionKey(Uint8List record) => Uint8List.fromList(sha512.convert([...utf8.encode('session1'), ...record]).bytes);

  @override
  ({Uint8List request, Object state}) start(Uint8List masterKey) => (request: record(masterKey), state: Uint8List.fromList(masterKey));

  @override
  ({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey}) finish(Object state, Uint8List response) {
    final master = state as Uint8List;
    if (!constantTimeEquals(response, FakeKmOpaque.response(record(master)))) {
      throw const OpaqueException(OpaqueFailure.authentication, 'the server proof does not verify');
    }
    return (finalization: finalization(record(master)), exportKey: exportKey(master), sessionKey: sessionKey(record(master)));
  }

  @override
  ({Uint8List request, Object state}) registerStart(Uint8List masterKey) =>
      (request: record(masterKey), state: Uint8List.fromList(masterKey));

  @override
  ({Uint8List upload, Uint8List exportKey}) registerFinish(Object state, Uint8List response) {
    final master = state as Uint8List;
    return (upload: record(master), exportKey: exportKey(master));
  }
}

/// `opaque2` over hashes, as [FakeKmOpaque] is for `opaque1`: a login request is the epoch and nothing of the password, and
/// the server answers with a hash of its record, so a wrong password or a part of another epoch fails at the client's check.
class FakeKmOpaque2 implements KmOpaque2 {
  static Uint8List _hash(String label, List<int> data) => Uint8List.fromList(sha512.convert([...utf8.encode(label), ...data]).bytes);

  static Uint8List _stretch(Uint8List hash, int length) => Uint8List.fromList([for (var i = 0; i < length; i++) hash[i % hash.length]]);

  static Uint8List record(Uint8List authSecret) => _hash('record2', authSecret);

  /// The server's 3,608-byte login response for [record].
  static Uint8List response(Uint8List record) => _stretch(_hash('response2', record), 3608);

  static Uint8List finalization(Uint8List record) => _hash('finalization2', record);

  static Uint8List sessionKey(Uint8List record) => _hash('session2', record);

  static Uint8List exportKey(Uint8List authSecret) => _hash('export2', authSecret);

  /// The epochs of the logins and registrations the client made, in order.
  final logins = <int>[];
  final registrations = <int>[];

  static Uint8List _request(int epoch, int length) => Uint8List(length)..buffer.asByteData().setUint32(0, epoch);

  @override
  Future<({Uint8List request, Object state})> start(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async {
    logins.add(epoch);
    return (request: _request(epoch, 3296), state: Uint8List.fromList(authSecret));
  }

  @override
  Future<({Uint8List finalization, Uint8List exportKey, Uint8List sessionKey})> finish(
    Object state,
    Uint8List authSecret,
    Uint8List response,
  ) async {
    final secret = state as Uint8List;
    if (!constantTimeEquals(response, FakeKmOpaque2.response(record(secret)))) {
      throw const OpaqueException(OpaqueFailure.authentication, 'the server proof does not verify');
    }
    return (finalization: finalization(record(secret)), exportKey: exportKey(secret), sessionKey: sessionKey(record(secret)));
  }

  @override
  Future<({Uint8List request, Object state})> registerStart(
    Uint8List authSecret, {
    required Uint8List credentialId,
    required int epoch,
    required Uint8List serverKx1Public,
  }) async {
    registrations.add(epoch);
    return (request: _request(epoch, 1664), state: Uint8List.fromList(authSecret));
  }

  @override
  Future<({Uint8List upload, Uint8List exportKey})> registerFinish(Object state, Uint8List authSecret, Uint8List response) async {
    final secret = state as Uint8List;
    return (upload: record(secret), exportKey: exportKey(secret));
  }
}

/// A server's identity key and the keys of its live epochs, newest first, signed by it.
class FakeServerKeys {
  FakeServerKeys._(this.identity, this.entries);

  static Future<FakeServerKeys> create({List<int> epochs = const [1], int seed = 1}) async {
    final identity = await Sig2.generate(Uint8List(Sig2.privateKeyLength)..fillRange(0, Sig2.privateKeyLength, seed));
    final entries = <({int epoch, Uint8List kx1Public, Uint8List signature})>[];
    for (final epoch in epochs) {
      final kx1Public = Uint8List(Kx1.publicKeyLength)..fillRange(0, Kx1.publicKeyLength, epoch);
      final signature = await Sig2.sign(
        identity.privateKey,
        opaque2ServerKeySigningInput(epoch, kx1Public),
        context: SignContext.opaque2ServerKey,
      );
      entries.add((epoch: epoch, kx1Public: kx1Public, signature: signature));
    }
    return FakeServerKeys._(identity, entries);
  }

  final ({Uint8List publicKey, Uint8List privateKey}) identity;
  final List<({int epoch, Uint8List kx1Public, Uint8List signature})> entries;

  int get active => entries.first.epoch;

  Map<String, Object?> prelogin() => {
    'opaqueEpoch': active,
    'authProtocolVersion': 1,
    'oprfSuite': 1,
    'serverKx1Public': b64urlEncode(entries.first.kx1Public),
    'serverKx1Sig': b64urlEncode(entries.first.signature),
    'serverIdentityPublic': b64urlEncode(identity.publicKey),
    'signIn': 2,
    'serverKeys': [
      for (final entry in entries)
        {'epoch': entry.epoch, 'kx1Public': b64urlEncode(entry.kx1Public), 'signature': b64urlEncode(entry.signature)},
    ],
  };
}

/// An account with real keys: its root key, `kx1` and `sig1` pairs, bundle, signature and sealed private keys, as registration
/// uploads them. Made once, as `sig1` is slow in pure Dart.
class KmTestAccount {
  KmTestAccount._(this.userId, this.root, this.keyVersion, this.kx1, this.sig1, this.bundle, this.signature, this.sealed);

  static Future<KmTestAccount> create(String userId, {Uint8List? root, int keyVersion = 1}) async {
    final rootKey = root ?? newRootKey();
    final kx1 = await Kx1.generate();
    final sig1 = await Sig1.generate();
    final bundle = KeyBundle(
      accountId: uuidBytes(userId),
      keyVersion: keyVersion,
      kx1PublicKey: kx1.publicKey,
      sig1PublicKey: sig1.publicKey,
    );
    final keys = AccountKeys.fromRoot(rootKey);
    final sealed = await sealPrivateKeys(
      privateKeysKey: keys.privateKeysKey,
      accountId: uuidBytes(userId),
      keyVersion: keyVersion,
      kx1PrivateKey: kx1.privateKey,
      sig1PrivateKey: sig1.privateKey,
    );
    keys.dispose();
    return KmTestAccount._(userId, rootKey, keyVersion, kx1, sig1, bundle, await signBundle(bundle, sig1.privateKey), sealed);
  }

  final String userId;
  final Uint8List root;
  final int keyVersion;
  final ({Uint8List publicKey, Uint8List privateKey}) kx1;
  final ({Uint8List publicKey, Uint8List privateKey}) sig1;
  final KeyBundle bundle;
  final Uint8List signature;
  final Uint8List sealed;

  /// What `GET /account/keys` answers, with the root key wrapped as [wrappedRoot] says.
  Map<String, Object?> material({Uint8List? wrappedRoot}) => {
    'keyVersion': keyVersion,
    if (wrappedRoot != null) 'wrappedRootKey': b64urlEncode(wrappedRoot),
    'publicBundle': b64urlEncode(bundle.bytes),
    'bundleSignature': b64urlEncode(signature),
    'sealedPrivateKeys': b64urlEncode(sealed),
  };

  /// The root key wrapped under [password] as the server stores it for an OPAQUE account.
  Future<Uint8List> wrapFor(String password) async {
    final master = await deriveMasterKey(password, fakeSalt, runner: cheapArgon2);
    return wrapRootWithPassword(
      masterKey: master,
      exportKey: FakeKmOpaque.exportKey(master),
      accountId: uuidBytes(userId),
      keyVersion: keyVersion,
      rootKey: root,
    );
  }
}

/// A request for approval as the fake server holds it.
class FakeApproval {
  FakeApproval({
    required this.id,
    required this.publicKey,
    required this.jkt,
    required this.deviceName,
    required this.createdAt,
    required this.phrase,
  });

  final String id;
  final Uint8List publicKey;
  final String jkt;
  final String deviceName;
  final DateTime createdAt;
  final String phrase;

  /// `pending`, `approved`, `denied`, or `used` once the device signed in.
  String status = 'pending';
  Uint8List? sealedKey;

  DateTime get expiresAt => createdAt.add(const Duration(minutes: 15));
}

/// [FakeKlavidorServer] with the sign-in routes: the ways in, prelogin, OPAQUE (the fake's), the second step and the
/// account's keys. It keeps what it saw, so a test can check what was sent: the devices that signed in, and how many
/// OPAQUE starts there were.
class FakeKlavidorAccountServer extends FakeKlavidorServer {
  FakeKlavidorAccountServer({super.userId});

  /// The keys of a server with `signIn: 2`; null for an older server, which knows nothing of the combined sign-in.
  FakeServerKeys? serverKeys;

  /// The account's protocol and, for `opaque2`, its epoch and record.
  var accountProtocol = 1;
  var accountEpoch = 1;
  Uint8List? opaque2Record;

  /// Whether a password sign-in that may move answers a `moveGrant`.
  var offerMove = false;

  /// The server's identity proof is made wrong: another key than the advertised one, or a MAC that doesn't verify.
  var badIdentityMac = false;
  Uint8List? otherIdentityKey;

  /// The epochs `sign-in/start` offers, when they aren't those of [serverKeys]; `start` answers 409 while they differ.
  var keysChangedStarts = 0;
  var startMissing = 0;
  var finishUnreadable = 0;
  var finishLost = 0;
  var finishRefused = 0;
  var busy = 0;

  /// The second commit's answer is lost when 1, both when 2.
  var commitLost = 0;
  var commitRefused = false;
  var proveRefused = false;

  /// What was seen of the combined sign-in and of the move.
  final signInStarts = <Map<String, Object?>>[];
  final signInFinishes = <Map<String, Object?>>[];
  final oldLoginFinishes = <Map<String, Object?>>[];
  final moveCalls = <String>[];
  final _signIns = <String, String>{};
  Map<String, Object?>? _proved;
  Uint8List? _moveSession;

  /// What `/auth/methods` answers.
  Map<String, Object?> methods = {
    'methods': ['password'],
  };

  /// The OPAQUE record the server holds, or null for an account that has none.
  Uint8List? opaqueRecord;

  /// The Argon2id settings prelogin answers.
  var memoryKib = 65536;
  var iterations = 3;
  var parallelism = 4;
  var secretKeyVersion = 0;
  var opaqueEpoch = 1;
  int? rekeyOpaqueEpoch;
  final epochRekeys = <Map<String, Object?>>[];

  /// `PUT /account/opaque-epoch/finish` as the server now takes it: the password proved again (`loginState`, `finalization`), and
  /// `proof` (the code [totpCode]) exactly when a second step is on ([secondStep] or this). It answers new tokens, ending the old
  /// ones, or none when [epochFinishNoTokens]. [epochCurrent] makes `start` answer 409 `opaque-epoch-current`.
  var epochFinishSecondStep = false;
  var epochFinishNoTokens = false;

  /// The write is made, and the answer is lost on the way ([epochFinishLost]) or has tokens the client can't read.
  var epochFinishLost = false;

  /// The finish fails before anything is written: the connection drops ([epochFinishDown]) or the server answers 503
  /// ([epochFinishUnavailable]). The session stays good.
  var epochFinishDown = false;
  var epochFinishUnavailable = false;
  var epochFinishUnreadable = false;
  var epochCurrent = false;
  var epochStarts = 0;
  var epochFinishRefusals = 0;

  /// What `GET /account/keys` answers.
  Map<String, Object?> material = {};

  /// The account has no keys yet, as one that single sign-on made does: `GET /account/keys` answers [noKeysAnswer], or
  /// 404 (what the server's code does) when that is null, and `POST /account/keys/enrol` takes the first keys.
  var noKeys = false;
  Map<String, Object?>? noKeysAnswer;

  /// Another device enrols first: the next enrolment is a 409 (`already-exists`), and the account has keys from
  /// then on.
  var enrolConflict = false;

  /// What `GET /account/profile` answers beside the account's id and address.
  Map<String, Object?> profile = {'hasPassword': true, 'secretKeyVersion': 0};

  /// The bodies `PUT /account/secret-key` was given; the last copy is then what `GET /account/keys` answers.
  final secretKeyCopies = <Map<String, Object?>>[];

  /// The bodies `POST /account/keys/enrol` accepted, and how many it refused.
  final keyEnrolments = <Map<String, Object?>>[];
  var enrolRefusals = 0;

  /// The space whose Require SSO binds the account: each sign-in answers it with a 403 `sso-required` naming the space,
  /// once the caller's proof is right (the server's order). Null for an account no space binds.
  String? ssoRequiredSpace;

  /// Whether the server knows the passkey a sign-in uses.
  bool passkeyKnown = true;

  /// The reason a password sign-in with the right password is refused for (403), or null.
  String? refusal;

  /// The second-step methods owed after the first step, or null for none.
  List<String>? secondStep;

  /// Whether the values the combined sign-in seals are base64url, as the server's are, which a second proof signs.
  bool base64Values = false;

  String _sealedValue(String value) => base64Values ? b64urlEncode(utf8.encode(value)) : value;
  var totpCode = '123456';

  /// Whether the second step comes too late: each of its routes answers 400 `challenge-expired`.
  var challengeExpired = false;

  /// The code `/auth/two-factor/email` takes once `/auth/two-factor/email/send` mailed one (how many times it did is
  /// [emailsSent]), the account's recovery code, and the credential id its security key answers with.
  var emailCode = '654321';
  var emailsSent = 0;
  var recoveryCode = 'RECOVERY-CODE';
  static const securityKeyId = 'BAUG';
  final securityKeyAnswers = <Map<String, Object?>>[];

  /// What was seen.
  final devicesSeen = <Map<String, Object?>>[];
  var opaqueStarts = 0;
  var preloginCalls = 0;
  final signedOut = <String>[];

  /// What `POST` and `DELETE /devices/push-token` were given, in order: the kind and token, or null for a delete.
  final pushTokens = <({String kind, String token, ({String p256dh, String auth})? keys})?>[];

  /// A server from before push keys, which refuses them as members it doesn't know.
  var takesPushKeys = true;

  /// The device ids this server knows, which it signs in on a replica with their key and no password.
  final knownDevices = <String>{};
  final replicaJkts = <String, String>{};

  /// What `GET /devices` lists, as the server's contract words each device.
  var deviceList = <Map<String, Object?>>[];
  final ssoStarts = <Map<String, Object?>>[];

  /// The slug the routes that take a proof refuse with (`proof-required`, `sign-in-again`), or null.
  String? proofRefusal;

  /// Whether the account has a security key or passkey to prove itself with.
  var hasProofKey = false;

  /// The bodies `PATCH /account/profile` was given.
  final profilePatches = <Map<String, Object?>>[];

  http.Response? _refusedProof() {
    final slug = proofRefusal;
    return slug == null ? null : problem(slug == 'sign-in-again' ? 400 : 403, slug);
  }

  /// Approval requests by id, and the answers posted for them.
  final approvals = <String, FakeApproval>{};
  final answers = <Map<String, Object?>>[];
  var polls = 0;
  var _approvalCount = 0;

  /// EFF's large word list, for the server's own phrase, and a phrase to send instead of it.
  List<String> approvalWords = const [];
  String? phraseOverride;

  /// The server's list leaves out each request's public key, as the server's list does today.
  var hidePublicKey = false;

  /// What time a new request is made at, and the age of the ones listed is counted from.
  DateTime Function() approvalNow = DateTime.now;

  /// The passkey the account has registered, its PRF copy of the root key as the server answers it (`{wrappedKey,
  /// keyVersion}`, or null for a passkey made without one), and the verifications and PRF copies received.
  final passkeyId = 'a1000000-0000-4000-8000-000000000001';
  Map<String, Object?>? passkeyWrap;
  final passkeyPrfPuts = <Map<String, Object?>>[];
  final passkeyOptionBodies = <String>[];

  var passkeyCredential = Uint8List.fromList(List.generate(16, (i) => 100 + i));
  final passkeyVerifies = <Map<String, Object?>>[];

  /// The one-time code the SSO redirect carries.
  var ssoCode = 'code-1';

  /// The provider address SSO start hands out.
  var ssoUrl = 'https://idp.example.com/authorize?state=server-state';

  final _loginStates = <String, String>{};
  var _states = 0;

  /// Registers [password] for [account] over OPAQUE, as the fake client would.
  Future<void> registerOpaque(String password, KmTestAccount account) async {
    final master = await deriveMasterKey(password, fakeSalt, runner: cheapArgon2);
    opaqueRecord = FakeKmOpaque.record(master);
    material = account.material(wrappedRoot: await account.wrapFor(password));
  }

  /// Registers [password] + [secretKey] (`v2` 2SKD) for [account] over OPAQUE.
  Future<void> registerOpaqueV2(String password, KmSecretKey secretKey, KmTestAccount account) async {
    secretKeyVersion = 1;
    final master = await deriveMasterKey(password, fakeSalt, runner: cheapArgon2);
    final authSecret = derive2skdAuthSecret(passwordKey: master, secretKey: secretKey.bytes, salt: fakeSalt);
    opaqueRecord = FakeKmOpaque.record(authSecret);
    final wrapped = await wrapRootWithPasswordV2(
      passwordKey: master,
      secretKey: secretKey.bytes,
      exportKey: FakeKmOpaque.exportKey(authSecret),
      accountId: uuidBytes(account.userId),
      keyVersion: account.keyVersion,
      rootKey: account.root,
    );
    material = account.material(wrappedRoot: wrapped);
  }

  /// Registers [password] + [secretKey] (`sk2`, `v3` 2SKD) for [account] over the first OPAQUE protocol, which the server lets an
  /// sk2 account have.
  Future<void> registerOpaqueV3(String password, KmSecretKeyV2 secretKey, KmTestAccount account) async {
    secretKeyVersion = 2;
    final master = await deriveMasterKey(password, fakeSalt, runner: cheapArgon2);
    final authSecret = derive2skdAuthSecretV3(passwordKey: master, secretKey: secretKey.bytes, salt: fakeSalt);
    opaqueRecord = FakeKmOpaque.record(authSecret);
    final wrapped = await wrapRootWithPasswordV3(
      passwordKey: master,
      secretKey: secretKey.bytes,
      exportKey: FakeKmOpaque.exportKey(authSecret),
      accountId: uuidBytes(account.userId),
      keyVersion: account.keyVersion,
      rootKey: account.root,
    );
    material = account.material(wrappedRoot: wrapped);
  }

  @override
  Future<http.Response?> openRoute(http.Request request, String route) async {
    if (route == '/auth/methods') return answer(methods);
    preloginCalls++;
    return answer({
      'kdf': {'memoryKib': memoryKib, 'iterations': iterations, 'parallelism': parallelism, 'salt': b64urlEncode(fakeSalt)},
      'secretKeyVersion': secretKeyVersion,
      'opaqueEpoch': opaqueEpoch,
      ...?serverKeys?.prelogin(),
    });
  }

  /// Registers [password] for [account] over `opaque2` at [epoch], as a move or a sign-up would.
  Future<void> registerOpaque2(String password, KmTestAccount account, {int epoch = 1}) async {
    final master = await deriveMasterKey(password, fakeSalt, runner: cheapArgon2);
    opaque2Record = FakeKmOpaque2.record(master);
    accountProtocol = 2;
    accountEpoch = epoch;
    final wrapped = await wrapRootWithPassword(
      masterKey: master,
      exportKey: FakeKmOpaque2.exportKey(master),
      accountId: uuidBytes(account.userId),
      keyVersion: account.keyVersion,
      rootKey: account.root,
    );
    material = {...account.material(wrappedRoot: wrapped), 'authProtocolVersion': 2, 'opaqueEpoch': epoch};
  }

  http.Response _signInStart(Map<String, Object?> body, String jkt) {
    signInStarts.add(body);
    if (startMissing > 0) {
      startMissing--;
      return problem(404, 'not-found');
    }
    if (busy > 0) {
      busy--;
      return problem(503, 'account-busy', headers: {'retry-after': '1'});
    }
    final keys = serverKeys!;
    final attempts = (body['attempts']! as List<Object?>).cast<Map<String, Object?>>();
    final offered = {for (final entry in keys.entries) entry.epoch};
    final asked = [for (final attempt in attempts) attempt['epoch']! as int];
    if (keysChangedStarts > 0 || asked.length != offered.length || !offered.containsAll(asked)) {
      if (keysChangedStarts > 0) keysChangedStarts--;
      return problem(409, 'sign-in-keys-changed');
    }
    final state = _sealedValue('sign-in-state-${++_states}');
    _signIns[state] = jkt;
    final standIn = Uint8List(64);
    return answer({
      'loginState': state,
      if (body.containsKey('opaque1Request'))
        'opaque1Response': b64urlEncode(FakeKmOpaque.response(accountProtocol == 1 ? opaqueRecord ?? standIn : standIn)),
      'answers': [
        for (final epoch in asked)
          _part(epoch, FakeKmOpaque2.response(accountProtocol == 2 && epoch == accountEpoch ? opaque2Record ?? standIn : standIn)),
      ],
    });
  }

  static Map<String, Object?> _part(int epoch, Uint8List response) => {
    'epoch': epoch,
    'serverNonce': b64urlEncode(response.sublist(0, 32)),
    'ctE': b64urlEncode(response.sublist(32, 1632)),
    'ctC': b64urlEncode(response.sublist(1632, 3232)),
    'sealedOprfAndEnvelope': b64urlEncode(response.sublist(3232, 3544)),
    'serverMac': b64urlEncode(response.sublist(3544)),
  };

  http.Response _signInFinish(Map<String, Object?> body, String jkt) {
    signInFinishes.add(body);
    if (finishUnreadable > 0) {
      finishUnreadable--;
      return problem(400, 'invalid-request');
    }
    if (finishRefused > 0) {
      finishRefused--;
      return problem(401, 'unauthorized');
    }
    if (finishLost > 0) {
      finishLost--;
      throw http.ClientException('connection lost');
    }
    final state = body['loginState'];
    if (_signIns.remove(state) != jkt) return problem(400, 'invalid-request');
    final protocol = body['protocol']! as int;
    final record = protocol == 2 ? opaque2Record : opaqueRecord;
    if (record == null || protocol != accountProtocol || (protocol == 2 && body['epoch'] != accountEpoch)) {
      return problem(401, 'unauthorized');
    }
    final sessionKey = protocol == 2 ? FakeKmOpaque2.sessionKey(record) : FakeKmOpaque.sessionKey(record);
    final finalization = protocol == 2 ? FakeKmOpaque2.finalization(record) : FakeKmOpaque.finalization(record);
    if (!constantTimeEquals(b64urlDecode(body['finalization']! as String), finalization) ||
        !constantTimeEquals(b64urlDecode(body['deviceMac']! as String), kmDeviceMac(sessionKey, jkt))) {
      return problem(401, 'unauthorized');
    }
    if (refusal case final slug?) return problem(403, slug);
    devicesSeen.add(body['device']! as Map<String, Object?>);
    final advertised = serverKeys!.identity.publicKey;
    final named = otherIdentityKey ?? advertised;
    final mac = kmIdentityMac(protocol, sessionKey, named);
    if (badIdentityMac) mac[0] ^= 1;
    final grant = offerMove && (protocol == 1 || accountEpoch < serverKeys!.active) ? 'move-grant' : null;
    if (grant != null) _moveSession = sessionKey;
    final identity = {'publicKey': b64urlEncode(named), 'mac': b64urlEncode(mac)};
    final owed = secondStep;
    if (owed != null) {
      return answer({'status': 'two_factor_required', 'challenge': _sealedValue('challenge-1'), 'methods': owed, 'identity': identity});
    }
    return answer({'status': 'signed_in', 'tokens': issueTokens(jkt), 'identity': identity, 'moveGrant': ?grant});
  }

  /// The routes of a move (`/kem/v2/account/sign-in/*`).
  http.Response _move(http.Request request, String route) {
    final proof = proofOf(request);
    if (proof is http.Response) return proof;
    if (tokenKeyOf(request) != proof) return problem(401, 'unauthorized');
    final body = jsonDecode(request.body) as Map<String, Object?>;
    moveCalls.add(route);
    switch (route) {
      case 'start':
        if (body['grant'] != 'move-grant') return problem(400, 'invalid-request');
        return answer({'epoch': serverKeys!.active, 'response': b64urlEncode(Uint8List(60)), 'ticket': 'ticket-1'});
      case 'prove':
        if (proveRefused) return problem(409, 'account-changed');
        final upload = b64urlDecode(body['upload']! as String);
        final wrapped = b64urlDecode(body['wrappedRootKey']! as String);
        final expected = kmRecordMac(
          moveKey: kmMoveKey(_moveSession!),
          epoch: serverKeys!.active,
          keyVersion: body['keyVersion']! as int,
          upload: upload,
          wrappedRootKey: wrapped,
        );
        if (!constantTimeEquals(b64urlDecode(body['recordMac']! as String), expected)) return problem(400, 'invalid-request');
        _proved = body;
        return answer({'pending': 'pending-1', 'loginResponse': b64urlEncode(FakeKmOpaque2.response(upload))});
      case 'commit':
        final proved = _proved;
        if (proved == null || body['pending'] != 'pending-1') return problem(400, 'invalid-request');
        final upload = b64urlDecode(proved['upload']! as String);
        if (!constantTimeEquals(b64urlDecode(body['finalization']! as String), FakeKmOpaque2.finalization(upload))) {
          return problem(400, 'invalid-request');
        }
        if (commitRefused) return problem(409, 'account-changed');
        opaque2Record = upload;
        accountProtocol = 2;
        accountEpoch = serverKeys!.active;
        material = {...material, 'wrappedRootKey': proved['wrappedRootKey'], 'authProtocolVersion': 2, 'opaqueEpoch': accountEpoch};
        if (commitLost > 0) {
          commitLost--;
          throw http.ClientException('connection lost');
        }
        return answer(const {}, status: 204);
      default:
        return problem(404, 'not-found');
    }
  }

  @override
  Future<http.Response?> otherRoute(http.Request request, String path) async {
    if (serverKeys == null) return null;
    const account = '/kem/v2/account/sign-in/';
    if (path.startsWith(account)) return _move(request, path.substring(account.length));
    const auth = '/kem/v2/auth/';
    if (!path.startsWith(auth)) return null;
    final proof = proofOf(request);
    if (proof is http.Response) return proof;
    final jkt = proof as String;
    final body = jsonDecode(request.body) as Map<String, Object?>;
    final device = body['device'];
    if (device is Map<String, Object?> && !_deviceMembers.containsAll(device.keys)) return problem(400, 'invalid-request');
    switch (path.substring(auth.length)) {
      case 'sign-in/start':
        return _signInStart(body, jkt);
      case 'sign-in/finish':
        return _signInFinish(body, jkt);
      case 'login/start':
        final state = 'login2-state-${++_states}';
        _signIns[state] = jkt;
        final asked = b64urlDecode(body['request']! as String).buffer.asByteData().getUint32(0);
        final standIn = Uint8List(64);
        return answer({
          'response': b64urlEncode(FakeKmOpaque2.response(asked == accountEpoch ? opaque2Record ?? standIn : standIn)),
          'loginState': state,
        });
      case 'login/finish':
        oldLoginFinishes.add(body);
        final record = opaque2Record;
        if (record == null || _signIns.remove(body['loginState']) != jkt) return problem(401, 'unauthorized');
        if (!constantTimeEquals(b64urlDecode(body['finalization']! as String), FakeKmOpaque2.finalization(record))) {
          return problem(401, 'unauthorized');
        }
        devicesSeen.add(body['device']! as Map<String, Object?>);
        return _signedIn(jkt);
      default:
        return problem(404, 'not-found');
    }
  }

  http.Response _signedIn(String jkt, {Map<String, Object?> extra = const {}}) {
    final owed = secondStep;
    if (owed != null) {
      return answer({'status': 'two_factor_required', 'challenge': 'challenge-1', 'methods': owed, ...extra});
    }
    return answer({'status': 'signed_in', 'tokens': issueTokens(jkt), ...extra});
  }

  @override
  Future<http.Response?> signInRoute(http.Request request, String route, String jkt) async {
    final body = request.body.isEmpty ? const <String, Object?>{} : jsonDecode(request.body) as Map<String, Object?>;
    // As the server's `DeviceDto` (`deny_unknown_fields`): a device body with a member it doesn't list is a 400
    final device = body['device'];
    if (device is Map<String, Object?> && !_deviceMembers.containsAll(device.keys)) {
      return problem(400, 'invalid-request', extra: {'detail': 'unknown field in device'});
    }
    if (request.method == 'GET' && route.startsWith('/auth/device/request/')) {
      final asked = approvals[route.substring('/auth/device/request/'.length)];
      if (asked == null || asked.jkt != jkt) return problem(404, 'not-found');
      polls++;
      // As the server's poll: the account the key opens comes with `approved` only, as `accountId`
      return answer({
        'status': asked.status,
        if (asked.status == 'approved') ...{'sealedKey': b64urlEncode(asked.sealedKey!), 'accountId': userId},
      });
    }
    if (challengeExpired && route.startsWith('/auth/two-factor')) return problem(400, 'challenge-expired');
    switch (route) {
      case '/auth/opaque/start':
        opaqueStarts++;
        final record = opaqueRecord ?? Uint8List(32);
        final state = 'login-state-${++_states}';
        _loginStates[state] = jkt;
        return answer({'response': b64urlEncode(FakeKmOpaque.response(record)), 'loginState': state});
      case '/auth/opaque/finish':
        final state = body['loginState'];
        final record = opaqueRecord;
        if (record == null || _loginStates.remove(state) != jkt) return problem(401, 'unauthorized');
        if (!constantTimeEquals(b64urlDecode(body['finalization']! as String), FakeKmOpaque.finalization(record))) {
          return problem(401, 'unauthorized');
        }
        final space = ssoRequiredSpace;
        if (space != null) return problem(403, 'sso-required', extra: {'spaceId': space});
        if (refusal case final slug?) return problem(403, slug);
        devicesSeen.add(body['device']! as Map<String, Object?>);
        return _signedIn(jkt, extra: {if (rekeyOpaqueEpoch != null) 'rekeyOpaqueEpoch': rekeyOpaqueEpoch});
      case '/auth/sso/start':
        final state = body['state'];
        if (state is! String || state.length < 16) return problem(400, 'invalid-request');
        ssoStarts.add({'challenge': body['challenge'], 'state': state, 'jkt': jkt});
        return answer({'authorizationUrl': ssoUrl, 'providerName': 'Example Co'});
      case '/auth/sso/finish':
        final started = ssoStarts.isEmpty ? null : ssoStarts.last;
        final verifier = body['verifier'];
        if (started == null || verifier is! String || body['code'] != ssoCode) return problem(400, 'sso-state-invalid');
        // PKCE: the verifier must hash to the challenge, and the key that finishes is the one that started
        final challenge = b64urlEncode(sha256.convert(utf8.encode(verifier)).bytes);
        if (challenge != started['challenge'] || started['jkt'] != jkt) return problem(401, 'unauthorized');
        devicesSeen.add(body['device']! as Map<String, Object?>);
        return _signedIn(jkt, extra: {'newAccount': false, 'mfaViaSso': false});
      case '/auth/passkey/options':
        passkeyOptionBodies.add(request.body);
        return answer({
          'options': {
            'challenge': b64urlEncode(List.generate(32, (i) => 255 - i)),
            'timeout': 300000,
            'rpId': 'kem.example.com',
            'allowCredentials': <Object?>[],
            'userVerification': 'required',
          },
          'challenge': 'sealed-challenge-1',
        });
      case '/auth/passkey/verify':
        if (body['challenge'] != 'sealed-challenge-1' || body['credential'] is! Map<String, Object?>) {
          return problem(400, 'invalid-request');
        }
        if (!passkeyKnown) return problem(401, 'unauthorized');
        passkeyVerifies.add(body);
        devicesSeen.add(body['device']! as Map<String, Object?>);
        return answer({'tokens': issueTokens(jkt), 'passkeyId': passkeyId, 'prf': passkeyWrap, 'keyVersion': 1});
      case '/auth/device/request':
        final publicKey = b64urlDecode(body['publicKey']! as String);
        final id = 'a0000000-0000-4000-8000-${(++_approvalCount).toString().padLeft(12, '0')}';
        final created = approvalNow();
        final request = FakeApproval(
          id: id,
          publicKey: publicKey,
          jkt: jkt,
          deviceName: (body['device']! as Map<String, Object?>)['name']! as String,
          createdAt: created,
          phrase: phraseOverride ?? approvalPhrase(publicKey, approvalWords),
        );
        approvals[id] = request;
        return answer({'requestId': id, 'phrase': request.phrase, 'expiresAt': request.expiresAt.toIso8601String()}, status: 201);
      case '/auth/device/challenge':
        final asked = approvals[body['requestId']];
        if (asked == null || asked.jkt != jkt || asked.status != 'approved') return problem(400, 'invalid-request');
        return answer({'challenge': 'device-challenge-${asked.id}'});
      case '/auth/device/verify':
        final challenge = '${body['challenge']}';
        final answered = approvals[challenge.replaceFirst('device-challenge-', '')];
        if (answered == null || answered.jkt != jkt) return problem(401, 'unauthorized');
        answered.status = 'used';
        if (secondStep != null) return _signedIn(jkt);
        return answer(issueTokens(jkt));
      case '/auth/device-key/challenge':
        if (!knownDevices.contains(body['deviceId'])) return problem(401, 'unauthorized');
        replicaJkts['replica-challenge-1'] = jkt;
        return answer({'challenge': 'replica-challenge-1'});
      case '/auth/device-key/verify':
        if (replicaJkts[body['challenge']] != jkt) return problem(401, 'unauthorized');
        return answer(issueTokens(jkt));
      case '/auth/two-factor':
        if (body['challenge'] != _sealedValue('challenge-1') || body['method'] != 'totp' || body['code'] != totpCode) {
          return problem(401, 'unauthorized');
        }
        return answer({...issueTokens(jkt), if (offerMove && serverKeys != null) 'moveGrant': 'move-grant'});
      case '/auth/two-factor/email/send':
        if (body['challenge'] != 'challenge-1') return problem(401, 'unauthorized');
        emailsSent++;
        return answer({}, status: 204);
      case '/auth/two-factor/email':
        // As the server: the code only counts once it was mailed
        if (body['challenge'] != 'challenge-1' || emailsSent == 0 || body['code'] != emailCode) return problem(401, 'unauthorized');
        return answer(issueTokens(jkt));
      case '/auth/two-factor/recovery':
        if (body['challenge'] != 'challenge-1' || body['code'] != recoveryCode) return problem(401, 'unauthorized');
        return answer(issueTokens(jkt));
      case '/auth/two-factor/webauthn/options':
        if (body['challenge'] != 'challenge-1') return problem(401, 'unauthorized');
        return answer({
          'options': {
            'publicKey': {
              'challenge': 'AQID',
              'rpId': 'kem.example.com',
              'userVerification': 'discouraged',
              'allowCredentials': [
                {'type': 'public-key', 'id': securityKeyId},
              ],
            },
          },
        });
      case '/auth/two-factor/webauthn':
        final credential = body['credential'];
        if (body['challenge'] != 'challenge-1' || credential is! Map<String, Object?> || credential['id'] != securityKeyId) {
          return problem(401, 'unauthorized');
        }
        securityKeyAnswers.add(credential);
        return answer(issueTokens(jkt));
    }
    return null;
  }

  /// As the server's `handle_enrol_keys`: `EnrolKeysRequest` with `deny_unknown_fields`, a bundle for this account
  /// at key version 1 that its own `sig1` key signed, sealed private keys and a device copy of 1 to 1,024 bytes
  /// under one of the four protections; 409 once the account has keys. The keys are stored, and the copy as the
  /// device's key copy.
  Future<http.Response> _enrolKeys(http.Request request) async {
    if (enrolConflict || !noKeys) {
      noKeys = false;
      enrolConflict = false;
      return problem(409, 'already-exists');
    }
    final Map<String, Object?> body;
    try {
      body = jsonDecode(request.body) as Map<String, Object?>;
    } on FormatException {
      return _refuseEnrol();
    }
    const members = {'publicBundle', 'bundleSignature', 'sealedPrivateKeys', 'deviceCopy'};
    final copy = body['deviceCopy'];
    if (!members.containsAll(body.keys) || !body.keys.toSet().containsAll(members) || copy is! Map<String, Object?>) {
      return _refuseEnrol();
    }
    if (copy.keys.length != 2 ||
        !{'wrappedKey', 'protection'}.containsAll(copy.keys) ||
        !const {'secure-enclave', 'keystore', 'web-crypto', 'software'}.contains(copy['protection'])) {
      return _refuseEnrol();
    }
    try {
      final bundle = KeyBundle.parse(b64urlDecode(body['publicBundle']! as String));
      final signature = b64urlDecode(body['bundleSignature']! as String);
      final sealed = b64urlDecode(body['sealedPrivateKeys']! as String);
      final wrapped = b64urlDecode(copy['wrappedKey']! as String);
      final ok =
          uuidText(bundle.accountId) == userId &&
          bundle.keyVersion == 1 &&
          signature.length == 3309 + 64 &&
          sealed.length >= 28 &&
          wrapped.isNotEmpty &&
          wrapped.length <= 1024 &&
          await verifyBundle(bundle, signature);
      if (!ok) return _refuseEnrol();
    } on MalformedException {
      return _refuseEnrol();
    } on TypeError {
      return _refuseEnrol();
    }
    keyEnrolments.add(body);
    keyCopy = {'wrappedKey': copy['wrappedKey']! as String, 'protection': copy['protection']! as String};
    material = {
      'keyVersion': 1,
      'wrappedRootKey': '',
      'publicBundle': body['publicBundle'],
      'bundleSignature': body['bundleSignature'],
      'sealedPrivateKeys': body['sealedPrivateKeys'],
    };
    noKeys = false;
    return answer({'keyVersion': 1});
  }

  http.Response _refuseEnrol() {
    enrolRefusals++;
    return problem(400, 'invalid-request');
  }

  @override
  Future<http.Response?> tokenRoute(http.Request request, String route) async {
    if (route == '/devices/push-token') {
      if (request.method == 'DELETE') {
        pushTokens.add(null);
        return answer({}, status: 204);
      }
      if (request.method == 'POST') {
        final body = jsonDecode(request.body) as Map<String, Object?>;
        final token = body['token'];
        // As the server's `PushTokenRequest`: kind and token (fcm, apns or unifiedpush, 1 to 512 characters, no
        // whitespace), and p256dh with auth for unifiedpush
        final p256dh = body['p256dh'];
        final auth = body['auth'];
        final keyed = p256dh is String && auth is String;
        if (!{
              'kind',
              'token',
              if (takesPushKeys) ...['p256dh', 'auth'],
            }.containsAll(body.keys) ||
            (p256dh == null) != (auth == null) ||
            (keyed && body['kind'] != 'unifiedpush') ||
            !{'fcm', 'apns', 'unifiedpush'}.contains(body['kind']) ||
            token is! String ||
            token.isEmpty ||
            token.length > 512 ||
            token.contains(RegExp(r'\s'))) {
          return problem(400, 'invalid-request');
        }
        pushTokens.add((kind: body['kind']! as String, token: token, keys: keyed ? (p256dh: p256dh, auth: auth) : null));
        return answer({}, status: 204);
      }
    }
    if (request.method == 'POST' && route.startsWith('/devices/approvals/')) {
      final asked = approvals[route.substring('/devices/approvals/'.length)];
      final body = jsonDecode(request.body) as Map<String, Object?>;
      if (asked == null || asked.status != 'pending') return problem(404, 'not-found');
      if (body['decision'] == 'approve') {
        if (_refusedProof() case final refused?) return refused;
      }
      answers.add(body);
      if (body['decision'] == 'approve') {
        asked
          ..status = 'approved'
          ..sealedKey = b64urlDecode(body['sealedKey']! as String);
      } else {
        asked.status = 'denied';
      }
      return answer({}, status: 204);
    }
    if (request.method == 'PUT' && route == '/account/passkeys/$passkeyId/prf') {
      final put = jsonDecode(request.body) as Map<String, Object?>;
      // As the server: 92 bytes, and the account's current key version
      if (b64urlDecode(put['wrappedKey']! as String).length != 92 || put['keyVersion'] != 1) {
        return problem(400, 'invalid-request');
      }
      if (_refusedProof() case final refused?) return refused;
      passkeyPrfPuts.add(put);
      passkeyWrap = {'wrappedKey': put['wrappedKey'], 'keyVersion': put['keyVersion'], 'wrapVersion': ?put['wrapVersion']};
      return answer({}, status: 204);
    }
    switch ('${request.method} $route') {
      case 'GET /account/profile':
        return answer({'userId': userId, 'email': 'me@example.com', ...profile});
      case 'PATCH /account/profile':
        if (_refusedProof() case final refused?) return refused;
        profilePatches.add(jsonDecode(request.body) as Map<String, Object?>);
        return answer({}, status: 204);
      case 'POST /account/two-factor/proof/webauthn/options':
        if (!hasProofKey) return problem(404, 'not-found');
        return answer({
          'options': {
            'publicKey': {'challenge': 'AQID', 'rpId': 'kem.example.com'},
          },
        });
      case 'PUT /account/secret-key':
        if (_refusedProof() case final refused?) return refused;
        final body = jsonDecode(request.body) as Map<String, Object?>;
        if (b64urlDecode(body['sealedSecretKey']! as String).length != 60) return problem(400, 'invalid-request');
        secretKeyCopies.add(body);
        material = {...material, 'sealedSecretKey': body['sealedSecretKey']};
        return answer({}, status: 204);
      case 'GET /devices/approvals':
        return answer({
          'approvals': [
            for (final request in approvals.values)
              if (request.status == 'pending')
                {
                  'id': request.id,
                  'deviceName': request.deviceName,
                  'deviceKind': 'kemlock-android',
                  'ip': '203.0.113.0/24',
                  'phrase': request.phrase,
                  if (!hidePublicKey) 'publicKey': b64urlEncode(request.publicKey),
                  'createdAt': request.createdAt.toIso8601String(),
                  'expiresAt': request.expiresAt.toIso8601String(),
                  'ageSeconds': approvalNow().difference(request.createdAt).inSeconds,
                },
          ],
        });
      case 'GET /devices':
        return answer({'devices': deviceList});
      case 'GET /account/passkeys':
        return answer({
          'passkeys': [
            {
              'id': passkeyId,
              'name': 'Laptop',
              'prf': passkeyWrap != null,
              'prfKeyVersion': passkeyWrap?['keyVersion'],
              'createdAt': '2026-11-21T00:00:00Z',
              'lastUsedAt': null,
            },
          ],
        });
      case 'GET /account/keys':
        if (noKeys) {
          final bare = noKeysAnswer;
          return bare == null ? problem(404, 'not-found') : answer(bare);
        }
        // The spec's AccountKeysResponse always names the password wrap and the KDF, empty and the prelogin's for an
        // account that has no wrap (one that single sign-on made)
        return answer({
          'wrappedRootKey': '',
          'kdf': {'memoryKib': memoryKib, 'iterations': iterations, 'parallelism': parallelism, 'salt': b64urlEncode(fakeSalt)},
          ...material,
        });
      case 'POST /account/keys/enrol':
        return _enrolKeys(request);
      case 'POST /devices/sign-out':
        signedOut.add((jsonDecode(request.body) as Map<String, Object?>)['deviceId']! as String);
        return answer({}, status: 204);
      case 'POST /account/opaque-epoch/start':
        epochStarts++;
        if (epochCurrent) return problem(409, 'opaque-epoch-current');
        final targetEpoch = rekeyOpaqueEpoch ?? opaqueEpoch;
        return answer({'epoch': targetEpoch, 'response': b64urlEncode(Uint8List(32)), 'ticket': 'epoch-ticket-1'});
      case 'PUT /account/opaque-epoch/finish':
        final body = jsonDecode(request.body) as Map<String, Object?>;
        // The request was authenticated already, and its proof can't be read again (its `jti` is spent): the token's key is the proof's
        final jkt = tokenKeyOf(request);
        if (jkt == null) return problem(401, 'unauthorized');
        if (epochFinishDown) throw http.ClientException('the connection dropped');
        if (epochFinishUnavailable) return problem(503, 'unavailable');
        if (body['ticket'] != 'epoch-ticket-1') return problem(400, 'invalid-request');
        // As the server: the password proved again with this key (a login state is spent whatever the answer), then the second step
        final loginState = body['loginState'];
        final record = opaqueRecord;
        final spent = loginState is String ? _loginStates.remove(loginState) : null;
        final finalization = body['finalization'];
        if (loginState is! String || finalization is! String) {
          epochFinishRefusals++;
          return problem(400, 'invalid-request', extra: {'detail': 'the body isn\'t the JSON expected: missing field `loginState`'});
        }
        final secondStepOn = epochFinishSecondStep || secondStep != null;
        if (secondStepOn != body.containsKey('proof') || (secondStepOn && body['proof'] != totpCode)) {
          epochFinishRefusals++;
          return problem(400, 'invalid-request');
        }
        if (record == null || spent != jkt || !constantTimeEquals(b64urlDecode(finalization), FakeKmOpaque.finalization(record))) {
          epochFinishRefusals++;
          return problem(401, 'unauthorized');
        }
        epochRekeys.add(body);
        opaqueRecord = b64urlDecode(body['upload']! as String);
        material = {...material, 'wrappedRootKey': body['wrappedRootKey']};
        opaqueEpoch = rekeyOpaqueEpoch ?? opaqueEpoch;
        rekeyOpaqueEpoch = null;
        // The write ends every session of the account, this one's too
        expireAccessTokens();
        if (epochFinishLost) throw http.ClientException('the connection dropped');
        if (epochFinishUnreadable) {
          return answer({
            'epoch': opaqueEpoch,
            'tokens': {'accessToken': 'x'},
          });
        }
        return answer({'epoch': opaqueEpoch, 'tokens': epochFinishNoTokens ? null : issueTokens(jkt)});
    }
    return null;
  }
}
