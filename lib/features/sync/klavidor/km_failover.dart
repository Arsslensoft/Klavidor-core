/// Failover between a vault's servers (add-kemlock-server-sync, design 12): a
/// small state machine with an injected clock, so each behaviour is a unit test.
///
/// - **Failures.** [KmFailover.send] runs every request. One that doesn't
///   connect ([KmProblem.network]) or gets no answer within the first-byte
///   timeout is a failure, and so is a 502, 503 or 504 a proxy gives in place
///   of a stopped server; any answer of the server's own, even 500 or 409,
///   counts as reached.
/// - **Switching.** Two failures in a row, or one timeout, move the phone to
///   the next server. It signs in there with the device key, with no password
///   ([kmReplicaSignIn]); a replica that doesn't know the device yet is
///   reported ([KmFailover.unknown]) and the phone tries the others. So does a
///   server in use that stops taking this device ([KmRefusedHere]), whichever it
///   is: only the home can end the sign-in (`km_host.dart`).
/// - **Returning.** On a replica, [KmFailover.checkHome] reads the home's
///   `/kem/v1/config`, at most once a minute. Five minutes of unbroken answers
///   return to the home; one miss resets the clock.
/// - **A new list** ([acceptServerList], from `GET /kem/v1/config?vault=user:<uuid>`) must name at least one known
///   server. A new home, or a later epoch, also needs the promotion record the new home signed, checked with the
///   identity key already pinned for it, at an epoch above the stored one, naming the home this phone has as the one
///   before it, at the stored epoch plus one, or with an unbroken chain of such records from there. A new home or a new
///   address is taken only once the person agrees ([KmHomeChange]); a list read from a replica changes nothing but
///   what a promotion does, and never adds a server. A phone that never took a list and doesn't know the new home's
///   key learns that server as a replica and keeps the home it has.
/// - **Home-only changes** (the master password, two-step login) are refused
///   on a replica with [KmHomeAway] ([KmFailover.requireHome]).
///
/// The server list, the promotion record and the replica sign-in (`/auth/device-key/challenge` and `/verify`) are
/// the server's.
///
/// Pure Dart, no Flutter.
library;

import 'dart:async';
import 'dart:typed_data';

import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/sig1.dart';
import '../../../crypto/account/sig2.dart';
import '../../../crypto/bytes.dart' show concatBytes;
import '../../../security_key/cbor.dart';
import 'km_api.dart';
import 'km_auth_api.dart';
import 'km_models.dart';

/// How long a request may go without a first answer before the phone moves on.
const failoverFirstByte = Duration(seconds: 10);

/// How many failures in a row move the phone.
const failoverFailures = 2;

/// How long the home must answer, unbroken, before the phone returns to it.
const failoverReturnAfter = Duration(minutes: 5);

/// The least time between two health checks of the home.
const failoverCheckEvery = Duration(minutes: 1);

/// A change only the home may accept was asked for while the phone is on a replica: the master password, two-step
/// login. Items keep syncing.
class KmHomeAway implements Exception {
  const KmHomeAway({required this.using, required this.since});

  /// The replica in use.
  final KlavidorServer using;

  /// When the phone moved to it.
  final DateTime since;

  @override
  String toString() => 'The home server is away since $since; this change waits for it.';
}

/// Where the phone is while the vault's home is away: the replica in use, and since when. The sheet shows it.
class KmAway {
  const KmAway({required this.using, required this.since});

  final KlavidorServer using;
  final DateTime since;

  @override
  bool operator ==(Object other) => other is KmAway && other.using == using && other.since == since;

  @override
  int get hashCode => Object.hash(using, since);
}

/// No server of the list answered, or none would sign this device in.
class KmFailoverExhausted implements Exception {
  const KmFailoverExhausted(this.last);

  final Object last;

  @override
  String toString() => 'No server of the list answered: $last';
}

/// The server in use doesn't take this device: it wouldn't sign it in with its key, or it ended the session it gave.
/// [KmFailover.send] goes on with another server. [cause] is what the server said, thrown when none takes it.
class KmRefusedHere implements Exception {
  const KmRefusedHere(this.cause);

  final KmError cause;

  @override
  String toString() => 'KmRefusedHere($cause)';
}

/// Which side of the list the phone is on.
enum KmFailoverMode {
  /// On the home.
  onHome,

  /// On a replica, the home not known to be back.
  onReplica,

  /// On a replica, the home has answered since [KmFailover.healthySince] and the phone returns once that is five minutes.
  returning,
}

/// The vault's server list and which server is in use.
class KmFailover {
  KmFailover(this.servers, {this.clock = DateTime.now, this.firstByte = failoverFirstByte});

  /// The home first, then its replicas.
  final List<KlavidorServer> servers;
  final DateTime Function() clock;
  final Duration firstByte;

  var _index = 0;
  var _failures = 0;
  DateTime? _since;
  DateTime? _healthySince;
  DateTime? _lastCheck;

  /// Servers that wouldn't sign this device in, which the sheet reports: a replica that doesn't know it yet.
  final unknown = <String>{};

  /// The server in use.
  KlavidorServer get current => servers[_index];
  KlavidorServer get home => servers.first;
  bool get onHome => _index == 0;

  /// When the phone moved off the home, or null on it.
  DateTime? get since => _since;

  /// Since when the home has answered every check, or null.
  DateTime? get healthySince => _healthySince;

  KmFailoverMode get mode => onHome
      ? KmFailoverMode.onHome
      : _healthySince == null
      ? KmFailoverMode.onReplica
      : KmFailoverMode.returning;

  /// Runs [request] on the server in use. A failure counts and the request goes again; after two in a row, or a
  /// timeout, the phone moves to the next server that signs this device in ([signInTo]) and tries there. Any answer,
  /// whatever its status, ends the request: a [KmError] other than a network failure is rethrown as the server's.
  /// A server that refuses the device ([KmRefusedHere]) is left at once, and its refusal is thrown when every other
  /// refused it too. Throws a [KmFailoverExhausted] when every server failed, or one that might have taken the device
  /// couldn't be reached. With [perRequest], [request] is a whole run of
  /// requests that times each of its own (`KmApi.firstByte`, which fails with a `timedOut` [KmError]): no timer is
  /// put on the run, and a failed run is begun again, as a run killed midway is.
  Future<T> send<T>(
    Future<T> Function(KlavidorServer server) request, {
    required Future<void> Function(KlavidorServer server) signInTo,
    Duration? timeout,
    bool perRequest = false,
  }) async {
    Object last = StateError('no request was made');
    Object? unreached;
    final failedHere = <int>{};
    while (true) {
      final server = current;
      var timedOut = false;
      try {
        final pending = request(server);
        final result = await (perRequest ? pending : pending.timeout(timeout ?? firstByte));
        _failures = 0;
        return result;
      } on KmError catch (e) {
        if (e.problem != KmProblem.network) {
          // The server answered: reached, even when it refused
          _failures = 0;
          rethrow;
        }
        last = e;
        timedOut = e.timedOut;
      } on TimeoutException catch (e) {
        last = e;
        timedOut = true;
      } on KmRefusedHere {
        // Reached, and of no use to this device
        _failures = 0;
        unknown.add(server.url);
        failedHere.add(_index);
        if (await _moveOn(failedHere, signInTo, onUnreached: (e) => unreached = e)) continue;
        // The refusal is the answer only when nobody else is left who might have said otherwise
        final away = unreached;
        if (away != null) throw KmFailoverExhausted(away);
        rethrow;
      }
      _failures++;
      if (!timedOut && _failures < failoverFailures) continue;
      failedHere.add(_index);
      unreached = last;
      if (!await _moveOn(failedHere, signInTo, onUnreached: (e) => unreached = e)) throw KmFailoverExhausted(last);
    }
  }

  /// The server in use with this device signed in to it ([signInTo]), for what runs outside [send]: a server that
  /// refuses it moves the phone on to the next that doesn't, and its refusal is thrown when there is none. A server
  /// that can't be reached is thrown as it is.
  Future<KlavidorServer> signedIn({required Future<void> Function(KlavidorServer server) signInTo}) async {
    try {
      await signInTo(current);
    } on KmError catch (e) {
      if (e.problem == KmProblem.network || e.problem == KmProblem.sessionEnded) rethrow;
      unknown.add(current.url);
      Object? unreached;
      if (!await _moveOn({_index}, signInTo, onUnreached: (e) => unreached = e)) {
        final away = unreached;
        if (away != null) throw away;
        rethrow;
      }
    }
    return current;
  }

  /// Moves to the next server that wasn't tried and signs this device in there; false when none is left. A
  /// `sessionEnded` [KmError] of [signInTo] says the whole sign-in is over, and is thrown.
  Future<bool> _moveOn(
    Set<int> tried,
    Future<void> Function(KlavidorServer server) signInTo, {
    required void Function(Object error) onUnreached,
  }) async {
    for (var step = 1; step <= servers.length; step++) {
      final next = (_index + step) % servers.length;
      if (tried.contains(next)) continue;
      try {
        await signInTo(servers[next]);
      } on KmError catch (e) {
        if (e.problem == KmProblem.sessionEnded) rethrow;
        // A replica that doesn't know the device yet, or can't be reached: report it and try the others
        tried.add(next);
        if (e.problem == KmProblem.network) {
          onUnreached(e);
        } else {
          unknown.add(servers[next].url);
        }
        continue;
      } on TimeoutException catch (e) {
        tried.add(next);
        onUnreached(e);
        continue;
      }
      _switchTo(next);
      return true;
    }
    return false;
  }

  void _switchTo(int index) {
    _index = index;
    _failures = 0;
    _healthySince = null;
    _lastCheck = null;
    _since = index == 0 ? null : clock();
  }

  /// On a replica, asks the home whether it answers, at most once a minute ([probe] reads its `/kem/v1/config`
  /// and says whether anything answered). Five minutes of unbroken answers return the phone to the home, which
  /// this reports as true; one miss resets the clock.
  Future<bool> checkHome(Future<bool> Function(KlavidorServer home) probe) async {
    if (onHome) return false;
    final now = clock();
    final last = _lastCheck;
    if (last != null && now.difference(last) < failoverCheckEvery) return false;
    _lastCheck = now;
    var answered = false;
    try {
      answered = await probe(home).timeout(firstByte);
    } on KmError catch (e) {
      if (e.problem == KmProblem.sessionEnded) rethrow;
      answered = false;
    } on TimeoutException {
      answered = false;
    }
    if (!answered) {
      _healthySince = null;
      return false;
    }
    final healthy = _healthySince ??= now;
    if (now.difference(healthy) < failoverReturnAfter) return false;
    _switchTo(0);
    return true;
  }

  /// Refuses a home-only change while on a replica.
  void requireHome() {
    if (!onHome) throw KmHomeAway(using: current, since: _since ?? clock());
  }
}

/// Signs this device in on a replica with its device key, no password: a challenge for the device, answered with
/// a proof of the same key. A replica that doesn't know the device throws the server's [KmError].
Future<KmGrant> kmReplicaSignIn(KmAuthApi auth, Uri replica, String deviceId) async {
  final challenge = await auth.replicaChallenge(replica, deviceId);
  return auth.replicaVerify(replica, challenge);
}

// ─── A new server list ─────────────────────────────────────────────────

/// The `sig1` context of a promotion record's signature (`docs/federation.md`, "Home epochs, promotion and the
/// fence").
const promotionContext = 'federation-promotion';

/// A promotion record, the signed envelope `GET /kem/v1/config` carries for a vault's current epoch: the new home
/// vouches for itself. The envelope is `CBOR { 0: body, 1: signature }` with `signature = sig1("federation-promotion",
/// body)` made by the new home's identity key, and the body is `CBOR { 0: 1, 1: vault (17 bytes), 2: new epoch,
/// 3: new home (server id), 4: previous home, 5: issued at (Unix seconds), 6: replicas after the promotion }`, the
/// others in their order and the old home last.
class KmPromotion {
  const KmPromotion._({
    required this.body,
    required this.signature,
    required this.vault,
    required this.epoch,
    required this.newHome,
    required this.previousHome,
    required this.issuedAt,
    required this.replicas,
  });

  /// Reads an envelope. Anything off the format (a key that isn't there or is extra, a length that is wrong, an
  /// unknown version, bytes that aren't CBOR) is a [FormatException]; nothing is verified here.
  factory KmPromotion.parse(Uint8List envelope) {
    final Object? outer;
    final Object? inner;
    try {
      outer = cborDecode(envelope);
      final signed = outer is Map<Object, Object?> ? outer[0] : null;
      inner = signed is Uint8List ? cborDecode(signed) : null;
    } on CborError catch (e) {
      throw FormatException(e.message);
    }
    if (outer is! Map<Object, Object?> || outer.length != 2) {
      throw const FormatException('a record is a body and a signature');
    }
    final body = outer[0];
    final signature = outer[1];
    if (body is! Uint8List ||
        signature is! Uint8List ||
        (signature.length != Sig1.signatureLength && signature.length != Sig2.signatureLength)) {
      throw const FormatException('a record is a body and a sig1/sig2 signature');
    }
    if (inner is! Map<Object, Object?> || inner.length != 7 || inner[0] != 1) {
      throw const FormatException('a promotion body, version 1');
    }
    final vault = inner[1];
    final epoch = inner[2];
    final newHome = inner[3];
    final previousHome = inner[4];
    final issuedAt = inner[5];
    final replicas = inner[6];
    if (vault is! Uint8List || vault.length != 17) {
      throw const FormatException('a vault is 17 bytes');
    }
    if (epoch is! int || epoch < 1 || issuedAt is! int) {
      throw const FormatException('an epoch and a time are whole numbers');
    }
    if (newHome is! Uint8List || newHome.length != 16 || previousHome is! Uint8List || previousHome.length != 16) {
      throw const FormatException('a server id is 16 bytes');
    }
    if (replicas is! List<Object?> || replicas.length > 16 || replicas.any((id) => id is! Uint8List || id.length != 16)) {
      throw const FormatException('the replicas are server ids');
    }
    return KmPromotion._(
      body: body,
      signature: signature,
      vault: vault,
      epoch: epoch,
      newHome: uuidText(newHome),
      previousHome: uuidText(previousHome),
      issuedAt: issuedAt,
      replicas: [for (final id in replicas) uuidText(id! as Uint8List)],
    );
  }

  /// The exact bytes the signature covers.
  final Uint8List body;

  /// The 3,373-byte `sig1` signature.
  final Uint8List signature;

  /// The vault, `u8(type) || uuid`.
  final Uint8List vault;

  /// The epoch the record starts.
  final int epoch;

  /// The new home's server id: the signer.
  final String newHome;

  /// The home before the promotion.
  final String previousHome;

  /// When it was issued, Unix seconds.
  final int issuedAt;

  /// The servers after the new home, in failover order, the old home last.
  final List<String> replicas;
}

/// Checks a promotion record's signature over [body] with a server's identity key; the default is `sig1`'s, in
/// [promotionContext].
typedef KmVerifyPromotion = Future<bool> Function(Uint8List identityKey, Uint8List body, Uint8List signature);

Future<bool> sig1VerifyPromotion(Uint8List identityKey, Uint8List body, Uint8List signature) =>
    DualSig.verify(identityKey, body, signature, context: promotionContext);

/// Why a new server list was refused. The names are the ends of the `klavidor.failover.list.*` message ids.
enum KmListIssue {
  /// It is for another vault, or names no server this phone already knows.
  strangers,

  /// A known server's identity key differs from the one pinned at first sight.
  keyChanged,

  /// It moves the home, or the epoch, and carries no promotion record.
  noPromotion,

  /// The record isn't for this list, isn't signed by the new home's pinned identity key, doesn't verify, or names
  /// another home than this phone's as the one it follows.
  badPromotion,

  /// The list's epoch is below the stored one, or isn't above it when the home moves.
  oldEpoch,
}

/// A server list the phone didn't take: it keeps the old one and shows why.
class KmListRefused implements Exception {
  const KmListRefused(this.issue);

  final KmListIssue issue;

  @override
  String toString() => 'KmListRefused(${issue.name})';
}

/// What a list changes that a person agrees to before it is taken: the home, or addresses this phone doesn't know.
class KmHomeChange {
  KmHomeChange({required this.oldHome, required this.newHome, required List<Uri> added, required this.epoch, this.unbrokenChain = true})
    : added = List.unmodifiable(added);

  /// The home this phone uses now.
  final Uri oldHome;

  /// The home after the change: [oldHome] when only addresses are added.
  final Uri newHome;

  /// The addresses this phone doesn't know yet.
  final List<Uri> added;

  /// The epoch of the incoming list.
  final int epoch;

  /// False when the new home's record doesn't follow from the home this phone has: a move in between wasn't seen, so
  /// this one can't be traced back. Say so when asking.
  final bool unbrokenChain;

  bool get movesHome => newHome != oldHome;

  /// Names this very change, for a host to remember that it was declined.
  String get key => [epoch, oldHome, newHome, ...added].join(' ');

  @override
  String toString() => 'KmHomeChange($oldHome -> $newHome, +${added.length}, epoch $epoch)';
}

/// The target with [incoming], one vault of `GET /kem/v1/config?vault=user:<uuid>`, as its server list, or a
/// [KmListRefused]. The list must be for this account's vault and name at least one known server; a known server
/// keeps the identity key and certificate pin it was first seen with. A new home, or an epoch above a stored one,
/// needs the promotion record: signed by the new home with the identity key already pinned for it, for this vault
/// and epoch, naming the list's own servers. An epoch below the stored one is old news.
///
/// When the home moves, the record must also name this phone's home as the one before it, at the stored epoch plus
/// one, or follow from it through [KmVaultServers.earlierPromotions], each record signed by the home it made. A record
/// that skips epochs this phone never saw is taken only as [KmHomeChange.unbrokenChain] false.
///
/// Nothing that moves the home or adds an address is taken unless [confirm] answers true: the list of [current] is
/// returned as it was. With [fromHome] false the list is a replica's answer, which adds no server and changes nothing
/// but what a promotion does.
///
/// A phone that never took a list, signed in at a server that is no longer the home, has no key of the new home. When
/// the record verifies under the key the list names, the list is taken with the new home as a replica, its key kept at
/// first sight as any replica's is, and the home stays the one the phone has: only the list says whose key that is.
Future<KlavidorTarget> acceptServerList(
  KlavidorTarget current,
  KmVaultServers incoming, {
  KmVerifyPromotion verify = sig1VerifyPromotion,
  bool fromHome = true,
  Future<bool> Function(KmHomeChange change)? confirm,
}) async {
  final (next, unbrokenChain) = await _checkedList(current, incoming, verify, fromHome);
  final oldHome = current.home.url;
  final newHome = next.home.url;
  final known = {for (final server in current.servers) server.url};
  final added = [
    for (final server in next.servers)
      if (!known.contains(server.url)) Uri.parse(server.url),
  ];
  if (oldHome == newHome && added.isEmpty) {
    return next;
  }
  final change = KmHomeChange(
    oldHome: Uri.parse(oldHome),
    newHome: Uri.parse(newHome),
    added: added,
    epoch: incoming.epoch,
    unbrokenChain: unbrokenChain,
  );
  return confirm != null && await confirm(change) ? next : current;
}

/// The list [acceptServerList] would take, and whether a move of the home in it follows from the home of [current].
Future<(KlavidorTarget, bool)> _checkedList(
  KlavidorTarget current,
  KmVaultServers incoming,
  KmVerifyPromotion verify,
  bool fromHome,
) async {
  if (incoming.vault != 'user:${current.accountId}') {
    throw const KmListRefused(KmListIssue.strangers);
  }
  final known = {for (final server in current.servers) server.url: server};
  if (!incoming.servers.any((entry) => known.containsKey(entry.address))) {
    throw const KmListRefused(KmListIssue.strangers);
  }
  if (incoming.epoch < current.homeEpoch) {
    throw const KmListRefused(KmListIssue.oldEpoch);
  }
  final merged = <KlavidorServer>[];
  for (final entry in incoming.servers) {
    final server = entry.toServer();
    final old = known[server.url];
    if (old == null) {
      if (fromHome) {
        merged.add(_listed(server, server.identityKey, entry.serverId));
      }
      continue;
    }
    if (old.identityKey != null && old.identityKey != server.identityKey) {
      throw const KmListRefused(KmListIssue.keyChanged);
    }
    // First sight is kept
    merged.add(
      _listed(
        KlavidorServer(url: old.url, role: server.role, pin: old.pin, extra: old.extra),
        old.identityKey ?? server.identityKey,
        _serverId(old) ?? entry.serverId,
      ),
    );
  }
  final homeMoved = incoming.home.address != current.home.url;
  // A phone that never took a list trusts the first it reads, as it does a key at first sight
  final epochMoved = current.homeEpoch > 0 && incoming.epoch > current.homeEpoch;
  if (!homeMoved && !epochMoved) {
    return (fromHome ? current.copyWith(servers: merged, homeEpoch: incoming.epoch) : current, true);
  }
  if (incoming.epoch <= current.homeEpoch) {
    throw const KmListRefused(KmListIssue.oldEpoch);
  }
  final envelope = incoming.promotion;
  if (envelope == null) {
    throw const KmListRefused(KmListIssue.noPromotion);
  }
  final KmPromotion record;
  try {
    record = KmPromotion.parse(envelope);
  } on FormatException {
    throw const KmListRefused(KmListIssue.badPromotion);
  }
  final replicas = [for (final entry in incoming.servers.skip(1)) entry.serverId];
  final vault = concatBytes([u8(OwnerType.user.code), uuidBytes(current.accountId)]);
  final forThisList =
      _sameBytes(record.vault, vault) &&
      record.epoch == incoming.epoch &&
      record.newHome == incoming.home.serverId &&
      _sameTexts(record.replicas, replicas) &&
      replicas.contains(record.previousHome);
  if (!forThisList) {
    throw const KmListRefused(KmListIssue.badPromotion);
  }
  final pinned = known[incoming.home.address]?.identityKey;
  // Never a list the phone has taken one of before: there, a new home vouches with a key the phone already holds
  final firstSight = pinned == null && current.homeEpoch == 0 && homeMoved && merged.any((server) => server.url == current.home.url);
  if (pinned == null && !firstSight) {
    throw const KmListRefused(KmListIssue.badPromotion);
  }
  if (!await _signedBy(verify, pinned == null ? incoming.home.identityKey : b64urlDecode(pinned), record)) {
    throw const KmListRefused(KmListIssue.badPromotion);
  }
  if (firstSight) {
    // Only the home the phone signed in at can name a server it doesn't know
    if (!fromHome) return (current, true);
    return (
      current.copyWith(
        servers: [
          for (final server in merged)
            if (server.url == current.home.url) _withRole(server, KlavidorServer.home),
          for (final server in merged)
            if (server.url != current.home.url) _withRole(server, KlavidorServer.replica),
        ],
        homeEpoch: incoming.epoch,
      ),
      true,
    );
  }
  var unbrokenChain = true;
  if (homeMoved) {
    final homeId = _serverId(current.home) ?? incoming.servers.where((entry) => entry.address == current.home.url).firstOrNull?.serverId;
    // The pinned identity key of each server this phone knows, by its server id
    final keys = <String, String>{
      for (final server in current.servers)
        if ((_serverId(server) ?? incoming.servers.where((entry) => entry.address == server.url).firstOrNull?.serverId, server.identityKey)
            case (final String id, final String key))
          id: key,
    };
    unbrokenChain = current.homeEpoch == 0
        ? record.previousHome == homeId
        : await _follows(homeId, current.homeEpoch, record, incoming.earlierPromotions, keys, vault, verify);
    // A record that skips no epoch and still doesn't follow this phone's home is not a move from it
    if (!unbrokenChain && current.homeEpoch > 0 && record.epoch == current.homeEpoch + 1) {
      throw const KmListRefused(KmListIssue.badPromotion);
    }
  }
  return (current.copyWith(servers: merged, homeEpoch: incoming.epoch), unbrokenChain);
}

/// Whether [record] follows the home [homeId] at [epoch]: it names it as the home before at the next epoch, or the
/// records of [earlier] lead there, one epoch each, every one signed by the home it made under its pinned key.
Future<bool> _follows(
  String? homeId,
  int epoch,
  KmPromotion record,
  List<Uint8List> earlier,
  Map<String, String> keys,
  Uint8List vault,
  KmVerifyPromotion verify,
) async {
  if (homeId == null) return false;
  final between = <int, KmPromotion>{};
  for (final envelope in earlier) {
    final KmPromotion past;
    try {
      past = KmPromotion.parse(envelope);
    } on FormatException {
      return false;
    }
    if (past.epoch > epoch && past.epoch < record.epoch) between[past.epoch] = past;
  }
  var home = homeId;
  for (var next = epoch + 1; next < record.epoch; next++) {
    final past = between[next];
    final key = past == null ? null : keys[past.newHome];
    if (past == null || key == null || past.previousHome != home || !_sameBytes(past.vault, vault)) return false;
    if (!await _signedBy(verify, b64urlDecode(key), past)) return false;
    home = past.newHome;
  }
  return record.previousHome == home;
}

Future<bool> _signedBy(KmVerifyPromotion verify, Uint8List identityKey, KmPromotion record) async {
  try {
    return await verify(identityKey, record.body, record.signature);
  } on Object {
    return false;
  }
}

/// The key of a listed server's extra that keeps its server id, as first seen.
const _serverIdKey = 'serverId';

String? _serverId(KlavidorServer server) => server.extra[_serverIdKey] is String ? server.extra[_serverIdKey]! as String : null;

KlavidorServer _listed(KlavidorServer server, String? identityKey, String serverId) => KlavidorServer(
  url: server.url,
  role: server.role,
  pin: server.pin,
  identityKey: identityKey,
  extra: {...server.extra, _serverIdKey: serverId},
);

KlavidorServer _withRole(KlavidorServer server, String role) =>
    KlavidorServer(url: server.url, role: role, pin: server.pin, identityKey: server.identityKey, extra: server.extra);

bool _sameBytes(List<int> a, List<int> b) {
  if (a.length != b.length) {
    return false;
  }
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) {
      return false;
    }
  }
  return true;
}

bool _sameTexts(List<String> a, List<String> b) {
  if (a.length != b.length) {
    return false;
  }
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) {
      return false;
    }
  }
  return true;
}
