// Dedicated persistent background `Isolate` worker for `agent1` ML-DSA-87 /
// ML-KEM-1024 operations with an in-isolate expanded NTT key cache
// (`docs/agent-access.md` §2.1).
//
// Keeps pure-Dart PQ cryptography off the Flutter UI thread, transfers secret
// and large envelope buffers zero-copy via `TransferableTypedData`, serializes
// isolate commands so `lock()` / `dispose()` drain in-flight operations cleanly,
// and wipes temporary buffers on both sides.

library;

import 'dart:async';
import 'dart:isolate';
import 'dart:typed_data';

import 'account/agent1.dart';
import 'account/encoding.dart';
import 'account/kx1.dart';
import 'account/sealed_box.dart' as sb;
import 'account/sig1.dart';
import 'account/sig2.dart';
import 'ml_dsa_provider.dart';

/// Persistent background-isolate worker executing `agent1` PQ crypto with an
/// in-isolate [Agent1ExpandedKeyCache].
///
/// The isolate starts lazily on the first call (or eagerly via [warmUp]) and
/// stays alive across calls so pre-expanded ML-DSA-87 and ML-KEM-1024 NTT
/// matrices are reused. Call [lock] when locking the app (wiping all cached
/// expanded keys inside the isolate after draining in-flight calls) and
/// [dispose] when shutting down.
final class Agent1CryptoWorker {
  Agent1CryptoWorker({this.maxEntries = Agent1ExpandedKeyCache.defaultMaxEntries, this.idleTtl}) {
    if (maxEntries < 1) throw ArgumentError.value(maxEntries, 'maxEntries', 'must be >= 1');
    if (idleTtl != null && idleTtl!.isNegative) {
      throw ArgumentError.value(idleTtl, 'idleTtl', 'must not be negative');
    }
  }

  final int maxEntries;
  final Duration? idleTtl;

  Isolate? _isolate;
  SendPort? _workerPort;
  ReceivePort? _responses;
  ReceivePort? _errorPort;
  ReceivePort? _exitPort;
  Completer<SendPort>? _ready;
  Future<SendPort>? _starting;
  Completer<Object?>? _shutdownDone;
  int _nextId = 1;
  final _pending = <int, Completer<Object?>>{};
  bool _disposed = false;

  /// Pre-spawns the background isolate so the first approval incurs no isolate
  /// startup latency.
  Future<void> warmUp() async {
    await _ensurePort();
  }

  Future<SendPort> _ensurePort() {
    if (_disposed) throw StateError('Agent1CryptoWorker has been disposed');
    final port = _workerPort;
    if (port != null) return Future<SendPort>.value(port);
    return _starting ??= _startIsolate();
  }

  Future<SendPort> _startIsolate() async {
    final ready = Completer<SendPort>();
    // Prevent an unhandled async error if dispose()/onError completes `ready`
    // while this method is still suspended inside `Isolate.spawn(...)`.
    ready.future.ignore();
    _ready = ready;
    final rx = ReceivePort();
    final errPort = ReceivePort();
    final exitPort = ReceivePort();
    _responses = rx;
    _errorPort = errPort;
    _exitPort = exitPort;

    rx.listen((Object? message) {
      if (message is SendPort) {
        _workerPort = message;
        if (!ready.isCompleted) ready.complete(message);
        return;
      }
      if (message is List<Object?> && message.length == 3) {
        final id = message[0]! as int;
        final ok = message[1]! as bool;
        final payload = message[2];
        final completer = _pending.remove(id);
        if (completer == null || completer.isCompleted) return;
        if (ok) {
          completer.complete(payload);
        } else {
          completer.completeError(_decodeError(payload));
        }
      }
    });

    errPort.listen((Object? error) {
      _failAndReset(StateError('Agent1CryptoWorker isolate error: $error'));
    });

    exitPort.listen((Object? _) {
      if (_disposed) {
        final shutdown = _shutdownDone;
        if (shutdown != null && !shutdown.isCompleted) {
          shutdown.complete(null);
        }
        return;
      }
      _failAndReset(StateError('Agent1CryptoWorker isolate exited unexpectedly'));
    });

    try {
      final isolate = await Isolate.spawn(
        _workerMain,
        // The isolate's globals start at their defaults: it is told which ML-DSA to sign with
        <Object?>[rx.sendPort, maxEntries, idleTtl?.inMicroseconds, mlDsaFactory],
        onError: errPort.sendPort,
        onExit: exitPort.sendPort,
        debugName: 'klavidor-agent1-crypto',
      );
      if (_disposed) {
        isolate.kill(priority: Isolate.immediate);
        _cleanup(StateError('Agent1CryptoWorker was disposed during startup'));
        throw StateError('Agent1CryptoWorker was disposed during startup');
      }
      _isolate = isolate;
      final port = await ready.future;
      if (_disposed) {
        port.send(const <Object?>[0, 'shutdown', <String, Object?>{}]);
        _cleanup(StateError('Agent1CryptoWorker was disposed during startup'));
        throw StateError('Agent1CryptoWorker was disposed during startup');
      }
      return port;
    } catch (e) {
      _cleanup(e);
      rethrow;
    }
  }

  void _failAndReset(Object error) {
    _cleanup(error);
  }

  Future<T> _call<T>(String op, Map<String, Object?> args) async {
    final port = await _ensurePort();
    if (_disposed) throw StateError('Agent1CryptoWorker has been disposed');
    final id = _nextId++;
    final completer = Completer<Object?>();
    _pending[id] = completer;
    port.send(<Object?>[id, op, args]);
    final result = await completer.future;
    return result as T;
  }

  void _cleanup([Object? failure]) {
    final err = failure ?? StateError('Agent1CryptoWorker disposed');
    final ready = _ready;
    _ready = null;
    if (ready != null && !ready.isCompleted) {
      ready.completeError(err);
    }
    _workerPort = null;
    _starting = null;
    _responses?.close();
    _responses = null;
    _errorPort?.close();
    _errorPort = null;
    _exitPort?.close();
    _exitPort = null;
    _isolate?.kill(priority: Isolate.immediate);
    _isolate = null;
    final pendingCopy = List<Completer<Object?>>.of(_pending.values);
    _pending.clear();
    for (final completer in pendingCopy) {
      if (!completer.isCompleted) {
        completer.completeError(err);
      }
    }
    _shutdownDone = null;
  }

  /// Expands and caches a 64-byte signing private key inside the worker isolate under [keyId].
  Future<Uint8List> unlockSigningKey({required String keyId, SigSuite suite = SigSuite.sig2, required Uint8List privateKey}) async {
    final res = await _call<TransferableTypedData>('unlockSigningKey', {
      'keyId': keyId,
      'suite': suite.toWireByte(),
      'privateKey': _transferCopy(privateKey),
    });
    return _materialize(res);
  }

  /// Expands and caches a 96-byte `kx1` private key inside the worker isolate under [keyId].
  Future<Uint8List> unlockKxKey({required String keyId, required Uint8List privateKey}) async {
    final res = await _call<TransferableTypedData>('unlockKxKey', {'keyId': keyId, 'privateKey': _transferCopy(privateKey)});
    return _materialize(res);
  }

  /// Evicts and zeroizes one cached key by [keyId].
  Future<void> evictKey(String keyId) async {
    if (_disposed) throw StateError('Agent1CryptoWorker has been disposed');
    if (_workerPort == null && _starting == null) return;
    await _call<Object?>('evictKey', {'keyId': keyId});
  }

  /// Zeroizes and clears every cached expanded key inside the worker isolate
  /// after draining any previously queued operations.
  Future<void> lock() async {
    if (_disposed || (_workerPort == null && _starting == null)) return;
    await _call<Object?>('lock', const {});
  }

  /// Drains queued operations, zeroizes every cached key, and terminates the background isolate.
  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    final port = _workerPort;
    if (port != null) {
      final id = _nextId++;
      final done = Completer<Object?>();
      _pending[id] = done;
      _shutdownDone = done;
      port.send(<Object?>[id, 'shutdown', const <String, Object?>{}]);
      try {
        await done.future.timeout(const Duration(seconds: 2));
      } on Object {
        // Fall through to immediate kill in _cleanup().
      }
    }
    _cleanup(StateError('Agent1CryptoWorker disposed'));
  }

  /// Signs [message] under [context] using the cached expanded signing key [keyId].
  Future<Uint8List> sign({required String keyId, required String context, required List<int> message, Uint8List? randomness}) async {
    final res = await _call<TransferableTypedData>('sign', {
      'keyId': keyId,
      'context': context,
      'message': _transferCopy(message),
      'randomness': randomness == null ? null : _transferCopy(randomness),
    });
    return _materialize(res);
  }

  /// Verifies a `sig1`/`sig2` signature over [message] under [context].
  Future<bool> verify({required Uint8List publicKey, required String context, required List<int> message, required Uint8List signature}) =>
      _call<bool>('verify', {
        'publicKey': _transferCopy(publicKey),
        'context': context,
        'message': _transferCopy(message),
        'signature': _transferCopy(signature),
      });

  /// Seals [plaintext] to [publicKey] under [context] and [aad].
  Future<Uint8List> sealBox({
    required Uint8List publicKey,
    required String context,
    List<int> aad = const [],
    required List<int> plaintext,
  }) async {
    final res = await _call<TransferableTypedData>('sealBox', {
      'publicKey': _transferCopy(publicKey),
      'context': context,
      'aad': Uint8List.fromList(aad),
      'plaintext': _transferCopy(plaintext),
    });
    return _materialize(res);
  }

  /// Opens [box] using the cached expanded `kx1` private key [keyId].
  Future<Uint8List> openBox({required String keyId, required String context, List<int> aad = const [], required Uint8List box}) async {
    final res = await _call<TransferableTypedData>('openBox', {
      'keyId': keyId,
      'context': context,
      'aad': Uint8List.fromList(aad),
      'box': _transferCopy(box),
    });
    return _materialize(res);
  }

  /// Opens and verifies an `AgentRequest` using the cached expanded approver `kx1` key.
  Future<({AgentRequestBody body, Uint8List bodyHash})> openRequest({
    required String approverKxKeyId,
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> requestId,
    required List<int> approverId,
    required Uint8List runnerSigPk,
    required List<int> bodyCt,
    required List<int> keyBox,
  }) async {
    final res = await _call<List<Object?>>('openRequest', {
      'approverKxKeyId': approverKxKeyId,
      'accountId': Uint8List.fromList(accountId),
      'runnerId': Uint8List.fromList(runnerId),
      'requestId': Uint8List.fromList(requestId),
      'approverId': Uint8List.fromList(approverId),
      'runnerSigPk': _transferCopy(runnerSigPk),
      'bodyCt': _transferCopy(bodyCt),
      'keyBox': _transferCopy(keyBox),
    });
    final bodyBytes = _materialize(res[0]! as TransferableTypedData);
    return (body: AgentRequestBody.decode(bodyBytes), bodyHash: res[1]! as Uint8List);
  }

  /// Signs and seals an [AgentReleaseBody] (`34,397 B`) using the cached expanded approver key.
  Future<Uint8List> sealRelease({
    required String approverSigKeyId,
    required AgentReleaseBody release,
    required Uint8List oneTimeKx1PublicKey,
    Uint8List? sigRandomness,
  }) async {
    final encoded = release.encode();
    final TransferableTypedData transferred;
    try {
      transferred = _transferOwned(encoded);
    } finally {
      wipe(encoded);
    }
    final res = await _call<TransferableTypedData>('sealRelease', {
      'approverSigKeyId': approverSigKeyId,
      'releaseBody': transferred,
      'oneTimeKx1PublicKey': _transferCopy(oneTimeKx1PublicKey),
      'sigRandomness': sigRandomness == null ? null : _transferCopy(sigRandomness),
    });
    return _materialize(res);
  }

  /// Signs and seals a [RunnerControlBody] (`9,821 B`) using the cached expanded signing key.
  Future<Uint8List> sealControl({
    required String signingKeyId,
    required RunnerControlBody control,
    required Uint8List runnerKxPk,
    Uint8List? sigRandomness,
  }) async {
    final res = await _call<TransferableTypedData>('sealControl', {
      'signingKeyId': signingKeyId,
      'controlBody': _transferOwned(control.encode()),
      'runnerKxPk': _transferCopy(runnerKxPk),
      'sigRandomness': sigRandomness == null ? null : _transferCopy(sigRandomness),
    });
    return _materialize(res);
  }

  /// Opens and verifies an `AgentNotice` using the cached expanded approver `kx1` key.
  Future<AgentNoticeBody> openNotice({
    required String approverKxKeyId,
    required List<int> accountId,
    required List<int> runnerId,
    required List<int> requestId,
    required List<int> approverId,
    required Uint8List runnerSigPk,
    required List<int> bodyCt,
    required List<int> keyBox,
  }) async {
    final res = await _call<TransferableTypedData>('openNotice', {
      'approverKxKeyId': approverKxKeyId,
      'accountId': Uint8List.fromList(accountId),
      'runnerId': Uint8List.fromList(runnerId),
      'requestId': Uint8List.fromList(requestId),
      'approverId': Uint8List.fromList(approverId),
      'runnerSigPk': _transferCopy(runnerSigPk),
      'bodyCt': _transferCopy(bodyCt),
      'keyBox': _transferCopy(keyBox),
    });
    return AgentNoticeBody.decode(_materialize(res));
  }

  /// Signs an [AgentVaultEnvelope] under `"agent-vault-state"` using the cached expanded key.
  Future<Uint8List> signVaultEnvelope({
    required String approverSigKeyId,
    required AgentVaultEnvelope envelope,
    Uint8List? randomness,
  }) async {
    final encoded = envelope.encode();
    final TransferableTypedData transferred;
    try {
      transferred = _transferOwned(encoded);
    } finally {
      wipe(encoded);
    }
    final res = await _call<TransferableTypedData>('signVaultEnvelope', {
      'approverSigKeyId': approverSigKeyId,
      'envelopeBody': transferred,
      'randomness': randomness == null ? null : _transferCopy(randomness),
    });
    return _materialize(res);
  }

  /// Signs and seals a [CapabilityManifestBody] using the cached expanded key.
  Future<Uint8List> sealCapabilityManifest({
    required String approverSigKeyId,
    required CapabilityManifestBody manifest,
    required Uint8List runnerKxPk,
    Uint8List? sigRandomness,
  }) async {
    final encoded = manifest.encode();
    final TransferableTypedData transferred;
    try {
      transferred = _transferOwned(encoded);
    } finally {
      wipe(encoded);
    }
    final res = await _call<TransferableTypedData>('sealCapabilityManifest', {
      'approverSigKeyId': approverSigKeyId,
      'manifestBody': transferred,
      'runnerKxPk': _transferCopy(runnerKxPk),
      'sigRandomness': sigRandomness == null ? null : _transferCopy(sigRandomness),
    });
    return _materialize(res);
  }

  /// Checkpoint-signs a hash-chained batch of [AuditReceiptBody] records using the cached expanded key.
  Future<Uint8List> signReceiptBatch({
    required String approverSigKeyId,
    required List<AuditReceiptBody> receipts,
    Uint8List? randomness,
  }) async {
    final res = await _call<TransferableTypedData>('signReceiptBatch', {
      'approverSigKeyId': approverSigKeyId,
      'receipts': [for (final r in receipts) _transferOwned(r.encode())],
      'randomness': randomness == null ? null : _transferCopy(randomness),
    });
    return _materialize(res);
  }

  /// Generates a complete split approver key bundle (`approver_sig`, `lease_sig`, `approver_kx`)
  /// off the UI isolate, transferring secret seeds zero-copy and wiping worker copies immediately.
  Future<
    ({
      Uint8List approverSigSk,
      Uint8List approverSigPk,
      Uint8List leaseSigSk,
      Uint8List leaseSigPk,
      Uint8List approverKxSk,
      Uint8List approverKxPk,
    })
  >
  generateApproverKeys({SigSuite sigSuite = SigSuite.sig2}) async {
    final res = await _call<List<Object?>>('generateApproverKeys', {'suite': sigSuite.toWireByte()});
    return (
      approverSigSk: _materialize(res[0]! as TransferableTypedData),
      approverSigPk: _materialize(res[1]! as TransferableTypedData),
      leaseSigSk: _materialize(res[2]! as TransferableTypedData),
      leaseSigPk: _materialize(res[3]! as TransferableTypedData),
      approverKxSk: _materialize(res[4]! as TransferableTypedData),
      approverKxPk: _materialize(res[5]! as TransferableTypedData),
    );
  }

  /// Verifies a genesis or QR-paired `ApproverSetSigned` envelope off the UI isolate.
  Future<({ApproverSetBody body, Uint8List bodyHash})> verifyInitialApproverSet(List<int> signed) async {
    final res = await _call<List<Object?>>('verifyInitialApproverSet', {'signed': _transferCopy(signed)});
    return (body: ApproverSetBody.decode(_materialize(res[0]! as TransferableTypedData)), bodyHash: res[1]! as Uint8List);
  }

  /// Verifies a hash-chained `ApproverSetSigned` update against [current] off the UI isolate.
  Future<({ApproverSetBody body, Uint8List bodyHash})> verifyNextApproverSet({
    required ApproverSetBody current,
    required List<int> currentHash,
    required List<int> nextSigned,
  }) async {
    final res = await _call<List<Object?>>('verifyNextApproverSet', {
      'current': _transferOwned(current.encode()),
      'currentHash': Uint8List.fromList(currentHash),
      'nextSigned': _transferCopy(nextSigned),
    });
    return (body: ApproverSetBody.decode(_materialize(res[0]! as TransferableTypedData)), bodyHash: res[1]! as Uint8List);
  }

  /// Candidate Phone 2 signs and MACs its [ApproverEntry] off the UI isolate (`agent1/enroll-phone`).
  Future<({Uint8List entryBytes, Uint8List signature, Uint8List mac})> signEnrollCandidate({
    required ApproverEntry entry,
    required Uint8List candidateApproverSk,
    required List<int> kEnroll,
    Uint8List? randomness,
  }) async {
    final res = await _call<List<Object?>>('signEnrollCandidate', {
      'entry': _transferOwned(entry.encode()),
      'candidateApproverSk': _transferCopy(candidateApproverSk),
      'kEnroll': _transferCopy(kEnroll),
      'randomness': randomness == null ? null : _transferCopy(randomness),
    });
    return (
      entryBytes: _materialize(res[0]! as TransferableTypedData),
      signature: _materialize(res[1]! as TransferableTypedData),
      mac: res[2]! as Uint8List,
    );
  }

  /// Phone 1 verifies Phone 2's enrollment blob off the UI isolate (`agent1/enroll-phone`).
  Future<ApproverEntry> verifyEnrollCandidate({
    required List<int> entryBytes,
    required List<int> signature,
    required List<int> mac,
    required List<int> kEnroll,
    required List<int> expectedPkHash,
  }) async {
    final res = await _call<TransferableTypedData>('verifyEnrollCandidate', {
      'entryBytes': _transferCopy(entryBytes),
      'signature': _transferCopy(signature),
      'mac': Uint8List.fromList(mac),
      'kEnroll': _transferCopy(kEnroll),
      'expectedPkHash': Uint8List.fromList(expectedPkHash),
    });
    return ApproverEntry.fromBytes(_materialize(res));
  }

  /// Verifies a runner's `RunnerPairCommit` MAC and `sig2` signature off the UI isolate (`agent1/pair`).
  Future<RunnerPairCommitBody> verifyRunnerPairCommit({
    required List<int> bodyBytes,
    required List<int> runnerSig,
    required List<int> runnerMac,
    required List<int> kPairRunner,
  }) async {
    final res = await _call<TransferableTypedData>('verifyRunnerPairCommit', {
      'bodyBytes': _transferCopy(bodyBytes),
      'runnerSig': _transferCopy(runnerSig),
      'runnerMac': Uint8List.fromList(runnerMac),
      'kPairRunner': _transferCopy(kPairRunner),
    });
    return RunnerPairCommitBody.decode(_materialize(res));
  }
}

/// Copies [bytes] into a [TransferableTypedData] and immediately wipes the temporary
/// host-heap copy so no stray secret copy lingers on the UI isolate.
TransferableTypedData _transferCopy(List<int> bytes) {
  final copy = Uint8List.fromList(bytes);
  try {
    return TransferableTypedData.fromList([copy]);
  } finally {
    wipe(copy);
  }
}

/// Wraps a newly allocated [owned] buffer in a [TransferableTypedData] and wipes
/// [owned] immediately in `finally`.
TransferableTypedData _transferOwned(Uint8List owned) {
  try {
    return TransferableTypedData.fromList([owned]);
  } finally {
    wipe(owned);
  }
}

Uint8List _materialize(TransferableTypedData data) => data.materialize().asUint8List();

Object _encodeError(Object error) => switch (error) {
  MalformedException(:final message) => <Object?>['malformed', message],
  CorruptedException(:final message) => <Object?>['corrupted', message],
  StateError(:final message) => <Object?>['state', message],
  ArgumentError(:final message) => <Object?>['argument', '$message'],
  _ => <Object?>['other', '$error'],
};

Object _decodeError(Object? encoded) {
  if (encoded is List<Object?> && encoded.length == 2) {
    final kind = encoded[0] as String?;
    final msg = '${encoded[1]}';
    return switch (kind) {
      'malformed' => MalformedException(msg),
      'corrupted' => CorruptedException(msg),
      'state' => StateError(msg),
      'argument' => ArgumentError(msg),
      _ => Exception(msg),
    };
  }
  return Exception('$encoded');
}

Future<void> _workerMain(List<Object?> init) async {
  final hostPort = init[0]! as SendPort;
  final maxEntries = init[1]! as int;
  final idleTtlMicros = init[2] as int?;
  mlDsaFactory = init[3]! as MlDsaProviderFactory;
  final inbox = ReceivePort();
  final cache = Agent1ExpandedKeyCache(
    maxEntries: maxEntries,
    idleTtl: idleTtlMicros == null ? null : Duration(microseconds: idleTtlMicros),
  );
  hostPort.send(inbox.sendPort);

  // Process messages strictly sequentially so `lock()` and `shutdown` always
  // drain in-flight async operations before wiping cached keys or exiting.
  await for (final message in inbox) {
    if (message is! List<Object?> || message.length != 3) continue;
    final id = message[0]! as int;
    final op = message[1]! as String;
    final args = message[2] as Map<String, Object?>? ?? const <String, Object?>{};
    try {
      final result = await _dispatch(cache, op, args);
      if (op == 'shutdown') {
        cache.lock();
        hostPort.send(<Object?>[id, true, null]);
        inbox.close();
        Isolate.exit();
      }
      hostPort.send(<Object?>[id, true, result]);
    } on Object catch (e) {
      hostPort.send(<Object?>[id, false, _encodeError(e)]);
    }
  }
}

Future<Object?> _dispatch(Agent1ExpandedKeyCache cache, String op, Map<String, Object?> args) async {
  switch (op) {
    case 'unlockSigningKey':
      final sk = _materialize(args['privateKey']! as TransferableTypedData);
      try {
        final pk = await cache.unlockSigningKey(
          keyId: args['keyId']! as String,
          suite: SigSuite.fromWireByte(args['suite']! as int),
          privateKey: sk,
        );
        return _transferOwned(pk);
      } finally {
        wipe(sk);
      }
    case 'unlockKxKey':
      final sk = _materialize(args['privateKey']! as TransferableTypedData);
      try {
        final pk = await cache.unlockKxKey(keyId: args['keyId']! as String, privateKey: sk);
        return _transferOwned(pk);
      } finally {
        wipe(sk);
      }
    case 'evictKey':
      cache.evictKey(args['keyId']! as String);
      return null;
    case 'lock':
    case 'shutdown':
      cache.lock();
      return null;
    case 'sign':
      final message = _materialize(args['message']! as TransferableTypedData);
      final rawRand = args['randomness'] as TransferableTypedData?;
      final rand = rawRand == null ? null : _materialize(rawRand);
      try {
        final sig = await cache
            .requireSigningKey(args['keyId']! as String)
            .sign(message, context: args['context']! as String, randomness: rand);
        return _transferOwned(sig);
      } finally {
        wipe(message);
        if (rand != null) wipe(rand);
      }
    case 'verify':
      return DualSig.verify(
        _materialize(args['publicKey']! as TransferableTypedData),
        _materialize(args['message']! as TransferableTypedData),
        _materialize(args['signature']! as TransferableTypedData),
        context: args['context']! as String,
      );
    case 'sealBox':
      final plaintext = _materialize(args['plaintext']! as TransferableTypedData);
      try {
        final boxed = await sb.sealBox(
          _materialize(args['publicKey']! as TransferableTypedData),
          plaintext,
          context: args['context']! as String,
          aad: args['aad']! as Uint8List,
        );
        return _transferOwned(boxed);
      } finally {
        wipe(plaintext);
      }
    case 'openBox':
      final plain = await sb.openBoxExpanded(
        _materialize(args['box']! as TransferableTypedData),
        cache.requireKxKey(args['keyId']! as String),
        context: args['context']! as String,
        aad: args['aad']! as Uint8List,
      );
      return _transferOwned(plain);
    case 'openRequest':
      final bodyCt = _materialize(args['bodyCt']! as TransferableTypedData);
      final keyBox = _materialize(args['keyBox']! as TransferableTypedData);
      final (:body, :bodyHash) = await AgentRequestBody.openExpanded(
        accountId: args['accountId']! as Uint8List,
        runnerId: args['runnerId']! as Uint8List,
        requestId: args['requestId']! as Uint8List,
        approverId: args['approverId']! as Uint8List,
        approverKxSk: cache.requireKxKey(args['approverKxKeyId']! as String),
        runnerSigPk: _materialize(args['runnerSigPk']! as TransferableTypedData),
        bodyCt: bodyCt,
        keyBox: keyBox,
      );
      return <Object?>[_transferOwned(body.encode()), bodyHash];
    case 'sealRelease':
      final raw = _materialize(args['releaseBody']! as TransferableTypedData);
      final rawRand = args['sigRandomness'] as TransferableTypedData?;
      final rand = rawRand == null ? null : _materialize(rawRand);
      AgentReleaseBody? release;
      try {
        release = AgentReleaseBody.decode(raw);
        final boxed = await release.sealExpanded(
          approverSigKey: cache.requireSigningKey(args['approverSigKeyId']! as String),
          oneTimeKx1PublicKey: _materialize(args['oneTimeKx1PublicKey']! as TransferableTypedData),
          sigRandomness: rand,
        );
        return _transferOwned(boxed);
      } finally {
        wipe(raw);
        if (rand != null) wipe(rand);
        release?.dispose();
      }
    case 'sealControl':
      final raw = _materialize(args['controlBody']! as TransferableTypedData);
      final rawRand = args['sigRandomness'] as TransferableTypedData?;
      final rand = rawRand == null ? null : _materialize(rawRand);
      try {
        final control = RunnerControlBody.decode(raw);
        final boxed = await control.sealExpanded(
          signingKey: cache.requireSigningKey(args['signingKeyId']! as String),
          runnerKxPk: _materialize(args['runnerKxPk']! as TransferableTypedData),
          sigRandomness: rand,
        );
        return _transferOwned(boxed);
      } finally {
        wipe(raw);
        if (rand != null) wipe(rand);
      }
    case 'openNotice':
      final notice = await AgentNoticeBody.openExpanded(
        accountId: args['accountId']! as Uint8List,
        runnerId: args['runnerId']! as Uint8List,
        requestId: args['requestId']! as Uint8List,
        approverId: args['approverId']! as Uint8List,
        approverKxSk: cache.requireKxKey(args['approverKxKeyId']! as String),
        runnerSigPk: _materialize(args['runnerSigPk']! as TransferableTypedData),
        bodyCt: _materialize(args['bodyCt']! as TransferableTypedData),
        keyBox: _materialize(args['keyBox']! as TransferableTypedData),
      );
      return _transferOwned(notice.encode());
    case 'signVaultEnvelope':
      final raw = _materialize(args['envelopeBody']! as TransferableTypedData);
      final rawRand = args['randomness'] as TransferableTypedData?;
      final rand = rawRand == null ? null : _materialize(rawRand);
      try {
        final env = AgentVaultEnvelope.decode(raw);
        final signed = await env.signExpanded(cache.requireSigningKey(args['approverSigKeyId']! as String), randomness: rand);
        return _transferOwned(signed);
      } finally {
        wipe(raw);
        if (rand != null) wipe(rand);
      }
    case 'sealCapabilityManifest':
      final raw = _materialize(args['manifestBody']! as TransferableTypedData);
      final rawRand = args['sigRandomness'] as TransferableTypedData?;
      final rand = rawRand == null ? null : _materialize(rawRand);
      try {
        final manifest = CapabilityManifestBody.decode(raw);
        final boxed = await manifest.sealBoxExpanded(
          approverSigKey: cache.requireSigningKey(args['approverSigKeyId']! as String),
          runnerKxPk: _materialize(args['runnerKxPk']! as TransferableTypedData),
          sigRandomness: rand,
        );
        return _transferOwned(boxed);
      } finally {
        wipe(raw);
        if (rand != null) wipe(rand);
      }
    case 'signReceiptBatch':
      final rawList = (args['receipts']! as List<Object?>).cast<TransferableTypedData>();
      final rawRand = args['randomness'] as TransferableTypedData?;
      final rand = rawRand == null ? null : _materialize(rawRand);
      try {
        final receipts = [for (final t in rawList) AuditReceiptBody.decode(_materialize(t))];
        final batch = await signReceiptBatchExpanded(
          approverSigKey: cache.requireSigningKey(args['approverSigKeyId']! as String),
          receipts: receipts,
          randomness: rand,
        );
        return _transferOwned(batch);
      } finally {
        if (rand != null) wipe(rand);
      }
    case 'generateApproverKeys':
      final suite = SigSuite.fromWireByte(args['suite']! as int);
      final approverSig = suite == SigSuite.sig2 ? await Sig2.generate() : await Sig1.generate();
      final leaseSig = suite == SigSuite.sig2 ? await Sig2.generate() : await Sig1.generate();
      final approverKx = await Kx1.generate();
      try {
        return <Object?>[
          _transferOwned(approverSig.privateKey),
          _transferOwned(approverSig.publicKey),
          _transferOwned(leaseSig.privateKey),
          _transferOwned(leaseSig.publicKey),
          _transferOwned(approverKx.privateKey),
          _transferOwned(approverKx.publicKey),
        ];
      } finally {
        wipe(approverSig.privateKey);
        wipe(leaseSig.privateKey);
        wipe(approverKx.privateKey);
      }
    case 'verifyInitialApproverSet':
      final verified = await verifyInitialApproverSet(_materialize(args['signed']! as TransferableTypedData));
      return <Object?>[_transferOwned(verified.body.encode()), verified.bodyHash];
    case 'verifyNextApproverSet':
      final current = ApproverSetBody.decode(_materialize(args['current']! as TransferableTypedData));
      final verified = await verifyNextApproverSet(
        current: current,
        currentHash: args['currentHash']! as Uint8List,
        nextSigned: _materialize(args['nextSigned']! as TransferableTypedData),
      );
      return <Object?>[_transferOwned(verified.body.encode()), verified.bodyHash];
    case 'signEnrollCandidate':
      final entry = ApproverEntry.fromBytes(_materialize(args['entry']! as TransferableTypedData));
      final sk = _materialize(args['candidateApproverSk']! as TransferableTypedData);
      final kEnroll = _materialize(args['kEnroll']! as TransferableTypedData);
      final rawRand = args['randomness'] as TransferableTypedData?;
      final rand = rawRand == null ? null : _materialize(rawRand);
      try {
        final signed = await signEnrollCandidate(entry: entry, candidateApproverSk: sk, kEnroll: kEnroll, randomness: rand);
        return <Object?>[_transferOwned(signed.entryBytes), _transferOwned(signed.signature), signed.mac];
      } finally {
        wipe(sk);
        wipe(kEnroll);
        if (rand != null) wipe(rand);
      }
    case 'verifyEnrollCandidate':
      final kEnroll = _materialize(args['kEnroll']! as TransferableTypedData);
      try {
        final entry = await verifyEnrollCandidate(
          entryBytes: _materialize(args['entryBytes']! as TransferableTypedData),
          signature: _materialize(args['signature']! as TransferableTypedData),
          mac: args['mac']! as Uint8List,
          kEnroll: kEnroll,
          expectedPkHash: args['expectedPkHash']! as Uint8List,
        );
        return _transferOwned(entry.encode());
      } finally {
        wipe(kEnroll);
      }
    case 'verifyRunnerPairCommit':
      final kPairRunner = _materialize(args['kPairRunner']! as TransferableTypedData);
      try {
        final commit = await RunnerPairCommitBody.verifyWithMac(
          bodyBytes: _materialize(args['bodyBytes']! as TransferableTypedData),
          runnerSig: _materialize(args['runnerSig']! as TransferableTypedData),
          runnerMac: args['runnerMac']! as Uint8List,
          kPairRunner: kPairRunner,
        );
        return _transferOwned(commit.encode());
      } finally {
        wipe(kPairRunner);
      }
    default:
      throw ArgumentError.value(op, 'op', 'unknown Agent1CryptoWorker operation');
  }
}
