/// The routes a rotation of the root key uses (`crates/klavidor-api-kem/src/routes/rotation.rs`, `docs/crypto.md`
/// "Rotating the root key"). Nothing secret is made here: these carry what the server stores.
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../../../crypto/account/encoding.dart';
import '../../../models/json.dart';
import 'km_api.dart';
import 'km_rotation_types.dart';
import 'km_session.dart';

/// Another server that holds a copy. [keepsOldCopies]: it is older and keeps the old copies until it is updated.
typedef KmRotationReplica = ({String address, bool keepsOldCopies});

List<KmRotationReplica> _replicas(Object? value) => [
  if (value is List<Object?>)
    for (final replica in value)
      if (replica case {'address': final String address})
        (address: address, keepsOldCopies: (replica as Map<String, Object?>)['keepsOldCopies'] == true),
];

/// A contact with a box of the root key, as the plan lists it.
typedef KmRotationGrant = ({String id, String? granteeId, String granteeEmail, String? bundle, String? signature});

/// `GET /account/rotation`: what the account holds that a rotation must cover.
class KmRotationServerPlan {
  const KmRotationServerPlan({
    required this.keyVersion,
    required this.hasPassword,
    required this.publicBundle,
    required this.hasKit,
    required this.passkeys,
    required this.deviceCopies,
    required this.emergency,
    required this.asContact,
    required this.recovery,
    required this.sends,
    required this.items,
    required this.spaces,
    required this.previousKeys,
    this.conflicts = 0,
    this.replicas = const [],
  });

  factory KmRotationServerPlan.fromJson(Map<String, Object?> json) {
    List<Map<String, Object?>> list(String name) {
      final value = json[name];
      if (value is! List<Object?>) throw FormatException('$name is a list');
      return [for (final item in value) item is Map<String, Object?> ? item : throw FormatException('$name holds objects')];
    }

    String text(Map<String, Object?> of, String name) {
      final value = of[name];
      if (value is! String) throw FormatException('$name is a string');
      return value;
    }

    int number(Object? value, String name) {
      if (value is! int || value < 0) throw FormatException('$name is a whole number');
      return value;
    }

    final hasPassword = json['hasPassword'];
    if (hasPassword is! bool) throw const FormatException('hasPassword is a boolean');
    final previous = json['previousKeys'];
    final items = json['items'];
    return KmRotationServerPlan(
      keyVersion: number(json['keyVersion'], 'keyVersion'),
      hasPassword: hasPassword,
      publicBundle: b64urlDecode(text(json, 'publicBundle')),
      hasKit: json['kit'] != null,
      passkeys: [for (final item in list('passkeys')) (id: text(item, 'id'), credentialId: b64urlDecode(text(item, 'credentialId')))],
      deviceCopies: {for (final item in list('deviceCopies')) text(item, 'deviceId')},
      emergency: [
        for (final item in list('emergency'))
          (
            id: text(item, 'id'),
            granteeId: asOptionalString(item['granteeId']),
            granteeEmail: kmKnownEmail(asString(item['granteeEmail'])),
            bundle: asOptionalString(item['granteeBundle']),
            signature: asOptionalString(item['granteeBundleSignature']),
          ),
      ],
      asContact: list('asContact').length,
      recovery: [for (final item in list('recovery')) (space: text(item, 'space'), keySeq: number(item['keySeq'], 'keySeq'))],
      sends: {for (final item in list('sends')) text(item, 'id')},
      items: items is Map<String, Object?> ? number(items['count'], 'count') : 0,
      spaces: number(json['spaces'], 'spaces'),
      previousKeys: previous is Map<String, Object?>
          ? (keyVersion: number(previous['keyVersion'], 'keyVersion'), sealed: b64urlDecode(text(previous, 'sealed')))
          : null,
      // Both absent on a server without `rotation-2`
      conflicts: number(json['conflicts'] ?? 0, 'conflicts'),
      replicas: _replicas(json['replicas']),
    );
  }

  final int keyVersion;
  final bool hasPassword;
  final Uint8List publicBundle;
  final bool hasKit;
  final List<KmRotationPasskey> passkeys;
  final Set<String> deviceCopies;
  final List<KmRotationGrant> emergency;
  final int asContact;
  final List<({String space, int keySeq})> recovery;
  final Set<String> sends;
  final int items;
  final int spaces;
  final ({int keyVersion, Uint8List sealed})? previousKeys;

  /// Items of the own vault that have versions written apart.
  final int conflicts;
  final List<KmRotationReplica> replicas;
}

/// What `GET /account/keys` says that a rotation reads.
typedef KmRotationServerKeys = ({int keyVersion, Uint8List? publicBundle, Uint8List? sealedSecretKey});

/// A space the account is in.
typedef KmRotationSpace = ({String id, String state, bool chained});

class KmRotationApi {
  const KmRotationApi(this.connection);

  final KmConnection connection;

  KmApi get _api => connection.api;
  Uri get _server => connection.server;

  Future<Map<String, Object?>> _call(String method, String route, {Object? body}) async => (await connection.call<Map<String, Object?>?>(
    (token) => _api.call(method, _server, route, token: token, body: body),
    replay: !kmCarriesLoginState(body),
  ))!;

  T _read<T>(T Function() read) {
    try {
      return read();
    } on FormatException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    } on MalformedException catch (e) {
      throw KmError(KmProblem.server, message: e.message);
    }
  }

  Future<List<String>> features() async => (await _api.config(_server)).features;

  Future<KmRotationServerPlan> plan() async {
    final json = await _call('GET', '/account/rotation');
    return _read(() => KmRotationServerPlan.fromJson(json));
  }

  Future<KmRotationServerKeys> keys() async {
    final json = await _call('GET', '/account/keys');
    return _read(() {
      final version = json['keyVersion'];
      if (version is! int) throw const FormatException('keyVersion is a whole number');
      final bundle = json['publicBundle'];
      final secret = json['sealedSecretKey'];
      return (
        keyVersion: version,
        publicBundle: bundle is String ? b64urlDecode(bundle) : null,
        sealedSecretKey: secret is String ? b64urlDecode(secret) : null,
      );
    });
  }

  Future<List<KmRotationSpace>> spaces() async {
    final answer = await connection.call((token) => _api.callValue('GET', _server, '/spaces', token: token));
    return _read(() {
      if (answer is! List<Object?>) throw const FormatException('the spaces are a list');
      return [
        for (final entry in answer)
          if (entry case {'space': {'id': final String id}, 'member': {'state': final String state}})
            (id: id, state: state, chained: (entry as Map<String, Object?>)['chainHead'] != null)
          else
            throw const FormatException('a space of the list'),
      ];
    });
  }

  /// The members the server lists for [space]: who it is, which is not what a signed history says.
  Future<List<({String user, String role, String state})>> members(String space) async {
    final safe = kmPathSegment(space, label: 'space');
    final answer = await connection.call((token) => _api.callValue('GET', _server, '/spaces/$safe/members', token: token));
    return _read(() {
      if (answer is! List<Object?>) throw const FormatException('the members are a list');
      return [
        for (final entry in answer)
          if (entry case {'user': final String user, 'role': final String role, 'state': final String state})
            (user: user, role: role, state: state)
          else
            throw const FormatException('a member of the list'),
      ];
    });
  }

  Future<void> stage(Map<String, Object?> body) => _call('PUT', '/account/rotation/items', body: body);

  Future<void> abandon() => _call('DELETE', '/account/rotation');

  /// `POST /account/rotation`: the server ends every session and answers this device new tokens, which are kept before
  /// this returns. Answers the replicas that haven't got the new keys yet.
  Future<List<KmRotationReplica>> install(Map<String, Object?> body) async {
    final answer = await connection.callReplacing<Map<String, Object?>?>(
      (token) => _api.call('POST', _server, '/account/rotation', token: token, body: body),
      tokensOf: (answer) => switch (answer?['tokens']) {
        final Map<String, Object?> tokens => KmTokens.fromResponse(tokens, connection.clock().millisecondsSinceEpoch),
        _ => null,
      },
    );
    return _replicas(answer?['pendingReplicas']);
  }

  /// `DELETE /account/rotation/previous-keys`, once every space has moved.
  Future<void> deletePreviousKeys(Map<String, Object?> proof) => _call('DELETE', '/account/rotation/previous-keys', body: proof);
}
