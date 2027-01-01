/// What a device keeps of a rotation it has not finished, sealed in the vault as [keyKlavidorRotation]. It is written,
/// and stored, before the new keys are sent: whatever happens to the request or to the app, the new root key, the old
/// private keys and a new Secret Key are still here.
///
/// Pure Dart, no Flutter.
library;

import 'dart:typed_data';

import '../../../crypto/account/encoding.dart';
import '../../../crypto/account/secret_key.dart';
import '../../../models/json.dart';
import 'km_account.dart';
import 'km_rotation_types.dart';

/// A Recovery Kit made for the new key: what the server is sent and what the person was shown.
typedef KmRotationKit = ({String kitId, Uint8List wrappedKey, List<String> pieces});

class KmRotationJournal {
  KmRotationJournal({
    required this.rotationId,
    required this.createdAt,
    required this.oldAccount,
    required this.newAccount,
    this.newSecretKey,
    this.kit,
    this.email = '',
    Map<String, String> emergencyKeep = const {},
    Map<String, Uint8List> passkeys = const {},
    Set<String> skippedPasskeys = const {},
    this.dropConflicts = false,
    this.mayBeCopied = false,
    Set<String> goOnWithout = const {},
    this.confirmed = false,
    this.sent = false,
    this.manifestCounter,
    this.droppedContacts = 0,
    this.droppedRecovery = 0,
    this.droppedPasskeys = const [],
    this.leftBehind = const [],
  }) : emergencyKeep = Map.of(emergencyKeep),
       passkeys = Map.of(passkeys),
       skippedPasskeys = Set.of(skippedPasskeys),
       goOnWithout = Set.of(goOnWithout);

  /// Reads what [toJson] wrote; a [FormatException] for anything else.
  factory KmRotationJournal.fromJson(Object? json) {
    if (json case {
      'v': 1,
      'rotationId': final String rotationId,
      'createdAt': final int createdAt,
      'old': final Map<String, Object?> old,
      'new': final Map<String, Object?> next,
    }) {
      try {
        final secretKey = json['secretKey'];
        final kit = json['kit'];
        return KmRotationJournal(
          rotationId: rotationId,
          createdAt: DateTime.fromMillisecondsSinceEpoch(createdAt),
          oldAccount: KmAccount.fromJson(old),
          newAccount: KmAccount.fromJson(next),
          newSecretKey: secretKey is String ? KmSecretKeyV2.parse(secretKey) : null,
          email: asString(json['email']),
          kit: kit is Map<String, Object?>
              ? (
                  kitId: asString(kit['kitId']),
                  wrappedKey: b64urlDecode(asString(kit['wrappedKey'])),
                  pieces: [...(kit['pieces']! as List<Object?>).cast<String>()],
                )
              : null,
          emergencyKeep: {for (final entry in _object(json['emergencyKeep']).entries) entry.key: asString(entry.value)},
          passkeys: {for (final entry in _object(json['passkeys']).entries) entry.key: b64urlDecode(asString(entry.value))},
          skippedPasskeys: {..._texts(json['skippedPasskeys'])},
          dropConflicts: json['dropConflicts'] == true,
          mayBeCopied: json['mayBeCopied'] == true,
          goOnWithout: {..._texts(json['goOnWithout'])},
          confirmed: json['confirmed'] == true,
          sent: json['sent'] == true,
          manifestCounter: asInt(json['manifestCounter']),
          droppedContacts: asInt(json['droppedContacts']) ?? 0,
          droppedRecovery: asInt(json['droppedRecovery']) ?? 0,
          droppedPasskeys: _texts(json['droppedPasskeys']),
          leftBehind: [
            if (json['leftBehind'] case final List<Object?> items)
              for (final item in items)
                if (item case {'id': final String id, 'kind': final String kind})
                  (
                    id: id,
                    kind: kind,
                    name: asOptionalString((item as Map<String, Object?>)['name']),
                    revision: asInt(item['revision']) ?? 0,
                  ),
          ],
        );
      } on MalformedException catch (e) {
        throw FormatException(e.message);
      } on Sk2Exception {
        throw const FormatException('the new Secret Key does not read');
      }
    }
    throw const FormatException('not an unfinished rotation');
  }

  static Map<String, Object?> _object(Object? value) => value is Map<String, Object?> ? value : const {};

  static List<String> _texts(Object? value) => [if (value is List<Object?>) ...value.whereType<String>()];

  /// The staged items' `rotationId`.
  final String rotationId;
  final DateTime createdAt;

  /// The account before the rotation, whose private keys the spaces still record.
  final KmAccount oldAccount;

  /// The account as it is once the new keys are in.
  final KmAccount newAccount;
  final KmSecretKeyV2? newSecretKey;

  /// The Recovery Kit made for the new key. Its pieces are kept after the person confirmed them, so that a rotation
  /// finished later can show them again.
  KmRotationKit? kit;

  /// The account's address, under which this device pins that it signs in with a Secret Key.
  String email;

  /// The emergency contacts the person compared: grant id to bundle.
  final Map<String, String> emergencyKeep;

  /// Each passkey's wrap of the new root key, by passkey id, so it is used only once.
  final Map<String, Uint8List> passkeys;
  final Set<String> skippedPasskeys;

  /// The person asked for the versions written apart to be dropped.
  final bool dropConflicts;

  /// Someone may have a copy, so the shared spaces get new keys too.
  final bool mayBeCopied;

  /// The items under an older key the person said to go on without.
  final Set<String> goOnWithout;

  /// The person said the new Recovery Kit and Secret Key are kept. Until then they are shown again before an install.
  bool confirmed;

  /// An install was sent, so one may still be on its way.
  bool sent;

  /// The counter of the signed list the last install carried.
  int? manifestCounter;

  /// What the last install dropped, for the screen that says what to set up again.
  int droppedContacts;
  int droppedRecovery;
  List<String> droppedPasskeys;

  /// The items the last install left under an older key.
  List<KmRotationItem> leftBehind;

  Map<String, Object?> toJson() => {
    'v': 1,
    'rotationId': rotationId,
    'createdAt': createdAt.millisecondsSinceEpoch,
    'old': oldAccount.toJson(),
    'new': newAccount.toJson(),
    'secretKey': ?newSecretKey?.format(),
    if (kit case final kit?) 'kit': {'kitId': kit.kitId, 'wrappedKey': b64urlEncode(kit.wrappedKey), 'pieces': kit.pieces},
    'emergencyKeep': emergencyKeep,
    'passkeys': {for (final entry in passkeys.entries) entry.key: b64urlEncode(entry.value)},
    'skippedPasskeys': [...skippedPasskeys],
    'dropConflicts': dropConflicts,
    'mayBeCopied': mayBeCopied,
    'email': email,
    'goOnWithout': [...goOnWithout],
    'confirmed': confirmed,
    'sent': sent,
    'manifestCounter': ?manifestCounter,
    'droppedContacts': droppedContacts,
    'droppedRecovery': droppedRecovery,
    'droppedPasskeys': droppedPasskeys,
    'leftBehind': [
      for (final item in leftBehind) {'id': item.id, 'kind': item.kind, 'name': ?item.name, 'revision': item.revision},
    ],
  };

  /// Leaves the keys out, so they never end up in a log.
  @override
  String toString() => 'KmRotationJournal(${oldAccount.keyVersion} -> ${newAccount.keyVersion})';
}
