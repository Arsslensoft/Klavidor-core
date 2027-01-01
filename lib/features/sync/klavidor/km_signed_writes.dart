/// Whether an owner, an account's vault or a space, takes signed writes only (docs/crypto.md, "The signed-only flag"),
/// as this device asks the server and remembers it. A `true` once read is kept for good: the server's later word never
/// takes it back here.
///
/// Pure Dart, no Flutter.
library;

import 'km_api.dart';
import 'km_cache.dart';

/// An item that stands in the way of taking signed writes only: [name] when this device can open it, [collection] for a
/// space's item, from which a host names who may write it.
typedef KmUnsignedItem = ({String id, String kind, String? name, String? collection});

/// Signed writes only can't be turned on while these items are unsigned and this account can't sign them here: it may
/// not edit them, or they are held. [space] is the server space's id, null for the account's own vault.
class KmUnsignedLeft implements Exception {
  const KmUnsignedLeft(this.items, {this.space});

  final List<KmUnsignedItem> items;
  final String? space;

  @override
  String toString() => 'KmUnsignedLeft(${items.length}${space == null ? '' : ', space $space'})';
}

/// The key of the sealed value a host keeps the owners in that take signed writes only: `{"<owner>": true}`.
const keyKlavidorSignedWrites = 'backmycodes_kemlock_signed_writes';

/// The key of a cache's extra that says its owner takes signed writes only.
const kmSignedOnlyKey = 'signedOnly';

/// The key of a cache's extra that says when the server was last asked, in epoch ms.
const kmSignedOnlyAskedKey = 'signedOnlyAskedAt';

/// `GET /kem/v1/owners/{owner}/signed-writes`, [owner] in its wire form. Null when the server answers that it doesn't say: it
/// has no such route (404), or this account may not ask (403). Any other failure is a [KmError], which says nothing of the
/// owner.
Future<bool?> kmReadSignedWrites(KmConnection connection, Uri server, String owner) async {
  try {
    final json = await connection.call((token) => connection.api.call('GET', server, '/owners/$owner/signed-writes', token: token));
    final required = json?['required'];
    return required is bool ? required : null;
  } on KmError catch (e) {
    if (e.status == 403 || e.status == 404) return null;
    rethrow;
  }
}

/// Whether [owner] is recorded in the persistent [keyKlavidorSignedWrites] map read by [load].
Future<bool> kmReadKeptSignedWrites(Future<Object?> Function(String key) load, String owner) async {
  final kept = await load(keyKlavidorSignedWrites);
  return kept is Map<String, Object?> && kept[owner] == true;
}

/// Records `owner: true` in the persistent [keyKlavidorSignedWrites] map.
Future<void> kmKeepSignedWrites(
  Future<Object?> Function(String key) load,
  Future<void> Function(String key, Object? value) save,
  String owner,
) async {
  final raw = await load(keyKlavidorSignedWrites);
  final kept = raw is Map<String, Object?> ? raw : const <String, Object?>{};
  if (kept[owner] == true) return;
  await save(keyKlavidorSignedWrites, {...kept, owner: true});
}

/// Whether [owner] takes signed writes only, as [work] remembers it, else as the server says, which is asked at most once a
/// day until it says yes; what it was asked and answered is noted in [work]. When [onSignedOnly] is given, it is called
/// whenever `true` is observed so callers can persist `owner: true` to [keyKlavidorSignedWrites]. Throws what
/// [kmReadSignedWrites] throws.
Future<bool> kmSignedOnly(
  KmCache work,
  KmConnection connection,
  Uri server,
  String owner,
  int now, {
  Future<void> Function()? onSignedOnly,
}) async {
  if (work.extra[kmSignedOnlyKey] == true) {
    await onSignedOnly?.call();
    return true;
  }
  final asked = work.extra[kmSignedOnlyAskedKey];
  if (asked is int && now >= asked && now - asked < const Duration(days: 1).inMilliseconds) return false;
  final required = await kmReadSignedWrites(connection, server, owner);
  work.extra[kmSignedOnlyAskedKey] = now;
  if (required == true) {
    work.extra[kmSignedOnlyKey] = true;
    await onSignedOnly?.call();
  }
  return required == true;
}

/// `PUT /kem/v1/owners/{owner}/signed-writes`: the server takes only signed writes of [owner] from now on.
Future<void> kmRequireSignedWrites(KmConnection connection, Uri server, String owner) =>
    connection.call((token) => connection.api.call('PUT', server, '/owners/$owner/signed-writes', token: token));
