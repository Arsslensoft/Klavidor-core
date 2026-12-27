/// An item that doesn't open although the key it says it is under is held: no sync applies it and no replacement of the
/// vault key can move it. The person may delete it, with a signed deletion of exactly the revision they were shown
/// (`KmScopeSync.deleteUnreadable` for the own vault, `KmSpaceSync.deleteUnreadable` in a space).
library;

import 'package:crypto/crypto.dart' show sha256;

import '../../../crypto/account/encoding.dart';
import 'km_api.dart';
import 'km_cache.dart';
import 'km_crypto.dart';

enum KmUnreadableProblem {
  /// The server holds another revision or other content by now, or none, or serves what the signed list doesn't name,
  /// or the item is held back: read again.
  changed,

  /// It opens after all, or this device still holds its content, which is never given up for a damaged copy.
  readable,

  /// This device holds no key of its version; another device or member may.
  noKey,

  /// No edit right on its collection.
  notAllowed,

  /// The space waits for new keys.
  keysPending,
}

/// A deletion of an unreadable item that wasn't made.
class KmUnreadableError implements Exception {
  const KmUnreadableError(this.problem);

  final KmUnreadableProblem problem;

  @override
  String toString() => 'KmUnreadableError(${problem.name})';
}

/// The hash of [item]'s ciphertext, as a signed list and the cache hold it.
String kmServedHash(KmWireItem item) => b64urlEncode(sha256.convert(item.ciphertext ?? const <int>[]).bytes);

/// Whether [cached] holds the entry of exactly what the server serves as [item].
bool kmHoldsContent(KmCachedItem? cached, KmWireItem item) =>
    cached != null && cached.entry != null && cached.revision == item.revision && cached.hash == kmServedHash(item);

/// Whether [item], a live one, fails to open under [crypto].
Future<bool> kmItemUnreadable(KmItemCrypto crypto, KmWireItem item) async {
  try {
    wipe(await crypto.openItem(item.toKem1()));
    return false;
  } on CorruptedException {
    return true;
  } on MalformedException {
    return true;
  }
}
