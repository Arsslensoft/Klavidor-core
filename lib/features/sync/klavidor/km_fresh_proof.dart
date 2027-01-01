/// The fresh proof a Klavidor Server asks before it adds a sign-in method or a second step, removes a passkey, replaces the PRF copy of a
/// passkey, or re-keys the account's OPAQUE record (`proof` in the body of those requests; the contract is the server's
/// `server-auth-client-contract`, section 1). It is one of three kinds, and [KmFreshProof] is the typed argument the callers
/// (the app, the extension) pass:
///
/// - [KmFreshProof.code]: a code mailed by `KmTwoStepApi.mailProof`, a current authenticator code, or the recovery code where the route
///   takes it. On the wire a string. A code works once.
/// - [KmFreshProof.webauthn]: the answer of a security key or passkey of the account to the options of
///   `POST /account/two-factor/proof/webauthn/options`, `PublicKeyCredential.toJSON()`. On the wire `{"webauthn": ...}`.
/// - [KmFreshProof.password]: the end of a fresh OPAQUE login, `{loginState, finalization}` as
///   `KmAccountChanges.proveCurrent` makes it (its `body`). On the wire `{"password": ...}`. The server counts it only while no second
///   step is on.
///
/// A password proof holds a one-time login state that is good for a short while only, so one made before the person touches an
/// authenticator may have run out by the time it is sent: [KmFreshProof.later] makes the proof when the request is about to be sent.
///
/// Pure Dart, no Flutter.
library;

import 'dart:async';

/// What a change that takes a fresh proof wants from the person, on this server and for this account. Ask before
/// showing a form for it.
enum KmProofNeed {
  /// The server takes no proof for this: send none.
  none,

  /// Collect one (the master password, a second step's code, a passkey or security key) and send it.
  proof,

  /// The account has nothing to prove (no password, second step, passkey or security key): send none. The server takes
  /// the change only within ten minutes of a sign-in, and otherwise says to sign in again.
  recentSignIn,
}

/// A fresh proof, to send as `proof`.
sealed class KmFreshProof {
  const KmFreshProof();

  /// A code the person typed or was mailed (blank counts as no proof).
  const factory KmFreshProof.code(String code) = KmCodeProof;

  /// A security key's or passkey's assertion, `PublicKeyCredential.toJSON()`.
  const factory KmFreshProof.webauthn(Map<String, Object?> credential) = KmKeyProof;

  /// The master password proved again: [body] is `{loginState, finalization}`.
  const factory KmFreshProof.password(Map<String, Object?> body) = KmPasswordFreshProof;

  /// A proof made when the request that carries it is about to be sent, after whatever the person had to touch first.
  const factory KmFreshProof.later(FutureOr<KmFreshProof?> Function() make) = KmLateProof;

  /// What goes in the request's `proof`, or null when there is none to send (a blank code, or a late proof that made none).
  Future<Object?> resolve();
}

/// A code, as [KmFreshProof.code].
final class KmCodeProof extends KmFreshProof {
  const KmCodeProof(this.code);

  final String code;

  @override
  Future<Object?> resolve() async {
    final text = code.trim();
    return text.isEmpty ? null : text;
  }
}

/// [credential] (`PublicKeyCredential.toJSON()`) as it may be sent: without the PRF output a browser puts in
/// `clientExtensionResults.prf.results`, which opens the vault and is nothing to a server. Of the PRF only whether it
/// is there (`prf.enabled`) is sent. Maps of any key type are read, as a platform channel gives them; extension results
/// that are not maps are left out. Every credential a client posts goes through this.
Map<String, Object?> kmCredentialWithoutPrfResults(Map<String, Object?> credential) {
  if (!credential.containsKey('clientExtensionResults')) return credential;
  final extensions = credential['clientExtensionResults'];
  final prf = extensions is Map ? extensions['prf'] : null;
  return {
    for (final MapEntry(:key, :value) in credential.entries)
      if (key != 'clientExtensionResults') key: value,
    if (extensions is Map)
      'clientExtensionResults': <String, Object?>{
        for (final MapEntry(:key, :value) in extensions.entries)
          if (key is String && key != 'prf') key: value,
        if (prf is Map) 'prf': <String, Object?>{if (prf['enabled'] case final bool enabled) 'enabled': enabled},
      },
  };
}

/// A key's answer, as [KmFreshProof.webauthn].
final class KmKeyProof extends KmFreshProof {
  const KmKeyProof(this.credential);

  final Map<String, Object?> credential;

  @override
  Future<Object?> resolve() async => {'webauthn': kmCredentialWithoutPrfResults(credential)};
}

/// The password again, as [KmFreshProof.password].
final class KmPasswordFreshProof extends KmFreshProof {
  const KmPasswordFreshProof(this.body);

  /// `{loginState, finalization}`.
  final Map<String, Object?> body;

  @override
  Future<Object?> resolve() async => {'password': body};
}

/// A proof made late, as [KmFreshProof.later].
final class KmLateProof extends KmFreshProof {
  const KmLateProof(this.make);

  final FutureOr<KmFreshProof?> Function() make;

  @override
  Future<Object?> resolve() async => (await make())?.resolve();
}

/// The `proof` member for a body, or nothing: `{'proof': ?await kmProofWire(proof)}`.
Future<Object?> kmProofWire(KmFreshProof? proof) async => proof?.resolve();
