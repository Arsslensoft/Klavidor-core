/// The pure-Dart core of Klavidor: the crypto, the vault, the sync engines, OTP, the password generator and
/// site matching.
///
/// Its libraries are imported by path, at the paths they had in the app's `lib/`, for example
/// `package:kemlock_core/crypto/ml_kem.dart` or `package:kemlock_core/features/sync/kemlock/km_sync.dart`.
/// This library names the package and exports the `agent1` protocol codec.
library;

export 'crypto/account/agent1.dart';
