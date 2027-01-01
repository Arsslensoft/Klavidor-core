@TestOn('vm')
library;

// An entry of an earlier version keeps the private key beside the key that opens it: it is deleted, never opened.
import 'package:klavidor_core/core/storage/key_value_store.dart';
import 'package:klavidor_core/core/storage/preferences_interface.dart';
import 'package:klavidor_core/platform/unlock_keys_interface.dart';
import 'package:klavidor_core/vault/biometrics_interface.dart';
import 'package:klavidor_core/vault/vault_registry.dart';
import 'package:klavidor_core/vault/vault_store.dart';
import 'package:test/test.dart';

import '../helpers/old_biometric_entry.dart';
import 'fast_kdf.dart';

class _YesPrompt implements Biometrics {
  @override
  Future<bool> isAvailable() async => true;

  @override
  Future<bool> authenticate(String reason) async => true;
}

/// The phone's storage, watched when an old entry is deleted from it.
class _Watched extends MemoryPreferences {
  /// A full disk for the mark.
  var refusesMark = false;

  /// The app is killed as the deletion is asked for: nothing is written from then on.
  var stopAtDeletion = false;
  var _stopped = false;

  /// Whether the mark was on the phone when the deletion was asked for.
  bool? markedAtDeletion;

  @override
  Future<void> set(String key, String value) async {
    if (refusesMark && key == keyKeyCheck) throw StateError('full');
    if (!_stopped) await super.set(key, value);
  }

  @override
  Future<void> remove(String key) async {
    if (key == keyNativeBio) {
      markedAtDeletion = values.containsKey(keyKeyCheck);
      _stopped = stopAtDeletion;
    }
    if (!_stopped) await super.remove(key);
  }
}

/// Hardware that will not let a key go.
class _StuckKeys extends NoUnlockKeys {
  const _StuckKeys();

  @override
  Future<void> delete(String vault) => Future.error(const UnlockKeyUnavailable());
}

void main() {
  late KeyValueStore store;
  late VaultRegistry vaults;
  late VaultStore vaultStore;

  setUp(() {
    store = KeyValueStore.memory();
    vaults = VaultRegistry(store);
    vaultStore = VaultStore(store, vaults, deriveKey: fastKdf);
  });

  test('every vault’s old entry goes at the start, and the password still opens', () async {
    final session = await vaultStore.setupVault('first password');
    final other = await vaultStore.createVault('Other', 'other password', listed: false);
    await writeOldBiometricEntry(store, vaults, session);
    await writeOldBiometricEntry(store, vaults, session, other);

    expect(await vaultStore.dropOldBiometricEntries(), {mainVault, other});

    for (final vault in [mainVault, other]) {
      expect(store.getItem(vaults.vaultKey(keyNativeBio, vault)), isNull);
    }
    expect(vaultStore.hasBiometricUnlock(), isFalse);
    expect((await vaultStore.unlockVault('first password')).secretKey, session.secretKey);
    expect(await vaultStore.dropOldBiometricEntries(), isEmpty);
  });

  test('a vault with a damaged config doesn’t keep the others’ old entries', () async {
    final session = await vaultStore.setupVault('first password');
    final other = await vaultStore.createVault('Other', 'other password', listed: false);
    await writeOldBiometricEntry(store, vaults, session);
    await writeOldBiometricEntry(store, vaults, session, other);
    store.setItem(vaults.vaultKey(keyConfig, mainVault), '{');

    expect(await vaultStore.dropOldBiometricEntries(), {mainVault, other});

    for (final vault in [mainVault, other]) {
      expect(store.getItem(vaults.vaultKey(keyNativeBio, vault)), isNull);
    }
  });

  /// Every way an old entry is deleted while its vault is shut.
  final deletions = <String, Future<void> Function()>{
    'at the app’s start': () => vaultStore.dropOldBiometricEntries(),
    'at a biometric unlock': () => vaultStore.unlockWithBiometrics('Unlock', _YesPrompt()),
    'as biometric unlock is turned off': () => vaultStore.removeBiometricUnlock(),
  };

  for (final MapEntry(key: moment, value: delete) in deletions.entries) {
    test('an entry deleted $moment, beside key info that says the key is fine, has the key offered for replacement', () async {
      final session = await vaultStore.setupVault('first password');
      await writeOldBiometricEntry(store, vaults, session);

      await delete();

      expect(store.getItem(keyNativeBio), isNull);
      final info = await vaultStore.loadKeyInfo(await vaultStore.unlockAnyVault('first password', mainVault));
      expect((info!.exposed, info.asked), (true, false));
      expect(store.getItem(keyKeyCheck), isNull);
    });
  }

  test('an offer dismissed stays dismissed when an old entry is deleted again', () async {
    final session = await vaultStore.setupVault('first password');
    await writeOldBiometricEntry(store, vaults, session);
    await vaultStore.dropOldBiometricEntries();
    await vaultStore.markKeyAsked(await vaultStore.unlockAnyVault('first password', mainVault));
    await writeOldBiometricEntry(store, vaults, session);
    await vaultStore.dropOldBiometricEntries();

    final info = await vaultStore.loadKeyInfo(await vaultStore.unlockAnyVault('first password', mainVault));

    expect((info!.exposed, info.asked), (true, true));
    expect(store.getItem(keyKeyCheck), isNull);
  });

  group('on the phone’s storage', () {
    late _Watched phone;

    Future<VaultSession> start() async {
      store = await KeyValueStore.open(phone);
      vaults = VaultRegistry(store);
      vaultStore = VaultStore(store, vaults, deriveKey: fastKdf);
      final session = await vaultStore.setupVault('first password');
      await writeOldBiometricEntry(store, vaults, session);
      await store.flush();
      return session;
    }

    setUp(() => phone = _Watched());

    test('a stop between the mark and the deletion loses neither', () async {
      await start();
      phone.stopAtDeletion = true;

      await vaultStore.dropOldBiometricEntries();
      await store.flush();

      expect(phone.markedAtDeletion, isTrue);
      expect(phone.values, contains(keyNativeBio));

      // The next start reads what the phone holds
      store = await KeyValueStore.open(MemoryPreferences(phone.values));
      vaults = VaultRegistry(store);
      vaultStore = VaultStore(store, vaults, deriveKey: fastKdf);
      await vaultStore.dropOldBiometricEntries();
      final info = await vaultStore.loadKeyInfo(await vaultStore.unlockAnyVault('first password', mainVault));

      expect(store.getItem(keyNativeBio), isNull);
      expect(info!.exposed, isTrue);
    });

    test('an old entry stays while storage won’t take the mark', () async {
      await start();
      phone.refusesMark = true;

      await vaultStore.dropOldBiometricEntries();

      expect(store.getItem(keyNativeBio), isNotNull);
      expect(phone.values, contains(keyNativeBio));
    });

    test('turning biometric unlock off says that the old entry stays while storage won’t take the mark', () async {
      await start();
      phone.refusesMark = true;

      await expectLater(vaultStore.removeBiometricUnlock(), throwsA(isA<StorageWriteError>()));

      expect(store.getItem(keyNativeBio), isNotNull);
      expect(phone.values, contains(keyNativeBio));
    });

    test('the old entry is still said to stay where the hardware key will not go either', () async {
      await start();
      vaultStore = VaultStore(store, vaults, deriveKey: fastKdf, unlockKeys: const _StuckKeys());
      phone.refusesMark = true;

      await expectLater(vaultStore.removeBiometricUnlock(), throwsA(isA<StorageWriteError>()));
    });
  });

  test('a removed vault leaves no mark behind', () async {
    await vaultStore.setupVault('first password');
    final other = await vaultStore.createVault('Other', 'other password', listed: true);
    final session = await vaultStore.unlockAnyVault('other password', other);
    await writeOldBiometricEntry(store, vaults, session, other);
    await vaultStore.dropOldBiometricEntries();
    expect(store.getItem(vaults.vaultKey(keyKeyCheck, other)), isNotNull);

    vaults.removeVaultData(other);

    expect(store.storedKeys().where((key) => key.startsWith(keyKeyCheck)), isEmpty);
  });

  test('a yes from the prompt opens no old entry', () async {
    final session = await vaultStore.setupVault('first password');
    await writeOldBiometricEntry(store, vaults, session);

    final unlock = await vaultStore.unlockWithBiometrics('Unlock', _YesPrompt());

    expect(unlock.session, isNull);
    // The default has no hardware keys, so the phone is one that can't have the new entry
    expect(unlock.outcome, BiometricOutcome.unsupported);
    expect(store.getItem(vaults.vaultKey(keyNativeBio)), isNull);
  });
}
