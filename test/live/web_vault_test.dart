// The phone's half of the cross-client tests: this code and the web vault read and write the same items, manifests and
// space chains on one Klavidor Server, and sign in to the same accounts. The other half is kemlock-server's
// web/e2e/x-core-client.spec.ts and x-strong-sign-in.spec.ts, which run these steps between what they do in the
// browser; the two are run from there:
//
//   KLAVIDOR_CORE_DIR=<this checkout> npx playwright test e2e/1-setup.spec.ts e2e/x-core-client.spec.ts \
//     e2e/x-strong-sign-in.spec.ts
//
// By hand, one step at a time:
//
//   KLAVIDOR_URL=http://localhost:8080 KLAVIDOR_EMAIL=me@example.com KLAVIDOR_PASSWORD='...' \
//   KLAVIDOR_STATE=/tmp/phone KLAVIDOR_STEP=signin dart test test/live/web_vault_test.dart
//
// - KLAVIDOR_STEP: `signin` (the default), `refused` (a sign-in that says why it was turned away), `vault`, `space`,
//   `merge`, `renew`, `signout` or `register`.
// - KLAVIDOR_INPUT: what the step takes, as JSON: `ops` (the changes to make, for `vault` and `space`), `space` (its
//   id), `name` (for `merge`), or `email`, `name`, `password` and `invite` (for `register`).
// - KLAVIDOR_STATE: the folder the phone lives in. Without it, `signin` uses one it deletes again.
// - KLAVIDOR_TOTP_SECRET: the base32 secret of the account's authenticator app, for `signin`; KLAVIDOR_TOTP_AFTER is
//   the last 30-second step a code was used for, when there was one.
//
// A step prints one line, `KLAVIDOR_RESULT` and its result as JSON.
@TestOn('vm')
@Timeout(Duration(minutes: 10))
library;

// The result is printed for the program that runs the step
// ignore_for_file: avoid_print

import 'dart:convert';
import 'dart:io';

import 'package:klavidor_core/features/sync/klavidor/km_signin.dart';
import 'package:test/test.dart';

import 'live_kit.dart';

void main() {
  test('one step of the phone against a live server', () async {
    final step = env('KEMLOCK_STEP').isEmpty ? 'signin' : env('KEMLOCK_STEP');
    final input = jsonDecode(env('KEMLOCK_INPUT').isEmpty ? '{}' : env('KEMLOCK_INPUT')) as Map<String, Object?>;
    final ops = ((input['ops'] as List<Object?>?) ?? const []).cast<Map<String, Object?>>();

    final Directory folder;
    if (env('KEMLOCK_STATE').isEmpty) {
      folder = Directory.systemTemp.createTempSync('kemlock-phone-');
      addTearDown(() => folder.deleteSync(recursive: true));
    } else {
      folder = Directory(env('KEMLOCK_STATE'));
    }

    Future<Phone> signIn() =>
        Phone.signIn(folder, totpSecret: env('KEMLOCK_TOTP_SECRET'), totpAfter: int.tryParse(env('KEMLOCK_TOTP_AFTER')) ?? 0);

    final Map<String, Object?> result;
    switch (step) {
      case 'register':
        result = await registerAccount(input);
      case 'signin':
        final phone = await signIn();
        result = {...await phone.vault(), 'totpStep': phone.totpStep, 'authProtocolVersion': await phone.protocol()};
      case 'refused':
        String? refused;
        try {
          await signIn();
        } on KmSignInError catch (e) {
          refused = e.issue.name;
        }
        result = {'refused': refused};
      case 'renew':
        result = await Phone.open(folder).renew();
      case 'signout':
        await Phone.open(folder).signOut();
        result = {};
      case 'vault':
        result = await Phone.open(folder).vault(ops);
      case 'space':
        result = await Phone.open(folder).space(input['space']! as String, ops);
      case 'merge':
        result = await Phone.open(folder).merge(input['name']! as String);
      default:
        fail('no step called $step');
    }
    print('KEMLOCK_RESULT ${jsonEncode(result)}');
  }, skip: skipLive);
}
