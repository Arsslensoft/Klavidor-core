@TestOn('vm')
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:klavidor_core/crypto/keys/keys.dart' as crypto;
import 'package:klavidor_core/crypto/keys/openpgp/armor.dart';
import 'package:klavidor_core/crypto/keys/pem.dart';
import 'package:klavidor_core/features/convert/convert.dart';
import 'package:klavidor_core/features/keys/key_bridge.dart';
import 'package:klavidor_core/models/backup_service.dart';
import 'package:klavidor_core/models/contact.dart';
import 'package:klavidor_core/models/custom_field.dart';
import 'package:klavidor_core/models/identity.dart';
import 'package:klavidor_core/models/login.dart';
import 'package:klavidor_core/models/otp_account.dart';
import 'package:klavidor_core/models/passkey.dart';
import 'package:klavidor_core/models/payment_card.dart';
import 'package:klavidor_core/models/safe_code.dart';
import 'package:klavidor_core/models/secure_note.dart';
import 'package:klavidor_core/models/vault_entry.dart';
import 'package:klavidor_core/models/vault_file.dart';
import 'package:klavidor_core/models/vault_key.dart';
import 'package:klavidor_core/models/website_rule.dart';
import 'package:test/test.dart';

import 'samples.dart';

const _secret = 'JBSWY3DPEHPK3PXP';
const _uri = 'otpauth://totp/Example:ada?secret=$_secret&issuer=Example';

Future<List<ConvertKind>> _kinds(VaultEntry<Object?> entry) async => [for (final target in await convertTargets(entry)) target.kind];

Future<List<ConvertKind>> _suggested(VaultEntry<Object?> entry) async => [
  for (final target in await convertTargets(entry))
    if (target.suggested) target.kind,
];

Matcher _fails(ConvertProblem problem) => throwsA(isA<ConvertException>().having((error) => error.problem, 'problem', problem));

/// Every text the draft holds, so that a value can be looked for wherever it went.
String _everything(VaultEntry<Object?> entry) => jsonEncode(entry.toJson());

const _editable = {
  ConvertKind.login,
  ConvertKind.note,
  ConvertKind.code,
  ConvertKind.backupCodes,
  ConvertKind.card,
  ConvertKind.identity,
  ConvertKind.contact,
  ConvertKind.key,
};

void main() {
  final pkcs8 = keyFixture('openssl/ed25519.pkcs8.pem');
  final openssh = keyFixture('openssh/ed25519');
  final protected = keyFixture('openssh/ed25519.protected');

  group('every pair of types', () {
    const colour = CustomField(name: 'Colour', value: 'teal', kind: CustomFieldKind.text);
    const otp = CustomField(name: '2FA', value: _uri, kind: CustomFieldKind.hidden);
    final ssh = CustomField(name: 'SSH', value: openssh, kind: CustomFieldKind.hidden);
    final all = [colour, otp, ssh];

    Future<void> keepsEverything(VaultEntry<Object?> source, List<String> values) async {
      final targets = await _kinds(source);
      expect(targets.toSet(), _editable.difference({convertKindOf(source)}));
      for (final to in targets) {
        final draft = (await convert(source, to)).entry;
        expect(convertKindOf(draft), to);
        expect(draft.id, 'new');
        expect(draft.links, isEmpty);
        final held = _everything(draft);
        for (final value in [...values, 'teal']) {
          expect(held, contains(value), reason: '${convertKindOf(source)!.name} to ${to.name} lost $value');
        }
      }
    }

    test('from a login', () async {
      await keepsEverything(
        Login(
          id: 'l',
          name: 'Sample',
          username: 'ada@example.com',
          password: 'made-up-password',
          websites: const ['site.example'],
          note: 'bluedoor',
          addedAt: 1,
          fields: all,
        ),
        ['ada@example.com', 'made-up-password', 'site.example', 'bluedoor'],
      );
    });

    test('from a note', () async {
      await keepsEverything(SecureNote(id: 'n', title: 'Sample', text: 'bluedoor', addedAt: 1, fields: all), ['bluedoor']);
    });

    test('from a code', () async {
      await keepsEverything(
        OtpAccount(id: 'o', issuer: 'Example', label: 'ada', secret: _secret, note: 'bluedoor', addedAt: 1, fields: [colour, ssh]),
        ['Example', 'ada', _secret, 'bluedoor'],
      );
    });

    test('from recovery codes', () async {
      await keepsEverything(
        BackupService(
          id: 'b',
          serviceName: 'Example',
          codes: const [
            BackupCode(code: 'abcd-1234'),
            BackupCode(code: 'efgh-5678', used: true),
          ],
          websites: const ['site.example'],
          note: 'bluedoor',
          addedAt: 1,
          fields: all,
        ),
        ['Example', 'abcd-1234', 'efgh-5678', 'site.example', 'bluedoor'],
      );
    });

    test('from a card', () async {
      await keepsEverything(
        PaymentCard(
          id: 'c',
          name: 'Sample',
          cardholder: 'Ada Lovelace',
          number: '4111111111111111',
          expMonth: 5,
          expYear: 2029,
          code: '987',
          pin: '4321',
          note: 'bluedoor',
          addedAt: 1,
          fields: all,
        ),
        ['Ada', 'Lovelace', '4111111111111111', '2029', '987', '4321', 'bluedoor'],
      );
    });

    test('from an identity', () async {
      await keepsEverything(
        Identity(
          id: 'i',
          name: 'Sample',
          givenName: 'Grace',
          familyName: 'Hopper',
          company: 'Navy',
          email: 'grace@example.com',
          phone: '+1 555 0100',
          address: const IdentityAddress(lines: ['1 Harbor Way'], city: 'Arlington'),
          documents: const [IdentityDocument(id: 'd', type: 'passport', number: 'X1234567')],
          note: 'bluedoor',
          addedAt: 1,
          fields: all,
        ),
        ['Grace', 'Hopper', 'Navy', 'grace@example.com', '+1 555 0100', '1 Harbor Way', 'Arlington', 'X1234567', 'bluedoor'],
      );
    });

    test('from a contact', () async {
      await keepsEverything(
        Contact(
          id: 'p',
          name: 'Sample',
          source: ContactSource.manual,
          company: 'Navy',
          email: 'grace@example.com',
          phone: '+1 555 0100',
          address: 'Dock 4\nArlington',
          note: 'bluedoor',
          addedAt: 1,
          fields: all,
        ),
        ['Navy', 'grace@example.com', '+1 555 0100', 'Dock 4', 'Arlington', 'bluedoor'],
      );
    });

    test('from a key', () async {
      final key = vaultKeyOf(
        await crypto.readPrivateKey(pkcs8),
        id: 'k',
        name: 'Sample',
        origin: KeyOrigin.imported,
      ).copyWith(note: 'bluedoor', addedAt: 1, fields: [colour, otp]);
      await keepsEverything(key, ['PRIVATE KEY', 'bluedoor']);
    });

    test('from a safe code, which only becomes a note', () async {
      const code = SafeCode(id: 's', name: 'Family', secret: _secret, addedAt: 1);
      expect(await _kinds(code), [ConvertKind.note]);
      expect(_everything((await convert(code, ConvertKind.note)).entry), contains(_secret));
      expect(convert(code, ConvertKind.login), _fails(ConvertProblem.notConvertible));
    });
  });

  group('what is deleted', () {
    test('the dates codes were used on are kept in a hidden field, for every type, and read back', () async {
      const codes = BackupService(
        id: 'b',
        serviceName: 'Example',
        codes: [
          BackupCode(code: 'abcd-1234', used: true, usedAt: 1767571200000),
          BackupCode(code: '1234 5678', used: true, usedAt: 1767571260500),
          BackupCode(code: 'efgh-5678'),
        ],
        addedAt: 1,
      );
      const dates = 'abcd-1234 2026-01-05T00:00:00.000Z\n1234 5678 2026-01-05T00:01:00.500Z';
      final made = (await convert(codes, ConvertKind.note)).entry as SecureNote;
      expect(made.text, '[x] abcd-1234\n[x] 1234 5678\nefgh-5678');
      expect([for (final field in made.fields) (field.name, field.value, field.kind)], [('usedOn', dates, CustomFieldKind.hidden)]);
      final back = (await convert(made, ConvertKind.backupCodes)).entry as BackupService;
      expect(back.codes, codes.codes);
      expect(back.fields, isEmpty);
      final login = (await convert(codes, ConvertKind.login)).entry as Login;
      expect(login.fields.where((field) => field.name == 'usedOn').single.value, dates);
      expect(((await convert(login, ConvertKind.backupCodes)).entry as BackupService).codes, codes.codes);
    });
  });

  group('what is not changed', () {
    test('a file and a passkey', () async {
      for (final entry in <VaultEntry<Object?>>[
        VaultFile.fromJson(const {'id': 'f', 'name': 'a.txt'}),
        Passkey.fromJson(const {'id': 'y'}),
      ]) {
        expect(await convertTargets(entry), isEmpty);
        expect(convert(entry, ConvertKind.note), _fails(ConvertProblem.notConvertible));
      }
    });

    test('an item in the Trash, and a type to itself', () async {
      const trashed = SecureNote(id: 'n', title: 'Old', addedAt: 1, trashedAt: 5);
      expect(await convertTargets(trashed), isEmpty);
      expect(convert(trashed, ConvertKind.login), _fails(ConvertProblem.notConvertible));
      expect(convert(note('x'), ConvertKind.note), _fails(ConvertProblem.notConvertible));
      expect(convert(note('x'), ConvertKind.file), _fails(ConvertProblem.notConvertible));
    });

    test('an item of a space stays in it, and is no contact', () async {
      const shared = SecureNote(id: 'n', title: 'Sample', text: 'x', spaceId: 'family', addedAt: 1);
      expect(await _kinds(shared), isNot(contains(ConvertKind.contact)));
      expect(convert(shared, ConvertKind.contact), _fails(ConvertProblem.notConvertible));
      expect((await convert(shared, ConvertKind.login)).entry.spaceId, 'family');
    });

    test('a note with files says they stay', () async {
      final filed = SecureNote.fromJson(const {
        'id': 'n',
        'title': 'Sample',
        'text': 'x',
        'addedAt': 1,
        'attachments': [
          {'id': 'f1', 'name': 'a.txt', 'size': 1},
        ],
      });
      expect((await convert(filed, ConvertKind.login)).notices, {ConvertNotice.filesStay});
    });
  });

  group('the password asked again', () {
    final pkcs8 = keyFixture('openssl/ed25519.pkcs8.pem');
    final asking = SecureNote(id: 'n', title: 'Sample', text: 'abcd-1234\n$pkcs8', addedAt: 1, extra: {'reprompt': 1});

    test('is carried to the new item, and types that can\'t ask are not offered', () async {
      expect(await _kinds(asking), isNot(anyOf(contains(ConvertKind.contact), contains(ConvertKind.key))));
      for (final to in [ConvertKind.login, ConvertKind.backupCodes, ConvertKind.card, ConvertKind.identity]) {
        expect((await convert(asking, to)).entry.toJson()['reprompt'], 1, reason: to.name);
      }
      expect(convert(asking, ConvertKind.key), _fails(ConvertProblem.notConvertible));
      expect(convert(asking, ConvertKind.contact), _fails(ConvertProblem.notConvertible));
    });

    test('said by the client limits the types too, and writes nothing', () async {
      final source = note('abcd-1234\n$pkcs8');
      final targets = [for (final target in await convertTargets(source, reprompt: true)) target.kind];
      expect(targets, contains(ConvertKind.login));
      expect(targets, isNot(anyOf(contains(ConvertKind.contact), contains(ConvertKind.key))));
      final made = await convertEntry(source, ConvertKind.login, id: 'new', now: now, label: keyLabel, reprompt: true);
      expect(made.entry.toJson(), isNot(contains('reprompt')));
      await expectLater(
        convertEntry(source, ConvertKind.contact, id: 'new', now: now, label: keyLabel, reprompt: true),
        _fails(ConvertProblem.notConvertible),
      );
    });
  });

  group('prose', () {
    final prose = note('Meet me at the station on Friday.\nBring the blue folder, room 2042, and call 06 12 34 56 78.');

    test('is no code, key, card or password', () async {
      expect(await _kinds(prose), isNot(anyOf(contains(ConvertKind.code), contains(ConvertKind.key))));
      expect(await _suggested(prose), isEmpty);
      expect(((await convert(prose, ConvertKind.login)).entry as Login).password, isNull);
      expect(((await convert(prose, ConvertKind.card)).entry as PaymentCard).number, isNull);
      expect(convert(prose, ConvertKind.code), _fails(ConvertProblem.nothingFound));
      expect(convert(prose, ConvertKind.key), _fails(ConvertProblem.nothingFound));
    });

    test('a long word is no secret', () async {
      for (final word in ['internationalisation', 'Supercalifragilistic', 'ABCDEFG']) {
        expect(await _kinds(note(word)), isNot(contains(ConvertKind.code)), reason: word);
      }
    });

    test('a huge note is read in reasonable time', () async {
      final huge = note('${'word ' * 40000}\n${'1234 ' * 20000}\n${'A' * 100000}\n${'-----BEGIN ' * 2000}');
      await convertTargets(huge);
    });

    test('many labelled lines are read in linear time', () async {
      final lines = [for (var i = 0; i < 40000; i++) 'line $i: word another 45678'].join('\n');
      final watch = Stopwatch()..start();
      // Under and over the length past which nothing is suggested
      await convertTargets(note(lines.substring(0, 200000)));
      await convertTargets(note(lines));
      expect(watch.elapsed, lessThan(const Duration(seconds: 3)));
    });

    test('past 256 KB of text nothing is suggested, and a secret is still found', () async {
      final text = 'password: made-up-password\n$_uri\n${'a line of prose\n' * 20000}';
      expect(await _suggested(note(text)), isEmpty);
      expect(await _kinds(note(text)), contains(ConvertKind.code));
    });
  });

  group('detection', () {
    test('suggested types come first', () async {
      final targets = await convertTargets(note('username: ada\npassword: made-up-password'));
      expect(targets.first, const ConvertTarget(ConvertKind.login, suggested: true));
      expect(targets.where((target) => target.suggested), hasLength(1));
    });

    test('recovery codes, a card, a code and an identity are each suggested', () async {
      expect(await _suggested(note('abcd-1234\nefgh-5678')), [ConvertKind.backupCodes]);
      expect(await _suggested(note('4111 1111 1111 1111 05/29')), [ConvertKind.card]);
      expect(await _suggested(note(_uri)), [ConvertKind.code]);
      expect(await _suggested(note('First name: Ada\nLast name: Lovelace')), [ConvertKind.identity]);
    });

    test('codes set apart by wide spaces are never a card number', () async {
      // The first line's sixteen digits pass the Luhn check
      final source = note('1234 5678   2345 6789\n3456 7890\t4567 8901\n5678 9012, 6789 0123', title: 'Codes de secours Google');
      final draft = (await convert(source, ConvertKind.backupCodes)).entry as BackupService;
      expect(draft.serviceName, 'Google');
      expect([for (final code in draft.codes) code.code], ['1234 5678', '2345 6789', '3456 7890', '4567 8901', '5678 9012', '6789 0123']);
      expect(draft.note, isNull);
    });

    test('a card number is a code only beside codes of its shape', () async {
      Future<BackupService> codesOf(String text) async => (await convert(note(text), ConvertKind.backupCodes)).entry as BackupService;
      final beside = await codesOf('4111 1111 1111 1111\n2222 3333 4444 5555\n411111111117\n222233334444');
      expect(beside.note, isNull);
      expect([for (final code in beside.codes) code.code], containsAll(['4111', '2222', '411111111117', '222233334444']));
      // A PIN alone is no company for a card number
      final card = await codesOf('4111 1111 1111 1111\n4321\n9876-5432');
      expect(card.note, '4111 1111 1111 1111');
      expect([for (final code in card.codes) code.code], ['4321', '9876-5432']);
    });

    test('a secret written in groups, under its label or alone', () async {
      Future<String> secretOf(String text) async =>
          ((await convert(note(text, title: 'Mail 2FA'), ConvertKind.code)).entry as OtpAccount).secret;
      const labels = [
        'setup key',
        'Secret key',
        'Setup code',
        'Manual entry key',
        'Authenticator key',
        'Clé secrète',
        'Clé de configuration',
      ];
      for (final label in labels) {
        expect(await secretOf('$label: JBSW Y3DP EHPK 3PXP JBSW Y3DP'), 'JBSWY3DPEHPK3PXPJBSWY3DP', reason: label);
      }
      for (final text in ['jbsw y3dp ehpk 3pxp', 'jbsw-y3dp-ehpk-3pxp', 'key: abcd efgh ijkl mnop']) {
        expect(await secretOf(text), hasLength(16), reason: text);
      }
    });

    test('words in groups are no secret', () async {
      for (final text in ['this that word some', 'key: under the blue pot 2', 'key: keep this safe for later']) {
        expect(await _kinds(note(text)), isNot(contains(ConvertKind.code)), reason: text);
      }
    });

    test('each short line of a note is a code to check when none is one for certain', () async {
      const long = 'These are the words the bank read to me over the telephone when I opened it.';
      final made = await convert(note('apple banana\n\ncherry\n$long'), ConvertKind.backupCodes);
      final draft = made.entry as BackupService;
      expect([for (final code in draft.codes) code.code], ['apple banana', 'cherry']);
      expect(draft.note, long);
      expect(made.notices, {ConvertNotice.codesUnsure});
    });

    test('another item\'s note stays where it is when it holds no code', () async {
      const login = Login(id: 'l', name: 'Shop', note: 'cherry', addedAt: 1);
      final made = await convert(login, ConvertKind.backupCodes);
      final draft = made.entry as BackupService;
      expect(draft.codes, isEmpty);
      expect(draft.note, 'cherry');
      expect(made.notices, isEmpty);
    });

    test('a date a card is valid from is never its expiry', () async {
      Future<PaymentCard> cardOf(String dates) async =>
          (await convert(note('4111 1111 1111 1111\n$dates'), ConvertKind.card)).entry as PaymentCard;
      for (final dates in ['Valid from 01/20\nValid thru 01/25', 'Valid from 01/20 Valid thru 01/25', 'Valid from 01/20\n01/25']) {
        final card = await cardOf(dates);
        expect((card.validFromMonth, card.validFromYear), (1, 2020), reason: dates);
        expect((card.expMonth, card.expYear), (1, 2025), reason: dates);
        expect(card.note, isNull, reason: dates);
      }
      expect((await cardOf('01/25\nExp 03/27')).expMonth, 3);
      // Two dates alone say neither
      final card = await cardOf('01/20\n01/25');
      expect(card.expMonth, isNull);
      expect(card.note, '01/20\n01/25');
    });

    test('the word before an expiry is taken with it', () async {
      for (final said in ['Exp 09/28', 'exp. 09/28', 'Expires 09/28', 'Expiry 09/28', 'Valid thru 09/28', 'EXPIRE 09/28']) {
        final card = (await convert(note('4111 1111 1111 1111\n$said'), ConvertKind.card)).entry as PaymentCard;
        expect((card.expMonth, card.expYear), (9, 2028), reason: said);
        expect(card.note, isNull, reason: said);
      }
      final card = (await convert(note('Visa 4111 1111 1111 1111 exp 09/28 blue'), ConvertKind.card)).entry as PaymentCard;
      expect(card.note, 'Visa blue');
    });

    test('words before what is taken stay, unless they only name it', () async {
      final card = (await convert(note('Visa of my mother: 4111 1111 1111 1111'), ConvertKind.card)).entry as PaymentCard;
      expect(card.note, 'Visa of my mother:');
      expect(((await convert(note('Card: 4111 1111 1111 1111 (old)'), ConvertKind.card)).entry as PaymentCard).note, 'Card: (old)');
      expect(((await convert(note('Visa: at home 4111 1111 1111 1111'), ConvertKind.card)).entry as PaymentCard).note, 'Visa: at home');
      final code = (await convert(note('For the bank: $_uri'), ConvertKind.code)).entry as OtpAccount;
      expect(code.note, 'For the bank:');
      expect(((await convert(note('2FA: $_uri'), ConvertKind.code)).entry as OtpAccount).note, isNull);
    });

    test('a field used up keeps its name when the name says more', () async {
      const work = CustomField(name: 'Work VPN', value: _uri, kind: CustomFieldKind.hidden);
      const plain = CustomField(name: '2FA', value: _uri, kind: CustomFieldKind.hidden);
      Future<String?> noteOf(CustomField field) async {
        final source = SecureNote(id: 'n', title: 'Sample', text: 'Bring the badge.', addedAt: 1, fields: [field]);
        return ((await convert(source, ConvertKind.code)).entry as OtpAccount).note;
      }

      expect(await noteOf(work), 'Bring the badge.\n\nWork VPN');
      expect(await noteOf(plain), 'Bring the badge.');

      final server = CustomField(name: 'Production server', value: keyFixture('openssl/ed25519.pkcs8.pem'), kind: CustomFieldKind.hidden);
      final source = SecureNote(id: 'n', title: 'Sample', addedAt: 1, fields: [server]);
      final key = (await convert(source, ConvertKind.key)).entry as VaultKey;
      expect(key.note, 'Production server');
      expect(key.fields, isEmpty);
    });

    test('a password after a second user name is not the first one\'s', () async {
      Future<Login> loginOf(String text) async => (await convert(note(text), ConvertKind.login)).entry as Login;
      final two = await loginOf('username: ada\nusername: bob\npassword: made-up-password');
      expect((two.username, two.password), ('ada', null));
      expect(two.note, 'username: bob\npassword: made-up-password');
      final each = await loginOf('username: ada\npassword: first-made-up\nusername: bob\npassword: second-made-up');
      expect((each.username, each.password), ('ada', 'first-made-up'));
      expect((await loginOf('password: made-up-password\nusername: ada\nusername: bob')).password, 'made-up-password');
      // An address beside the user name is no second user
      expect((await loginOf('username: ada\nemail: ada@example.com\npassword: made-up-password')).password, 'made-up-password');
    });

    test('an otpauth address in a sentence is taken and the sentence stays', () async {
      final code = (await convert(note('Scan this $_uri today'), ConvertKind.code)).entry as OtpAccount;
      expect(code.secret, _secret);
      expect(code.note, 'Scan this today');
    });

    test('labels are the client\'s own too', () async {
      String french(String key) => key == 'password' ? 'Sésame' : key;
      final login = (await convert(note('sésame : made-up-password'), ConvertKind.login, label: french)).entry as Login;
      expect(login.password, 'made-up-password');
      const card = PaymentCard(id: 'c', name: 'Sample', pin: '4321', addedAt: 1);
      final draft = (await convert(card, ConvertKind.login, label: (key) => key.toUpperCase())).entry as Login;
      expect(draft.fields.single.name, 'PIN');
      expect(draft.fields.single.kind, CustomFieldKind.hidden);
    });
  });

  group('keys', () {
    Future<VaultKey> keyOf(String text, {String? passphrase}) async =>
        (await convert(note(text), ConvertKind.key, passphrase: passphrase)).entry as VaultKey;

    test('a PEM inside prose, which stays as the note', () async {
      final key = await keyOf('The server key:\n\n$pkcs8\nKeep it safe.');
      expect(key.algorithm, 'ed25519');
      expect(key.name, 'Sample');
      expect(key.note, 'The server key:\n\nKeep it safe.');
    });

    test(r'a PEM with \n for its line breaks, as .env and JSON files hold it', () async {
      final escaped = '${pkcs8.replaceAll('\r', '').replaceAll('\n', r'\n')}\\n';
      for (final text in [escaped, '"$escaped"', "'$escaped'"]) {
        final key = await keyOf(text);
        expect(key.algorithm, 'ed25519', reason: text.substring(0, 12));
        expect(key.note, isNull, reason: text.substring(0, 12));
      }
      expect((await keyOf('PRIVATE_KEY="$escaped"\nHOST=example.com')).note, 'PRIVATE_KEY=\nHOST=example.com');
      expect((await keyOf('{"private_key": "$escaped"}')).algorithm, 'ed25519');
    });

    test('a block of two PGP keys keeps both, wherever it is', () async {
      Uint8List packets(String name) => readArmor(readPemBlocks(keyFixture(name)).single);
      final two = writeArmor('PGP PRIVATE KEY BLOCK', [...packets('gnupg/ed25519.secret.asc'), ...packets('gnupg/rsa3072.secret.asc')]);
      for (final text in [
        two.trim(),
        base64.encode([...packets('gnupg/ed25519.secret.asc'), ...packets('gnupg/rsa3072.secret.asc')]),
      ]) {
        final key = await keyOf('Both keys:\n$text');
        expect(key.kind, 'pgp');
        expect(key.note, 'Both keys:\n$text', reason: text.substring(0, 12));
      }
      final field = CustomField(name: 'Keys', value: two.trim(), kind: CustomFieldKind.hidden);
      final source = SecureNote(id: 'n', title: 'Sample', addedAt: 1, fields: [field]);
      final key = (await convert(source, ConvertKind.key)).entry as VaultKey;
      expect([for (final kept in key.fields) kept.value], [field.value]);
    });

    test('a PGP key takes no expiry from the note', () async {
      final key = await keyOf('${keyFixture('gnupg/ed25519.secret.asc')}\nexpires: 2030-01-01');
      expect(key.expiresOn, isNull);
      expect(key.note, 'expires: 2030-01-01');
      expect((await keyOf('$pkcs8\nexpires: 2030-01-01')).expiresOn, '2030-01-01');
    });

    test('only the key\'s own certificate is taken', () async {
      final certificate = keyFixture('openssl/p256.cert.pem');
      final other = (await keyOf('$pkcs8\n$certificate'));
      expect(other.extra, isNot(contains('certificate')));
      expect(other.note, certificate);
      final own = keyFixture('openssl/p256.pkcs8.pem');
      final made = await keyOf('$certificate\n$own');
      expect(made.extra['certificate'], certificate);
      expect(made.note, isNull);
    });

    test('several encrypted keys are all tried with the passphrase', () async {
      final first = crypto.exportPkcs8Pem(
        await crypto.readPrivateKey(keyFixture('openssl/p256.pkcs8.pem')),
        passphrase: 'another passphrase',
        iterations: 1000,
      );
      final both = '${first.trim()}\n${keyFixture('openssl/ed25519.pbes2-sha512-aes256.pem')}';
      expect((await keyOf(both, passphrase: passphrase)).algorithm, 'ed25519');
      expect((await keyOf(both, passphrase: 'another passphrase')).algorithm, 'ecdsa-p256');
      await expectLater(keyOf(both, passphrase: 'neither'), _fails(ConvertProblem.wrongPassphrase));
      // An open key is not the one the passphrase was for
      await expectLater(keyOf('${first.trim()}\n$pkcs8', passphrase: 'neither'), _fails(ConvertProblem.wrongPassphrase));
    });

    test('base64 without markers, wrapped and unwrapped', () async {
      final wrapped = bodyLines(openssh);
      expect(wrapped.length, greaterThan(1));
      for (final text in [wrapped.join('\n'), wrapped.join(), 'server key\n\n${wrapped.join('\n')}\n\nkeep', bodyLines(pkcs8).join()]) {
        final key = await keyOf(text);
        expect(key.algorithm, 'ed25519', reason: text);
      }
      // The comment the key carries isn't the item's name, so it is kept
      expect((await keyOf('server key\n\n${wrapped.join('\n')}\n\nkeep')).note, 'server key\n\nkeep\n\nfixture ed25519');
    });

    test('base64 of a PEM', () async {
      final key = await keyOf('key: ${base64.encode(utf8.encode(openssh))}');
      expect(key.kind, KeyKind.ssh);
    });

    test('an encrypted key asks for its passphrase', () async {
      final source = note('the key\n$protected');
      expect(await _suggested(source), [ConvertKind.key]);
      expect(convert(source, ConvertKind.key), _fails(ConvertProblem.passphraseNeeded));
      expect(convert(source, ConvertKind.key, passphrase: ''), _fails(ConvertProblem.passphraseNeeded));
      expect(convert(source, ConvertKind.key, passphrase: 'not it'), _fails(ConvertProblem.wrongPassphrase));
      final key = await keyOf('the key\n$protected', passphrase: passphrase);
      expect(key.algorithm, 'ed25519');
      expect(key.note, 'the key\n\nfixture ed25519 protected');
    });

    test('a public key alone is no key item', () async {
      for (final public in [keyFixture('openssh/ed25519.pub'), keyFixture('openssl/ed25519.spki.pem')]) {
        final source = note(public);
        expect(await _kinds(source), isNot(contains(ConvertKind.key)));
        expect(convert(source, ConvertKind.key), _fails(ConvertProblem.nothingFound));
      }
    });

    test('an error holds nothing of the item', () async {
      try {
        await convert(note(protected), ConvertKind.key, passphrase: 'a secret guess');
        fail('the passphrase is wrong');
      } on ConvertException catch (error) {
        expect('$error', 'ConvertException: wrongPassphrase');
      }
    });
  });

  group('a note and back', () {
    test('a login with urls alone keeps the whole addresses', () async {
      final login = Login.fromJson({
        'id': 'l',
        'name': 'Shop',
        'urls': ['https://example.com/account/sign-in?from=app'],
        'addedAt': 1,
      });
      final made = (await convert(login, ConvertKind.note)).entry as SecureNote;
      expect(made.text, 'website: https://example.com/account/sign-in?from=app');
    });

    test('a note over its limit keeps the long values in fields', () async {
      final login = Login(id: 'l', name: 'Shop', username: 'ada', password: 'made-up-password', note: 'n' * 9990, addedAt: 1);
      final made = (await convert(login, ConvertKind.note)).entry as SecureNote;
      expect(made.text, 'n' * 9990);
      expect([for (final field in made.fields) (field.name, field.value)], [('password', 'made-up-password'), ('username', 'ada')]);
    });

    test('a code of words stays one code in a field', () async {
      const field = CustomField(name: 'codes', value: '[x] apple banana, abcd-1234 efgh-5678', kind: CustomFieldKind.hidden);
      const source = SecureNote(id: 'n', title: 'Sample', addedAt: 1, fields: [field]);
      final back = (await convert(source, ConvertKind.backupCodes)).entry as BackupService;
      expect([for (final code in back.codes) (code.code, code.used)], [('apple banana', true), ('abcd-1234', false), ('efgh-5678', false)]);
    });

    test('website rules keep their kind', () async {
      const rules = [
        WebsiteRule('example.com'),
        WebsiteRule('bank.example.com', match: WebsiteMatch.never),
        WebsiteRule('https://example.com/login', match: WebsiteMatch.exact),
        WebsiteRule(r'^https://[a-z]+\.example\.com/', match: WebsiteMatch.regularExpression),
        WebsiteRule('example.net', match: 9),
        WebsiteRule('example.org', match: WebsiteMatch.host, extra: {'label': 'work'}),
      ];
      const login = Login(id: 'l', name: 'Shop', uris: rules, addedAt: 1);
      final made = (await convert(login, ConvertKind.note)).entry as SecureNote;
      expect(made.text, contains('neverFill: bank.example.com'));
      expect(made.text, contains('websiteRule: exact https://example.com/login'));
      final back = (await convert(made, ConvertKind.login)).entry as Login;
      expect(back.uris, rules);
      expect(back.note, isNull);
      // By fields, as through a card
      final card = (await convert(login, ConvertKind.card)).entry;
      expect(((await convert(card, ConvertKind.login)).entry as Login).uris, rules);
    });

    test('a rule written in one language is read in the other', () async {
      const words = [
        {'neverFill': 'Never fill on', 'websiteRule': 'Website rule'},
        {'neverFill': 'Ne jamais remplir sur', 'websiteRule': 'Règle de site'},
      ];
      const rules = [
        WebsiteRule('https://bank.example.com', match: WebsiteMatch.never),
        WebsiteRule('example.com', match: WebsiteMatch.host),
      ];
      const login = Login(id: 'l', name: 'Shop', uris: rules, addedAt: 1);
      for (final (at, written) in words.indexed) {
        final read = words[1 - at];
        final made = (await convert(login, ConvertKind.note, label: (key) => written[key] ?? key)).entry;
        final back = (await convert(made, ConvertKind.login, label: (key) => read[key] ?? key)).entry as Login;
        expect(back.uris, rules);
      }
    });

    test('a rule that can\'t be read is no ordinary website', () async {
      final made = (await convert(note('websiteRule: sometimes https://example.com/a'), ConvertKind.login)).entry as Login;
      expect(made.uris, isNull);
      expect(made.websites, isNull);
      expect(made.note, 'websiteRule: sometimes https://example.com/a');
    });

    test('recovery codes', () async {
      const codes = BackupService(
        id: 'b',
        serviceName: 'Example',
        codes: [
          BackupCode(code: 'abcd-1234'),
          BackupCode(code: '1234 5678', used: true),
        ],
        note: 'In the drawer.',
        addedAt: 1,
      );
      final made = (await convert(codes, ConvertKind.note)).entry;
      final back = (await convert(made, ConvertKind.backupCodes)).entry as BackupService;
      expect(back.serviceName, 'Example');
      expect(back.codes, codes.codes);
      expect(back.note, 'In the drawer.');
    });

    test('a key', () async {
      for (final pem in [pkcs8, openssh]) {
        final key = vaultKeyOf(
          await crypto.readPrivateKey(pem),
          id: 'k',
          name: 'Deploy',
          origin: KeyOrigin.imported,
        ).copyWith(note: 'For the server.', addedAt: 1);
        final made = (await convert(key, ConvertKind.note)).entry as SecureNote;
        expect(made.text, contains('PRIVATE KEY'));
        final back = (await convert(made, ConvertKind.key)).entry as VaultKey;
        expect(back.kind, key.kind);
        expect(back.algorithm, key.algorithm);
        expect(back.publicKey, key.publicKey);
        expect(back.name, 'Deploy');
        expect(back.note, 'For the server.');
      }
    });

    test('a certificate keeps its certificate', () async {
      final certificate = keyFixture('openssl/p256.cert.pem');
      final key = vaultKeyOf(
        await crypto.readPrivateKey(keyFixture('openssl/p256.pkcs8.pem')),
        id: 'k',
        name: 'Web',
        origin: KeyOrigin.imported,
      ).copyWith(addedAt: 1, extra: {'certificate': certificate});
      final made = (await convert(key, ConvertKind.note)).entry as SecureNote;
      expect(made.text, contains('BEGIN CERTIFICATE'));
      final back = (await convert(made, ConvertKind.key)).entry as VaultKey;
      expect(back.extra['certificate'], certificate);
      expect(back.note, isNull);
    });

    test('a code', () async {
      const code = OtpAccount(
        id: 'o',
        type: OtpType.totp,
        issuer: 'Example',
        label: 'ada',
        secret: _secret,
        algorithm: 'SHA256',
        digits: 8,
        period: 60,
        tags: ['work'],
        addedAt: 1,
      );
      final made = (await convert(code, ConvertKind.note)).entry;
      final back = (await convert(made, ConvertKind.code)).entry as OtpAccount;
      expect(back.toJson(), {...code.toJson(), 'id': 'new', 'addedAt': now});
    });
  });
}
