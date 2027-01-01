@TestOn('vm')
library;

import 'package:klavidor_core/features/convert/convert.dart';
import 'package:klavidor_core/features/sync/sync_merge.dart';
import 'package:klavidor_core/models/backup_service.dart';
import 'package:klavidor_core/models/item_link.dart';
import 'package:klavidor_core/models/login.dart';
import 'package:klavidor_core/models/otp_account.dart';
import 'package:klavidor_core/models/payment_card.dart';
import 'package:klavidor_core/models/secure_note.dart';
import 'package:test/test.dart';

const _login = 'aaaaaaaa-0000-4000-8000-000000000001';
const _code = 'aaaaaaaa-0000-4000-8000-000000000002';
const _note = 'aaaaaaaa-0000-4000-8000-000000000003';
const _card = 'aaaaaaaa-0000-4000-8000-000000000004';
const _new = 'aaaaaaaa-0000-4000-8000-000000000009';
const _gone = 'aaaaaaaa-0000-4000-8000-0000000000ff';

const _now = 1800000000000;

const _c = PaymentCard(id: _card, name: 'Card', addedAt: 1, links: [ItemLink(_login)]);
const _o = OtpAccount(id: _code, issuer: 'Mail', label: 'me', secret: 'JBSWY3DPEHPK3PXP', addedAt: 1);
const _created = SecureNote(id: _new, title: 'Mail', addedAt: _now);

List<String> _ids(List<ItemLink> links) => [for (final link in links) link.key]..sort();

void main() {
  test('every link moves to the new item, both ways, and the old one goes to the Trash', () {
    const login = Login(id: _login, name: 'Mail', addedAt: 1, links: [ItemLink(_card), ItemLink(_gone)]);
    const lists = Lists(logins: [login], cards: [_c]);

    final result = applyConversion(lists, source: login, created: _created, old: OldItem.trash, now: _now);

    final created = result.lists.notes.single;
    expect(_ids(created.links), [_card, _gone]);
    expect(_ids(result.lists.cards.single.links), [_new]);
    expect(result.lists.cards.single.updatedAt, _now);
    final old = result.lists.logins.single;
    expect(old.trashedAt, _now);
    expect(old.links, isEmpty);
    expect(result.created, created);
    expect(result.changed, [result.lists.cards.single, old]);
    expect(result.deleted, isNull);
    expect(result.undo.apply(result.lists), lists);
  });

  test('the code a login names is linked to the new item', () {
    const login = Login(id: _login, name: 'Mail', accountId: _code, addedAt: 1);
    const lists = Lists(logins: [login], accounts: [_o]);

    final result = applyConversion(lists, source: login, created: _created, old: OldItem.trash, now: _now);

    expect(_ids(result.lists.notes.single.links), [_code]);
    expect(_ids(result.lists.accounts.single.links), [_new]);
    expect(result.lists.logins.single.accountId, isNull);
    expect(result.undo.apply(result.lists), lists);
  });

  test('a code made from the login keeps no name of it, and is linked to the new item', () {
    const login = Login(id: _login, name: 'Mail', addedAt: 1);
    final code = _o.copyWith(linkedLoginId: _login);
    final lists = Lists(logins: const [login], accounts: [code]);

    final result = applyConversion(lists, source: login, created: _created, old: OldItem.trash, now: _now);

    final moved = result.lists.accounts.single;
    expect(moved.linkedLoginId, isNull);
    expect(_ids(moved.links), [_new]);
    expect(_ids(result.lists.notes.single.links), [_code]);
    expect(result.undo.apply(result.lists), lists);
  });

  test('a new login keeps the two older links as they were', () {
    const note = SecureNote(id: _note, title: 'Mail', addedAt: 1);
    const login = Login(id: _new, name: 'Mail', addedAt: _now);
    final code = _o.copyWith(linkedLoginId: _login, links: const []);
    const old = Login(id: _login, name: 'Old', accountId: _code, addedAt: 1);
    final lists = Lists(logins: const [old], accounts: [code], notes: const [note]);

    final result = applyConversion(lists, source: old, created: login, old: OldItem.delete, now: _now);

    expect(result.lists.accounts.single.linkedLoginId, _new);
    expect(result.lists.accounts.single.links, isEmpty);
    expect(result.lists.logins.single.accountId, _code);
    expect(result.lists.logins.single.links, isEmpty);
    expect(result.undo.apply(result.lists), lists);
  });

  test('a code that names its login, made into a note, links the two', () {
    final code = _o.copyWith(linkedLoginId: _login);
    const login = Login(id: _login, name: 'Mail', addedAt: 1);
    final lists = Lists(logins: const [login], accounts: [code]);

    final result = applyConversion(lists, source: code, created: _created, old: OldItem.trash, now: _now);

    expect(_ids(result.lists.notes.single.links), [_login]);
    expect(_ids(result.lists.logins.single.links), [_new]);
    expect(result.lists.accounts.single.linkedLoginId, isNull);
    expect(result.undo.apply(result.lists), lists);
  });

  test('a note that is kept is linked to the new item', () {
    const note = SecureNote(id: _note, title: 'Mail', addedAt: 1, links: [ItemLink(_card)]);
    const card = PaymentCard(id: _card, name: 'Card', addedAt: 1, links: [ItemLink(_note)]);
    const login = Login(id: _new, name: 'Mail', addedAt: _now);
    const lists = Lists(notes: [note], cards: [card]);

    final result = applyConversion(lists, source: note, created: login, old: OldItem.keep, now: _now);

    expect(result.lists.notes.single.trashedAt, isNull);
    expect(_ids(result.lists.notes.single.links), [_new]);
    expect(_ids(result.lists.logins.single.links), [_note, _card]..sort());
    expect(_ids(result.lists.cards.single.links), [_new]);
    expect(result.undo.apply(result.lists), lists);
  });

  test('a deleted item comes back where it was', () {
    const first = BackupService(id: 'b1', serviceName: 'A', codes: [], addedAt: 1);
    const second = BackupService(id: _note, serviceName: 'B', codes: [], addedAt: 1);
    const third = BackupService(id: 'b3', serviceName: 'C', codes: [], addedAt: 1);
    const lists = Lists(backupServices: [first, second, third]);

    final result = applyConversion(lists, source: second, created: _created, old: OldItem.delete, now: _now);

    expect(result.lists.backupServices, [first, third]);
    expect(result.deleted, second);
    expect(result.changed, isEmpty);
    expect(result.undo.apply(result.lists), lists);
  });

  test('an undo keeps what was changed since, and brings nothing deleted back', () {
    const login = Login(id: _login, name: 'Mail', addedAt: 1, links: [ItemLink(_card)]);
    final code = _o.copyWith(linkedLoginId: _login);
    final lists = Lists(logins: const [login], cards: const [_c], accounts: [code]);
    final result = applyConversion(lists, source: login, created: _created, old: OldItem.trash, now: _now);
    // Since then the old item and the card are renamed, and the code is deleted
    final since = Lists(
      logins: [result.lists.logins.single.copyWith(name: 'Old mail')],
      cards: [result.lists.cards.single.copyWith(name: 'New card')],
      notes: result.lists.notes,
    );

    final undone = result.undo.apply(since);

    expect(undone.notes, isEmpty);
    expect(undone.accounts, isEmpty);
    expect(undone.cards.single.name, 'New card');
    expect(_ids(undone.cards.single.links), [_login]);
    expect(undone.logins.single.name, 'Old mail');
    expect(undone.logins.single.trashedAt, isNull);
    expect(_ids(undone.logins.single.links), [_card]);
  });

  test('an undo gives a code changed since the login it named', () {
    const login = Login(id: _login, name: 'Mail', addedAt: 1);
    final code = _o.copyWith(linkedLoginId: _login);
    final lists = Lists(logins: const [login], accounts: [code]);
    final result = applyConversion(lists, source: login, created: _created, old: OldItem.trash, now: _now);
    final since = Lists(
      logins: result.lists.logins,
      accounts: [result.lists.accounts.single.copyWith(issuer: 'Mailbox')],
      notes: result.lists.notes,
    );

    final back = result.undo.apply(since).accounts.single;

    expect(back.issuer, 'Mailbox');
    expect(back.linkedLoginId, _login);
    expect(back.links, isEmpty);
  });

  test('an undo after sync is stamped after what it replaces', () {
    const login = Login(id: _login, name: 'Mail', addedAt: 1);
    const lists = Lists(logins: [login]);

    final result = applyConversion(lists, source: login, created: _created, old: OldItem.trash, now: _now);
    final undone = result.undo.apply(result.lists, now: _now + 1000);

    expect(undone.notes, isEmpty);
    expect(undone.logins.single.trashedAt, isNull);
    expect(undone.logins.single.updatedAt, _now + 1000);
  });
}
