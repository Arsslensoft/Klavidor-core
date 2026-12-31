# Changing an item's type

A note that is really a list of recovery codes, a key or a card can become that item without being retyped. The code is in
`lib/features/convert/`; import `convert.dart`.

An item's kind is never changed in place. `convertEntry` builds a new item under a new id, the client shows it in that type's own
create form, and saving runs `applyConversion`, which adds it, moves every link to it, and trashes, deletes or keeps the old item.
`ConversionResult.undo` takes the change back without taking back what came after it: an item changed since only gets its links
back, the old item leaves the Trash with its edits, and an item deleted since stays deleted.

## Which types

| From | To |
|---|---|
| login, note, MFA code, recovery codes, card, identity, contact, key | any other of these |
| safe code | note |
| file, passkey, account on a security key | none |

`convertTargets` lists the types the content points to first (`suggested`), then the others. MFA code and key are offered only
when a secret or a private key is found. Also not offered: a contact for an item of a space (a contact is only ever one's own),
and anything for an item in the Trash, the note that keeps a security key's management key, or a key on an OpenPGP card. Whether
the person may change the item at all (read-only, secrets hidden) is the client's to say.

An item that asks for the vault password again keeps asking. A body's `reprompt` member is carried to the new item, and keys
and contact items, which can't ask, are not offered. A client that keeps the flag beside the items (the extension's list of
`kind:id`) passes `reprompt: true` to `convertTargets` and `convertEntry`, and sets the flag on the new item itself.

## What is read

Lines `label: value` or `label = value`, labels in English, French and whatever `ConvertLabel` returns, without regard to case or
accents. What is recognised fills the form; the rest stays in the note, in order.

- Recovery codes: a `codes` custom field, else after a list marker (`1.`, `-`, `[x]`, the last meaning used), a line whose
  pieces are 4 to 64 characters with a digit, or share one length with two others and are no plain word. Pieces are set apart
  by two spaces, a tab, a comma or one space, two short groups staying one code. A line written as a card number (unbroken, or
  in groups of four set apart by one space or dash) is none, unless other lines are codes of the shape of its pieces. With no
  such line, each line of a note of up to 64 characters is one code as it is, longer lines stay, and the notice `codesUnsure`
  asks the person to check. Another item's note then stays where it is, and the codes are left empty. In a `codes` field, a
  part between commas is split at its spaces only when every piece is a code by itself.
- Key: a private key block, a run of base64 (DER, OpenSSH, or a PEM encoded again), then the custom fields. A block written on
  one line with `\n` for its line breaks, as `.env` and JSON files hold it, is read too. A public key alone is no key. An
  encrypted key asks for its passphrase; with several, each is tried before the passphrase is called wrong. A block or a run that
  holds more than the key read, as a PGP export of two keys does, stays where it is. A certificate is taken only when it is the
  key's. A PGP key takes no expiry from the note.
- MFA code: an `otpauth://` address anywhere, a labelled secret ("secret key", "setup key", "clé secrète" and the like), or a
  text that is only a secret. A secret is base32 of 16 characters or more, in one word or in groups of four set apart by a
  space or dash; without a label it has a digit or is all in capitals.
- Card: 12 to 19 digits that pass the Luhn check, labelled holder, CVV and PIN, and `MM/YY` or `MM/YYYY`: the expiry is a date
  named as one (`Exp`, `valid thru`), else the only date with no name; a date named "valid from" is that.
- Login: labelled user name, email and password, any http(s) address, an email alone on a line. Nothing unlabelled is ever taken
  as a password, nor a password that stands after a second user name. `neverFill` and `websiteRule` lines and fields come back
  as the rules they were written from.
- Identity and contact: labelled details and an email address. A birth date is read as `yyyy-mm-dd`.

The work is bounded on a huge note: every pattern is linear, each labelled line is read once, and only a few key candidates are
tried. Past 256 KB of text nothing is suggested from what it says, only a key, with no notice.

## Nothing dropped silently

A value the new type has no place for becomes a custom field named by `ConvertLabel`, hidden when it is a secret; a longer text
goes to the note. A note that would pass its limit of 10,000 characters keeps the longest values in fields.

A website rule keeps its kind where there is no website form: the address alone for the default rule, `neverFill: host` for one
never filled, `websiteRule: kind address` for the others, with `baseDomain`, `host`, `startsWith`, `exact` or `regex` as the kind
in every language, and the rule's JSON for one those words can't say. A line or a field that says no rule stays as it is.

The words before a card number or an `otpauth://` address are dropped only when they name it (`Card:`). A custom field used up
for a secret or a key leaves its name in the note unless the name just says that. A key's comment goes to the note when it isn't
the item's name. Keys a model doesn't know stay with the old item and are never copied to another kind, as do earlier versions
and previous passwords (`historyStays`). A note's files stay with the note (`filesStay`): the client keeps it.

A recovery code's note line or field holds no date, so the times codes were used (`usedAt`) go to one hidden field, `usedOn`,
a line per code: the code, then the time as `2026-01-05T00:00:00.000Z`. Reading the codes back puts each time on its code.

## For another implementation

`test/fixtures/convert/convert.json` holds cases as `{ name, from: {kind, body}, to, expect: {kind, body}, notices }`, run with
the id `new`, the time `1800000000000` and each label equal to its key. Kinds are `login`, `note`, `otp`, `backup-codes`,
`card`, `identity`, `contact`, `ssh-key`, `pgp-key`, `certificate`, `key` and `safe-code`; notices are `filesStay`,
`historyStays` and `codesUnsure`. The label keys are `convertLabelKeys`.
