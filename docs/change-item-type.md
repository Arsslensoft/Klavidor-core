# Changing an item's type

A note that is really a list of recovery codes, a key or a card can become that item without being retyped. The code is in
`lib/features/convert/`; import `convert.dart`.

An item's kind is never changed in place. `convertEntry` builds a new item under a new id, the client shows it in that type's own
create form, and saving runs `applyConversion`, which adds it, moves every link to it, and trashes, deletes or keeps the old item.
`ConversionResult.undo` gives it all back.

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

- Recovery codes: after a list marker (`1.`, `-`, `[x]`, the last meaning used), a line whose pieces are 4 to 64 characters with
  a digit, or share one length with two others and are no plain word. Pieces are set apart by two spaces, a tab, a comma or one
  space, two short groups staying one code. A line written as a card number (unbroken, or in groups of four set apart by one
  space or dash) is none, unless other lines are codes of the shape of its pieces. With no such line, each line of a note of up
  to 64 characters is one code as it is, longer lines stay, and the notice `codesUnsure` asks the person to check. Another
  item's note then stays where it is, and the codes are left empty.
- Key: a private key block, a run of base64 (DER, OpenSSH, or a PEM encoded again), then the custom fields. A block written on
  one line with `\n` for its line breaks, as `.env` and JSON files hold it, is read too. A public key alone is no key. An
  encrypted key asks for its passphrase.
- MFA code: an `otpauth://` address anywhere, a labelled secret ("secret key", "setup key", "clé secrète" and the like), or a
  text that is only a secret. A secret is base32 of 16 characters or more, in one word or in groups of four set apart by a
  space or dash; without a label it has a digit or is all in capitals.
- Card: 12 to 19 digits that pass the Luhn check, `MM/YY` or `MM/YYYY` with the word before it (`Exp`, `valid thru`), labelled
  holder, CVV and PIN.
- Login: labelled user name, email and password, any http(s) address, an email alone on a line. Nothing unlabelled is ever taken
  as a password.
- Identity and contact: labelled details and an email address. A birth date is read as `yyyy-mm-dd`.

The work is bounded on a huge note: every pattern is linear, each labelled line is read once, and only a few key candidates are
tried. Past 256 KB of text nothing is suggested from what it says, only a key, with no notice.

## Nothing dropped silently

A value the new type has no place for becomes a custom field named by `ConvertLabel`, hidden when it is a secret; a longer text
goes to the note. Keys a model doesn't know stay with the old item and are never copied to another kind, as do earlier versions
and previous passwords (`historyStays`). A note's files stay with the note (`filesStay`): the client keeps it.

The one value that is not written anywhere is the date a recovery code was used (`usedAt`) when the codes become a note. The
note keeps the code and its `[x]` mark; a date after it would be read back as one more code, so it stays with the old item only,
and is gone if that is deleted.

## For another implementation

`test/fixtures/convert/convert.json` holds cases as `{ name, from: {kind, body}, to, expect: {kind, body}, notices }`, run with
the id `new`, the time `1800000000000` and each label equal to its key. Kinds are `login`, `note`, `otp`, `backup-codes`,
`card`, `identity`, `contact`, `ssh-key`, `pgp-key`, `certificate`, `key` and `safe-code`; notices are `filesStay`,
`historyStays` and `codesUnsure`. The label keys are `convertLabelKeys`.
