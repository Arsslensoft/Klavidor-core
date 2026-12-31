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

## What is read

Lines `label: value` or `label = value`, labels in English, French and whatever `ConvertLabel` returns, without regard to case or
accents. What is recognised fills the form; the rest stays in the note, in order.

- Recovery codes: after a list marker (`1.`, `-`, `[x]`, the last meaning used), a line whose pieces are 4 to 64 characters with
  a digit, or share one length with two others and are no plain word. With no such line, every line is taken as pasted codes are,
  and the notice `codesUnsure` asks the person to check.
- Key: a private key block, a run of base64 (DER, OpenSSH, or a PEM encoded again), then the custom fields. A public key alone is
  no key. An encrypted key asks for its passphrase.
- MFA code: an `otpauth://` address anywhere, a labelled secret, or a text that is only base32 of 16 characters or more.
- Card: 12 to 19 digits that pass the Luhn check, `MM/YY` or `MM/YYYY`, labelled holder, CVV and PIN.
- Login: labelled user name, email and password, any http(s) address, an email alone on a line. Nothing unlabelled is ever taken
  as a password.
- Identity and contact: labelled details and an email address. A birth date is read as `yyyy-mm-dd`.

The work is bounded on a huge note: every pattern is linear, and only a few key candidates are tried.

## Nothing dropped silently

A value the new type has no place for becomes a custom field named by `ConvertLabel`, hidden when it is a secret; a longer text
goes to the note. Keys a model doesn't know stay with the old item and are never copied to another kind, as do earlier versions
and previous passwords (`historyStays`). A note's files stay with the note (`filesStay`): the client keeps it.

## For another implementation

`test/fixtures/convert/convert.json` holds cases as `{ name, from: {kind, body}, to, expect: {kind, body}, notices }`, run with
the id `new`, the time `1800000000000` and each label equal to its key. Kinds are `login`, `note`, `otp`, `backup-codes`,
`card`, `identity`, `contact`, `ssh-key`, `pgp-key`, `certificate`, `key` and `safe-code`; notices are `filesStay`,
`historyStays` and `codesUnsure`. The label keys are `convertLabelKeys`.
