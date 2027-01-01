# Passkey fixtures

`passkeys.json` holds fixed inputs and the exact bytes a passkey provider
builds from them, written once by `lib/features/passkeys` and never
regenerated. The Dart tests (`test/features/passkeys/passkey_fixture_test.dart`),
the iOS `RunnerTests` and the Android JVM tests read it, and each must build
the same bytes.

Inputs: three P-256 keys made by OpenSSL 3.6 (`openssl genpkey -algorithm EC
-pkeyopt ec_paramgen_curve:P-256`, then `openssl pkcs8 -topk8 -nocrypt`): the
credential's, the vault's inbox key, and the ephemeral key of the inbox file.
The relying party is `webauthn.io` and the credential id the 16 bytes 0 to 15.

- `registration`: the COSE key of the credential's public point, the
  authenticator data (flags 0x5D: UP, UV, BE, BS, AT; counter 0; Kemlock's
  AAGUID), and the attestation object (`fmt` `none`).
- `assertion`: the client data, its SHA-256, the authenticator data (flags
  0x1D, counter 0), the bytes signed, and an ES256 signature of them made
  deterministically (RFC 6979). Platforms sign with fresh randomness, so
  their tests check that their own signature and this one verify with the
  credential's public key, not that they are equal.
- `inbox`: the inbox key, the ephemeral key, the nonce, the ECDH shared
  secret, the HKDF-SHA-256 key (salt: ephemeral point then inbox point;
  info: `kemlock-passkey-inbox-v1`), the record, and the sealed file.

When they were written, these were checked against other implementations:
`openssl dgst -sha256 -verify` accepted the signature; `openssl pkeyutl
-derive` gave the same shared secret and `openssl kdf … HKDF` the same file
key; Node 25's AES-256-GCM opened the inbox file to the record; and a CBOR
reader written separately in Python read the attestation object, the
authenticator data and the COSE key as described above.

## Logins in the inbox

`logins.json` holds login inbox files (openspec: add-passwords, design
decision 9), written once by `test/features/logins/login_inbox_test.dart`
with `WRITE_LOGIN_INBOX_FIXTURE=1` and never regenerated. Each case seals a
record (a login saved on a website with a generated password, a login saved
in an Android app, a generated password no save followed) to the inbox key
of `passkeys.json`, with that fixture's ephemeral key and the case's nonce.
The file's outer JSON is `v`, `kind` (`login`), `epk`, `nonce`, `ct`, in that
order; its key is HKDF-SHA-256 as above but with the info
`kemlock-login-inbox-v1`, and the record is written in the order the case
shows it. Dart, Kotlin and Swift must each seal every record to its file,
byte for byte, and open it.

## The passkey page's second seal

`webauthn-seal-2.json` is the server's `web/src/lib/webauthnSeal2.vector.json`,
the same bytes, written by its `web/scripts/webauthn-seal-vector.mjs` (Node's
own crypto) and never edited. The page's tests reproduce its `result` byte for
byte and `km_webauthn_create_test.dart` opens it.

## ML-DSA passkeys

`mldsa.json` holds ML-DSA-44, -65 and -87 passkey keys and what a provider builds from them, written once by
`python3 tool/fixtures/passkey_mldsa_openssl.py` with OpenSSL 4.0.4 and never regenerated. The Dart, Kotlin and
Swift tests read it, and each must build the same bytes.

The seeds are fixed (32 counting bytes from 0x00, 0x20 and 0x40). The relying party, credential id, AAGUID and
client data are those of `passkeys.json`, so the bytes signed are its `signedBytes`. Binary values are standard
base64.

- `pkcs8`: the key as the vault keeps it, the seed alone (54 bytes). `pkcs8SeedAndExpanded` and `pkcs8Expanded`
  are OpenSSL's `seed-priv` and `priv-only` forms of the same key, for the importers.
- `publicKey`, `spki`: the public key and its SubjectPublicKeyInfo, both OpenSSL's.
- `coseKey`: `{1: 7, 3: alg, -1: public key}` (RFC 9964), then `authData` (flags 0x5D, counter 0) and
  `attestationObject` (`fmt` `none`). These three are put together by the script, apart from the code under test.
- `signature`: OpenSSL's deterministic signature of `signedBytes` (`-pkeyopt deterministic:1`: 32 zero bytes of
  randomness), pure ML-DSA with an empty context. It was verified with `openssl pkeyutl -verify`. Providers sign
  hedged; a test gives the zero randomness to get these bytes.
