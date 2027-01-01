# Threat model: Klavidor-core
<!-- threat-model-format: 1 -->

## System
`klavidor_core` is a pure-Dart library providing post-quantum cryptography (ML-KEM-1024/768, ML-DSA-65/87, AES-256-GCM, scrypt, Argon2id, OPAQUE-3DH), encrypted vault storage and serialization, foreign password-manager importers, sync engines (Klavidor Server, WebDAV, read-only Vaultwarden migration), shared Spaces hash-chain verification, Sends, WebAuthn passkeys, OTP, password/alias generation, and site matching.
It is consumed as a commit-pinned git dependency by two host applications: the Klavidor mobile Flutter app (Dart VM) and the Klavidor browser extension (`dart2wasm` WebAssembly). Both hosts run locally on user devices with no inbound network listener, supplying hardware keystores, offline-mode gating, and certificate-pinned HTTP clients (assumed). Sync servers may be self-hosted or internet-exposed and are untrusted for vault plaintext or integrity (assumed).
Ships: `lib/**`, `data/reports/**`, `pubspec.yaml`, `pubspec.lock`, and `.github/workflows/**` + `.github/scripts/**` (release/CI automation). Does not ship to consumers: `test/**`, `tool/**`, `docs/**`.

## Principals
- P1 Unauthenticated remote / file / web-origin attacker: Any external party whose untrusted bytes, URLs, or PRs a host app or CI passes to `klavidor_core`. Controls: imported files/archives/QR chunks/Send links/keys/OpenPGP messages (`bytes`, `text`, `json`, `input`, `uri`, `blob` params), untrusted page URLs/origins and WebAuthn requests (`origin`, `rpId`, `address` params), third-party HTTP responses (HIBP, 2FA Directory, email forwarders), and fork PRs/commits. Trusted for: nothing.
- P2 Untrusted sync or migration server: Klavidor Server (home or replica), WebDAV server, or Vaultwarden instance. Controls: HTTP responses, headers (`ETag`, `DPoP-Nonce`, `Date`, redirects), OPAQUE `RegistrationResponse`/`Ke2`, sync items/tombstones/manifests/siblings, space chain records, and server lists/promotions. Trusted for: transport and storage availability only.
- P3 Compromised or removed space member / peer: Party holding or formerly holding keys in a shared Space, a Send link, or a peer contact key. Controls: signed space-chain records, shared items, contact public keys, OpenPGP/SSH keys and messages. Trusted for: operations authorized by their current verified Space role and grants.
- P4 Local storage / offline-copy attacker: Actor with read/write access to the host `KeyValueStore` or an offline copy of a vault/export/sync file without the master password, Recovery Kit, or hardware unlock key. Controls: stored ciphertext, nonces, configs, and replay of prior stored values. Trusted for: nothing.
- P5 Host application & authenticated vault owner: Consuming Klavidor mobile app or browser extension acting for the user. Controls: master passwords/passphrases, `VaultSession`, `KeyValueStore`, `UnlockKeys`, certificate-pinned `http.Client`, `DeviceKey`, `Clock`, `KdbxKdfRunner`, server URLs, and explicit `RemovalChoice` / export options. Trusted for: protecting in-memory/hardware secrets, TLS pinning, offline-mode gating, and confirming destructive prompts.
- P6 Repository maintainer / release pipeline: Maintainers with merge access to `main` and GitHub Actions automation. Controls: `main` commits, tags, GitHub releases, and workflow definitions. Trusted for: code review, DCO/commit provenance, and release integrity.

## Assets
- A1 Vault secrets & credentials: Passwords, OTP secrets, passkey private keys, SSH/OpenPGP private keys, payment cards, identities, secure notes, attached files, and alias forwarder API tokens; compromise yields account/identity takeover.
- A2 Cryptographic & authentication keys: Master password/KDF output, ML-KEM-1024 vault private key, `sig1`/`sig2`/`kx1` account keys, OPAQUE export/session keys, `DeviceKey` DPoP keys, and Recovery Kit keys; compromise breaks confidentiality or impersonates the user.
- A3 Vault & shared Space integrity: Item authenticity, monotonic manifest/sync state, and Space membership/role/grant authority; compromise enables silent rollback, item injection/resurrection, or unauthorized Space access.
- A4 Autofill & passkey origin isolation: Accurate website/RP matching and OTP/password strength; compromise leaks credentials or passkey assertions to phishing origins or weakens authentication codes.
- A5 Host availability & memory safety: Bounded CPU, RAM, and parsing time on mobile and browser Wasm runtimes; compromise causes crash/OOM DoS on unlock, import, or sync.
- A6 Release & supply-chain integrity: GitHub tokens, tagged commits pinned by downstream apps, and dependency lockfile integrity; compromise ships malicious code to all Klavidor users.

## Wanted
- W1 Cryptographic confidentiality, integrity, or authentication failure (ML-KEM, ML-DSA, AES-GCM, KDFs, OPAQUE, nonces/randomness, non-constant-time secret comparisons, or secret logging/retention). Where: S1, S2, S3, S5. Why: Core crypto protects all user secrets (`SECURITY.md`).
- W2 Parsing DoS, memory exhaustion, path traversal, or unexpected behavior from crafted vaults, exports, archives, QR transfers, Send links, keys, or foreign imports. Where: S2, S3, S4, S5. Why: Untrusted files must not crash readers or exceed intended scope (`SECURITY.md`).
- W3 Sync rollback, tombstone resurrection, silent mass deletion, Space authority bypass/fork, or token/credential leakage across hosts or redirects by an untrusted server or removed member. Where: S5, S6, S7. Why: Sync and Spaces must remain secure against a malicious server (`SECURITY.md`).
- W4 Cross-site autofill or WebAuthn passkey RP/origin confusion, weak OTP generation, or weak password/alias generation. Where: S8. Why: Site confusion leaks credentials to attackers (`SECURITY.md`).
- W5 CI/CD secret exposure, unauthorized auto-merge, or supply-chain tampering in workflows or release scripts. Where: S9. Why: Downstream apps pin commits from `main` (`SECURITY.md`).
- W6 Local storage tampering or cross-slot ciphertext swapping of authenticated vault entries (assumed). Where: S3. Why: Vault storage may be modified offline or via shared backups.

## Not wanted
- N1 Defects in host application UI screens, platform-specific bindings, or Klavidor Server / browser extension code outside this repository.
  Reason: handled elsewhere. Source: `SECURITY.md`.
- N2 Security backports or patches to older tagged releases (fixes ship on `main` and downstream consumers move their pinned commit).
  Reason: accepted risk (older releases unsupported). Source: `SECURITY.md`.

## Validation
- V1 A finding must name the untrusted principal (`P1`–`P4`), the public API entry point and attacker-controlled parameter(s), the crossed trust boundary or violated invariant, and the concrete security outcome against an asset (`A1`–`A6`).
- V2 Format-preserving changes must remain byte-compatible with existing vectors and fixtures under `test/fixtures/` (never regenerated or edited).
- V3 Verify Dart VM behavior with `dart test` and WebAssembly behavior with `dart test -p chrome -c dart2wasm -t wasm` (sandboxed, offline).
- V4 Verify static analysis and formatting with `dart analyze --fatal-infos` and `dart format --output=none --set-exit-if-changed .`.

## Surfaces

### S1 Core, account & OPAQUE cryptography
- paths: `lib/crypto/*.dart`, `lib/crypto/account/**`, `lib/crypto/opaque/**`, `lib/klavidor_core.dart`
- reached by: P1, P2, P3, P4, P5
- input: Ciphertexts, nonces, wrapped keys, OPAQUE `RegistrationResponse`/`Ke2`, key bundles, signed manifests, `KMA1` attachment chunks, Send payloads/proofs.
- invariants:
  - I1 `Kem1.sealItem`/`openItem` bind item ciphertext via AES-256-GCM AAD to `itemId`, `revision` (>= 1), `kind`, and `owner`, cap plaintext at 2 MiB (`kem1MaxPlaintextLength`), and reject ciphertexts under 28 bytes. Enforced: `lib/crypto/account/kem1.dart` `Kem1.sealItem`, `Kem1.openItem`, `Kem1.itemAad`.
  - I2 `Sig2.verify` requires canonical Ed25519 scalars and points outside the small-order subgroup (`passesEd25519Rule`) and verifies both ML-DSA-87 and Ed25519 signatures over domain-separated `m'`. Enforced: `lib/crypto/account/sig2.dart` `Sig2.verify`, `lib/crypto/account/ed25519_scalar.dart` `passesEd25519Rule`.
  - I3 OPAQUE registration and login validate ristretto255 group elements (`_requireElement`), compare envelope and server MACs in constant time (`constantTimeEquals`), and zero ephemeral state secrets (`wipe`). Enforced: `lib/crypto/opaque/opaque_client.dart` `OpaqueClient.finalizeRegistrationRequest`, `OpaqueClient.generateKe3`.
  - I4 `Kma1Reader.chunk` authenticates each 64 KiB chunk with AES-256-GCM using a sequential nonce counter and final-chunk AAD (`0x00`/`0x01`), rejecting reordering, truncation, or trailing data. Enforced: `lib/crypto/attachment_core.dart` `Kma1Reader.chunk`.
  - I5 Send metadata keys derive from the owner's `item-wrap` key rather than the link key `K`, isolating owner metadata from link holders. Enforced: `lib/crypto/account/send.dart` `sendMetaKey`.
- sinks: Decrypted item/attachment plaintext, derived session/export/wrap keys, signature verification verdicts.

### S2 External key & OpenPGP parsing and crypto
- paths: `lib/crypto/keys/**`, `lib/features/keys/**`, `lib/features/contacts/**`, `lib/security_key/**`
- reached by: P1, P3, P5
- input: PEM/DER/PKCS#8/X.509 blobs, OpenSSH private/public keys, OpenPGP keys/packets/armored messages/compressed streams, SSHSIG/Git signatures, CTAP2 CBOR responses.
- invariants:
  - I6 Key readers cap input at 1 MiB (`maxKeyInputLength`) before parsing PEM, OpenSSH, or OpenPGP packets and reject truncated or out-of-bounds packet lengths. Enforced: `lib/crypto/keys/key_error.dart` `checkSize`, `lib/crypto/keys/openpgp/packets.dart` `readPackets`.
  - I7 OpenSSH decryption refuses unsupported ciphers/KDFs and caps bcrypt rounds at `maxBcryptRounds` (1000) before running `bcryptPbkdf`. Enforced: `lib/crypto/keys/openssh.dart` `readOpenSsh`.
  - I8 OpenPGP message reading rejects unauthenticated encrypted packets (`PgpTag.encryptedData`) and bounds decompression output (`maxUnpackedSize`, `maxBzip2Input`, `maxBzip2Output`). Enforced: `lib/crypto/keys/openpgp/message.dart` `_readMessage`.
  - I9 CTAP2 CBOR decoding rejects duplicate map keys, indefinite lengths, trailing bytes, and nesting deeper than 16 levels (`_maxDepth`). Enforced: `lib/security_key/cbor.dart` `cborDecode`.
- sinks: Key material imported into vault, decrypted OpenPGP literal data written to caller `ByteSink`, signature verification results, CPU/RAM allocation.

### S3 Vault storage, exports, QR transfer & models
- paths: `lib/vault/**`, `lib/models/**`, `lib/platform/**`, `lib/core/storage/**`, `lib/core/ids.dart`, `lib/core/time.dart`, `lib/core/project_links.dart`, `lib/features/export/**`, `lib/features/backup/**`, `lib/features/duplicates/**`
- reached by: P1, P4, P5
- input: Stored `KeyValueStore` blobs, Klavidor JSON/ZIP exports, `BMC1`/`BMCP` QR chunks, vault item JSON models.
- invariants:
  - I10 Authenticated vault seals bind ML-KEM-1024 encapsulation messages to `storageKey`, `nonce`, and `SHA-256(plain)` via HMAC-SHA256; sessions opened via an authenticated wrap (`isAuthenticatedWrapNonce`) reject unauthenticated seals. Enforced: `lib/vault/sealed_value.dart` `sealValue`, `openSealedValue`, `lib/vault/vault_store.dart` `VaultStore._openSealed`.
  - I11 Locking a vault wipes `VaultSession` secret keys and zeroes retained post-rotation seal auth keys. Enforced: `lib/vault/vault_store.dart` `VaultStore.lock`, `VaultStore.clearSuccessors`.
  - I12 ZIP archive decoding refuses symbolic links and too many entries before unpacking anything, then checks entry count (`archiveEntryLimit`), entry path allowlists (`_sealedName`, `_plainName`, `_folderName`), declared sizes, and streaming uncompressed byte caps (`_BoundedOutputStream`, `archiveTotalLimit`). Enforced: `lib/vault/export_archive.dart` `decodeSafeZipArchive`, `readExportArchive`, `readArchiveEntry`.
  - I13 Plaintext QR transfers strip passkeys so passkey private keys are never emitted unencrypted. Enforced: `lib/vault/qr_transfer.dart` `QrItems.forTransfer`.
- sinks: Persistent `KeyValueStore` writes, decrypted vault items in memory, exported JSON/ZIP/QR payloads.

### S4 Foreign password-manager & credential importers
- paths: `lib/features/import/**`
- reached by: P1, P5
- input: KeePass KDBX 3/4 files and XML, 1Password `.1pux`/CSV, Bitwarden JSON/encrypted exports, Proton Pass archives, CXF JSON, Google Authenticator migration URIs, Dashlane/LastPass/Enpass/generic CSVs.
- invariants:
  - I14 KeePass KDBX opening enforces file size (`maxKdbxFileLength`), decompressed output (`maxKdbxContentLength`), Argon2 memory/passes/work/lanes (`kdbxMaxArgon2MemoryKiB`, `kdbxMaxArgon2Iterations`, `kdbxMaxArgon2Work`, `kdbxMaxArgon2Parallelism`), and AES-KDF round (`kdbxMaxAesRounds`) caps before KDF execution. Enforced: `lib/features/import/formats/keepass/kdbx_container.dart` `openKdbx`.
  - I15 Foreign ZIP archives extract entries through bounded streaming (`readArchiveEntry`, `_foreignEntryLimit`) and cap Dashlane CSV file counts (`_foreignCsvLimit`). Enforced: `lib/features/import/import_file.dart` `openImportFile`, `foreignArchiveText`.
  - I16 CXF parsing caps payload size (`cxfMaxPayloadChars`), item count (`cxfMaxItems`), and collection nesting depth (`cxfMaxCollectionDepth`). Enforced: `lib/features/import/formats/cxf.dart` `parseCxf`, `readCxf`.
- sinks: Vault item merge (`ImportSink`), KDF CPU/memory allocation, XML/ZIP/JSON decoders.

### S5 Klavidor Server sync, authentication, failover & Sends
- paths: `lib/features/sync/klavidor/**`, `lib/features/sends/**`, `lib/features/sync/attachment_sync.dart`, `lib/features/sync/removal_guard.dart`, `lib/features/sync/space_bridge_run.dart`, `lib/core/network/**`
- reached by: P1, P2, P3, P5
- input: `/kem/v1` HTTP/WebSocket responses, DPoP nonces and `Date` headers, sync deltas/siblings, signed manifests, server lists/promotions, Send links and payloads.
- invariants:
  - I17 Klavidor Server URLs require `https` with no user-info, query, or fragment (`kmServerUrl`), path IDs match `^[A-Za-z0-9_-]{1,128}$` (`kmPathSegment`), redirects are disabled (`followRedirects = false`), and bodies are bounded via `readAnswer`. Enforced: `lib/features/sync/klavidor/km_api.dart` `kmServerUrl`, `kmPathSegment`, `KmApi._send`.
  - I18 Attachment uploads always target the authenticated Klavidor Server route with DPoP proof, ignoring server-supplied pre-signed `uploadUrl` hosts. Enforced: `lib/features/sync/klavidor/km_api.dart` `KmApi.uploadFile`.
  - I19 Sync deltas are verified against signed manifests; rolled-back counters/revisions, missing items, resurrected tombstones, and unlisted items are rejected or held without applying. Enforced: `lib/crypto/account/manifest.dart` `Manifest.parse`, `lib/crypto/account/manifest_compare.dart` `checkManifest`, `compareItems`.
  - I20 Mass removals exceeding 3 items and 25% of scope (single run or rolling 24h window) halt sync unless the user supplies `RemovalChoice`. Enforced: `lib/features/sync/removal_guard.dart` `checkRemovals`.
  - I21 Failover server-list updates introducing a new home or higher epoch require a verified promotion signature under the pinned server identity key, and home-only changes fail on replicas. Enforced: `lib/features/sync/klavidor/km_failover.dart` `acceptServerList`, `sig1VerifyPromotion`, `KmFailover.requireHome`.
  - I22 Send links require `https://` with the 32-byte key exclusively in the URL fragment, mask the key in `toString`, and support zeroing via `wipeKey`. Enforced: `lib/features/sends/send_link.dart` `SendLink.parse`, `SendLink.wipeKey`.
  - I35 Once an owner's writes are known to have to be signed, that is remembered outside the sync cache and survives signing out, so a server cannot bring a vault or a space back to unsigned items. Enforced: `lib/features/sync/klavidor/km_signed_writes.dart` `kmSignedOnly`, `lib/features/sync/klavidor/km_host.dart` `signedWritesRequired`.
  - I39 A passkey or security key made on the server's connector page comes back sealed to a one-time P-256 key and, on a server that lists `webauthn-seal-2`, a one-time secret that only the request's fragment holds; a request for that second seal reads no other answer. A changed `/config` answer silently selects the first seal, which gives little extra, since whoever can change it over TLS can change the page's script too. The browser may keep the address it first opened, secret included, in its history. Enforced: `lib/features/sync/klavidor/km_webauthn_create.dart` `KmConnectorKey`, `kmReadCreationAnswer`, `KmWebauthnEnrol`.
  - I41 A password sign-in on a server with `signIn: 2` sends nothing derived from the password until every key the server offers is signed by the identity key it names, and that key is the one the device remembers, if any; tokens and a second step are used only after the server proves that key with a MAC from the session. The identity key and the protocol pin are saved only after that proof, and a pinned device never sends an `opaque1` request. A device with nothing remembered takes the first identity it sees, and until it is pinned a false server can still be sent an `opaque1` request. Enforced: `lib/features/sync/klavidor/km_signin.dart` `kmCheckServerKeys`, `KmSignIn.password`.
  - I42 A move to `opaque2` is committed only after a trial sign-in of the new record succeeded and the new wrap opened to the same root key; the record and wrap carry a MAC made from the signed-in session. Enforced: `lib/features/sync/klavidor/km_signin.dart` `KmSignIn._move`, `lib/crypto/opaque/sign_in_macs.dart` `kmRecordMac`.
  - I43 The server's trusted-device copy of the root key opens only with the phone's hardware key, which asks for the person. A version 3 copy (`trust3.`) also needs a secret that never leaves the phone, so working out the hardware key's private half from its public one does not open it; a phone that makes no version 3 keys still wraps with its hardware key alone. A hardware key is deleted only once the server is known to hold no copy that needs it, and a move to a new key opens nothing with the old one. Copies in earlier server backups keep their earlier wrap until the account's keys are replaced. Enforced: `lib/features/sync/klavidor/km_trust.dart` `KmTrust.moveToTrust3`, `KmTrust.trust`, `KmKeyWrapper.makesTrust3`.
  - I44 A second device key (ML-DSA-87) signs beside the DPoP proof at a sign-in, a refresh, an approval and a replica sign-in, only to a server whose config lists `device-proof-2`. It is saved before it is first sent, one for each DPoP key. A session remembers the hash of the key the server took: once that key is gone or the server holds another, the session ends and the person signs in with both keys new; a key that can't sign just now ends nothing and no refresh goes without it. A false server can make the client leave the proof out (by not listing the feature, or with a 400), which lowers nothing the server itself holds. Enforced: `lib/features/sync/klavidor/km_device_proof.dart` `kmSendWithDeviceProof`, `kmDeviceProofAsk`, `lib/features/sync/klavidor/km_api.dart` `KmSessionHolder._doRenew`, `KmConnection.call`.
- sinks: Vault state mutations, outbound HTTPS/WebSocket requests carrying bearer tokens and DPoP proofs, decrypted Send content.

### S6 Shared Spaces hash-chain & authorization
- paths: `lib/features/spaces/**`
- reached by: P2, P3, P5
- input: Server-supplied signed Space chain entries (`SpaceChainEntry`), member key bundles, fence/promotion records, space passkey and report envelopes.
- invariants:
  - I23 Chain entries enforce strict JSON schema, canonical JCS serialization, bounded entry/chain size (`maxChainRecordBytes`, `maxChainRecords`, `maxChainBytes`), and domain-separated `sig1`/`sig2` verification. Enforced: `lib/features/spaces/space_chain.dart` `SpaceChainEntry.fromJson`, `lib/features/spaces/space_verify.dart` `verifyChain`.
  - I24 Chain verification enforces per-kind authority rules (owners-only owner changes, no self-widening, `MayGrant`, retained confirmed owner, end-of-chain owner reservation) and rejects rollbacks or forks against `ChainAnchor` unless vouched by a verified promotion or anchored Owner bundle hash. Enforced: `lib/features/spaces/space_verify.dart` `verifyChain`, `chainAuthorityProblem`, `ChainAnchor.vouchesFor`.
- sinks: Accepted `SpaceState` (members, roles, grants, Space encryption keys), persisted `ChainAnchor`.

### S7 WebDAV sync & Vaultwarden migration
- paths: `lib/features/sync/webdav.dart`, `lib/features/sync/sync.dart`, `lib/features/sync/sync_crypto.dart`, `lib/features/sync/sync_merge.dart`, `lib/features/sync/sync_personal.dart`, `lib/features/sync/vaultwarden/**`
- reached by: P2, P4, P5
- input: WebDAV GET/PROPFIND XML responses, ETag headers, encrypted WebDAV sync files and space invites, Vaultwarden/Bitwarden JSON vault payloads and attachment downloads.
- invariants:
  - I25 WebDAV requires `https` (`_folderUrl`), rejects traversal filenames (`fileUrl`), disables redirects (`followRedirects = false`), caps bodies via `readAnswer`, and checks exact scrypt parameters before deriving keys. Enforced: `lib/features/sync/webdav.dart` `fileUrl`, `WebDav._request`, `lib/features/sync/sync_crypto.dart` `deriveSyncKey`.
  - I26 WebDAV sync rejects remote documents whose monotonic sequence counter (`SyncDoc.seq`) is lower than the last seen sequence, also when a folder is read once on the way to Klavidor Server. Enforced: `lib/features/sync/sync.dart` `syncScope`, `lib/features/sync/space_bridge_run.dart` `readWebDavOnce`.
  - I27 Vaultwarden migration enforces `https` (`vwServerUrl`), disables redirects, caps responses via `readAnswer`, and restricts attachment downloads to the same server origin (`sameServer`). Enforced: `lib/features/sync/vaultwarden/vw_api.dart` `vwServerUrl`, `sameServer`, `VwApi.downloadAttachment`, `VwApi._send`.
- sinks: Outbound Basic-Auth/Bearer HTTPS requests, XML parser (`XmlDocument.parse`), merged vault items.

### S8 Site matching, OTP, passkeys, generators & threat-intel refresh
- paths: `lib/core/websites.dart`, `lib/core/website_input.dart`, `lib/core/website_rules.dart`, `lib/core/public_suffix_list.dart`, `lib/features/accounts/**`, `lib/features/passkeys/**`, `lib/features/generator/**`, `lib/features/breaches/**`, `lib/features/reports/**`, `lib/features/safe_codes/**`, `data/reports/**`
- reached by: P1, P5
- input: Browser URLs/origins, WebAuthn creation/request JSON and `rpId`, website match rules, `otpauth://` URIs, HIBP Pwned Passwords responses, HIBP/2FA Directory JSON feeds, email forwarder API responses.
- invariants:
  - I28 Passkey creation and assertion require secure origins (`https` or `http://*.localhost`), reject IP addresses, and restrict `rpId` to the origin host or a non-public-suffix registrable parent via the Public Suffix List. Enforced: `lib/features/passkeys/passkey_provider.dart` `passkeyHost`, `checkPasskeyRp`.
  - I40 A passkey is signed with only when this version knows its algorithm (ES256 or ML-DSA-44, -65 or -87) and its stored key is of that algorithm; an unknown one is kept, never offered, and still counts against a second registration. A new ML-DSA passkey is made only when the host asks for it (`mlDsa`, off by default). An imported ML-DSA key is kept as its seed, after checking that any expanded or public key beside it agrees. ML-DSA comes from the provider the host names (`mlDsa`); the Dart code, the default, is not constant-time. One exception: an imported expanded key is compared with `ml_dsa.dart`'s own key generation, whatever the provider, since a provider gives no expanded key. Enforced: `lib/features/passkeys/passkey_algorithm.dart` `readPasskeyKey`, `importMlDsaPasskeyKey`, `lib/features/passkeys/passkey_provider.dart` `canUsePasskey`, `heldPasskeys`, `createPasskey`.
  - I29 Website rule regex matching compiles patterns to a linear-time Thompson NFA capped at 256 pattern chars, 2048 address chars, 100 repeats, and 4096 states, refusing backtracking constructs. Enforced: `lib/core/website_rules.dart` `compilePattern`, `fillsOn`.
  - I30 OTP code generation clamps invalid digit counts (`maxCodeDigits = 10`), `parseOtpUri` restricts algorithms to SHA1/SHA256/SHA512 and standard digit lengths, and password generation uses `Random.secure()`. Enforced: `lib/features/accounts/otp.dart` `hasCodeLength`, `lib/features/accounts/otpauth.dart` `parseOtpUri`, `lib/features/generator/generator.dart` `generatePassword`.
  - I31 Pwned Passwords sends only the 5-hex SHA-1 prefix with `Add-Padding: true` via `readAnswer`; forwarders require `https`, scrub API tokens from errors and, with the breach checks, follow no redirects, and Fastmail's token goes only to `fastmail.com` hosts; report list refreshes disable redirects, cap responses at 8 MiB, and reject lists under half the current entry count. Enforced: `lib/features/breaches/pwned_passwords.dart` `PwnedPasswords.timesLeaked`, `lib/features/generator/forwarders/forwarder.dart` `baseUrlOf`, `Forwarder.send`, `lib/features/reports/report_lists_refresh.dart` `ReportListsRefresh.run`, `ReportListsRefresh._get`.
  - I36 Safe Code links are read strictly: bounded length, known query keys only, no duplicate or percent-encoded keys; a malformed one is never taken for an ordinary one-time code. Enforced: `lib/features/safe_codes/safe_code_otp.dart` `parseSafeCodeUri`, `isSafeCodeLinkCandidate`.
- sinks: Autofill match decisions, signed WebAuthn passkey assertions, displayed OTP/passwords, outbound HTTPS requests to third-party APIs, stored device report lists.

### S9 CI/CD & release automation
- paths: `.github/workflows/**`, `.github/scripts/**`, `pubspec.yaml`, `pubspec.lock`, `osv-scanner.toml`, `.gitleaks.toml`
- reached by: P1, P6
- input: Pull requests (including from forks), commit messages/trailers, Dependabot PR metadata, `pubspec.lock`, workflow files.
- invariants:
  - I32 Workflows default to `permissions: {}`, pin third-party Actions to full commit SHAs, set `persist-credentials: false`, verify downloaded scanner binaries against hardcoded SHA-256 digests, and enforce lockfiles (`dart pub get --enforce-lockfile`). Enforced: `.github/workflows/checks.yml`, `.github/workflows/release.yml`, `.github/workflows/codeql.yml`.
  - I33 Dependabot auto-merge runs only for Dependabot's numeric user ID (`49699333`) on same-repo branches and auto-merges only patch updates or minor dev/Action updates. Enforced: `.github/workflows/dependabot-auto-merge.yml` `auto-merge`.
  - I34 Release tagging masks and scopes `github.token` to a single `git push` after `checks.yml` passes on `main`, and PR checks run `zizmor`, `gitleaks`, and `osv-scanner` on changes. Enforced: `.github/workflows/release.yml` `tag`, `.github/workflows/checks.yml` `security`.
- sinks: Repository git tags, GitHub releases, PR auto-merge, CI runner execution.

### S10 Agent Access protocol (`agent1`)
- paths: `lib/crypto/account/agent1*.dart`, `lib/crypto/agent1_worker*.dart`
- reached by: P1, P2, P5
- input: Pairing messages, requests and notices from a paired runner, approver sets, capability manifests, and signed agent items stored in the vault.
- invariants:
  - I37 A signed agent item is accepted only from an active enrolled phone and only for the account, item ID, kind and revision it was signed for. Enforced: `lib/crypto/account/agent1_approver.dart` `AgentVaultEnvelope.verify`.
  - I38 Expanded private keys are cached in a bounded number, zeroed on eviction and on lock, and a key still being expanded when the cache locks is discarded. Enforced: `lib/crypto/account/agent1.dart` `Agent1ExpandedKeyCache.lock`, `Agent1ExpandedKeyCache.unlockSigningKey`.
- sinks: Signed approvals and sealed credential releases built for a paired runner.

## Global invariants
- G1 Cryptographic randomness draws exclusively from `Random.secure()`. Enforced: `lib/crypto/bytes.dart` `randomBytes`, `lib/features/generator/generator.dart` `_random`.
- G2 Secret, MAC, tag, and digest comparisons use constant-time byte comparison. Enforced: `lib/crypto/bytes.dart` `constantTimeEquals`.
- G3 Streaming HTTP responses are read incrementally with explicit byte limits via `readAnswer`, dropping oversized bodies before buffering. Enforced: `lib/core/network/answers.dart` `readAnswer`.
- G4 Ephemeral secret `Uint8List` buffers (OPAQUE states, vault sessions, Send keys, KDF password copies, expanded ML-DSA keys) are zeroed after use (best-effort under Dart/Wasm memory semantics). Enforced: `lib/crypto/account/encoding.dart` `wipe`, `lib/crypto/kdf.dart` `scryptInBackground`, `lib/vault/vault_store.dart` `VaultStore.lock`.
- G5 `sig1` and `sig2` sign and verify ML-DSA through `lib/crypto/ml_dsa_provider.dart`. The default is the Dart code, which is not constant-time; the phone app sets a constant-time library, and every isolate that signs is handed the same choice. The other ML-DSA signers (OpenSSH, OpenPGP and `ssh-mldsa44-ed25519` keys in `lib/crypto/keys`) use the Dart code. Enforced: `lib/crypto/background_io.dart` `runInBackground`, `lib/crypto/agent1_worker_io.dart` `Agent1CryptoWorker`.
