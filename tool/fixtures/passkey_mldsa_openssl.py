#!/usr/bin/env python3
"""Writes test/fixtures/passkeys/mldsa.json: ML-DSA-44, -65 and -87 passkey keys and the bytes a provider builds from them.

The keys and the signatures are OpenSSL's (3.5 or later), from fixed seeds and with deterministic signing (32 zero bytes of
randomness), so Klavidor's own code is checked against another implementation. The COSE keys, the authenticator data and
the attestation objects are put together here, apart from the Dart, Kotlin and Swift code that is tested against them. A
fixture that exists is never written again.

Run from anywhere: python3 tool/fixtures/passkey_mldsa_openssl.py
"""

import base64
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / "test" / "fixtures" / "passkeys" / "mldsa.json"

# name, COSE algorithm, public key length, signature length, first byte of the seed
LEVELS = [
    ("ML-DSA-44", -48, 1312, 2420, 0x00),
    ("ML-DSA-65", -49, 1952, 3309, 0x20),
    ("ML-DSA-87", -50, 2592, 4627, 0x40),
]


def openssl(*args):
    return subprocess.run(["openssl", *args], check=True, capture_output=True).stdout


def b64(data):
    return base64.b64encode(data).decode("ascii")


def b64url(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def cbor_head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    for code, size in ((24, 1), (25, 2), (26, 4)):
        if value < 1 << (8 * size):
            return bytes([major << 5 | code]) + value.to_bytes(size, "big")
    raise ValueError(value)


def cbor_int(value):
    return cbor_head(0, value) if value >= 0 else cbor_head(1, -1 - value)


def cbor_bytes(value):
    return cbor_head(2, len(value)) + value


def cbor_text(value):
    encoded = value.encode("utf-8")
    return cbor_head(3, len(encoded)) + encoded


def cbor_map(entries):
    return cbor_head(5, len(entries)) + b"".join(key + value for key, value in entries)


def main():
    if OUT.exists():
        sys.exit(f"{OUT} is there already")
    shared = json.loads((OUT.parent / "passkeys.json").read_text(encoding="utf-8"))
    rp_id = shared["credential"]["rpId"]
    credential_id = bytes(range(16))
    assert b64url(credential_id) == shared["credential"]["credentialId"]
    aaguid = bytes.fromhex(shared["aaguid"].replace("-", ""))
    client_data = shared["assertion"]["clientDataJSON"]
    client_data_hash = hashlib.sha256(client_data.encode("utf-8")).digest()
    assertion_auth_data = base64.b64decode(shared["assertion"]["authData"])
    signed = assertion_auth_data + client_data_hash
    assert signed == base64.b64decode(shared["assertion"]["signedBytes"])

    levels = []
    for name, cose, public_length, signature_length, first in LEVELS:
        seed = bytes(range(first, first + 32))
        with tempfile.TemporaryDirectory() as work:
            work = pathlib.Path(work)
            key = work / "key.der"
            openssl("genpkey", "-algorithm", name, "-pkeyopt", f"hexseed:{seed.hex()}", "-outform", "DER", "-out", str(key))
            forms = {}
            for form in ("seed-only", "seed-priv", "priv-only"):
                forms[form] = openssl(
                    "pkey", "-in", str(key), "-inform", "DER", "-provparam", f"ml-dsa.output_formats={form}", "-outform", "DER"
                )
            spki = openssl("pkey", "-in", str(key), "-inform", "DER", "-pubout", "-outform", "DER")
            message = work / "message"
            message.write_bytes(signed)
            signature = work / "signature"
            openssl("pkeyutl", "-sign", "-inkey", str(key), "-keyform", "DER", "-rawin", "-in", str(message),
                    "-pkeyopt", "deterministic:1", "-out", str(signature))
            signature = signature.read_bytes()
        public = spki[-public_length:]
        assert len(forms["seed-only"]) == 54 and forms["seed-only"].endswith(seed)
        assert len(signature) == signature_length
        cose_key = cbor_map([(cbor_int(1), cbor_int(7)), (cbor_int(3), cbor_int(cose)), (cbor_int(-1), cbor_bytes(public))])
        # flags 0x5D: user present, user verified, backup eligible, backup state, attested credential data; counter 0
        auth_data = (
            hashlib.sha256(rp_id.encode("utf-8")).digest()
            + bytes([0x5D, 0, 0, 0, 0])
            + aaguid
            + len(credential_id).to_bytes(2, "big")
            + credential_id
            + cose_key
        )
        attestation = cbor_map([
            (cbor_text("fmt"), cbor_text("none")),
            (cbor_text("attStmt"), cbor_map([])),
            (cbor_text("authData"), cbor_bytes(auth_data)),
        ])
        levels.append({
            "name": name,
            "cose": cose,
            "seed": b64(seed),
            "pkcs8": b64(forms["seed-only"]),
            "pkcs8SeedAndExpanded": b64(forms["seed-priv"]),
            "pkcs8Expanded": b64(forms["priv-only"]),
            "publicKey": b64(public),
            "spki": b64(spki),
            "coseKey": b64(cose_key),
            "authData": b64(auth_data),
            "attestationObject": b64(attestation),
            "signature": b64(signature),
        })

    version = openssl("version").decode("ascii").split(" (")[0].strip()
    OUT.write_text(json.dumps({
        "about": "ML-DSA passkey keys and bytes, written once by tool/fixtures/passkey_mldsa_openssl.py with " + version
                 + ", and never regenerated. The relying party, credential id, AAGUID and client data are passkeys.json's. "
                 "Signatures are deterministic (32 zero bytes of randomness), pure ML-DSA with an empty context. See README.md.",
        "rpId": rp_id,
        "credentialId": b64url(credential_id),
        "clientDataJSON": client_data,
        "signedBytes": b64(signed),
        "levels": levels,
    }, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
