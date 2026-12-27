#!/usr/bin/env bash
# Writes an ML-DSA-87 key and signature made by OpenSSL 3.5 or later, as
# fixtures for test/crypto/keys/ml_dsa_87_test.dart. Fixtures that exist are
# never written again.
set -euo pipefail

out="$(cd "$(dirname "$0")/../.." && pwd)/test/fixtures/keys/openssl"
if [ -e "$out/ml-dsa-87.seed.hex" ]; then
  echo "the ML-DSA-87 fixtures are there already" >&2
  exit 1
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

seed="$(openssl rand -hex 32)"
openssl genpkey -algorithm ML-DSA-87 -pkeyopt "hexseed:$seed" -outform DER -out "$work/key.der"
openssl pkey -in "$work/key.der" -inform DER -pubout -outform DER -out "$out/ml-dsa-87.spki.der"
printf 'an ML-DSA-87 signature made by OpenSSL' >"$work/message"
openssl pkeyutl -sign -inkey "$work/key.der" -keyform DER -rawin -in "$work/message" \
  -pkeyopt deterministic:1 -out "$out/ml-dsa-87.sig"
printf '%s\n' "$seed" >"$out/ml-dsa-87.seed.hex"
