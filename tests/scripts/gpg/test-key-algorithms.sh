#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

printf 'Generating Ed25519 and Curve25519 keys through GnuPG...\n'
gpg_card_test 'generate --force --algo=ed25519 OpenPGP.1' || fail 'gpg-card could not generate an Ed25519 signature key'
gpg_card_test 'generate --force --algo=cv25519 OpenPGP.2' || fail 'gpg-card could not generate a Curve25519 encryption key'
gpg_card_test 'generate --force --algo=ed25519 OpenPGP.3' || fail 'gpg-card could not generate an Ed25519 authentication key'

card="$(gpg_card_test list)" || fail 'gpg-card could not list generated keys'
for keyref in OPENPGP.1 OPENPGP.2 OPENPGP.3; do
    [[ "$card" == *"$keyref"* ]] || fail "GnuPG did not expose generated key slot $keyref"
done
[[ "${card,,}" == *ed25519* ]] || fail 'GnuPG did not report an Ed25519 card key'
[[ "${card,,}" == *cv25519* ]] || fail 'GnuPG did not report a Curve25519 card key'
if ! grep -q '^admin$' "$PICO_OPENPGP_GPG_TEST_PINENTRY_LOG"; then
    fail 'GnuPG key generation did not request the factory admin PIN'
fi

printf 'PASS: GnuPG generated Ed25519 and Curve25519 card keys.\n'
