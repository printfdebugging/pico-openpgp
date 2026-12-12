#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

printf 'Checking GnuPG card status and user PIN...\n'
status="$(gpg_test --card-status)" || fail 'gpg --card-status failed'
[[ "$status" == *'Application ID'* ]] || fail 'GnuPG did not report an OpenPGP application ID'
[[ "$status" == *'Signature key'* ]] || fail 'GnuPG did not report the OpenPGP key slots'
[[ "$status" == *'Encryption key'* ]] || fail 'GnuPG did not report the encryption slot'
[[ "$status" == *'Authentication key'* ]] || fail 'GnuPG did not report the authentication slot'

card="$(gpg_card_test list)" || fail 'gpg-card list failed'
[[ "$card" == *'OpenPGP'* ]] || fail 'gpg-card did not identify an OpenPGP card'
gpg_card_test verify || fail 'GnuPG could not verify the factory user PIN'

printf 'PASS: GnuPG selected the OpenPGP card and verified its user PIN.\n'
