#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

test_name='Pico OpenPGP GPG Test'
test_email='pico-openpgp-gpg-test@example.invalid'
peer_home="$PICO_OPENPGP_GPG_TEST_ROOT/peer-gnupg"
message="$PICO_OPENPGP_GPG_TEST_ROOT/message.txt"
signature="$PICO_OPENPGP_GPG_TEST_ROOT/message.sig"
public_key="$PICO_OPENPGP_GPG_TEST_ROOT/public-key.asc"
card_certificate="$PICO_OPENPGP_GPG_TEST_ROOT/card-certificate.gpg"
encrypted="$PICO_OPENPGP_GPG_TEST_ROOT/message.gpg"
decrypted="$PICO_OPENPGP_GPG_TEST_ROOT/decrypted.txt"

mkdir -m 700 "$peer_home"
printf 'GnuPG OpenPGP card round-trip test.\n' > "$message"

printf 'Generating OpenPGP card keys through GnuPG...\n'
{
    printf 'admin\ngenerate\nn\n0\ny\n%s\n%s\n\nO\nquit\n' "$test_name" "$test_email"
} | GNUPGHOME="$GNUPGHOME" gpg --no-tty --command-fd 0 --card-edit || fail 'GnuPG card key generation failed'

card="$(gpg_card_test list)" || fail 'gpg-card could not list generated keys'
for keyref in OPENPGP.1 OPENPGP.2 OPENPGP.3; do
    [[ "$card" == *"$keyref"* ]] || fail "GnuPG did not expose generated key slot $keyref"
done

gpg_card_test 'uif 1 on' || fail 'gpg-card could not enable the signature UIF'
gpg_card_test 'uif 1 off' || fail 'gpg-card could not disable the signature UIF'
gpg_card_test 'uif 2 on' || fail 'gpg-card could not enable the decryption UIF'
gpg_card_test 'uif 2 off' || fail 'gpg-card could not disable the decryption UIF'
gpg_card_test 'uif 3 on' || fail 'gpg-card could not enable the authentication UIF'
gpg_card_test 'uif 3 off' || fail 'gpg-card could not disable the authentication UIF'
gpg_card_test forcesig || fail 'gpg-card could not toggle the force-signature flag'
gpg_card_test forcesig || fail 'gpg-card could not restore the force-signature flag'
gpg_card_test checkkeys || fail 'gpg-card could not check the generated card keys'

GNUPGHOME="$GNUPGHOME" gpg --batch --export "$test_email" > "$public_key" || fail 'GnuPG could not export the card public key'
[[ -s "$public_key" ]] || fail 'GnuPG exported an empty public key'
GNUPGHOME="$peer_home" gpg --batch --import "$public_key" >/dev/null || fail 'a separate GnuPG home could not import the public key'
gpg_card_test "writecert --openpgp OPENPGP.3 < $public_key" || fail 'gpg-card could not write the OpenPGP certificate'
gpg_card_test "readcert --openpgp OPENPGP.3 > $card_certificate" || fail 'gpg-card could not read the OpenPGP certificate'
cmp -s "$public_key" "$card_certificate" || fail 'the OpenPGP certificate did not round-trip'
gpg_card_test 'writecert --clear OPENPGP.3' || fail 'gpg-card could not clear the OpenPGP certificate'

GNUPGHOME="$GNUPGHOME" gpgconf --kill all >/dev/null 2>&1 || true
: > "$PICO_OPENPGP_GPG_TEST_PINENTRY_LOG"
gpg_test --yes --local-user "$test_email" --output "$signature" --detach-sign "$message" || fail 'GnuPG card signing failed'
if ! grep -q '^user$' "$PICO_OPENPGP_GPG_TEST_PINENTRY_LOG"; then
    fail 'GnuPG signing did not request the card user PIN'
fi
GNUPGHOME="$peer_home" gpg --batch --verify "$signature" "$message" || fail 'the imported public key could not verify the card signature'

GNUPGHOME="$peer_home" gpg --batch --yes --trust-model always --recipient "$test_email" --output "$encrypted" --encrypt "$message" || fail 'the peer GnuPG home could not encrypt to the card public key'
GNUPGHOME="$GNUPGHOME" gpgconf --kill all >/dev/null 2>&1 || true
: > "$PICO_OPENPGP_GPG_TEST_PINENTRY_LOG"
gpg_test --yes --output "$decrypted" --decrypt "$encrypted" || fail 'GnuPG card decryption failed'
if ! grep -q '^user$' "$PICO_OPENPGP_GPG_TEST_PINENTRY_LOG"; then
    fail 'GnuPG decryption did not request the card user PIN'
fi
cmp -s "$message" "$decrypted" || fail 'decrypted data did not match the original message'

printf 'PASS: GnuPG generated card keys, signed and verified, and encrypted and decrypted across isolated key homes.\n'
