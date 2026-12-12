#!/usr/bin/env bash
set -euo pipefail

if [[ "${PICO_OPENPGP_GPG_TEST_SANDBOX:-}" != "1" || -z "${GNUPGHOME:-}" || -z "${PICO_OPENPGP_GPG_TEST_ROOT:-}" ]]; then
    printf 'Run GPG tests through tests/scripts/gpg/run.sh.\n' >&2
    exit 2
fi

case "$GNUPGHOME/" in
    "$PICO_OPENPGP_GPG_TEST_ROOT/"*) ;;
    *) printf 'Refusing to use a GnuPG home outside the test sandbox.\n' >&2; exit 2 ;;
esac

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

gpg_test() {
    GNUPGHOME="$GNUPGHOME" gpg --batch --no-tty "$@"
}

gpg_card_test() {
    GNUPGHOME="$GNUPGHOME" gpg-card -- "$@"
}

gpg_card_test_tty() {
    local card_command="$1"
    shift

    if [[ "$(uname -s)" == 'Darwin' ]]; then
        printf '%s\n' "$@" | script -q -e /dev/null gpg-card -- "$card_command"
    else
        local quoted_command
        printf -v quoted_command '%q' "$card_command"
        printf '%s\n' "$@" | script -q -e -c "gpg-card -- $quoted_command" /dev/null
    fi
}
