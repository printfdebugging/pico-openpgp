#!/usr/bin/env bash
set -euo pipefail

description=""
prompt=""
printf 'OK Pleased to meet you\n'

while IFS= read -r line; do
    case "$line" in
        SETDESC\ *)
            description="${line#SETDESC }"
            printf 'OK\n'
            ;;
        SETPROMPT\ *)
            prompt="${line#SETPROMPT }"
            printf 'OK\n'
            ;;
        GETPIN)
            if [[ "$description $prompt" == *Admin* || "$description $prompt" == *PW3* ]]; then
                pin="${PICO_OPENPGP_GPG_TEST_ADMIN_PIN:?}"
                pin_type=admin
            else
                pin="${PICO_OPENPGP_GPG_TEST_USER_PIN:?}"
                pin_type=user
            fi
            printf '%s\n' "$pin_type" >> "${PICO_OPENPGP_GPG_TEST_PINENTRY_LOG:?}"
            printf 'D %s\nOK\n' "$pin"
            ;;
        RESET)
            description=""
            prompt=""
            printf 'OK\n'
            ;;
        BYE)
            printf 'OK\n'
            exit 0
            ;;
        *)
            printf 'OK\n'
            ;;
    esac
done
