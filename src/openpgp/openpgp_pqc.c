/*
 * This file is part of the Pico OpenPGP distribution (https://github.com/polhenarejos/pico-openpgp).
 * Copyright (c) 2022 Pol Henarejos.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

#ifdef ESP_PLATFORM
#include "compat/esp_compat.h"
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#endif

#include "openpgp.h"
#include "key_container.h"
#include "random.h"
#include "mbedtls/asn1.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/eddsa.h"
#include "mbedtls/platform_util.h"
#include "mldsa_native_all.h"
#include "mlkem_native_all.h"

#define OPENPGP_PQC_CLASSICAL_KEY_SIZE 32u
#define OPENPGP_PQC_MLDSA65_SECRET_SIZE MLDSA65_SECRETKEYBYTES
#define OPENPGP_PQC_MLDSA65_SEED_SIZE MLDSA_SEEDBYTES
#define OPENPGP_PQC_MLDSA65_PUBLIC_SIZE MLDSA65_PUBLICKEYBYTES
#define OPENPGP_PQC_MLDSA65_SIGNATURE_SIZE MLDSA65_BYTES
#define OPENPGP_PQC_MLKEM768_SECRET_SIZE MLKEM768_SECRETKEYBYTES
#define OPENPGP_PQC_MLKEM768_SEED_SIZE (2u * MLKEM_SYMBYTES)
#define OPENPGP_PQC_MLKEM768_PUBLIC_SIZE MLKEM768_PUBLICKEYBYTES
#define OPENPGP_PQC_MLKEM768_CIPHERTEXT_SIZE MLKEM768_CIPHERTEXTBYTES
#define OPENPGP_PQC_SHARED_SECRET_SIZE MLKEM_BYTES
#define OPENPGP_PQC_MAX_PUBLIC_PAIR_SIZE (OPENPGP_PQC_CLASSICAL_KEY_SIZE + OPENPGP_PQC_MLDSA65_PUBLIC_SIZE + 16u)

static size_t openpgp_pqc_length_size(size_t len) {
    if (len < 0x80) {
        return 1;
    }
    if (len <= UINT8_MAX) {
        return 2;
    }
    return 3;
}

static size_t openpgp_pqc_write_length(uint8_t *out, size_t len) {
    if (len < 0x80) {
        out[0] = (uint8_t)len;
        return 1;
    }
    if (len <= UINT8_MAX) {
        out[0] = 0x81;
        out[1] = (uint8_t)len;
        return 2;
    }
    out[0] = 0x82;
    out[1] = (uint8_t)(len >> 8);
    out[2] = (uint8_t)len;
    return 3;
}

static int openpgp_pqc_encode_pair(uint8_t *out, size_t capacity, const uint8_t *classical, size_t classical_len, const uint8_t *pqc, size_t pqc_len, size_t *out_len) {
    if (!out || !classical || !pqc || !out_len || classical_len == 0 || pqc_len == 0) {
        return PICOKEYS_ERR_NULL_PARAM;
    }

    size_t inner_len = 1 + openpgp_pqc_length_size(classical_len) + classical_len +
                       1 + openpgp_pqc_length_size(pqc_len) + pqc_len;
    size_t outer_len_size = openpgp_pqc_length_size(inner_len);
    if (inner_len > UINT16_MAX || 2 + outer_len_size > capacity || inner_len > capacity - 2 - outer_len_size) {
        return PICOKEYS_WRONG_DATA;
    }

    size_t offset = 0;
    out[offset++] = 0x7f;
    out[offset++] = 0x49;
    offset += openpgp_pqc_write_length(out + offset, inner_len);
    out[offset++] = 0x86;
    offset += openpgp_pqc_write_length(out + offset, classical_len);
    memcpy(out + offset, classical, classical_len);
    offset += classical_len;
    out[offset++] = 0x87;
    offset += openpgp_pqc_write_length(out + offset, pqc_len);
    memcpy(out + offset, pqc, pqc_len);
    offset += pqc_len;

    *out_len = offset;
    return PICOKEYS_OK;
}

static int openpgp_pqc_generate_classical(mbedtls_ecp_keypair *key, mbedtls_ecp_group_id group, uint8_t *private_key, size_t private_capacity, uint8_t *public_key, size_t public_capacity) {
    size_t private_len = 0;
    size_t public_len = 0;
    int r = mbedtls_ecdsa_genkey(key, group, random_fill_iterator, NULL);
    if (r != 0) {
        return PICOKEYS_EXEC_ERROR;
    }
    r = mbedtls_ecp_write_key_ext(key, &private_len, private_key, private_capacity);
    if (r != 0 || private_len != OPENPGP_PQC_CLASSICAL_KEY_SIZE) {
        return PICOKEYS_EXEC_ERROR;
    }
    r = mbedtls_ecp_point_write_binary(&key->grp, &key->Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &public_len, public_key, public_capacity);
    if (r != 0 || public_len != OPENPGP_PQC_CLASSICAL_KEY_SIZE) {
        return PICOKEYS_EXEC_ERROR;
    }
    return PICOKEYS_OK;
}

int openpgp_pqc_generate(uint8_t algorithm, uint16_t key_fid, uint8_t *response, size_t response_capacity, size_t *response_size) {
    size_t private_size = 0;
    size_t expanded_private_size = 0;
    size_t pqc_public_size = 0;
    size_t random_size = 0;
    mbedtls_ecp_group_id group = MBEDTLS_ECP_DP_NONE;

    if (!response || !response_size || !openpgp_key_container_supported(key_fid) || key_fid == EF_AES_KEY) {
        return PICOKEYS_ERR_NULL_PARAM;
    }
    *response_size = 0;

    if (algorithm == ALGO_MLDSA65_ED25519 && (key_fid == EF_PK_SIG || key_fid == EF_PK_AUT)) {
        private_size = OPENPGP_PQC_CLASSICAL_KEY_SIZE + OPENPGP_PQC_MLDSA65_SEED_SIZE;
        expanded_private_size = OPENPGP_PQC_MLDSA65_SECRET_SIZE;
        pqc_public_size = OPENPGP_PQC_MLDSA65_PUBLIC_SIZE;
        random_size = MLDSA_SEEDBYTES;
        group = MBEDTLS_ECP_DP_ED25519;
    }
    else if (algorithm == ALGO_MLKEM768_X25519 && key_fid == EF_PK_DEC) {
        private_size = OPENPGP_PQC_CLASSICAL_KEY_SIZE + OPENPGP_PQC_MLKEM768_SEED_SIZE;
        expanded_private_size = OPENPGP_PQC_MLKEM768_SECRET_SIZE;
        pqc_public_size = OPENPGP_PQC_MLKEM768_PUBLIC_SIZE;
        random_size = 2 * MLKEM_SYMBYTES;
        group = MBEDTLS_ECP_DP_CURVE25519;
    }
    else {
        return PICOKEYS_WRONG_DATA;
    }

    uint8_t *private_data = calloc(1, private_size);
    uint8_t *public_data = calloc(1, OPENPGP_PQC_CLASSICAL_KEY_SIZE + pqc_public_size);
    uint8_t *expanded_private = calloc(1, expanded_private_size);
    uint8_t seed[2 * MLKEM_SYMBYTES] = { 0 };
    if (!private_data || !public_data || !expanded_private) {
        free(private_data);
        free(public_data);
        free(expanded_private);
        return PICOKEYS_ERR_NO_MEMORY;
    }

    memcpy(seed, random_bytes_get(random_size), random_size);
    mbedtls_ecp_keypair classical_key;
    mbedtls_ecp_keypair_init(&classical_key);
    int r = openpgp_pqc_generate_classical(&classical_key, group, private_data, OPENPGP_PQC_CLASSICAL_KEY_SIZE, public_data, OPENPGP_PQC_CLASSICAL_KEY_SIZE);
    if (r == PICOKEYS_OK) {
        if (algorithm == ALGO_MLDSA65_ED25519) {
            r = mldsa65_keypair_internal(public_data + OPENPGP_PQC_CLASSICAL_KEY_SIZE, expanded_private, seed);
            if (r == 0) {
                memcpy(private_data + OPENPGP_PQC_CLASSICAL_KEY_SIZE, seed, OPENPGP_PQC_MLDSA65_SEED_SIZE);
            }
        }
        else {
            r = mlkem768_keypair_derand(public_data + OPENPGP_PQC_CLASSICAL_KEY_SIZE, expanded_private, seed);
            if (r == 0) {
                memcpy(private_data + OPENPGP_PQC_CLASSICAL_KEY_SIZE, seed, OPENPGP_PQC_MLKEM768_SEED_SIZE);
            }
        }
        if (r != 0) {
            r = PICOKEYS_EXEC_ERROR;
        }
    }
    mbedtls_ecp_keypair_free(&classical_key);

    if (r == PICOKEYS_OK) {
        r = openpgp_pqc_encode_pair(response, response_capacity, public_data, OPENPGP_PQC_CLASSICAL_KEY_SIZE, public_data + OPENPGP_PQC_CLASSICAL_KEY_SIZE, pqc_public_size, response_size);
    }
    if (r == PICOKEYS_OK) {
        r = openpgp_key_container_store(key_fid, private_data, (uint32_t)private_size, response, (uint32_t)*response_size, false);
    }

    mbedtls_platform_zeroize(seed, sizeof(seed));
    mbedtls_platform_zeroize(private_data, private_size);
    mbedtls_platform_zeroize(public_data, OPENPGP_PQC_CLASSICAL_KEY_SIZE + pqc_public_size);
    mbedtls_platform_zeroize(expanded_private, expanded_private_size);
    free(private_data);
    free(public_data);
    free(expanded_private);
    if (r != PICOKEYS_OK) {
        *response_size = 0;
        return r;
    }
    return PICOKEYS_OK;
}

int openpgp_pqc_import(uint8_t algorithm, uint16_t key_fid, const uint8_t *classical_private, size_t classical_private_size, const uint8_t *pqc_seed, size_t pqc_seed_size) {
    size_t private_size = 0;
    size_t expanded_private_size = 0;
    size_t pqc_public_size = 0;
    mbedtls_ecp_group_id group = MBEDTLS_ECP_DP_NONE;

    if (!classical_private || !pqc_seed || classical_private_size != OPENPGP_PQC_CLASSICAL_KEY_SIZE) {
        return PICOKEYS_WRONG_DATA;
    }
    if (algorithm == ALGO_MLDSA65_ED25519 && (key_fid == EF_PK_SIG || key_fid == EF_PK_AUT) && pqc_seed_size == OPENPGP_PQC_MLDSA65_SEED_SIZE) {
        private_size = OPENPGP_PQC_CLASSICAL_KEY_SIZE + OPENPGP_PQC_MLDSA65_SEED_SIZE;
        expanded_private_size = OPENPGP_PQC_MLDSA65_SECRET_SIZE;
        pqc_public_size = OPENPGP_PQC_MLDSA65_PUBLIC_SIZE;
        group = MBEDTLS_ECP_DP_ED25519;
    }
    else if (algorithm == ALGO_MLKEM768_X25519 && key_fid == EF_PK_DEC && pqc_seed_size == OPENPGP_PQC_MLKEM768_SEED_SIZE) {
        private_size = OPENPGP_PQC_CLASSICAL_KEY_SIZE + OPENPGP_PQC_MLKEM768_SEED_SIZE;
        expanded_private_size = OPENPGP_PQC_MLKEM768_SECRET_SIZE;
        pqc_public_size = OPENPGP_PQC_MLKEM768_PUBLIC_SIZE;
        group = MBEDTLS_ECP_DP_CURVE25519;
    }
    else {
        return PICOKEYS_WRONG_DATA;
    }

    uint8_t *private_data = calloc(1, private_size);
    uint8_t *public_data = calloc(1, OPENPGP_PQC_CLASSICAL_KEY_SIZE + pqc_public_size);
    uint8_t *expanded_private = calloc(1, expanded_private_size);
    uint8_t *encoded_public = calloc(1, OPENPGP_PQC_MAX_PUBLIC_PAIR_SIZE);
    if (!private_data || !public_data || !expanded_private || !encoded_public) {
        free(private_data);
        free(public_data);
        free(expanded_private);
        free(encoded_public);
        return PICOKEYS_ERR_NO_MEMORY;
    }

    memcpy(private_data, classical_private, classical_private_size);
    memcpy(private_data + OPENPGP_PQC_CLASSICAL_KEY_SIZE, pqc_seed, pqc_seed_size);

    mbedtls_ecp_keypair classical_key;
    mbedtls_ecp_keypair_init(&classical_key);
    int r = 0;
    if (algorithm == ALGO_MLKEM768_X25519) {
        r = mbedtls_ecp_read_key(group, &classical_key, classical_private, classical_private_size);
        if (r == 0) {
            size_t normalized_private_size = 0;
            r = mbedtls_ecp_write_key_ext(&classical_key, &normalized_private_size, private_data, OPENPGP_PQC_CLASSICAL_KEY_SIZE);
            if (r == 0 && normalized_private_size != OPENPGP_PQC_CLASSICAL_KEY_SIZE) {
                r = MBEDTLS_ERR_ECP_INVALID_KEY;
            }
        }
    }
    else {
        r = mbedtls_ecp_group_load(&classical_key.grp, group);
        if (r == 0) {
            r = mbedtls_mpi_read_binary_le(&classical_key.d, classical_private, classical_private_size);
        }
    }
    if (r == 0 && algorithm == ALGO_MLDSA65_ED25519) {
        r = mbedtls_ecp_point_edwards(&classical_key.grp, &classical_key.Q, &classical_key.d, random_fill_iterator, NULL);
    }
    else if (r == 0) {
        r = mbedtls_ecp_keypair_calc_public(&classical_key, random_fill_iterator, NULL);
    }
    size_t classical_public_size = 0;
    if (r == 0) {
        r = mbedtls_ecp_point_write_binary(&classical_key.grp, &classical_key.Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &classical_public_size, public_data, OPENPGP_PQC_CLASSICAL_KEY_SIZE);
    }
    mbedtls_ecp_keypair_free(&classical_key);
    if (r != 0 || classical_public_size != OPENPGP_PQC_CLASSICAL_KEY_SIZE) {
        r = PICOKEYS_WRONG_DATA;
        goto cleanup;
    }

    if (algorithm == ALGO_MLDSA65_ED25519) {
        r = mldsa65_keypair_internal(public_data + OPENPGP_PQC_CLASSICAL_KEY_SIZE, expanded_private, pqc_seed);
    }
    else {
        r = mlkem768_keypair_derand(public_data + OPENPGP_PQC_CLASSICAL_KEY_SIZE, expanded_private, pqc_seed);
    }
    if (r != 0) {
        r = PICOKEYS_EXEC_ERROR;
        goto cleanup;
    }

    size_t encoded_public_size = 0;
    r = openpgp_pqc_encode_pair(encoded_public, OPENPGP_PQC_MAX_PUBLIC_PAIR_SIZE, public_data, OPENPGP_PQC_CLASSICAL_KEY_SIZE, public_data + OPENPGP_PQC_CLASSICAL_KEY_SIZE, pqc_public_size, &encoded_public_size);
    if (r == PICOKEYS_OK) {
        r = openpgp_key_container_store(key_fid, private_data, (uint32_t)private_size, encoded_public, (uint32_t)encoded_public_size, false);
    }

cleanup:
    mbedtls_platform_zeroize(private_data, private_size);
    mbedtls_platform_zeroize(public_data, OPENPGP_PQC_CLASSICAL_KEY_SIZE + pqc_public_size);
    mbedtls_platform_zeroize(expanded_private, expanded_private_size);
    mbedtls_platform_zeroize(encoded_public, OPENPGP_PQC_MAX_PUBLIC_PAIR_SIZE);
    free(private_data);
    free(public_data);
    free(expanded_private);
    free(encoded_public);
    return r;
}

int openpgp_pqc_sign(uint16_t key_fid, const uint8_t *data, size_t data_len, uint8_t *response, size_t response_capacity, size_t *response_size) {
#if defined(MBEDTLS_EDDSA_C)
    const size_t private_size = OPENPGP_PQC_CLASSICAL_KEY_SIZE + OPENPGP_PQC_MLDSA65_SEED_SIZE;
    const size_t signature_size = 64 + OPENPGP_PQC_MLDSA65_SIGNATURE_SIZE;
    const size_t expanded_key_size = OPENPGP_PQC_MLDSA65_PUBLIC_SIZE + OPENPGP_PQC_MLDSA65_SECRET_SIZE;
    if (!response_size) {
        return PICOKEYS_ERR_NULL_PARAM;
    }
    *response_size = 0;
    if (!data || data_len < 32 || !response || response_capacity < signature_size || (key_fid != EF_PK_SIG && key_fid != EF_PK_AUT)) {
        return PICOKEYS_WRONG_DATA;
    }

    uint8_t *private_data = calloc(1, private_size);
    if (!private_data) {
        return PICOKEYS_ERR_NO_MEMORY;
    }
    byte_buffer_t private_key = BYTE_BUFFER(private_data, private_size);
    file_t *key_file = file_search_by_fid(key_fid, NULL, SPECIFY_EF);
    int r = load_key_data(key_file, &private_key, true);
    if (r != PICOKEYS_OK || private_key.len != private_size) {
        mbedtls_platform_zeroize(private_data, private_size);
        free(private_data);
        return r == PICOKEYS_OK ? PICOKEYS_WRONG_DATA : r;
    }

    uint8_t *expanded_key = calloc(1, expanded_key_size);
    if (!expanded_key) {
        mbedtls_platform_zeroize(private_data, private_size);
        free(private_data);
        return PICOKEYS_ERR_NO_MEMORY;
    }
    r = mldsa65_keypair_internal(expanded_key, expanded_key + OPENPGP_PQC_MLDSA65_PUBLIC_SIZE, private_data + OPENPGP_PQC_CLASSICAL_KEY_SIZE);
    if (r != 0) {
        mbedtls_platform_zeroize(expanded_key, expanded_key_size);
        free(expanded_key);
        mbedtls_platform_zeroize(private_data, private_size);
        free(private_data);
        return PICOKEYS_EXEC_ERROR;
    }

    mbedtls_ecp_keypair ed_key;
    mbedtls_ecp_keypair_init(&ed_key);
    r = mbedtls_ecp_group_load(&ed_key.grp, MBEDTLS_ECP_DP_ED25519);
    if (r == 0) {
        r = mbedtls_mpi_read_binary_le(&ed_key.d, private_data, OPENPGP_PQC_CLASSICAL_KEY_SIZE);
    }
    if (r == 0) {
        r = mbedtls_ecp_point_edwards(&ed_key.grp, &ed_key.Q, &ed_key.d, random_fill_iterator, NULL);
    }
    uint8_t ed_signature[MBEDTLS_EDDSA_MAX_LEN] = { 0 };
    uint8_t mldsa_random[MLDSA_RNDBYTES] = { 0 };
    size_t ed_signature_size = 0;
    if (r == 0) {
        r = mbedtls_eddsa_write_signature(&ed_key, data, data_len, ed_signature, sizeof(ed_signature), &ed_signature_size, MBEDTLS_EDDSA_PURE, NULL, 0, random_fill_iterator, NULL);
    }
    mbedtls_ecp_keypair_free(&ed_key);
    if (r == 0 && ed_signature_size == 64) {
        memcpy(response, ed_signature, ed_signature_size);
        memcpy(mldsa_random, random_bytes_get(sizeof(mldsa_random)), sizeof(mldsa_random));
        r = mldsa65_signature_internal(response + ed_signature_size, data, data_len, NULL, 0, mldsa_random, expanded_key + OPENPGP_PQC_MLDSA65_PUBLIC_SIZE, 0);
    }
    else if (r == 0) {
        r = PICOKEYS_EXEC_ERROR;
    }
    mbedtls_platform_zeroize(ed_signature, sizeof(ed_signature));
    mbedtls_platform_zeroize(mldsa_random, sizeof(mldsa_random));
    mbedtls_platform_zeroize(expanded_key, expanded_key_size);
    free(expanded_key);
    mbedtls_platform_zeroize(private_data, private_size);
    free(private_data);
    if (r != 0) {
        mbedtls_platform_zeroize(response, response_capacity);
        *response_size = 0;
        return r == PICOKEYS_WRONG_DATA ? r : PICOKEYS_EXEC_ERROR;
    }

    *response_size = signature_size;
    return PICOKEYS_OK;
#else
    (void)key_fid;
    (void)data;
    (void)data_len;
    (void)response;
    (void)response_capacity;
    if (response_size) {
        *response_size = 0;
    }
    return PICOKEYS_WRONG_DATA;
#endif
}

static int openpgp_pqc_parse_decapsulation_data(const uint8_t *data, size_t data_len, const uint8_t **ecdh_public, const uint8_t **mlkem_ciphertext) {
    if (!data || !ecdh_public || !mlkem_ciphertext) {
        return PICOKEYS_WRONG_DATA;
    }

    uint8_t *cursor = (uint8_t *)data;
    uint8_t *end = cursor + data_len;
    size_t outer_len = 0;
    size_t template_len = 0;
    size_t field_len = 0;

    if (mbedtls_asn1_get_tag(&cursor, end, &outer_len, 0xa6) != 0 || outer_len != (size_t)(end - cursor)) {
        return PICOKEYS_WRONG_DATA;
    }
    uint8_t *outer_end = cursor + outer_len;
    if ((size_t)(outer_end - cursor) < 2 || cursor[0] != 0x7f || cursor[1] != 0x49) {
        return PICOKEYS_WRONG_DATA;
    }
    cursor += 2;
    if (mbedtls_asn1_get_len(&cursor, outer_end, &template_len) != 0 || template_len != (size_t)(outer_end - cursor) ||
        mbedtls_asn1_get_tag(&cursor, outer_end, &field_len, 0x86) != 0 || field_len != OPENPGP_PQC_CLASSICAL_KEY_SIZE || field_len > (size_t)(outer_end - cursor)) {
        return PICOKEYS_WRONG_DATA;
    }
    *ecdh_public = cursor;
    cursor += field_len;
    if (mbedtls_asn1_get_tag(&cursor, outer_end, &field_len, 0x87) != 0 || field_len != OPENPGP_PQC_MLKEM768_CIPHERTEXT_SIZE || field_len > (size_t)(outer_end - cursor)) {
        return PICOKEYS_WRONG_DATA;
    }
    *mlkem_ciphertext = cursor;
    cursor += field_len;
    return cursor == outer_end ? PICOKEYS_OK : PICOKEYS_WRONG_DATA;
}

int openpgp_pqc_decapsulate(uint16_t key_fid, const uint8_t *data, size_t data_len, uint8_t *response, size_t response_capacity, size_t *response_size) {
    const size_t private_size = OPENPGP_PQC_CLASSICAL_KEY_SIZE + OPENPGP_PQC_MLKEM768_SEED_SIZE;
    const size_t expanded_key_size = OPENPGP_PQC_MLKEM768_PUBLIC_SIZE + OPENPGP_PQC_MLKEM768_SECRET_SIZE;
    const uint8_t *ecdh_public = NULL;
    const uint8_t *mlkem_ciphertext = NULL;
    uint8_t x25519_secret[MBEDTLS_ECP_MAX_BYTES] = { 0 };
    uint8_t mlkem_secret[OPENPGP_PQC_SHARED_SECRET_SIZE] = { 0 };
    uint8_t *private_data = NULL;
    uint8_t *expanded_key = NULL;
    mbedtls_ecdh_context ecdh;
    size_t x25519_secret_size = 0;
    int r;

    if (!response_size) {
        return PICOKEYS_ERR_NULL_PARAM;
    }
    *response_size = 0;
    if (key_fid != EF_PK_DEC || !response || response_capacity < 80) {
        return PICOKEYS_WRONG_DATA;
    }
    r = openpgp_pqc_parse_decapsulation_data(data, data_len, &ecdh_public, &mlkem_ciphertext);
    if (r != PICOKEYS_OK) {
        return r;
    }

    private_data = calloc(1, private_size);
    if (!private_data) {
        return PICOKEYS_ERR_NO_MEMORY;
    }
    byte_buffer_t private_key = BYTE_BUFFER(private_data, private_size);
    file_t *key_file = file_search_by_fid(key_fid, NULL, SPECIFY_EF);
    r = load_key_data(key_file, &private_key, true);
    if (r != PICOKEYS_OK || private_key.len != private_size) {
        r = r == PICOKEYS_OK ? PICOKEYS_WRONG_DATA : r;
        goto cleanup;
    }

    expanded_key = calloc(1, expanded_key_size);
    if (!expanded_key) {
        r = PICOKEYS_ERR_NO_MEMORY;
        goto cleanup;
    }
    r = mlkem768_keypair_derand(expanded_key, expanded_key + OPENPGP_PQC_MLKEM768_PUBLIC_SIZE, private_data + OPENPGP_PQC_CLASSICAL_KEY_SIZE);
    if (r != 0) {
        r = PICOKEYS_EXEC_ERROR;
        goto cleanup;
    }
    r = mlkem768_dec(mlkem_secret, mlkem_ciphertext, expanded_key + OPENPGP_PQC_MLKEM768_PUBLIC_SIZE);
    if (r != 0) {
        r = PICOKEYS_EXEC_ERROR;
        goto cleanup;
    }

    mbedtls_ecdh_init(&ecdh);
    r = mbedtls_ecdh_setup(&ecdh, MBEDTLS_ECP_DP_CURVE25519);
    if (r == 0) {
        r = mbedtls_mpi_read_binary_le(&ecdh.ctx.mbed_ecdh.d, private_data, OPENPGP_PQC_CLASSICAL_KEY_SIZE);
    }
    if (r == 0) {
        r = mbedtls_ecp_point_read_binary(&ecdh.ctx.mbed_ecdh.grp, &ecdh.ctx.mbed_ecdh.Qp, ecdh_public, OPENPGP_PQC_CLASSICAL_KEY_SIZE);
    }
    if (r == 0) {
        r = mbedtls_ecdh_calc_secret(&ecdh, &x25519_secret_size, x25519_secret, sizeof(x25519_secret), random_fill_iterator, NULL);
    }
    mbedtls_ecdh_free(&ecdh);
    if (r != 0 || x25519_secret_size != OPENPGP_PQC_CLASSICAL_KEY_SIZE) {
        r = PICOKEYS_WRONG_DATA;
        goto cleanup;
    }

    uint8_t nonzero = 0;
    for (size_t i = 0; i < OPENPGP_PQC_CLASSICAL_KEY_SIZE; i++) {
        nonzero |= x25519_secret[i];
    }
    if (nonzero == 0) {
        r = PICOKEYS_WRONG_DATA;
        goto cleanup;
    }

    r = openpgp_pqc_encode_pair(response, response_capacity, x25519_secret, OPENPGP_PQC_CLASSICAL_KEY_SIZE, mlkem_secret, sizeof(mlkem_secret), response_size);

cleanup:
    if (expanded_key) {
        mbedtls_platform_zeroize(expanded_key, expanded_key_size);
        free(expanded_key);
    }
    if (private_data) {
        mbedtls_platform_zeroize(private_data, private_size);
        free(private_data);
    }
    mbedtls_platform_zeroize(x25519_secret, sizeof(x25519_secret));
    mbedtls_platform_zeroize(mlkem_secret, sizeof(mlkem_secret));
    if (r != PICOKEYS_OK) {
        mbedtls_platform_zeroize(response, response_capacity);
        *response_size = 0;
    }
    return r;
}
