/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <assert.h>
#include <string.h>

#include <base.h>
#include "library/memlib.h"
#include "internal/libspdm_device_secret_lib.h"
#include "internal/libspdm_common_lib.h"
#include "internal/libspdm_crypt_lib.h"

/* Join the PQC data and the traditional data, in this order. It frees both of them. */
static bool libspdm_join_hybrid_data(void *pqc_data, size_t pqc_size,
                                     void *base_data, size_t base_size,
                                     void **data, size_t *size)
{
    uint8_t *buffer;

    buffer = (uint8_t *)malloc(pqc_size + base_size);
    if (buffer != NULL) {
        libspdm_copy_mem(buffer, pqc_size + base_size, pqc_data, pqc_size);
        libspdm_copy_mem(buffer + pqc_size, base_size, base_data, base_size);
        *data = buffer;
        *size = pqc_size + base_size;
    }
    free(pqc_data);
    free(base_data);
    return buffer != NULL;
}

bool libspdm_read_hybrid_responder_public_certificate_chain_per_slot(
    uint8_t slot_id, uint32_t base_hash_algo, uint32_t hybrid_asym_algo,
    void **data, size_t *size)
{
    uint32_t pqc_asym_algo;
    uint32_t base_asym_algo;
    void *pqc_chain;
    void *base_chain;
    size_t pqc_chain_size;
    size_t base_chain_size;

    if (!libspdm_get_hybrid_asym_component_algo(hybrid_asym_algo, &pqc_asym_algo,
                                                &base_asym_algo)) {
        return false;
    }
    if (!libspdm_read_pqc_responder_public_certificate_chain_per_slot(
            slot_id, base_hash_algo, pqc_asym_algo, &pqc_chain, &pqc_chain_size, NULL, NULL)) {
        return false;
    }
    if (!libspdm_read_responder_public_certificate_chain_per_slot(
            slot_id, base_hash_algo, base_asym_algo, &base_chain, &base_chain_size,
            NULL, NULL)) {
        free(pqc_chain);
        return false;
    }
    return libspdm_join_hybrid_data(pqc_chain, pqc_chain_size, base_chain, base_chain_size,
                                    data, size);
}

bool libspdm_read_hybrid_requester_public_certificate_chain_per_slot(
    uint8_t slot_id, uint32_t base_hash_algo, uint32_t req_hybrid_asym_alg,
    void **data, size_t *size)
{
    uint32_t req_pqc_asym_alg;
    uint32_t req_base_asym_alg;
    void *pqc_chain;
    void *base_chain;
    size_t pqc_chain_size;
    size_t base_chain_size;

    if (!libspdm_get_hybrid_asym_component_algo(req_hybrid_asym_alg, &req_pqc_asym_alg,
                                                &req_base_asym_alg)) {
        return false;
    }
    if (!libspdm_read_pqc_requester_public_certificate_chain_per_slot(
            slot_id, base_hash_algo, req_pqc_asym_alg, &pqc_chain, &pqc_chain_size,
            NULL, NULL)) {
        return false;
    }
    if (!libspdm_read_requester_public_certificate_chain_per_slot(
            slot_id, base_hash_algo, (uint16_t)req_base_asym_alg, &base_chain,
            &base_chain_size, NULL, NULL)) {
        free(pqc_chain);
        return false;
    }
    return libspdm_join_hybrid_data(pqc_chain, pqc_chain_size, base_chain, base_chain_size,
                                    data, size);
}

/* Read the alias certificate chain of the Responder, the PQC one followed by the traditional one.
 * The chain is partial, from the root CA to the device certificate CA, if is_partial is true.
 * Otherwise it is entire, from the root CA to the leaf certificate. */
static bool libspdm_read_hybrid_responder_alias_cert_chain(
    bool is_partial, uint32_t base_hash_algo, uint32_t hybrid_asym_algo,
    void **data, size_t *size)
{
    uint32_t pqc_asym_algo;
    uint32_t base_asym_algo;
    void *pqc_chain;
    void *base_chain;
    size_t pqc_chain_size;
    size_t base_chain_size;
    bool res;

    if (!libspdm_get_hybrid_asym_component_algo(hybrid_asym_algo, &pqc_asym_algo,
                                                &base_asym_algo)) {
        return false;
    }
    if (is_partial) {
        res = libspdm_read_pqc_responder_public_certificate_chain_alias_cert_till_dev_cert_ca(
            base_hash_algo, pqc_asym_algo, &pqc_chain, &pqc_chain_size, NULL, NULL);
    } else {
        res = libspdm_read_pqc_responder_public_certificate_chain_alias_cert(
            base_hash_algo, pqc_asym_algo, &pqc_chain, &pqc_chain_size, NULL, NULL);
    }
    if (!res) {
        return false;
    }
    if (is_partial) {
        res = libspdm_read_responder_public_certificate_chain_alias_cert_till_dev_cert_ca(
            base_hash_algo, base_asym_algo, &base_chain, &base_chain_size, NULL, NULL);
    } else {
        res = libspdm_read_responder_public_certificate_chain_alias_cert(
            base_hash_algo, base_asym_algo, &base_chain, &base_chain_size, NULL, NULL);
    }
    if (!res) {
        free(pqc_chain);
        return false;
    }
    return libspdm_join_hybrid_data(pqc_chain, pqc_chain_size, base_chain, base_chain_size,
                                    data, size);
}

/*This alias cert chain is partial, from root CA to device certificate CA.*/
bool libspdm_read_hybrid_responder_public_certificate_chain_alias_cert_till_dev_cert_ca(
    uint32_t base_hash_algo, uint32_t hybrid_asym_algo, void **data, size_t *size)
{
    return libspdm_read_hybrid_responder_alias_cert_chain(true, base_hash_algo, hybrid_asym_algo,
                                                          data, size);
}

/*This alias cert chain is entire, from root CA to leaf certificate.*/
bool libspdm_read_hybrid_responder_public_certificate_chain_alias_cert(
    uint32_t base_hash_algo, uint32_t hybrid_asym_algo, void **data, size_t *size)
{
    return libspdm_read_hybrid_responder_alias_cert_chain(false, base_hash_algo, hybrid_asym_algo,
                                                          data, size);
}

bool libspdm_read_hybrid_responder_public_key(uint32_t hybrid_asym_algo,
                                              void **data, size_t *size)
{
    uint32_t pqc_asym_algo;
    uint32_t base_asym_algo;
    void *pqc_key;
    void *base_key;
    size_t pqc_key_size;
    size_t base_key_size;

    if (!libspdm_get_hybrid_asym_component_algo(hybrid_asym_algo, &pqc_asym_algo,
                                                &base_asym_algo)) {
        return false;
    }
    if (!libspdm_read_responder_pqc_public_key(pqc_asym_algo, &pqc_key, &pqc_key_size)) {
        return false;
    }
    if (!libspdm_read_responder_public_key(base_asym_algo, &base_key, &base_key_size)) {
        free(pqc_key);
        return false;
    }
    return libspdm_join_hybrid_data(pqc_key, pqc_key_size, base_key, base_key_size, data, size);
}

bool libspdm_read_hybrid_requester_public_key(uint32_t req_hybrid_asym_alg,
                                              void **data, size_t *size)
{
    uint32_t req_pqc_asym_alg;
    uint32_t req_base_asym_alg;
    void *pqc_key;
    void *base_key;
    size_t pqc_key_size;
    size_t base_key_size;

    if (!libspdm_get_hybrid_asym_component_algo(req_hybrid_asym_alg, &req_pqc_asym_alg,
                                                &req_base_asym_alg)) {
        return false;
    }
    if (!libspdm_read_requester_pqc_public_key(req_pqc_asym_alg, &pqc_key, &pqc_key_size)) {
        return false;
    }
    if (!libspdm_read_requester_public_key((uint16_t)req_base_asym_alg, &base_key,
                                           &base_key_size)) {
        free(pqc_key);
        return false;
    }
    return libspdm_join_hybrid_data(pqc_key, pqc_key_size, base_key, base_key_size, data, size);
}
