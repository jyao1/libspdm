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

#if !LIBSPDM_HYBRID_COMPOSITE_IN_USE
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
#endif /* !LIBSPDM_HYBRID_COMPOSITE_IN_USE */

#if LIBSPDM_HYBRID_COMPOSITE_IN_USE
/* The sample files of a composite algorithm are in the directory that is named by the algorithm. */
static const char *libspdm_get_composite_sample_dir(uint32_t hybrid_asym_algo)
{
    switch (hybrid_asym_algo) {
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_ECDSA_P384:
        return "mldsa87_ecdsa_p384";
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_ED448:
        return "mldsa87_ed448";
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_RSA3072_PSS:
        return "mldsa87_rsa3072_pss";
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_RSA4096_PSS:
        return "mldsa87_rsa4096_pss";
    default:
        return NULL;
    }
}

/* Read a file of the composite algorithm. The name is the directory and the file name. */
static bool libspdm_read_composite_file(uint32_t hybrid_asym_algo, const char *name,
                                        void **data, size_t *size)
{
    const char *dir;
    char path[128];

    dir = libspdm_get_composite_sample_dir(hybrid_asym_algo);
    if ((dir == NULL) || (strlen(dir) + strlen(name) + 2 > sizeof(path))) {
        return false;
    }
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    return libspdm_read_input_file(path, data, size);
}

bool libspdm_read_hybrid_composite_private_key(bool is_requester, uint32_t hybrid_asym_algo,
                                               uint8_t key_pair_id, void **data, size_t *size)
{
    const char *name;

#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP
    /* Slot 0 and slot 1 share the default leaf key. Slot 4 has a different leaf key. */
    if ((key_pair_id != 0) && libspdm_is_key_pair_assoc_with_slot(key_pair_id, 4)) {
        name = is_requester ? "end_requester4.key" : "end_responder4.key";
    } else
#else
    (void)key_pair_id;
#endif
    {
        name = is_requester ? "end_requester.key" : "end_responder.key";
    }
    return libspdm_read_composite_file(hybrid_asym_algo, name, data, size);
}

bool libspdm_read_hybrid_composite_certificate(bool is_requester, uint32_t hybrid_asym_algo,
                                               void **data, size_t *size)
{
    return libspdm_read_composite_file(
        hybrid_asym_algo, is_requester ? "end_requester.cert.der" : "end_responder.cert.der",
        data, size);
}

/* Read the one certificate chain of the file, with the spdm_cert_chain_t header. */
static bool libspdm_read_composite_certificate_chain_file(
    const char *name, uint32_t base_hash_algo, uint32_t hybrid_asym_algo,
    void **data, size_t *size)
{
    void *file_data;
    size_t file_size;
    size_t digest_size;
    size_t cert_chain_size;
    spdm_cert_chain_t *cert_chain;
    const uint8_t *root_cert;
    size_t root_cert_size;

    if (!libspdm_read_composite_file(hybrid_asym_algo, name, &file_data, &file_size)) {
        return false;
    }
    /* The root hash is the hash of the first certificate. */
    if (!libspdm_x509_get_cert_from_cert_chain(file_data, file_size, 0, &root_cert,
                                               &root_cert_size)) {
        free(file_data);
        return false;
    }
    digest_size = libspdm_get_hash_size(base_hash_algo);
    cert_chain_size = sizeof(spdm_cert_chain_t) + digest_size + file_size;
    cert_chain = (spdm_cert_chain_t *)malloc(cert_chain_size);
    if (cert_chain == NULL) {
        free(file_data);
        return false;
    }
    cert_chain->length = (uint32_t)cert_chain_size;
    if (!libspdm_hash_all(base_hash_algo, root_cert, root_cert_size,
                          (uint8_t *)(cert_chain + 1))) {
        free(file_data);
        free(cert_chain);
        return false;
    }
    libspdm_copy_mem((uint8_t *)cert_chain + sizeof(spdm_cert_chain_t) + digest_size,
                     cert_chain_size - (sizeof(spdm_cert_chain_t) + digest_size),
                     file_data, file_size);
    free(file_data);
    *data = cert_chain;
    *size = cert_chain_size;
    return true;
}

/* Read the one certificate chain of the slot, with the spdm_cert_chain_t header. */
static bool libspdm_read_composite_certificate_chain_per_slot(
    bool is_requester, uint8_t slot_id, uint32_t base_hash_algo, uint32_t hybrid_asym_algo,
    void **data, size_t *size)
{
    char name[48];

    if (slot_id == 0) {
        snprintf(name, sizeof(name), "bundle_%s.certchain.der",
                 is_requester ? "requester" : "responder");
    } else {
        snprintf(name, sizeof(name), "bundle_%s.certchain%u.der",
                 is_requester ? "requester" : "responder", (unsigned int)slot_id);
    }
    return libspdm_read_composite_certificate_chain_file(name, base_hash_algo, hybrid_asym_algo,
                                                         data, size);
}
#endif /* LIBSPDM_HYBRID_COMPOSITE_IN_USE */

bool libspdm_read_hybrid_responder_public_certificate_chain_per_slot(
    uint8_t slot_id, uint32_t base_hash_algo, uint32_t hybrid_asym_algo,
    void **data, size_t *size)
{
#if LIBSPDM_HYBRID_COMPOSITE_IN_USE
    return libspdm_read_composite_certificate_chain_per_slot(false, slot_id, base_hash_algo,
                                                             hybrid_asym_algo, data, size);
#else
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
#endif /* LIBSPDM_HYBRID_COMPOSITE_IN_USE */
}

bool libspdm_read_hybrid_requester_public_certificate_chain_per_slot(
    uint8_t slot_id, uint32_t base_hash_algo, uint32_t req_hybrid_asym_alg,
    void **data, size_t *size)
{
#if LIBSPDM_HYBRID_COMPOSITE_IN_USE
    return libspdm_read_composite_certificate_chain_per_slot(true, slot_id, base_hash_algo,
                                                             req_hybrid_asym_alg, data, size);
#else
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
#endif /* LIBSPDM_HYBRID_COMPOSITE_IN_USE */
}

/* Read the alias certificate chain of the Responder, the PQC one followed by the traditional one,
 * or the one composite chain. The chain is partial, from the root CA to the device certificate CA,
 * if is_partial is true. Otherwise it is entire, from the root CA to the leaf certificate. */
static bool libspdm_read_hybrid_responder_alias_cert_chain(
    bool is_partial, uint32_t base_hash_algo, uint32_t hybrid_asym_algo,
    void **data, size_t *size)
{
#if LIBSPDM_HYBRID_COMPOSITE_IN_USE
    return libspdm_read_composite_certificate_chain_file(
        is_partial ? "bundle_responder.certchain_alias_cert_partial_set.der" :
        "bundle_responder.certchain_alias.der",
        base_hash_algo, hybrid_asym_algo, data, size);
#else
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
#endif /* LIBSPDM_HYBRID_COMPOSITE_IN_USE */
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
#if LIBSPDM_HYBRID_COMPOSITE_IN_USE
    return libspdm_read_composite_file(hybrid_asym_algo, "end_responder.key.pub.der", data, size);
#else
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
#endif /* LIBSPDM_HYBRID_COMPOSITE_IN_USE */
}

bool libspdm_read_hybrid_requester_public_key(uint32_t req_hybrid_asym_alg,
                                              void **data, size_t *size)
{
#if LIBSPDM_HYBRID_COMPOSITE_IN_USE
    return libspdm_read_composite_file(req_hybrid_asym_alg, "end_requester.key.pub.der",
                                       data, size);
#else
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
#endif /* LIBSPDM_HYBRID_COMPOSITE_IN_USE */
}
