/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal_crypt_lib.h"

#if (LIBSPDM_HYBRID_COMPOSITE_SUPPORT) && (LIBSPDM_CERT_PARSE_SUPPORT)

/**
 * Retrieve the composite public key from one DER-encoded X509 certificate.
 *
 * @retval  false  This interface is not supported.
 **/
bool libspdm_composite_get_public_key_from_x509(const uint8_t *cert, size_t cert_size,
                                                void **context)
{
    return false;
}

/**
 * Gen CSR with a composite key
 *
 * @retval  false  This interface is not supported.
 **/
bool libspdm_gen_x509_csr_composite(
    size_t hash_nid, size_t asym_nid, size_t pqc_asym_nid, size_t composite_asym_nid,
    uint8_t *requester_info, size_t requester_info_length,
    bool is_ca,
    void *context, char *subject_name,
    size_t *csr_len, uint8_t *csr_pointer,
    void *base_cert)
{
    return false;
}

#endif /* (LIBSPDM_HYBRID_COMPOSITE_SUPPORT) && (LIBSPDM_CERT_PARSE_SUPPORT) */
