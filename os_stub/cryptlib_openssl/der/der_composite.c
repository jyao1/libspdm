/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

/** @file
 * DER (Distinguished Encoding Rules) format Handler Wrapper Implementation.
 **/

#include "internal_crypt_lib.h"
#include <openssl/x509.h>
#include "key_context.h"
#include "composite_internal.h"

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT

/**
 * Retrieve the composite public key from a DER-encoded SubjectPublicKeyInfo.
 *
 * @param[in]   der_data   Pointer to the DER-encoded SubjectPublicKeyInfo.
 * @param[in]   der_size   Size of the data in bytes.
 * @param[out]  context    Pointer to the new composite context. Use libspdm_composite_free() to
 *                         release it.
 *
 * @retval  true   The public key was retrieved.
 * @retval  false  The data is not valid.
 **/
bool libspdm_composite_get_public_key_from_der(const uint8_t *der_data, size_t der_size,
                                               void **context)
{
    const uint8_t *ptr;
    EVP_PKEY *pkey;
    size_t nid;

    if ((der_data == NULL) || (context == NULL) || (der_size == 0) || (der_size > INT_MAX) ||
        !libspdm_composite_init()) {
        return false;
    }

    ptr = der_data;
    pkey = d2i_PUBKEY(NULL, &ptr, (long)der_size);
    if (pkey == NULL) {
        return false;
    }
    nid = libspdm_composite_get_key_nid(pkey);
    if ((nid == 0) || !libspdm_composite_wrap_key(nid, pkey, context)) {
        EVP_PKEY_free(pkey);
        return false;
    }
    return true;
}

#endif /* LIBSPDM_HYBRID_COMPOSITE_SUPPORT */
