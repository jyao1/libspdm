/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

/** @file
 * X.509 Certificate Handler Wrapper Implementation.
 **/

#include "internal_crypt_lib.h"
#include <openssl/x509.h>
#include "key_context.h"
#include "composite_internal.h"

#if (LIBSPDM_HYBRID_COMPOSITE_SUPPORT) && (LIBSPDM_CERT_PARSE_SUPPORT)

/**
 * Retrieve the composite public key from one DER-encoded X509 certificate.
 *
 * @param[in]  cert         Pointer to the DER-encoded X509 certificate.
 * @param[in]  cert_size    Size of the X509 certificate in bytes.
 * @param[out] context      Pointer to newly generated composite context which contain the
 *                          retrieved composite public key component. Use libspdm_composite_free()
 *                          function to free the resource.
 *
 * @retval  true   composite public key was retrieved successfully.
 * @retval  false  Fail to retrieve composite public key from X509 certificate.
 **/
bool libspdm_composite_get_public_key_from_x509(const uint8_t *cert, size_t cert_size,
                                                void **context)
{
    const uint8_t *ptr;
    X509 *x509;
    EVP_PKEY *pkey;
    size_t nid;

    if ((cert == NULL) || (context == NULL) || (cert_size == 0) || (cert_size > INT_MAX) ||
        !libspdm_composite_init()) {
        return false;
    }

    ptr = cert;
    x509 = d2i_X509(NULL, &ptr, (long)cert_size);
    if (x509 == NULL) {
        return false;
    }
    pkey = X509_get_pubkey(x509);
    X509_free(x509);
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

#endif /* (LIBSPDM_HYBRID_COMPOSITE_SUPPORT) && (LIBSPDM_CERT_PARSE_SUPPORT) */
