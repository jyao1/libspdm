/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#ifndef COMPOSITE_INTERNAL_H
#define COMPOSITE_INTERNAL_H

#include <openssl/evp.h>

/* The size of the ML-DSA-87 signature, which is at the beginning of the composite signature. */
#define LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE 4627

/* The maximum size of a composite signature of the provider, which has a DER-encoded ECDSA
 * signature, or an RSA signature. */
#define LIBSPDM_COMPOSITE_MAX_NATIVE_SIGNATURE_SIZE (LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE + 520)

/* The size of r, and of s, of the ECDSA-P-384 signature in SPDM. The signature of the composite
 * algorithm is the ML-DSA-87 signature followed by the signature of the traditional algorithm. The
 * provider DER-encodes the ECDSA signature, but SPDM requires r || s. */
#define LIBSPDM_COMPOSITE_ECDSA_P384_COMPONENT_SIZE 48

/**
 * Load the default provider and the provider of the composite algorithms. It can be called more
 * than once.
 *
 * @retval  true   The providers are loaded.
 * @retval  false  A provider cannot be loaded.
 **/
bool libspdm_composite_init(void);

/**
 * Wrap the key if it is of the composite algorithm of nid. The wrapper takes the ownership.
 **/
bool libspdm_composite_wrap_key(size_t nid, EVP_PKEY *pkey, void **context);

/**
 * Return the composite algorithm of the key, which is one of the LIBSPDM_CRYPTO_NID_COMPOSITE_*
 * values, or 0 if the key is not of a composite algorithm.
 **/
size_t libspdm_composite_get_key_nid(EVP_PKEY *pkey);

#endif /* COMPOSITE_INTERNAL_H */
