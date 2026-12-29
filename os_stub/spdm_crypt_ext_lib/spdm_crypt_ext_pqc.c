/**
 *  Copyright Notice:
 *  Copyright 2025-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_lib_config.h"
#include "library/spdm_crypt_ext_lib.h"
#include "hal/library/cryptlib.h"
#include "hal/library/cryptlib_ext.h"
#include "industry_standard/spdm.h"
#include "hal/library/debuglib.h"

/**
 * Retrieve the Private key from the password-protected PEM key data.
 *
 * @param  pqc_asym_algo   SPDM pqc_asym_algo
 * @param  pem_data        Pointer to the PEM-encoded key data to be retrieved.
 * @param  pem_size        Size of the PEM key data in bytes.
 * @param  password        NULL-terminated passphrase used for encrypted PEM key data.
 * @param  context         Pointer to newly generated asymmetric context which contain the retrieved
 *                         private key component.
 *                         Use libspdm_asym_free() function to free the resource.
 *
 * @retval  true   Private key was retrieved successfully.
 * @retval  false  Invalid PEM key data or incorrect password.
 **/
bool libspdm_pqc_asym_get_private_key_from_pem(uint32_t pqc_asym_algo,
                                               const uint8_t *pem_data,
                                               size_t pem_size,
                                               const char *password,
                                               void **context)
{
    switch (pqc_asym_algo) {
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87:
#if LIBSPDM_ML_DSA_SUPPORT
        return libspdm_mldsa_get_private_key_from_pem(pem_data, pem_size, password, context);
#else
        LIBSPDM_ASSERT(false);
        return false;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_128S:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_128S:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_128F:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_128F:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_192S:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_192S:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_192F:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_192F:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_256S:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_256S:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_256F:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_256F:
#if LIBSPDM_SLH_DSA_SUPPORT
        return libspdm_slhdsa_get_private_key_from_pem(pem_data, pem_size, password, context);
#else
        LIBSPDM_ASSERT(false);
        return false;
#endif
    default:
        LIBSPDM_ASSERT(false);
        return false;
    }
}
/**
 * Retrieve the Private key from the password-protected PEM key data.
 *
 * @param  req_pqc_asym_alg   SPDM req_pqc_asym_alg
 * @param  pem_data           Pointer to the PEM-encoded key data to be retrieved.
 * @param  pem_size           Size of the PEM key data in bytes.
 * @param  password           NULL-terminated passphrase used for encrypted PEM key data.
 * @param  context            Pointer to newly generated asymmetric context which contain the
 *                            retrieved private key component. Use libspdm_asym_free() function to
 *                            free the resource.
 *
 * @retval  true   Private key was retrieved successfully.
 * @retval  false  Invalid PEM key data or incorrect password.
 **/
bool libspdm_req_pqc_asym_get_private_key_from_pem(uint32_t req_pqc_asym_alg,
                                                   const uint8_t *pem_data,
                                                   size_t pem_size,
                                                   const char *password,
                                                   void **context)
{
    return libspdm_pqc_asym_get_private_key_from_pem (
        req_pqc_asym_alg,
        pem_data, pem_size,
        password, context);
}

size_t libspdm_get_pqc_aysm_nid(uint32_t pqc_asym_algo)
{
    switch (pqc_asym_algo)
    {
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44:
        return LIBSPDM_CRYPTO_NID_ML_DSA_44;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65:
        return LIBSPDM_CRYPTO_NID_ML_DSA_65;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87:
        return LIBSPDM_CRYPTO_NID_ML_DSA_87;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_128S:
        return LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_128S;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_128S:
        return LIBSPDM_CRYPTO_NID_SLH_DSA_SHAKE_128S;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_128F:
        return LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_128F;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_128F:
        return LIBSPDM_CRYPTO_NID_SLH_DSA_SHAKE_128F;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_192S:
        return LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_192S;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_192S:
        return LIBSPDM_CRYPTO_NID_SLH_DSA_SHAKE_192S;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_192F:
        return LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_192F;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_192F:
        return LIBSPDM_CRYPTO_NID_SLH_DSA_SHAKE_192F;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_256S:
        return LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_256S;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_256S:
        return LIBSPDM_CRYPTO_NID_SLH_DSA_SHAKE_256S;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_256F:
        return LIBSPDM_CRYPTO_NID_SLH_DSA_SHA2_256F;
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_256F:
        return LIBSPDM_CRYPTO_NID_SLH_DSA_SHAKE_256F;
    default:
        return LIBSPDM_CRYPTO_NID_NULL;
    }
}

#define LIBSPDM_PEM_BEGIN "-----BEGIN "
#define LIBSPDM_PEM_END "-----END "
#define LIBSPDM_PEM_DASHES "-----"

static bool libspdm_pem_starts_with(const uint8_t *data, size_t size, const char *str,
                                    size_t str_size)
{
    size_t index;

    if (size < str_size) {
        return false;
    }
    for (index = 0; index < str_size; index++) {
        if (data[index] != (uint8_t)str[index]) {
            return false;
        }
    }
    return true;
}

/* Return the offset of the first str at or after start, or size if there is none. */
static size_t libspdm_pem_find(const uint8_t *data, size_t size, size_t start, const char *str,
                               size_t str_size)
{
    size_t index;

    for (index = start; (index < size) && (size - index >= str_size); index++) {
        if (libspdm_pem_starts_with(data + index, size - index, str, str_size)) {
            return index;
        }
    }
    return size;
}

/* Split two concatenated PEM blocks. The first one is followed by the second one. */
static bool libspdm_split_dual_pem(const uint8_t *pem_data, size_t pem_size,
                                   size_t *first_size, size_t *second_size)
{
    size_t end;

    if (!libspdm_pem_starts_with(pem_data, pem_size, LIBSPDM_PEM_BEGIN,
                                 sizeof(LIBSPDM_PEM_BEGIN) - 1)) {
        return false;
    }
    /* The first block ends with the closing dashes of its END line. */
    end = libspdm_pem_find(pem_data, pem_size, 0, LIBSPDM_PEM_END,
                           sizeof(LIBSPDM_PEM_END) - 1);
    if (end >= pem_size) {
        return false;
    }
    end = libspdm_pem_find(pem_data, pem_size, end + sizeof(LIBSPDM_PEM_END) - 1,
                           LIBSPDM_PEM_DASHES, sizeof(LIBSPDM_PEM_DASHES) - 1);
    if (end >= pem_size) {
        return false;
    }
    end += sizeof(LIBSPDM_PEM_DASHES) - 1;
    while ((end < pem_size) && ((pem_data[end] == '\r') || (pem_data[end] == '\n'))) {
        end++;
    }
    if (!libspdm_pem_starts_with(pem_data + end, pem_size - end, LIBSPDM_PEM_BEGIN,
                                 sizeof(LIBSPDM_PEM_BEGIN) - 1)) {
        return false;
    }
    *first_size = end;
    *second_size = pem_size - end;
    return true;
}

/* The PQC component of a hybrid asymmetric algorithm is ML-DSA-87. */
static bool libspdm_get_hybrid_component_algo(uint32_t hybrid_asym_algo,
                                              uint32_t *pqc_asym_algo, uint32_t *base_asym_algo)
{
    *pqc_asym_algo = SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87;
    switch (hybrid_asym_algo) {
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_ECDSA_P384:
        *base_asym_algo = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384;
        return true;
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_ED448:
        *base_asym_algo = SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED448;
        return true;
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_RSA3072_PSS:
        *base_asym_algo = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_3072;
        return true;
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_RSA4096_PSS:
        *base_asym_algo = SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_4096;
        return true;
    default:
        *pqc_asym_algo = 0;
        *base_asym_algo = 0;
        return false;
    }
}

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT
static size_t libspdm_ext_get_hybrid_composite_nid(uint32_t hybrid_asym_algo)
{
    switch (hybrid_asym_algo)
    {
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_ECDSA_P384:
        return LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_ECDSA_P384;
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_ED448:
        return LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_ED448;
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_RSA3072_PSS:
        return LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_RSA3072_PSS;
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_RSA4096_PSS:
        return LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_RSA4096_PSS;
    default:
        return LIBSPDM_CRYPTO_NID_NULL;
    }
}
#endif /* LIBSPDM_HYBRID_COMPOSITE_SUPPORT */

/**
 * Retrieve the Private key from the password-protected PEM key data of a hybrid asymmetric
 * algorithm. The PEM data is the PEM of the PQC private key followed by the PEM of the traditional
 * private key.
 *
 * @param  hybrid_asym_algo   SPDM hybrid_asym_algo
 * @param  pem_data           Pointer to the PEM-encoded key data to be retrieved.
 * @param  pem_size           Size of the PEM key data in bytes.
 * @param  password           NULL-terminated passphrase used for encrypted PEM key data.
 * @param  context            The hybrid asymmetric context, which holds the PQC context and the
 *                            traditional context. Use libspdm_hybrid_asym_free() function to free
 *                            the resource.
 *
 * @retval  true   Private key was retrieved successfully.
 * @retval  false  Invalid PEM key data or incorrect password.
 **/
bool libspdm_hybrid_asym_get_private_key_from_pem(uint32_t hybrid_asym_algo,
                                                  const uint8_t *pem_data,
                                                  size_t pem_size,
                                                  const char *password,
                                                  libspdm_hybrid_asym_context_t *context)
{
    uint32_t pqc_asym_algo;
    uint32_t base_asym_algo;
    size_t first_size;
    size_t second_size;
    void *pqc_context;
    void *base_context;

    if (context == NULL) {
        return false;
    }
    context->pqc_context = NULL;
    context->base_context = NULL;
    context->composite_context = NULL;

    if (pem_data == NULL) {
        return false;
    }
    if (!libspdm_split_dual_pem(pem_data, pem_size, &first_size, &second_size)) {
#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT
        /* The PEM data is one composite private key. */
        if (libspdm_ext_get_hybrid_composite_nid(hybrid_asym_algo) != LIBSPDM_CRYPTO_NID_NULL) {
            return libspdm_composite_get_private_key_from_pem(pem_data, pem_size, password,
                                                              &context->composite_context);
        }
#endif
        return false;
    }
    if (!libspdm_get_hybrid_component_algo(hybrid_asym_algo, &pqc_asym_algo, &base_asym_algo)) {
        return false;
    }

    pqc_context = NULL;
    base_context = NULL;
    if (!libspdm_pqc_asym_get_private_key_from_pem(pqc_asym_algo, pem_data, first_size,
                                                   password, &pqc_context)) {
        return false;
    }
    if (!libspdm_asym_get_private_key_from_pem(base_asym_algo, pem_data + first_size,
                                               second_size, password, &base_context)) {
#if LIBSPDM_ML_DSA_SUPPORT
        libspdm_mldsa_free(pqc_context);
#endif
        return false;
    }
    context->pqc_context = pqc_context;
    context->base_context = base_context;
    return true;
}

/**
 * Retrieve the Private key from the password-protected PEM key data of a hybrid asymmetric
 * algorithm. The PEM data is the PEM of the PQC private key followed by the PEM of the traditional
 * private key.
 *
 * @param  req_hybrid_asym_alg   SPDM req_hybrid_asym_alg
 * @param  pem_data              Pointer to the PEM-encoded key data to be retrieved.
 * @param  pem_size              Size of the PEM key data in bytes.
 * @param  password              NULL-terminated passphrase used for encrypted PEM key data.
 * @param  context               The hybrid asymmetric context, which holds the PQC context and
 *                               the traditional context. Use libspdm_req_hybrid_asym_free()
 *                               function to free the resource.
 *
 * @retval  true   Private key was retrieved successfully.
 * @retval  false  Invalid PEM key data or incorrect password.
 **/
bool libspdm_req_hybrid_asym_get_private_key_from_pem(uint32_t req_hybrid_asym_alg,
                                                      const uint8_t *pem_data,
                                                      size_t pem_size,
                                                      const char *password,
                                                      libspdm_hybrid_asym_context_t *context)
{
    return libspdm_hybrid_asym_get_private_key_from_pem(req_hybrid_asym_alg, pem_data, pem_size,
                                                        password, context);
}
