/**
 *  Copyright Notice:
 *  Copyright 2025-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_crypt_lib.h"
#include "library/spdm_common_lib.h"

uint32_t libspdm_get_pqc_asym_signature_size(uint32_t pqc_asym_algo)
{
    switch (pqc_asym_algo) {
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44:
#if LIBSPDM_ML_DSA_44_SUPPORT
        return 2420;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65:
#if LIBSPDM_ML_DSA_65_SUPPORT
        return 3309;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87:
#if LIBSPDM_ML_DSA_87_SUPPORT
        return 4627;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_128S:
#if LIBSPDM_SLH_DSA_SHA2_128S_SUPPORT
        return 7856;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_128S:
#if LIBSPDM_SLH_DSA_SHAKE_128S_SUPPORT
        return 7856;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_128F:
#if LIBSPDM_SLH_DSA_SHA2_128F_SUPPORT
        return 17088;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_128F:
#if LIBSPDM_SLH_DSA_SHAKE_128F_SUPPORT
        return 17088;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_192S:
#if LIBSPDM_SLH_DSA_SHA2_192S_SUPPORT
        return 16224;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_192S:
#if LIBSPDM_SLH_DSA_SHAKE_192S_SUPPORT
        return 16224;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_192F:
#if LIBSPDM_SLH_DSA_SHA2_192F_SUPPORT
        return 35664;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_192F:
#if LIBSPDM_SLH_DSA_SHAKE_192F_SUPPORT
        return 35664;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_256S:
#if LIBSPDM_SLH_DSA_SHA2_256S_SUPPORT
        return 29792;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_256S:
#if LIBSPDM_SLH_DSA_SHAKE_256S_SUPPORT
        return 29792;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHA2_256F:
#if LIBSPDM_SLH_DSA_SHA2_256F_SUPPORT
        return 49856;
#else
        return 0;
#endif
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_SLH_DSA_SHAKE_256F:
#if LIBSPDM_SLH_DSA_SHAKE_256F_SUPPORT
        return 49856;
#else
        return 0;
#endif
    default:
        return 0;
    }
}

#if LIBSPDM_CERT_PARSE_SUPPORT
bool libspdm_pqc_asym_get_public_key_from_x509(uint32_t pqc_asym_algo,
                                               const uint8_t *cert,
                                               size_t cert_size,
                                               void **context)
{
    switch (pqc_asym_algo) {
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87:
#if LIBSPDM_ML_DSA_SUPPORT
        return libspdm_mldsa_get_public_key_from_x509(cert, cert_size, context);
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
        return libspdm_slhdsa_get_public_key_from_x509(cert, cert_size, context);
#else
        LIBSPDM_ASSERT(false);
        return false;
#endif
    default:
        LIBSPDM_ASSERT(false);
        return false;
    }
}
#endif /* LIBSPDM_CERT_PARSE_SUPPORT */

bool libspdm_pqc_asym_get_public_key_from_der(uint32_t pqc_asym_algo,
                                              const uint8_t *der_data,
                                              size_t der_size,
                                              void **context)
{
    switch (pqc_asym_algo) {
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87:
#if LIBSPDM_ML_DSA_SUPPORT
        return libspdm_mldsa_get_public_key_from_der(der_data, der_size, context);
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
        return libspdm_slhdsa_get_public_key_from_der(der_data, der_size, context);
#else
        LIBSPDM_ASSERT(false);
        return false;
#endif
    default:
        LIBSPDM_ASSERT(false);
        return false;
    }
}

void libspdm_pqc_asym_free(uint32_t pqc_asym_algo, void *context)
{
    if (context == NULL) {
        return;
    }
    switch (pqc_asym_algo) {
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87:
#if LIBSPDM_ML_DSA_SUPPORT
        libspdm_mldsa_free(context);
#else
        LIBSPDM_ASSERT(false);
#endif
        break;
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
        libspdm_slhdsa_free(context);
#else
        LIBSPDM_ASSERT(false);
#endif
        break;
    default:
        LIBSPDM_ASSERT(false);
        break;
    }
    return;
}

static bool libspdm_pqc_asym_sign_wrap (
    void *context, uint32_t pqc_asym_algo,
    const uint8_t *param, size_t param_size,
    const uint8_t *message, size_t message_size,
    uint8_t *signature, size_t *sig_size)
{
    switch (pqc_asym_algo) {
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87:
#if LIBSPDM_ML_DSA_SUPPORT
        return libspdm_mldsa_sign(context,
                                  param, param_size,
                                  message, message_size,
                                  signature, sig_size);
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
        return libspdm_slhdsa_sign(context,
                                   param, param_size,
                                   message, message_size,
                                   signature, sig_size);
#else
        LIBSPDM_ASSERT(false);
        return false;
#endif
    default:
        LIBSPDM_ASSERT(false);
        return false;
    }
}

static bool libspdm_pqc_asym_verify_wrap(
    void *context, uint32_t pqc_asym_algo,
    const uint8_t *param, size_t param_size,
    const uint8_t *message, size_t message_size,
    const uint8_t *signature, size_t sig_size)
{
    switch (pqc_asym_algo) {
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_44:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_65:
    case SPDM_ALGORITHMS_PQC_ASYM_ALGO_ML_DSA_87:
#if LIBSPDM_ML_DSA_SUPPORT
        return libspdm_mldsa_verify(context,
                                    param, param_size,
                                    message, message_size,
                                    signature, sig_size);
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
        return libspdm_slhdsa_verify(context,
                                     param, param_size,
                                     message, message_size,
                                     signature, sig_size);
#else
        LIBSPDM_ASSERT(false);
        return false;
#endif
    default:
        LIBSPDM_ASSERT(false);
        return false;
    }
}

bool libspdm_pqc_asym_verify(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t pqc_asym_algo, uint32_t base_hash_algo,
    void *context,
    const uint8_t *message, size_t message_size,
    const uint8_t *signature, size_t sig_size)
{
    size_t hash_size;
    bool result;
    uint8_t spdm12_signing_context_with_hash[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE +
                                             LIBSPDM_MAX_HASH_SIZE];
    const void *param;
    size_t param_size;

    param = libspdm_get_signing_context_string (spdm_version, op_code, false, &param_size);

    libspdm_create_signing_context (spdm_version, op_code, false,
                                    spdm12_signing_context_with_hash);
    hash_size = libspdm_get_hash_size(base_hash_algo);
    result = libspdm_hash_all(base_hash_algo, message, message_size,
                              &spdm12_signing_context_with_hash[
                                  SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE]);
    if (!result) {
        return false;
    }

    /* re-assign message and message_size for signing */
    message = spdm12_signing_context_with_hash;
    message_size = SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE + hash_size;

    result = libspdm_pqc_asym_verify_wrap(context, pqc_asym_algo,
                                          param, param_size,
                                          message, message_size,
                                          signature, sig_size);
    return result;
}

bool libspdm_pqc_asym_verify_hash(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t pqc_asym_algo, uint32_t base_hash_algo, void *context,
    const uint8_t *message_hash, size_t hash_size,
    const uint8_t *signature, size_t sig_size)
{
    uint8_t *message;
    size_t message_size;
    uint8_t spdm12_signing_context_with_hash[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE +
                                             LIBSPDM_MAX_HASH_SIZE];
    const void *param;
    size_t param_size;

    LIBSPDM_ASSERT (hash_size == libspdm_get_hash_size(base_hash_algo));

    param = libspdm_get_signing_context_string (spdm_version, op_code, false, &param_size);

    libspdm_create_signing_context (spdm_version, op_code, false,
                                    spdm12_signing_context_with_hash);
    libspdm_copy_mem(&spdm12_signing_context_with_hash[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE],
                     sizeof(spdm12_signing_context_with_hash) -
                     SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE,
                     message_hash, hash_size);

    /* assign message and message_size for signing */
    message = spdm12_signing_context_with_hash;
    message_size = SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE + hash_size;

    return libspdm_pqc_asym_verify_wrap(context, pqc_asym_algo,
                                        param, param_size,
                                        message, message_size,
                                        signature, sig_size);
}

bool libspdm_pqc_asym_sign(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t pqc_asym_algo, uint32_t base_hash_algo,
    void *context, const uint8_t *message,
    size_t message_size, uint8_t *signature,
    size_t *sig_size)
{
    size_t hash_size;
    bool result;
    uint8_t spdm12_signing_context_with_hash[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE +
                                             LIBSPDM_MAX_HASH_SIZE];
    const void *param;
    size_t param_size;

    param = libspdm_get_signing_context_string (spdm_version, op_code, false, &param_size);

    libspdm_create_signing_context (spdm_version, op_code, false,
                                    spdm12_signing_context_with_hash);
    hash_size = libspdm_get_hash_size(base_hash_algo);
    result = libspdm_hash_all(base_hash_algo, message, message_size,
                              &spdm12_signing_context_with_hash[
                                  SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE]);
    if (!result) {
        return false;
    }

    /* re-assign message and message_size for signing */
    message = spdm12_signing_context_with_hash;
    message_size = SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE + hash_size;

    return libspdm_pqc_asym_sign_wrap(context, pqc_asym_algo,
                                      param, param_size,
                                      message, message_size,
                                      signature, sig_size);
}

bool libspdm_pqc_asym_sign_hash(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t pqc_asym_algo, uint32_t base_hash_algo,
    void *context, const uint8_t *message_hash,
    size_t hash_size, uint8_t *signature,
    size_t *sig_size)
{
    uint8_t *message;
    size_t message_size;
    uint8_t spdm12_signing_context_with_hash[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE +
                                             LIBSPDM_MAX_HASH_SIZE];
    const void *param;
    size_t param_size;

    LIBSPDM_ASSERT (hash_size == libspdm_get_hash_size(base_hash_algo));

    param = libspdm_get_signing_context_string (spdm_version, op_code, false, &param_size);

    libspdm_create_signing_context (spdm_version, op_code, false,
                                    spdm12_signing_context_with_hash);
    libspdm_copy_mem(&spdm12_signing_context_with_hash[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE],
                     sizeof(spdm12_signing_context_with_hash) -
                     SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE,
                     message_hash, hash_size);

    /* assign message and message_size for signing */
    message = spdm12_signing_context_with_hash;
    message_size = SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE + hash_size;

    return libspdm_pqc_asym_sign_wrap(context, pqc_asym_algo,
                                      param, param_size,
                                      message, message_size,
                                      signature, sig_size);

}

uint32_t libspdm_get_req_pqc_asym_signature_size(uint32_t req_pqc_asym_alg)
{
    return libspdm_get_pqc_asym_signature_size(req_pqc_asym_alg);
}

#if LIBSPDM_CERT_PARSE_SUPPORT
bool libspdm_req_pqc_asym_get_public_key_from_x509(uint32_t pqc_asym_algo,
                                                   const uint8_t *cert,
                                                   size_t cert_size,
                                                   void **context)
{
    return libspdm_pqc_asym_get_public_key_from_x509(
        pqc_asym_algo, cert, cert_size, context);
}
#endif /* LIBSPDM_CERT_PARSE_SUPPORT */

bool libspdm_req_pqc_asym_get_public_key_from_der(uint32_t req_pqc_asym_alg,
                                                  const uint8_t *der_data,
                                                  size_t der_size,
                                                  void **context)
{
    return libspdm_pqc_asym_get_public_key_from_der(
        req_pqc_asym_alg, der_data, der_size, context);
}

void libspdm_req_pqc_asym_free(uint32_t req_pqc_asym_alg, void *context)
{
    libspdm_pqc_asym_free(req_pqc_asym_alg, context);
}

bool libspdm_req_pqc_asym_verify(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t req_pqc_asym_alg,
    uint32_t base_hash_algo, void *context,
    const uint8_t *message, size_t message_size,
    const uint8_t *signature, size_t sig_size)
{
    size_t hash_size;
    bool result;
    uint8_t spdm12_signing_context_with_hash[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE +
                                             LIBSPDM_MAX_HASH_SIZE];
    const void *param;
    size_t param_size;

    param = libspdm_get_signing_context_string (spdm_version, op_code, true, &param_size);

    libspdm_create_signing_context (spdm_version, op_code, true,
                                    spdm12_signing_context_with_hash);
    hash_size = libspdm_get_hash_size(base_hash_algo);
    result = libspdm_hash_all(base_hash_algo, message, message_size,
                              &spdm12_signing_context_with_hash[
                                  SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE]);
    if (!result) {
        return false;
    }

    /* re-assign message and message_size for signing */
    message = spdm12_signing_context_with_hash;
    message_size = SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE + hash_size;
    result = libspdm_pqc_asym_verify_wrap(context, req_pqc_asym_alg,
                                          param, param_size,
                                          message, message_size,
                                          signature, sig_size);

    return result;
}

bool libspdm_req_pqc_asym_verify_hash(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t req_pqc_asym_alg,
    uint32_t base_hash_algo, void *context,
    const uint8_t *message_hash, size_t hash_size,
    const uint8_t *signature, size_t sig_size)
{
    uint8_t *message;
    size_t message_size;
    uint8_t spdm12_signing_context_with_hash[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE +
                                             LIBSPDM_MAX_HASH_SIZE];
    const void *param;
    size_t param_size;

    LIBSPDM_ASSERT (hash_size == libspdm_get_hash_size(base_hash_algo));

    param = libspdm_get_signing_context_string (spdm_version, op_code, true, &param_size);

    libspdm_create_signing_context (spdm_version, op_code, true,
                                    spdm12_signing_context_with_hash);
    libspdm_copy_mem(&spdm12_signing_context_with_hash[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE],
                     sizeof(spdm12_signing_context_with_hash) -
                     SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE,
                     message_hash, hash_size);

    /* assign message and message_size for signing */
    message = spdm12_signing_context_with_hash;
    message_size = SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE + hash_size;

    return libspdm_pqc_asym_verify_wrap(context, req_pqc_asym_alg,
                                        param, param_size,
                                        message, message_size,
                                        signature, sig_size);
}

bool libspdm_req_pqc_asym_sign(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t req_pqc_asym_alg,
    uint32_t base_hash_algo, void *context,
    const uint8_t *message, size_t message_size,
    uint8_t *signature, size_t *sig_size)
{
    size_t hash_size;
    bool result;
    uint8_t spdm12_signing_context_with_hash[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE +
                                             LIBSPDM_MAX_HASH_SIZE];
    const void *param;
    size_t param_size;

    param = libspdm_get_signing_context_string (spdm_version, op_code, true, &param_size);

    libspdm_create_signing_context (spdm_version, op_code, true,
                                    spdm12_signing_context_with_hash);
    hash_size = libspdm_get_hash_size(base_hash_algo);
    result = libspdm_hash_all(base_hash_algo, message, message_size,
                              &spdm12_signing_context_with_hash[
                                  SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE]);
    if (!result) {
        return false;
    }

    /* re-assign message and message_size for signing */
    message = spdm12_signing_context_with_hash;
    message_size = SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE + hash_size;

    return libspdm_pqc_asym_sign_wrap(context, req_pqc_asym_alg,
                                      param, param_size,
                                      message, message_size,
                                      signature, sig_size);
}

bool libspdm_req_pqc_asym_sign_hash(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t req_pqc_asym_alg,
    uint32_t base_hash_algo, void *context,
    const uint8_t *message_hash, size_t hash_size,
    uint8_t *signature, size_t *sig_size)
{
    uint8_t *message;
    size_t message_size;
    uint8_t spdm12_signing_context_with_hash[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE +
                                             LIBSPDM_MAX_HASH_SIZE];
    const void *param;
    size_t param_size;

    LIBSPDM_ASSERT (hash_size == libspdm_get_hash_size(base_hash_algo));

    param = libspdm_get_signing_context_string (spdm_version, op_code, true, &param_size);

    libspdm_create_signing_context (spdm_version, op_code, true,
                                    spdm12_signing_context_with_hash);
    libspdm_copy_mem(&spdm12_signing_context_with_hash[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE],
                     sizeof(spdm12_signing_context_with_hash) -
                     SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE,
                     message_hash, hash_size);

    /* assign message and message_size for signing */
    message = spdm12_signing_context_with_hash;
    message_size = SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE + hash_size;

    return libspdm_pqc_asym_sign_wrap(context, req_pqc_asym_alg,
                                      param, param_size,
                                      message, message_size,
                                      signature, sig_size);
}

uint32_t libspdm_get_hybrid_asym_signature_size(uint32_t hybrid_asym_algo)
{
    uint32_t pqc_asym_algo;
    uint32_t base_asym_algo;
    uint32_t pqc_size;
    uint32_t base_size;

    if (!libspdm_get_hybrid_asym_component_algo(hybrid_asym_algo, &pqc_asym_algo,
                                                &base_asym_algo)) {
        return 0;
    }
    pqc_size = libspdm_get_pqc_asym_signature_size(pqc_asym_algo);
    base_size = libspdm_get_asym_signature_size(base_asym_algo);
    if ((pqc_size == 0) || (base_size == 0)) {
        return 0;
    }
    return pqc_size + base_size;
}

uint32_t libspdm_get_req_hybrid_asym_signature_size(uint32_t req_hybrid_asym_alg)
{
    return libspdm_get_hybrid_asym_signature_size(req_hybrid_asym_alg);
}

bool libspdm_hybrid_asym_new(uint32_t hybrid_asym_algo, void *pqc_context, void *base_context,
                             libspdm_hybrid_asym_context_t *context)
{
    uint32_t pqc_asym_algo;
    uint32_t base_asym_algo;

    if ((pqc_context == NULL) || (base_context == NULL) ||
        !libspdm_get_hybrid_asym_component_algo(hybrid_asym_algo, &pqc_asym_algo,
                                                &base_asym_algo)) {
        return false;
    }
    context->pqc_context = pqc_context;
    context->base_context = base_context;
    return true;
}

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT
/* The composite algorithm of a hybrid asymmetric algorithm. The signature size of a composite
 * algorithm is the one of the hybrid asymmetric algorithm that has two certificate chains: the
 * ML-DSA-87 signature followed by the signature of the traditional algorithm in SPDM, which is
 * r || s for ECDSA. */
size_t libspdm_get_hybrid_composite_nid(uint32_t hybrid_asym_algo)
{
    uint32_t pqc_asym_algo;
    uint32_t base_asym_algo;

    /* An algorithm that is not enabled has no component. */
    if (!libspdm_get_hybrid_asym_component_algo(hybrid_asym_algo, &pqc_asym_algo,
                                                &base_asym_algo)) {
        return 0;
    }
    switch (hybrid_asym_algo) {
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_ECDSA_P384:
        return LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_ECDSA_P384;
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_ED448:
        return LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_ED448;
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_RSA3072_PSS:
        return LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_RSA3072_PSS;
    case SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_RSA4096_PSS:
        return LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_RSA4096_PSS;
    default:
        return 0;
    }
}

/* Retrieve the composite public key of a certificate, or of a SubjectPublicKeyInfo. */
static bool libspdm_hybrid_asym_composite_get_public_key(
    bool is_cert, uint32_t hybrid_asym_algo,
    const uint8_t *data, size_t data_size, libspdm_hybrid_asym_context_t *context)
{
    size_t nid;

    nid = libspdm_get_hybrid_composite_nid(hybrid_asym_algo);
    if (nid == 0) {
        return false;
    }
    if (is_cert) {
#if LIBSPDM_CERT_PARSE_SUPPORT
        return libspdm_composite_get_public_key_from_x509(data, data_size,
                                                          &context->composite_context);
#else
        return false;
#endif
    }
    return libspdm_composite_get_public_key_from_der(data, data_size,
                                                     &context->composite_context);
}

/* Prepare the signing context string, and the message of the signature. The message is the SPDM
 * signing context followed by the hash of the message, as the PQC algorithms do. */
static bool libspdm_hybrid_asym_composite_prepare(
    bool is_req, bool is_hash,
    spdm_version_number_t spdm_version, uint8_t op_code, uint32_t base_hash_algo,
    const uint8_t *message, size_t message_size,
    uint8_t *signing_message, size_t *signing_message_size,
    const void **param, size_t *param_size)
{
    size_t hash_size;

    hash_size = libspdm_get_hash_size(base_hash_algo);
    if (hash_size == 0) {
        return false;
    }
    *param = libspdm_get_signing_context_string(spdm_version, op_code, is_req, param_size);
    libspdm_create_signing_context(spdm_version, op_code, is_req, signing_message);
    if (is_hash) {
        if (message_size != hash_size) {
            return false;
        }
        libspdm_copy_mem(&signing_message[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE], hash_size,
                         message, hash_size);
    } else if (!libspdm_hash_all(base_hash_algo, message, message_size,
                                 &signing_message[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE])) {
        return false;
    }
    *signing_message_size = SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE + hash_size;
    return true;
}

/* The signature is the composite signature, which has the size of the hybrid asymmetric
 * algorithm. */
static bool libspdm_hybrid_asym_composite_verify(
    bool is_req, bool is_hash,
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t hybrid_asym_algo, uint32_t base_hash_algo,
    libspdm_hybrid_asym_context_t *context,
    const uint8_t *message, size_t message_size,
    const uint8_t *signature, size_t sig_size)
{
    uint8_t signing_message[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE + LIBSPDM_MAX_HASH_SIZE];
    size_t signing_message_size;
    const void *param;
    size_t param_size;

    if (sig_size != libspdm_get_hybrid_asym_signature_size(hybrid_asym_algo)) {
        return false;
    }
    if (!libspdm_hybrid_asym_composite_prepare(
            is_req, is_hash, spdm_version, op_code, base_hash_algo, message, message_size,
            signing_message, &signing_message_size, &param, &param_size)) {
        return false;
    }
    return libspdm_composite_verify(context->composite_context, param, param_size,
                                    signing_message, signing_message_size, signature, sig_size);
}

/* The signature is the composite signature, and it has the size of the hybrid asymmetric
 * algorithm. */
static bool libspdm_hybrid_asym_composite_sign(
    bool is_req, bool is_hash,
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t hybrid_asym_algo, uint32_t base_hash_algo,
    libspdm_hybrid_asym_context_t *context,
    const uint8_t *message, size_t message_size,
    uint8_t *signature, size_t *sig_size)
{
    uint8_t signing_message[SPDM_VERSION_1_2_SIGNING_CONTEXT_SIZE + LIBSPDM_MAX_HASH_SIZE];
    size_t signing_message_size;
    const void *param;
    size_t param_size;
    size_t total_size;

    total_size = libspdm_get_hybrid_asym_signature_size(hybrid_asym_algo);
    if (total_size == 0) {
        return false;
    }
    if (*sig_size < total_size) {
        *sig_size = total_size;
        return false;
    }
    if (!libspdm_hybrid_asym_composite_prepare(
            is_req, is_hash, spdm_version, op_code, base_hash_algo, message, message_size,
            signing_message, &signing_message_size, &param, &param_size)) {
        return false;
    }
    *sig_size = total_size;
    return libspdm_composite_sign(context->composite_context, param, param_size,
                                  signing_message, signing_message_size, signature, sig_size);
}
#endif /* LIBSPDM_HYBRID_COMPOSITE_SUPPORT */

static void libspdm_hybrid_asym_free_internal(bool is_req, uint32_t hybrid_asym_algo,
                                              libspdm_hybrid_asym_context_t *context)
{
    uint32_t pqc_asym_algo;
    uint32_t base_asym_algo;

    if (context == NULL) {
        return;
    }
    if ((context->pqc_context == NULL) && (context->base_context == NULL) &&
        (context->composite_context == NULL)) {
        return;
    }
#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT
    /* The context is one composite key, or the PQC key and the traditional key. */
    if (context->composite_context != NULL) {
        libspdm_composite_free(context->composite_context);
        context->pqc_context = NULL;
        context->base_context = NULL;
        context->composite_context = NULL;
        return;
    }
#endif
    if (libspdm_get_hybrid_asym_component_algo(hybrid_asym_algo, &pqc_asym_algo,
                                               &base_asym_algo)) {
        if (is_req) {
            libspdm_req_pqc_asym_free(pqc_asym_algo, context->pqc_context);
            libspdm_req_asym_free((uint16_t)base_asym_algo, context->base_context);
        } else {
            libspdm_pqc_asym_free(pqc_asym_algo, context->pqc_context);
            libspdm_asym_free(base_asym_algo, context->base_context);
        }
    } else {
        LIBSPDM_ASSERT(false);
    }
    context->pqc_context = NULL;
    context->base_context = NULL;
    context->composite_context = NULL;
}

void libspdm_hybrid_asym_free(uint32_t hybrid_asym_algo,
                              libspdm_hybrid_asym_context_t *context)
{
    libspdm_hybrid_asym_free_internal(false, hybrid_asym_algo, context);
}

void libspdm_req_hybrid_asym_free(uint32_t req_hybrid_asym_alg,
                                  libspdm_hybrid_asym_context_t *context)
{
    libspdm_hybrid_asym_free_internal(true, req_hybrid_asym_alg, context);
}

/* The data is the PQC component followed by the traditional component. */
static bool libspdm_hybrid_asym_get_public_key_internal(
    bool is_req, bool is_cert, uint32_t hybrid_asym_algo,
    const uint8_t *data, size_t data_size, libspdm_hybrid_asym_context_t *context)
{
    uint32_t pqc_asym_algo;
    uint32_t base_asym_algo;
    size_t first_size;
    size_t second_size;
    void *pqc_context;
    void *base_context;
    bool result;

    context->pqc_context = NULL;
    context->base_context = NULL;
    context->composite_context = NULL;
#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT
    /* The data is one composite certificate or public key, or two of them. */
    if (!libspdm_split_dual_public_key(data, data_size, &first_size, &second_size)) {
        return libspdm_hybrid_asym_composite_get_public_key(is_cert, hybrid_asym_algo, data,
                                                            data_size, context);
    }
#endif
    if (!libspdm_get_hybrid_asym_component_algo(hybrid_asym_algo, &pqc_asym_algo,
                                                &base_asym_algo) ||
        !libspdm_split_dual_public_key(data, data_size, &first_size, &second_size)) {
        return false;
    }

    pqc_context = NULL;
    base_context = NULL;
    if (is_cert) {
#if LIBSPDM_CERT_PARSE_SUPPORT
        if (is_req) {
            result = libspdm_req_pqc_asym_get_public_key_from_x509(
                         pqc_asym_algo, data, first_size, &pqc_context) &&
                     libspdm_req_asym_get_public_key_from_x509(
                         (uint16_t)base_asym_algo, data + first_size, second_size,
                         &base_context);
        } else {
            result = libspdm_pqc_asym_get_public_key_from_x509(
                         pqc_asym_algo, data, first_size, &pqc_context) &&
                     libspdm_asym_get_public_key_from_x509(
                         base_asym_algo, data + first_size, second_size, &base_context);
        }
#else
        result = false;
#endif
    } else {
        if (is_req) {
            result = libspdm_req_pqc_asym_get_public_key_from_der(
                         pqc_asym_algo, data, first_size, &pqc_context) &&
                     libspdm_req_asym_get_public_key_from_der(
                         (uint16_t)base_asym_algo, data + first_size, second_size,
                         &base_context);
        } else {
            result = libspdm_pqc_asym_get_public_key_from_der(
                         pqc_asym_algo, data, first_size, &pqc_context) &&
                     libspdm_asym_get_public_key_from_der(
                         base_asym_algo, data + first_size, second_size, &base_context);
        }
    }

    if (result) {
        context->pqc_context = pqc_context;
        context->base_context = base_context;
        return true;
    }

    /* Release the component that was retrieved. */
    if (is_req) {
        libspdm_req_pqc_asym_free(pqc_asym_algo, pqc_context);
        libspdm_req_asym_free((uint16_t)base_asym_algo, base_context);
    } else {
        libspdm_pqc_asym_free(pqc_asym_algo, pqc_context);
        libspdm_asym_free(base_asym_algo, base_context);
    }
    return false;
}

#if LIBSPDM_CERT_PARSE_SUPPORT
bool libspdm_hybrid_asym_get_public_key_from_x509(uint32_t hybrid_asym_algo,
                                                  const uint8_t *cert,
                                                  size_t cert_size,
                                                  libspdm_hybrid_asym_context_t *context)
{
    return libspdm_hybrid_asym_get_public_key_internal(false, true, hybrid_asym_algo,
                                                       cert, cert_size, context);
}

bool libspdm_req_hybrid_asym_get_public_key_from_x509(uint32_t req_hybrid_asym_alg,
                                                      const uint8_t *cert,
                                                      size_t cert_size,
                                                      libspdm_hybrid_asym_context_t *context)
{
    return libspdm_hybrid_asym_get_public_key_internal(true, true, req_hybrid_asym_alg,
                                                       cert, cert_size, context);
}
#endif /* LIBSPDM_CERT_PARSE_SUPPORT */

bool libspdm_hybrid_asym_get_public_key_from_der(uint32_t hybrid_asym_algo,
                                                 const uint8_t *der_data,
                                                 size_t der_size,
                                                 libspdm_hybrid_asym_context_t *context)
{
    return libspdm_hybrid_asym_get_public_key_internal(false, false, hybrid_asym_algo,
                                                       der_data, der_size, context);
}

bool libspdm_req_hybrid_asym_get_public_key_from_der(uint32_t req_hybrid_asym_alg,
                                                     const uint8_t *der_data,
                                                     size_t der_size,
                                                     libspdm_hybrid_asym_context_t *context)
{
    return libspdm_hybrid_asym_get_public_key_internal(true, false, req_hybrid_asym_alg,
                                                       der_data, der_size, context);
}

/* The signature is the PQC signature followed by the traditional signature, and both of them shall
 * be valid. */
static bool libspdm_hybrid_asym_verify_internal(
    bool is_req, bool is_hash,
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t hybrid_asym_algo, uint32_t base_hash_algo,
    libspdm_hybrid_asym_context_t *context,
    const uint8_t *message, size_t message_size,
    const uint8_t *signature, size_t sig_size)
{
    uint32_t pqc_asym_algo;
    uint32_t base_asym_algo;
    size_t pqc_sig_size;

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT
    /* The key is one composite key, or the PQC key and the traditional key. */
    if ((context != NULL) && (context->composite_context != NULL)) {
        return libspdm_hybrid_asym_composite_verify(
            is_req, is_hash, spdm_version, op_code, hybrid_asym_algo, base_hash_algo, context,
            message, message_size, signature, sig_size);
    }
#endif
    if ((context == NULL) ||
        !libspdm_get_hybrid_asym_component_algo(hybrid_asym_algo, &pqc_asym_algo,
                                                &base_asym_algo)) {
        return false;
    }
    pqc_sig_size = libspdm_get_pqc_asym_signature_size(pqc_asym_algo);
    if ((pqc_sig_size == 0) ||
        (sig_size != libspdm_get_hybrid_asym_signature_size(hybrid_asym_algo))) {
        return false;
    }

    if (is_req) {
        if (is_hash) {
            return libspdm_req_pqc_asym_verify_hash(
                       spdm_version, op_code, pqc_asym_algo, base_hash_algo,
                       context->pqc_context, message, message_size, signature, pqc_sig_size) &&
                   libspdm_req_asym_verify_hash(
                       spdm_version, op_code, (uint16_t)base_asym_algo, base_hash_algo,
                       context->base_context, message, message_size, signature + pqc_sig_size,
                       sig_size - pqc_sig_size);
        }
        return libspdm_req_pqc_asym_verify(
                   spdm_version, op_code, pqc_asym_algo, base_hash_algo,
                   context->pqc_context, message, message_size, signature, pqc_sig_size) &&
               libspdm_req_asym_verify(
                   spdm_version, op_code, (uint16_t)base_asym_algo, base_hash_algo,
                   context->base_context, message, message_size, signature + pqc_sig_size,
                   sig_size - pqc_sig_size);
    }

    if (is_hash) {
        return libspdm_pqc_asym_verify_hash(
                   spdm_version, op_code, pqc_asym_algo, base_hash_algo,
                   context->pqc_context, message, message_size, signature, pqc_sig_size) &&
               libspdm_asym_verify_hash(
                   spdm_version, op_code, base_asym_algo, base_hash_algo,
                   context->base_context, message, message_size, signature + pqc_sig_size,
                   sig_size - pqc_sig_size);
    }
    return libspdm_pqc_asym_verify(
               spdm_version, op_code, pqc_asym_algo, base_hash_algo,
               context->pqc_context, message, message_size, signature, pqc_sig_size) &&
           libspdm_asym_verify(
               spdm_version, op_code, base_asym_algo, base_hash_algo,
               context->base_context, message, message_size, signature + pqc_sig_size,
               sig_size - pqc_sig_size);
}

bool libspdm_hybrid_asym_verify(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t hybrid_asym_algo, uint32_t base_hash_algo,
    libspdm_hybrid_asym_context_t *context,
    const uint8_t *message, size_t message_size,
    const uint8_t *signature, size_t sig_size)
{
    return libspdm_hybrid_asym_verify_internal(
        false, false, spdm_version, op_code, hybrid_asym_algo, base_hash_algo,
        context, message, message_size, signature, sig_size);
}

bool libspdm_hybrid_asym_verify_hash(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t hybrid_asym_algo, uint32_t base_hash_algo,
    libspdm_hybrid_asym_context_t *context,
    const uint8_t *message_hash, size_t hash_size,
    const uint8_t *signature, size_t sig_size)
{
    return libspdm_hybrid_asym_verify_internal(
        false, true, spdm_version, op_code, hybrid_asym_algo, base_hash_algo,
        context, message_hash, hash_size, signature, sig_size);
}

bool libspdm_req_hybrid_asym_verify(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t req_hybrid_asym_alg, uint32_t base_hash_algo,
    libspdm_hybrid_asym_context_t *context,
    const uint8_t *message, size_t message_size,
    const uint8_t *signature, size_t sig_size)
{
    return libspdm_hybrid_asym_verify_internal(
        true, false, spdm_version, op_code, req_hybrid_asym_alg, base_hash_algo,
        context, message, message_size, signature, sig_size);
}

bool libspdm_req_hybrid_asym_verify_hash(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t req_hybrid_asym_alg, uint32_t base_hash_algo,
    libspdm_hybrid_asym_context_t *context,
    const uint8_t *message_hash, size_t hash_size,
    const uint8_t *signature, size_t sig_size)
{
    return libspdm_hybrid_asym_verify_internal(
        true, true, spdm_version, op_code, req_hybrid_asym_alg, base_hash_algo,
        context, message_hash, hash_size, signature, sig_size);
}

/* The signature is the PQC signature followed by the traditional signature of the same message. */
static bool libspdm_hybrid_asym_sign_internal(
    bool is_req, bool is_hash,
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t hybrid_asym_algo, uint32_t base_hash_algo,
    libspdm_hybrid_asym_context_t *context,
    const uint8_t *message, size_t message_size,
    uint8_t *signature, size_t *sig_size)
{
    uint32_t pqc_asym_algo;
    uint32_t base_asym_algo;
    size_t total_size;
    size_t pqc_sig_size;
    size_t pqc_offset;
    size_t base_sig_size;
    bool result;

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT
    /* The key is one composite key, or the PQC key and the traditional key. */
    if ((context != NULL) && (context->composite_context != NULL)) {
        return libspdm_hybrid_asym_composite_sign(
            is_req, is_hash, spdm_version, op_code, hybrid_asym_algo, base_hash_algo, context,
            message, message_size, signature, sig_size);
    }
#endif
    if ((context == NULL) ||
        !libspdm_get_hybrid_asym_component_algo(hybrid_asym_algo, &pqc_asym_algo,
                                                &base_asym_algo)) {
        return false;
    }
    total_size = libspdm_get_hybrid_asym_signature_size(hybrid_asym_algo);
    pqc_sig_size = libspdm_get_pqc_asym_signature_size(pqc_asym_algo);
    if ((total_size == 0) || (pqc_sig_size == 0)) {
        return false;
    }
    if (*sig_size < total_size) {
        *sig_size = total_size;
        return false;
    }
    pqc_offset = pqc_sig_size;
    base_sig_size = total_size - pqc_sig_size;

    if (is_req) {
        if (is_hash) {
            result = libspdm_req_pqc_asym_sign_hash(
                         spdm_version, op_code, pqc_asym_algo, base_hash_algo,
                         context->pqc_context, message, message_size, signature,
                         &pqc_sig_size) &&
                     libspdm_req_asym_sign_hash(
                         spdm_version, op_code, (uint16_t)base_asym_algo, base_hash_algo,
                         context->base_context, message, message_size,
                         signature + pqc_offset,
                         &base_sig_size);
        } else {
            result = libspdm_req_pqc_asym_sign(
                         spdm_version, op_code, pqc_asym_algo, base_hash_algo,
                         context->pqc_context, message, message_size, signature,
                         &pqc_sig_size) &&
                     libspdm_req_asym_sign(
                         spdm_version, op_code, (uint16_t)base_asym_algo, base_hash_algo,
                         context->base_context, message, message_size,
                         signature + pqc_offset,
                         &base_sig_size);
        }
    } else {
        if (is_hash) {
            result = libspdm_pqc_asym_sign_hash(
                         spdm_version, op_code, pqc_asym_algo, base_hash_algo,
                         context->pqc_context, message, message_size, signature,
                         &pqc_sig_size) &&
                     libspdm_asym_sign_hash(
                         spdm_version, op_code, base_asym_algo, base_hash_algo,
                         context->base_context, message, message_size,
                         signature + pqc_offset,
                         &base_sig_size);
        } else {
            result = libspdm_pqc_asym_sign(
                         spdm_version, op_code, pqc_asym_algo, base_hash_algo,
                         context->pqc_context, message, message_size, signature,
                         &pqc_sig_size) &&
                     libspdm_asym_sign(
                         spdm_version, op_code, base_asym_algo, base_hash_algo,
                         context->base_context, message, message_size,
                         signature + pqc_offset,
                         &base_sig_size);
        }
    }
    if (!result) {
        return false;
    }

    *sig_size = pqc_sig_size + base_sig_size;
    return true;
}

bool libspdm_hybrid_asym_sign(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t hybrid_asym_algo, uint32_t base_hash_algo,
    libspdm_hybrid_asym_context_t *context,
    const uint8_t *message, size_t message_size,
    uint8_t *signature, size_t *sig_size)
{
    return libspdm_hybrid_asym_sign_internal(
        false, false, spdm_version, op_code, hybrid_asym_algo, base_hash_algo,
        context, message, message_size, signature, sig_size);
}

bool libspdm_hybrid_asym_sign_hash(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t hybrid_asym_algo, uint32_t base_hash_algo,
    libspdm_hybrid_asym_context_t *context,
    const uint8_t *message_hash, size_t hash_size,
    uint8_t *signature, size_t *sig_size)
{
    return libspdm_hybrid_asym_sign_internal(
        false, true, spdm_version, op_code, hybrid_asym_algo, base_hash_algo,
        context, message_hash, hash_size, signature, sig_size);
}

bool libspdm_req_hybrid_asym_sign(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t req_hybrid_asym_alg, uint32_t base_hash_algo,
    libspdm_hybrid_asym_context_t *context,
    const uint8_t *message, size_t message_size,
    uint8_t *signature, size_t *sig_size)
{
    return libspdm_hybrid_asym_sign_internal(
        true, false, spdm_version, op_code, req_hybrid_asym_alg, base_hash_algo,
        context, message, message_size, signature, sig_size);
}

bool libspdm_req_hybrid_asym_sign_hash(
    spdm_version_number_t spdm_version, uint8_t op_code,
    uint32_t req_hybrid_asym_alg, uint32_t base_hash_algo,
    libspdm_hybrid_asym_context_t *context,
    const uint8_t *message_hash, size_t hash_size,
    uint8_t *signature, size_t *sig_size)
{
    return libspdm_hybrid_asym_sign_internal(
        true, true, spdm_version, op_code, req_hybrid_asym_alg, base_hash_algo,
        context, message_hash, hash_size, signature, sig_size);
}
