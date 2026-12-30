/**
 *  Copyright Notice:
 *  Copyright 2024-2026 DMTF. All rights reserved.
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

#if (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) || (LIBSPDM_ENABLE_CAPABILITY_ENDPOINT_INFO_CAP)
bool libspdm_requester_data_sign(
    void *spdm_context,
    spdm_version_number_t spdm_version,
    uint8_t key_pair_id, uint8_t op_code,
    uint16_t req_base_asym_alg, uint32_t req_pqc_asym_alg,
    uint32_t base_hash_algo, bool is_data_hash,
    const uint8_t *message, size_t message_size,
    uint8_t *signature, size_t *sig_size)
{
    void *context;
    bool result;

    const uint8_t version = spdm_version >> SPDM_VERSION_NUMBER_SHIFT_BIT;
    const bool multi_key_conn_rsp =
        ((libspdm_context_t *)spdm_context)->connection_info.multi_key_conn_req;

    if (version < SPDM_MESSAGE_VERSION_13) {
        LIBSPDM_ASSERT(key_pair_id == 0);
    } else if (version >= SPDM_MESSAGE_VERSION_13) {
        if (multi_key_conn_rsp) {
            LIBSPDM_ASSERT(key_pair_id > 0);
        } else {
            LIBSPDM_ASSERT(key_pair_id == 0);
        }
    }

#if !LIBSPDM_PRIVATE_KEY_MODE_RAW_KEY_ONLY
    if (g_private_key_mode) {
        void *private_pem;
        size_t private_pem_size;

        if (req_pqc_asym_alg != 0) {
            result = libspdm_read_requester_pqc_private_key_ex(
                req_pqc_asym_alg, key_pair_id, &private_pem, &private_pem_size);
        } else {
            result = libspdm_read_requester_private_key_ex(
                req_base_asym_alg, key_pair_id, &private_pem, &private_pem_size);
        }
        if (!result) {
            return false;
        }

        if (req_pqc_asym_alg != 0) {
            result = libspdm_req_pqc_asym_get_private_key_from_pem(req_pqc_asym_alg,
                                                                   private_pem,
                                                                   private_pem_size, NULL,
                                                                   &context);
        } else {
            result = libspdm_req_asym_get_private_key_from_pem(req_base_asym_alg,
                                                               private_pem,
                                                               private_pem_size, NULL,
                                                               &context);
        }
        if (!result) {
            libspdm_zero_mem(private_pem, private_pem_size);
            free(private_pem);
            return false;
        }

        if (req_pqc_asym_alg != 0) {
            if (is_data_hash) {
                result = libspdm_req_pqc_asym_sign_hash(spdm_version, op_code, req_pqc_asym_alg,
                                                        base_hash_algo, context,
                                                        message, message_size, signature, sig_size);
            } else {
                result = libspdm_req_pqc_asym_sign(spdm_version, op_code, req_pqc_asym_alg,
                                                   base_hash_algo, context,
                                                   message, message_size,
                                                   signature, sig_size);
            }
            libspdm_req_pqc_asym_free(req_pqc_asym_alg, context);
        } else {
            if (is_data_hash) {
                result = libspdm_req_asym_sign_hash(spdm_version, op_code, req_base_asym_alg,
                                                    base_hash_algo, context,
                                                    message, message_size, signature, sig_size);
            } else {
                result = libspdm_req_asym_sign(spdm_version, op_code, req_base_asym_alg,
                                               base_hash_algo, context,
                                               message, message_size,
                                               signature, sig_size);
            }
            libspdm_req_asym_free(req_base_asym_alg, context);
        }
        libspdm_zero_mem(private_pem, private_pem_size);
        free(private_pem);
    } else {
#endif
    /* RAW key mode does not support multiple keys (no per-slot raw key data); the slot-4
     * distinct-key example is only exercised in PEM mode (g_private_key_mode = 1). RAW mode
     * intentionally always uses the default key. */
    if (req_pqc_asym_alg != 0) {
        result = libspdm_get_requester_pqc_private_key_from_raw_data(req_pqc_asym_alg, &context);
    } else {
        result = libspdm_get_requester_private_key_from_raw_data(req_base_asym_alg, &context);
    }
    if (!result) {
        return false;
    }

    if (req_pqc_asym_alg != 0) {
        if (is_data_hash) {
            result = libspdm_req_pqc_asym_sign_hash(spdm_version, op_code, req_pqc_asym_alg,
                                                    base_hash_algo, context,
                                                    message, message_size, signature, sig_size);
        } else {
            result = libspdm_req_pqc_asym_sign(spdm_version, op_code, req_pqc_asym_alg,
                                               base_hash_algo, context,
                                               message, message_size,
                                               signature, sig_size);
        }
        libspdm_req_pqc_asym_free(req_pqc_asym_alg, context);
    } else {
        if (is_data_hash) {
            result = libspdm_req_asym_sign_hash(spdm_version, op_code, req_base_asym_alg,
                                                base_hash_algo, context,
                                                message, message_size, signature, sig_size);
        } else {
            result = libspdm_req_asym_sign(spdm_version, op_code, req_base_asym_alg,
                                           base_hash_algo, context,
                                           message, message_size,
                                           signature, sig_size);
        }
        libspdm_req_asym_free(req_base_asym_alg, context);
    }
#if !LIBSPDM_PRIVATE_KEY_MODE_RAW_KEY_ONLY
}
#endif

#if LIBSPDM_SECRET_LIB_SIGN_LITTLE_ENDIAN
    if ((req_pqc_asym_alg == 0) &&
        ((spdm_version >> SPDM_VERSION_NUMBER_SHIFT_BIT) <= SPDM_MESSAGE_VERSION_11)) {
        if (result) {
            libspdm_copy_signature_swap_endian(
                req_base_asym_alg, signature, *sig_size, signature, *sig_size);
        }
    }
#endif

    return result;
}

#if LIBSPDM_HYBRID_COMPOSITE_IN_USE
bool libspdm_requester_data_sign_hybrid(
    void *spdm_context,
    spdm_version_number_t spdm_version,
    uint8_t key_pair_id, uint8_t op_code,
    uint16_t req_base_asym_alg, uint32_t req_pqc_asym_alg, uint32_t req_hybrid_asym_alg,
    uint32_t base_hash_algo, bool is_data_hash,
    const uint8_t *message, size_t message_size,
    uint8_t *signature, size_t *sig_size)
{
    void *private_pem;
    size_t private_pem_size;
    libspdm_hybrid_asym_context_t context;
    bool result;

    if (req_hybrid_asym_alg == 0) {
        return libspdm_requester_data_sign(
            spdm_context, spdm_version, key_pair_id, op_code, req_base_asym_alg,
            req_pqc_asym_alg, base_hash_algo, is_data_hash, message, message_size, signature,
            sig_size);
    }

    /* A composite algorithm has one private key and one signature. */
    if (!libspdm_read_hybrid_composite_private_key(true, req_hybrid_asym_alg, key_pair_id,
                                                   &private_pem, &private_pem_size)) {
        return false;
    }
    libspdm_zero_mem(&context, sizeof(context));
    result = libspdm_req_hybrid_asym_get_private_key_from_pem(
        req_hybrid_asym_alg, private_pem, private_pem_size, NULL, &context);
    libspdm_zero_mem(private_pem, private_pem_size);
    free(private_pem);
    if (!result) {
        return false;
    }
    if (is_data_hash) {
        result = libspdm_req_hybrid_asym_sign_hash(spdm_version, op_code, req_hybrid_asym_alg,
                                                   base_hash_algo, &context, message,
                                                   message_size, signature, sig_size);
    } else {
        result = libspdm_req_hybrid_asym_sign(spdm_version, op_code, req_hybrid_asym_alg,
                                              base_hash_algo, &context, message, message_size,
                                              signature, sig_size);
    }
    libspdm_req_hybrid_asym_free(req_hybrid_asym_alg, &context);
    return result;
}
#else
bool libspdm_requester_data_sign_hybrid(
    void *spdm_context,
    spdm_version_number_t spdm_version,
    uint8_t key_pair_id, uint8_t op_code,
    uint16_t req_base_asym_alg, uint32_t req_pqc_asym_alg, uint32_t req_hybrid_asym_alg,
    uint32_t base_hash_algo, bool is_data_hash,
    const uint8_t *message, size_t message_size,
    uint8_t *signature, size_t *sig_size)
{
    uint32_t pqc_asym_alg;
    uint32_t base_asym_alg;
    size_t pqc_sig_size;
    size_t base_sig_size;
    size_t expected_pqc_sig_size;
    size_t expected_base_sig_size;

    if (req_hybrid_asym_alg == 0) {
        return libspdm_requester_data_sign(
            spdm_context, spdm_version, key_pair_id, op_code, req_base_asym_alg,
            req_pqc_asym_alg, base_hash_algo, is_data_hash, message, message_size,
            signature, sig_size);
    }

    /* The signature is the one of the PQC component followed by the one of the traditional
     * component. */
    if (!libspdm_get_hybrid_asym_component_algo(req_hybrid_asym_alg, &pqc_asym_alg,
                                                &base_asym_alg)) {
        return false;
    }
    expected_pqc_sig_size = libspdm_get_pqc_asym_signature_size(pqc_asym_alg);
    expected_base_sig_size = libspdm_get_req_asym_signature_size((uint16_t)base_asym_alg);
    if (*sig_size < expected_pqc_sig_size + expected_base_sig_size) {
        return false;
    }

    pqc_sig_size = expected_pqc_sig_size;
    if (!libspdm_requester_data_sign(
            spdm_context, spdm_version, key_pair_id, op_code, 0, pqc_asym_alg, base_hash_algo,
            is_data_hash, message, message_size, signature, &pqc_sig_size) ||
        (pqc_sig_size != expected_pqc_sig_size)) {
        return false;
    }
    base_sig_size = expected_base_sig_size;
    if (!libspdm_requester_data_sign(
            spdm_context, spdm_version, key_pair_id, op_code, (uint16_t)base_asym_alg, 0,
            base_hash_algo, is_data_hash, message, message_size,
            signature + expected_pqc_sig_size, &base_sig_size) ||
        (base_sig_size != expected_base_sig_size)) {
        return false;
    }
    *sig_size = expected_pqc_sig_size + expected_base_sig_size;
    return true;
}
#endif /* LIBSPDM_HYBRID_COMPOSITE_IN_USE */
#endif /* (LIBSPDM_ENABLE_CAPABILITY_MUT_AUTH_CAP) || (...) */

bool libspdm_responder_data_sign(
    void *spdm_context,
    spdm_version_number_t spdm_version,
    uint8_t key_pair_id, uint8_t op_code,
    uint32_t base_asym_algo, uint32_t pqc_asym_algo,
    uint32_t base_hash_algo, bool is_data_hash,
    const uint8_t *message, size_t message_size,
    uint8_t *signature, size_t *sig_size)
{
    void *context;
    bool result;

    const uint8_t version = spdm_version >> SPDM_VERSION_NUMBER_SHIFT_BIT;
    const bool multi_key_conn_rsp =
        ((libspdm_context_t *)spdm_context)->connection_info.multi_key_conn_rsp;

    if (version < SPDM_MESSAGE_VERSION_13) {
        LIBSPDM_ASSERT(key_pair_id == 0);
    } else if (version >= SPDM_MESSAGE_VERSION_13) {
        if (multi_key_conn_rsp) {
            LIBSPDM_ASSERT(key_pair_id > 0);
        } else {
            LIBSPDM_ASSERT(key_pair_id == 0);
        }
    }

#if !LIBSPDM_PRIVATE_KEY_MODE_RAW_KEY_ONLY
    if (g_private_key_mode) {
        void *private_pem;
        size_t private_pem_size;

        if (pqc_asym_algo != 0) {
            result = libspdm_read_responder_pqc_private_key_ex(
                pqc_asym_algo, key_pair_id, &private_pem, &private_pem_size);
        } else {
            result = libspdm_read_responder_private_key_ex(
                base_asym_algo, key_pair_id, &private_pem, &private_pem_size);
        }
        if (!result) {
            return false;
        }

        if (pqc_asym_algo != 0) {
            result = libspdm_pqc_asym_get_private_key_from_pem(
                pqc_asym_algo, private_pem, private_pem_size, NULL, &context);
        } else {
            result = libspdm_asym_get_private_key_from_pem(
                base_asym_algo, private_pem, private_pem_size, NULL, &context);
        }
        if (!result) {
            libspdm_zero_mem(private_pem, private_pem_size);
            free(private_pem);
            return false;
        }

        if (pqc_asym_algo != 0) {
            if (is_data_hash) {
                result = libspdm_pqc_asym_sign_hash(spdm_version, op_code, pqc_asym_algo, base_hash_algo,
                                                    context,
                                                    message, message_size, signature, sig_size);
            } else {
                result = libspdm_pqc_asym_sign(spdm_version, op_code, pqc_asym_algo,
                                               base_hash_algo, context,
                                               message, message_size,
                                               signature, sig_size);
            }
            libspdm_pqc_asym_free(pqc_asym_algo, context);
        } else {
            if (is_data_hash) {
                result = libspdm_asym_sign_hash(spdm_version, op_code, base_asym_algo, base_hash_algo,
                                                context,
                                                message, message_size, signature, sig_size);
            } else {
                result = libspdm_asym_sign(spdm_version, op_code, base_asym_algo,
                                           base_hash_algo, context,
                                           message, message_size,
                                           signature, sig_size);
            }
            libspdm_asym_free(base_asym_algo, context);
        }
        libspdm_zero_mem(private_pem, private_pem_size);
        free(private_pem);
    } else {
#endif
    /* RAW key mode does not support multiple keys (no per-slot raw key data); the slot-4
     * distinct-key example is only exercised in PEM mode (g_private_key_mode = 1). RAW mode
     * intentionally always uses the default key. */
    if (pqc_asym_algo != 0) {
        result = libspdm_get_responder_pqc_private_key_from_raw_data(pqc_asym_algo, &context);
    } else {
        result = libspdm_get_responder_private_key_from_raw_data(base_asym_algo, &context);
    }
    if (!result) {
        return false;
    }

    if (pqc_asym_algo != 0) {
        if (is_data_hash) {
            result = libspdm_pqc_asym_sign_hash(spdm_version, op_code, pqc_asym_algo, base_hash_algo,
                                                context,
                                                message, message_size, signature, sig_size);
        } else {
            result = libspdm_pqc_asym_sign(spdm_version, op_code, pqc_asym_algo,
                                           base_hash_algo, context,
                                           message, message_size,
                                           signature, sig_size);
        }
        libspdm_pqc_asym_free(pqc_asym_algo, context);
    } else {
        if (is_data_hash) {
            result = libspdm_asym_sign_hash(spdm_version, op_code, base_asym_algo, base_hash_algo,
                                            context,
                                            message, message_size, signature, sig_size);
        } else {
            result = libspdm_asym_sign(spdm_version, op_code, base_asym_algo,
                                       base_hash_algo, context,
                                       message, message_size,
                                       signature, sig_size);
        }
        libspdm_asym_free(base_asym_algo, context);
    }
#if !LIBSPDM_PRIVATE_KEY_MODE_RAW_KEY_ONLY
}
#endif

#if LIBSPDM_SECRET_LIB_SIGN_LITTLE_ENDIAN
    if ((pqc_asym_algo == 0) &&
        ((spdm_version >> SPDM_VERSION_NUMBER_SHIFT_BIT) <= SPDM_MESSAGE_VERSION_11)) {
        if (result) {
            libspdm_copy_signature_swap_endian(
                base_asym_algo, signature, *sig_size, signature, *sig_size);
        }
    }
#endif

    return result;
}

#if LIBSPDM_HYBRID_COMPOSITE_IN_USE
bool libspdm_responder_data_sign_hybrid(
    void *spdm_context,
    spdm_version_number_t spdm_version,
    uint8_t key_pair_id, uint8_t op_code,
    uint32_t base_asym_algo, uint32_t pqc_asym_algo, uint32_t hybrid_asym_algo,
    uint32_t base_hash_algo, bool is_data_hash,
    const uint8_t *message, size_t message_size,
    uint8_t *signature, size_t *sig_size)
{
    void *private_pem;
    size_t private_pem_size;
    libspdm_hybrid_asym_context_t context;
    bool result;

    if (hybrid_asym_algo == 0) {
        return libspdm_responder_data_sign(
            spdm_context, spdm_version, key_pair_id, op_code, base_asym_algo, pqc_asym_algo,
            base_hash_algo, is_data_hash, message, message_size, signature, sig_size);
    }

    /* A composite algorithm has one private key and one signature. */
    if (!libspdm_read_hybrid_composite_private_key(false, hybrid_asym_algo, key_pair_id,
                                                   &private_pem, &private_pem_size)) {
        return false;
    }
    libspdm_zero_mem(&context, sizeof(context));
    result = libspdm_hybrid_asym_get_private_key_from_pem(
        hybrid_asym_algo, private_pem, private_pem_size, NULL, &context);
    libspdm_zero_mem(private_pem, private_pem_size);
    free(private_pem);
    if (!result) {
        return false;
    }
    if (is_data_hash) {
        result = libspdm_hybrid_asym_sign_hash(spdm_version, op_code, hybrid_asym_algo,
                                               base_hash_algo, &context, message, message_size,
                                               signature, sig_size);
    } else {
        result = libspdm_hybrid_asym_sign(spdm_version, op_code, hybrid_asym_algo,
                                          base_hash_algo, &context, message, message_size,
                                          signature, sig_size);
    }
    libspdm_hybrid_asym_free(hybrid_asym_algo, &context);
    return result;
}
#else
bool libspdm_responder_data_sign_hybrid(
    void *spdm_context,
    spdm_version_number_t spdm_version,
    uint8_t key_pair_id, uint8_t op_code,
    uint32_t base_asym_algo, uint32_t pqc_asym_algo, uint32_t hybrid_asym_algo,
    uint32_t base_hash_algo, bool is_data_hash,
    const uint8_t *message, size_t message_size,
    uint8_t *signature, size_t *sig_size)
{
    uint32_t pqc_asym_alg;
    uint32_t base_asym_alg;
    size_t pqc_sig_size;
    size_t base_sig_size;
    size_t expected_pqc_sig_size;
    size_t expected_base_sig_size;

    if (hybrid_asym_algo == 0) {
        return libspdm_responder_data_sign(
            spdm_context, spdm_version, key_pair_id, op_code, base_asym_algo, pqc_asym_algo,
            base_hash_algo, is_data_hash, message, message_size, signature, sig_size);
    }

    /* The signature is the one of the PQC component followed by the one of the traditional
     * component. */
    if (!libspdm_get_hybrid_asym_component_algo(hybrid_asym_algo, &pqc_asym_alg,
                                                &base_asym_alg)) {
        return false;
    }
    expected_pqc_sig_size = libspdm_get_pqc_asym_signature_size(pqc_asym_alg);
    expected_base_sig_size = libspdm_get_asym_signature_size(base_asym_alg);
    if (*sig_size < expected_pqc_sig_size + expected_base_sig_size) {
        return false;
    }

    pqc_sig_size = expected_pqc_sig_size;
    if (!libspdm_responder_data_sign(
            spdm_context, spdm_version, key_pair_id, op_code, 0, pqc_asym_alg, base_hash_algo,
            is_data_hash, message, message_size, signature, &pqc_sig_size) ||
        (pqc_sig_size != expected_pqc_sig_size)) {
        return false;
    }
    base_sig_size = expected_base_sig_size;
    if (!libspdm_responder_data_sign(
            spdm_context, spdm_version, key_pair_id, op_code, base_asym_alg, 0, base_hash_algo,
            is_data_hash, message, message_size, signature + expected_pqc_sig_size,
            &base_sig_size) ||
        (base_sig_size != expected_base_sig_size)) {
        return false;
    }
    *sig_size = expected_pqc_sig_size + expected_base_sig_size;
    return true;
}
#endif /* LIBSPDM_HYBRID_COMPOSITE_IN_USE */
