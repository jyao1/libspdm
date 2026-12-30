/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal_crypt_lib.h"

#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include "key_context.h"
#include "composite_internal.h"

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT

/* Convert the DER-encoded ECDSA signature of the composite signature of the provider to r || s of
 * 2 * ecdsa_size bytes, which SPDM requires. */
static bool libspdm_composite_ecdsa_der_to_bin(const uint8_t *der, size_t der_size,
                                               size_t ecdsa_size, uint8_t *bin)
{
    const uint8_t *ptr;
    ECDSA_SIG *ecdsa_sig;
    const BIGNUM *bn_r;
    const BIGNUM *bn_s;
    bool result;

    if (der_size > INT_MAX) {
        return false;
    }
    ptr = der;
    ecdsa_sig = d2i_ECDSA_SIG(NULL, &ptr, (long)der_size);
    if (ecdsa_sig == NULL) {
        return false;
    }
    ECDSA_SIG_get0(ecdsa_sig, &bn_r, &bn_s);
    result = ((size_t)(ptr - der) == der_size) &&
             (BN_bn2binpad(bn_r, bin, (int)ecdsa_size) == (int)ecdsa_size) &&
             (BN_bn2binpad(bn_s, bin + ecdsa_size, (int)ecdsa_size) == (int)ecdsa_size);
    ECDSA_SIG_free(ecdsa_sig);
    return result;
}

/**
 * Carry out the composite signature generation.
 *
 * @param[in]      context       Pointer to the composite context of a private key.
 * @param[in]      ctx_string    The context string of the signature. It can be NULL if
 *                               ctx_string_size is 0.
 * @param[in]      ctx_string_size  Size of the context string in bytes, at most 255.
 * @param[in]      message       Pointer to the message to be signed.
 * @param[in]      message_size  Size of the message in bytes.
 * @param[out]     signature     Pointer to the buffer to receive the signature.
 * @param[in, out] sig_size      On input, the size of the signature buffer in bytes. On output,
 *                               the size of the signature in bytes, which is the size that
 *                               libspdm_composite_get_signature_size() returns.
 *
 * @retval  true   The signature was generated.
 * @retval  false  The signature was not generated, or sig_size is too small.
 **/
bool libspdm_composite_sign(void *context,
                            const uint8_t *ctx_string, size_t ctx_string_size,
                            const uint8_t *message, size_t message_size,
                            uint8_t *signature, size_t *sig_size)
{
    libspdm_key_context *ctxobj;
    EVP_MD_CTX *md_ctx;
    OSSL_PARAM params[2];
    uint8_t native[LIBSPDM_COMPOSITE_MAX_NATIVE_SIGNATURE_SIZE];
    size_t native_size;
    size_t final_sig_size;
    size_t nid;
    bool result;

    if ((context == NULL) || (message == NULL) || (signature == NULL) || (sig_size == NULL) ||
        ((ctx_string == NULL) && (ctx_string_size != 0)) || (ctx_string_size > 255)) {
        return false;
    }
    ctxobj = (libspdm_key_context *)context;
    nid = libspdm_composite_get_key_nid(ctxobj->evp_pkey);
    final_sig_size = libspdm_composite_get_signature_size(nid);
    if (final_sig_size == 0) {
        return false;
    }
    if (*sig_size < final_sig_size) {
        *sig_size = final_sig_size;
        return false;
    }

    md_ctx = EVP_MD_CTX_new();
    if (md_ctx == NULL) {
        return false;
    }
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                  (void *)(size_t)ctx_string, ctx_string_size);
    params[1] = OSSL_PARAM_construct_end();
    result = false;
    native_size = sizeof(native);
    if ((EVP_DigestSignInit_ex(md_ctx, NULL, NULL, NULL, NULL, ctxobj->evp_pkey,
                               (ctx_string_size != 0) ? params : &params[1]) == 1) &&
        (EVP_DigestSign(md_ctx, native, &native_size, message, message_size) == 1)) {
        if (nid != LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_ECDSA_P384) {
            if (native_size == final_sig_size) {
                libspdm_copy_mem(signature, *sig_size, native, native_size);
                result = true;
            }
        } else if (native_size > LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE) {
            /* The ML-DSA-87 signature, and r || s of the ECDSA signature. */
            libspdm_copy_mem(signature, *sig_size, native,
                             LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE);
            result = libspdm_composite_ecdsa_der_to_bin(
                native + LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE,
                native_size - LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE,
                LIBSPDM_COMPOSITE_ECDSA_P384_COMPONENT_SIZE,
                signature + LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE);
        }
    }
    if (result) {
        *sig_size = final_sig_size;
    }
    libspdm_zero_mem(native, sizeof(native));
    EVP_MD_CTX_free(md_ctx);
    return result;
}

#endif /* LIBSPDM_HYBRID_COMPOSITE_SUPPORT */
