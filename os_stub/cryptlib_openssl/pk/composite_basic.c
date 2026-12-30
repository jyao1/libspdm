/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

/** @file
 * Composite signature (RFC 10073 Composite ML-DSA) wrapper implementation. The composite
 * algorithms are served by a provider, such as hybrid-provider, and used through the EVP API.
 **/

#include "internal_crypt_lib.h"

#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/provider.h>
#include "key_context.h"
#include "composite_internal.h"

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT

/* The name of the composite algorithm in the provider, and the size of its signature in SPDM. */
typedef struct {
    size_t nid;
    const char *name;
    size_t signature_size;
} libspdm_composite_algo_t;

static const libspdm_composite_algo_t m_composite_algo[] = {
    { LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_ECDSA_P384, "mldsa87_ecdsa_p384",
      LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE +
      2 * LIBSPDM_COMPOSITE_ECDSA_P384_COMPONENT_SIZE },
    { LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_ED448, "mldsa87_ed448",
      LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE + 114 },
    { LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_RSA3072_PSS, "mldsa87_rsa3072_pss",
      LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE + 384 },
    { LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_RSA4096_PSS, "mldsa87_rsa4096_pss",
      LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE + 512 },
};

static const libspdm_composite_algo_t *libspdm_composite_find_algo(size_t nid)
{
    size_t index;

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(m_composite_algo); index++) {
        if (m_composite_algo[index].nid == nid) {
            return &m_composite_algo[index];
        }
    }
    return NULL;
}

/**
 * Load the default provider and the provider of the composite algorithms. It can be called more
 * than once.
 *
 * @retval  true   The providers are loaded.
 * @retval  false  A provider cannot be loaded.
 **/
bool libspdm_composite_init(void)
{
    static OSSL_PROVIDER *default_provider;
    static OSSL_PROVIDER *composite_provider;

    if (default_provider == NULL) {
        default_provider = OSSL_PROVIDER_load(NULL, "default");
    }
    if (composite_provider == NULL) {
        composite_provider = OSSL_PROVIDER_load(NULL, "hybrid");
    }
    return (default_provider != NULL) && (composite_provider != NULL);
}

size_t libspdm_composite_get_key_nid(EVP_PKEY *pkey)
{
    size_t index;

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(m_composite_algo); index++) {
        if (EVP_PKEY_is_a(pkey, m_composite_algo[index].name)) {
            return m_composite_algo[index].nid;
        }
    }
    return 0;
}

bool libspdm_composite_wrap_key(size_t nid, EVP_PKEY *pkey, void **context)
{
    const libspdm_composite_algo_t *algo;
    libspdm_key_context *ctx;

    algo = libspdm_composite_find_algo(nid);
    if ((algo == NULL) || (pkey == NULL) || !EVP_PKEY_is_a(pkey, algo->name)) {
        return false;
    }
    ctx = malloc(sizeof(libspdm_key_context));
    if (ctx == NULL) {
        return false;
    }
    ctx->evp_pkey = pkey;
    *context = ctx;
    return true;
}

/**
 * Return the size in bytes of the signature of a composite algorithm.
 *
 * @param[in]  nid  One of the LIBSPDM_CRYPTO_NID_COMPOSITE_* values.
 *
 * @return  The size in bytes of the signature, or 0 if nid is not supported.
 **/
size_t libspdm_composite_get_signature_size(size_t nid)
{
    const libspdm_composite_algo_t *algo;

    algo = libspdm_composite_find_algo(nid);
    return (algo != NULL) ? algo->signature_size : 0;
}

/**
 * Release the composite context.
 *
 * @param[in]  context  Pointer to the composite context to be released. It can be NULL.
 **/
void libspdm_composite_free(void *context)
{
    libspdm_key_context *ctx;

    ctx = (libspdm_key_context *)context;
    if (ctx != NULL) {
        EVP_PKEY_free(ctx->evp_pkey);
        free(ctx);
    }
}

/* Convert r || s of 2 * ecdsa_size bytes to the DER-encoded ECDSA signature of the provider. */
static bool libspdm_composite_ecdsa_bin_to_der(const uint8_t *bin, size_t ecdsa_size,
                                               uint8_t *der, size_t *der_size)
{
    ECDSA_SIG *ecdsa_sig;
    BIGNUM *bn_r;
    BIGNUM *bn_s;
    uint8_t *ptr;
    int size;

    ecdsa_sig = ECDSA_SIG_new();
    bn_r = BN_bin2bn(bin, (int)ecdsa_size, NULL);
    bn_s = BN_bin2bn(bin + ecdsa_size, (int)ecdsa_size, NULL);
    if ((ecdsa_sig == NULL) || (bn_r == NULL) || (bn_s == NULL) ||
        (ECDSA_SIG_set0(ecdsa_sig, bn_r, bn_s) != 1)) {
        BN_free(bn_r);
        BN_free(bn_s);
        ECDSA_SIG_free(ecdsa_sig);
        return false;
    }
    /* The signature owns r and s now. */
    ptr = der;
    size = i2d_ECDSA_SIG(ecdsa_sig, &ptr);
    ECDSA_SIG_free(ecdsa_sig);
    if (size <= 0) {
        return false;
    }
    *der_size = (size_t)size;
    return true;
}

/**
 * Carry out the composite signature verification.
 *
 * @param[in]  context       Pointer to the composite context of a public key.
 * @param[in]  ctx_string    The context string of the signature. It can be NULL if
 *                           ctx_string_size is 0.
 * @param[in]  ctx_string_size  Size of the context string in bytes, at most 255.
 * @param[in]  message       Pointer to the signed message.
 * @param[in]  message_size  Size of the message in bytes.
 * @param[in]  signature     Pointer to the signature.
 * @param[in]  sig_size      Size of the signature in bytes, which shall be the size that
 *                           libspdm_composite_get_signature_size() returns.
 *
 * @retval  true   The signature is valid.
 * @retval  false  The signature is not valid.
 **/
bool libspdm_composite_verify(void *context,
                              const uint8_t *ctx_string, size_t ctx_string_size,
                              const uint8_t *message, size_t message_size,
                              const uint8_t *signature, size_t sig_size)
{
    libspdm_key_context *ctxobj;
    EVP_MD_CTX *md_ctx;
    OSSL_PARAM params[2];
    uint8_t native[LIBSPDM_COMPOSITE_MAX_NATIVE_SIGNATURE_SIZE];
    const uint8_t *native_signature;
    size_t native_size;
    size_t nid;
    bool result;

    if ((context == NULL) || (message == NULL) || (signature == NULL) ||
        ((ctx_string == NULL) && (ctx_string_size != 0)) || (ctx_string_size > 255)) {
        return false;
    }
    ctxobj = (libspdm_key_context *)context;
    nid = libspdm_composite_get_key_nid(ctxobj->evp_pkey);
    if ((nid == 0) || (sig_size != libspdm_composite_get_signature_size(nid))) {
        return false;
    }

    native_signature = signature;
    native_size = sig_size;
    if (nid == LIBSPDM_CRYPTO_NID_COMPOSITE_MLDSA87_ECDSA_P384) {
        /* The provider verifies the DER-encoded ECDSA signature. */
        libspdm_copy_mem(native, sizeof(native), signature,
                         LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE);
        native_size = sizeof(native) - LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE;
        if (!libspdm_composite_ecdsa_bin_to_der(
                signature + LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE,
                LIBSPDM_COMPOSITE_ECDSA_P384_COMPONENT_SIZE,
                native + LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE, &native_size)) {
            return false;
        }
        native_size += LIBSPDM_COMPOSITE_MLDSA87_SIGNATURE_SIZE;
        native_signature = native;
    }

    md_ctx = EVP_MD_CTX_new();
    if (md_ctx == NULL) {
        return false;
    }
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                  (void *)(size_t)ctx_string, ctx_string_size);
    params[1] = OSSL_PARAM_construct_end();
    result = (EVP_DigestVerifyInit_ex(md_ctx, NULL, NULL, NULL, NULL, ctxobj->evp_pkey,
                                      (ctx_string_size != 0) ? params : &params[1]) == 1) &&
             (EVP_DigestVerify(md_ctx, native_signature, native_size, message,
                               message_size) == 1);
    EVP_MD_CTX_free(md_ctx);
    return result;
}

#endif /* LIBSPDM_HYBRID_COMPOSITE_SUPPORT */
