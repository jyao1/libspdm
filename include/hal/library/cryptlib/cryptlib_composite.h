/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#ifndef CRYPTLIB_COMPOSITE_H
#define CRYPTLIB_COMPOSITE_H

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT

/*
 * A composite signature algorithm, such as the Composite ML-DSA of RFC 10073, has one key pair,
 * one certificate and one signature. The nid is one of the LIBSPDM_CRYPTO_NID_COMPOSITE_* values.
 *
 * The crypto library needs a provider that serves the composite algorithms, such as
 * hybrid-provider. The first function that needs it loads it, together with the default provider.
 */

/**
 * Return the size in bytes of the signature of a composite algorithm.
 *
 * The signature is the ML-DSA-87 signature followed by the signature of the traditional algorithm
 * in the format that SPDM requires. The ECDSA signature is r || s, which is 96 bytes for P-384,
 * though the signature of the composite algorithm in RFC 10073 DER-encodes it. The functions
 * libspdm_composite_sign() and libspdm_composite_verify() convert it.
 *
 * @param  nid  One of the LIBSPDM_CRYPTO_NID_COMPOSITE_* values.
 *
 * @return  The size in bytes of the signature, or 0 if nid is not supported.
 **/
extern size_t libspdm_composite_get_signature_size(size_t nid);

/**
 * Release the composite context.
 *
 * @param[in]  context  Pointer to the composite context to be released. It can be NULL.
 **/
extern void libspdm_composite_free(void *context);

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
extern bool libspdm_composite_get_public_key_from_der(const uint8_t *der_data, size_t der_size,
                                                      void **context);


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
extern bool libspdm_composite_sign(void *context,
                                   const uint8_t *ctx_string, size_t ctx_string_size,
                                   const uint8_t *message, size_t message_size,
                                   uint8_t *signature, size_t *sig_size);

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
extern bool libspdm_composite_verify(void *context,
                                     const uint8_t *ctx_string, size_t ctx_string_size,
                                     const uint8_t *message, size_t message_size,
                                     const uint8_t *signature, size_t sig_size);

#endif /* LIBSPDM_HYBRID_COMPOSITE_SUPPORT */

#endif /* CRYPTLIB_COMPOSITE_H */
