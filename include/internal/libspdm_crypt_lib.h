/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#ifndef SPDM_CRYPT_LIB_INTERNAL_H
#define SPDM_CRYPT_LIB_INTERNAL_H

#include "library/spdm_crypt_lib.h"
#include "hal/library/cryptlib.h"
#include "hal/library/debuglib.h"
#include "hal/library/memlib.h"

/**
 * Create SPDM signing context, which is required since SPDM 1.2.
 *
 * @param  spdm_version                         negotiated SPDM version
 * @param  op_code                              the SPDM opcode which requires the signing
 * @param  is_requester                         indicate if the signing is from a requester
 * @param  spdm_signing_context                 SPDM signing context
 **/
void libspdm_create_signing_context (
    spdm_version_number_t spdm_version,
    uint8_t op_code,
    bool is_requester,
    void *spdm_signing_context);

/**
 * Get the SPDM signing context string, which is required since SPDM 1.2.
 *
 * @param  spdm_version                         negotiated SPDM version
 * @param  op_code                              the SPDM opcode which requires the signing
 * @param  is_requester                         indicate if the signing is from a requester
 * @param  context_size                         SPDM signing context size
 **/
const void *libspdm_get_signing_context_string (
    spdm_version_number_t spdm_version,
    uint8_t op_code,
    bool is_requester,
    size_t *context_size);

/**
 * Composes a hybrid asymmetric context from the context of the PQC component and the context of
 * the traditional component. The hybrid asymmetric context takes the ownership of them.
 *
 * @param  hybrid_asym_algo  SPDM hybrid_asym_algo
 * @param  pqc_context       The asymmetric context of the PQC component.
 * @param  base_context      The asymmetric context of the traditional component.
 * @param  context           Pointer to the hybrid asymmetric context to fill.
 *
 * @retval  true   The hybrid asymmetric context was composed.
 * @retval  false  The hybrid asymmetric algorithm is unknown or a component is NULL.
 **/
bool libspdm_hybrid_asym_new(uint32_t hybrid_asym_algo, void *pqc_context, void *base_context,
                             libspdm_hybrid_asym_context_t *context);

/**
 * This function returns the PQC and traditional signing algorithms of a hybrid asymmetric
 * signing algorithm. The first certificate chain of a slot uses the PQC algorithm and the second
 * one uses the traditional algorithm.
 *
 * @param  hybrid_asym_algo  SPDM hybrid_asym_algo
 * @param  pqc_asym_algo     SPDM pqc_asym_algo of the first certificate chain.
 * @param  base_asym_algo    SPDM base_asym_algo of the second certificate chain.
 *
 * @retval true   The hybrid asymmetric signing algorithm is known.
 * @retval false  The hybrid asymmetric signing algorithm is unknown.
 **/
bool libspdm_get_hybrid_asym_component_algo(uint32_t hybrid_asym_algo,
                                            uint32_t *pqc_asym_algo, uint32_t *base_asym_algo);

/**
 * This function splits the CSR data of a CSR response, which is one CSR, or two CSRs if a hybrid
 * asymmetric signing algorithm is negotiated, by the length of the first DER-encoded CSR.
 *
 * @param  csr              The CSR data.
 * @param  csr_size         Size in bytes of the CSR data.
 * @param  first_csr_size   Size in bytes of the first CSR. The first CSR is at the start of the CSR
 *                          data.
 * @param  second_csr_size  Size in bytes of the second CSR, or 0 if there is only one CSR. The
 *                          second CSR follows the first CSR.
 *
 * @retval true   The CSR data is one CSR, or two CSRs.
 * @retval false  The CSR data is neither.
 **/
bool libspdm_split_csr(const void *csr, size_t csr_size,
                       size_t *first_csr_size, size_t *second_csr_size);

/**
 * This function splits the provisioned public key of a hybrid asymmetric signing algorithm, which
 * is the DER-encoded PQC public key followed by the DER-encoded traditional public key.
 *
 * @param  public_key       The provisioned public key.
 * @param  public_key_size  Size in bytes of the provisioned public key.
 * @param  first_size       Size in bytes of the first (PQC) public key, at the start of the buffer.
 * @param  second_size      Size in bytes of the second (traditional) public key, which follows
 *                          the first one.
 *
 * @retval true   The buffer is exactly two public keys.
 * @retval false  The buffer is not exactly two public keys.
 **/
bool libspdm_split_dual_public_key(const void *public_key, size_t public_key_size,
                                   size_t *first_size, size_t *second_size);

/**
 * This function splits a buffer of two certificate chains, each including spdm_cert_chain_t
 * header, using the length field of the header of each chain.
 *
 * @param  spdm_version            One of SPDM_MESSAGE_VERSION_* macros.
 * @param  base_hash_algo          SPDM base_hash_algo
 * @param  cert_chain_buffer       The buffer of the two certificate chains.
 * @param  cert_chain_buffer_size  Size in bytes of the buffer.
 * @param  first_chain             The first certificate chain.
 * @param  first_chain_size        Size in bytes of the first certificate chain.
 * @param  second_chain            The second certificate chain.
 * @param  second_chain_size       Size in bytes of the second certificate chain.
 *
 * @retval true   The buffer is exactly two certificate chains.
 * @retval false  The buffer is not exactly two certificate chains.
 **/
bool libspdm_split_dual_cert_chain_buffer(uint8_t spdm_version, uint32_t base_hash_algo,
                                          const void *cert_chain_buffer,
                                          size_t cert_chain_buffer_size,
                                          const void **first_chain, size_t *first_chain_size,
                                          const void **second_chain, size_t *second_chain_size);

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT
/**
 * This function returns the composite algorithm of a hybrid asymmetric algorithm, if
 * LIBSPDM_HYBRID_COMPOSITE_SUPPORT is 1.
 *
 * @param  hybrid_asym_algo  SPDM hybrid_asym_algo
 *
 * @return  One of the LIBSPDM_CRYPTO_NID_COMPOSITE_* values, or 0 if the hybrid asymmetric
 *          algorithm is unknown or not enabled.
 **/
size_t libspdm_get_hybrid_composite_nid(uint32_t hybrid_asym_algo);
#endif /* LIBSPDM_HYBRID_COMPOSITE_SUPPORT */

/**
 * This function returns the KEM algorithm and the DHE named group of a hybrid KEM algorithm. The
 * ExchangeData of a hybrid key exchange is the KEM data followed by the DHE data.
 *
 * @param  hybrid_kem_alg   SPDM hybrid_kem_alg
 * @param  kem_alg          SPDM kem_alg of the hybrid KEM algorithm.
 * @param  dhe_named_group  SPDM dhe_named_group of the hybrid KEM algorithm.
 *
 * @retval true   The hybrid KEM algorithm is known.
 * @retval false  The hybrid KEM algorithm is unknown.
 **/
bool libspdm_get_hybrid_kem_component_algo(uint32_t hybrid_kem_alg, uint32_t *kem_alg,
                                           uint16_t *dhe_named_group);

#endif /* SPDM_CRYPT_LIB_INTERNAL_H */
