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

#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP

#define LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK SPDM_KEY_PAIR_ASYM_ALGO_CAP_MASK

#define LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK ( \
        SPDM_KEY_PAIR_PQC_ASYM_ALGO_CAP_ML_DSA_44 | \
        SPDM_KEY_PAIR_PQC_ASYM_ALGO_CAP_ML_DSA_65 | \
        SPDM_KEY_PAIR_PQC_ASYM_ALGO_CAP_ML_DSA_87)

#define LIBSPDM_SUPPORTED_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_MASK ( \
        (((LIBSPDM_HYBRID_MLDSA87_ECDSA_P384_SUPPORT) && (LIBSPDM_ML_DSA_87_SUPPORT) && \
          (LIBSPDM_ECDSA_P384_SUPPORT)) ? \
         SPDM_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_MLDSA87_ECDSA_P384 : 0) | \
        (((LIBSPDM_HYBRID_MLDSA87_ED448_SUPPORT) && (LIBSPDM_ML_DSA_87_SUPPORT) && \
          (LIBSPDM_EDDSA_ED448_SUPPORT)) ? \
         SPDM_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_MLDSA87_ED448 : 0) | \
        (((LIBSPDM_HYBRID_MLDSA87_RSA3072_PSS_SUPPORT) && (LIBSPDM_ML_DSA_87_SUPPORT) && \
          (LIBSPDM_RSA_PSS_3072_SUPPORT)) ? \
         SPDM_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_MLDSA87_RSA3072_PSS : 0) | \
        (((LIBSPDM_HYBRID_MLDSA87_RSA4096_PSS_SUPPORT) && (LIBSPDM_ML_DSA_87_SUPPORT) && \
          (LIBSPDM_RSA_PSS_4096_SUPPORT)) ? \
         SPDM_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_MLDSA87_RSA4096_PSS : 0))

/* All of the single algorithms supported below encode to 21 bytes or fewer (the ECP256 and SM2
 * AlgorithmIdentifiers are currently the longest). A hybrid key pair has the AlgorithmIdentifier of
 * the PQC key followed by that of the traditional key, which are 31 bytes at most (ML-DSA-87 and
 * ECDSA-P384). If a new key/algorithm is added to libspdm_init_key_pair_info() with a longer
 * AlgorithmIdentifier, the _Static_assert checks there will fail to build until this value is
 * updated.
 */
#define LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN 31

typedef struct {
    uint16_t capabilities;
    uint16_t key_usage_capabilities;
    uint16_t current_key_usage;
    uint32_t asym_algo_capabilities;
    uint32_t current_asym_algo;
    uint32_t pqc_asym_algo_capabilities;
    uint32_t current_pqc_asym_algo;
    uint32_t hybrid_asym_algo_capabilities;
    uint32_t current_hybrid_asym_algo;
    uint16_t public_key_info_len;
    uint8_t assoc_cert_slot_mask;
    uint8_t public_key_info[LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN];
} libspdm_key_pair_info_t;

/* Up to (9 traditional + 3 ML-DSA + 4 hybrid) PRIMARY key pairs, each backing slots 0 and 1, plus
 * one SECONDARY key pair per algorithm backing slot 4 (the multi-key example) -- hence x2. */
#ifndef LIBSPDM_MAX_KEY_PAIR_COUNT
#define LIBSPDM_MAX_KEY_PAIR_COUNT ((9 + 3 + 4) * 2)
#endif

libspdm_key_pair_info_t m_key_pair_info[LIBSPDM_MAX_KEY_PAIR_COUNT];

uint8_t m_total_key_pair_count = 0;

#if (LIBSPDM_HYBRID_MLDSA_ECDSA_SUPPORT) || (LIBSPDM_HYBRID_MLDSA_EDDSA_SUPPORT) || \
    (LIBSPDM_HYBRID_MLDSA_RSA_PSS_SUPPORT)
/* A hybrid key pair is two key pairs, so its PublicKeyInfo is the AlgorithmIdentifier of the PQC key
 * followed by that of the traditional key. */
static void libspdm_init_hybrid_key_pair_info(uint8_t index, uint32_t hybrid_asym_algo,
                                              const uint8_t *pqc_key_info, size_t pqc_key_info_len,
                                              const uint8_t *base_key_info,
                                              size_t base_key_info_len)
{
    m_key_pair_info[index].capabilities = SPDM_KEY_PAIR_CAP_MASK;
    m_key_pair_info[index].key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].pqc_asym_algo_capabilities =
        LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].assoc_cert_slot_mask = 0x03;
    m_key_pair_info[index].current_asym_algo = 0;
    m_key_pair_info[index].current_pqc_asym_algo = 0;
    m_key_pair_info[index].current_hybrid_asym_algo = hybrid_asym_algo;
    m_key_pair_info[index].public_key_info_len = (uint16_t)(pqc_key_info_len + base_key_info_len);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info, pqc_key_info_len,
                     pqc_key_info, pqc_key_info_len);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info + pqc_key_info_len, base_key_info_len,
                     base_key_info, base_key_info_len);
}
#endif

void libspdm_init_key_pair_info() {
#if (LIBSPDM_RSA_SSA_SUPPORT || LIBSPDM_RSA_PSS_SUPPORT)
    uint8_t public_key_info_rsa[] = {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7,
                                     0x0D, 0x01, 0x01, 0x01, 0x05, 0x00};
    _Static_assert(
        sizeof(public_key_info_rsa) <= LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN,
        "public_key_info_rsa exceeds LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN; update the latter");
#endif
#if LIBSPDM_ECDSA_P256_SUPPORT
    uint8_t public_key_info_ecp256[] = {0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x03, 0x01, 0x07};
    _Static_assert(
        sizeof(public_key_info_ecp256) <= LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN,
        "public_key_info_ecp256 exceeds LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN; update the latter");
#endif
#if LIBSPDM_ECDSA_P384_SUPPORT
    uint8_t public_key_info_ecp384[] = {0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22};
    _Static_assert(
        sizeof(public_key_info_ecp384) <= LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN,
        "public_key_info_ecp384 exceeds LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN; update the latter");
#endif
#if LIBSPDM_ECDSA_P521_SUPPORT
    uint8_t public_key_info_ecp521[] = {0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x02, 0x01, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23};
    _Static_assert(
        sizeof(public_key_info_ecp521) <= LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN,
        "public_key_info_ecp521 exceeds LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN; update the latter");
#endif
#if LIBSPDM_SM2_DSA_P256_SUPPORT
    uint8_t public_key_info_sm2[] = {0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                     0x02, 0x01, 0x06, 0x08, 0x2A, 0x81, 0x1C, 0xCF, 0x55,
                                     0x01, 0x82, 0x2D};
    _Static_assert(
        sizeof(public_key_info_sm2) <= LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN,
        "public_key_info_sm2 exceeds LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN; update the latter");
#endif
#if LIBSPDM_EDDSA_ED25519_SUPPORT
    uint8_t public_key_info_ed25519[] = {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70};
    _Static_assert(
        sizeof(public_key_info_ed25519) <= LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN,
        "public_key_info_ed25519 exceeds LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN; update the latter");
#endif
#if LIBSPDM_EDDSA_ED448_SUPPORT
    uint8_t public_key_info_ed448[] = {0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x71};
    _Static_assert(
        sizeof(public_key_info_ed448) <= LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN,
        "public_key_info_ed448 exceeds LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN; update the latter");
#endif
#if LIBSPDM_ML_DSA_44_SUPPORT
    uint8_t public_key_info_mldsa44[] = {0x30, 0x0A, 0x06, 0x09,
                                         /* 2.16.840.1.101.3.4.3.17 */
                                         0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11};
    _Static_assert(
        sizeof(public_key_info_mldsa44) <= LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN,
        "public_key_info_mldsa44 exceeds LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN; update the latter");
#endif
#if LIBSPDM_ML_DSA_65_SUPPORT
    uint8_t public_key_info_mldsa65[] = {0x30, 0x0A, 0x06, 0x09,
                                         /* 2.16.840.1.101.3.4.3.18 */
                                         0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12};
    _Static_assert(
        sizeof(public_key_info_mldsa65) <= LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN,
        "public_key_info_mldsa65 exceeds LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN; update the latter");
#endif
#if LIBSPDM_ML_DSA_87_SUPPORT
    uint8_t public_key_info_mldsa87[] = {0x30, 0x0A, 0x06, 0x09,
                                         /* 2.16.840.1.101.3.4.3.19 */
                                         0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13};
    _Static_assert(
        sizeof(public_key_info_mldsa87) <= LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN,
        "public_key_info_mldsa87 exceeds LIBSPDM_SAMPLE_MAX_PUBLIC_KEY_INFO_LEN; update the latter");
#endif
    uint8_t index = 0;
    /*provisioned key pair info*/

#if (LIBSPDM_RSA_SSA_2048_SUPPORT || LIBSPDM_RSA_PSS_2048_SUPPORT)
    /*key_pair_id 1*/
    m_key_pair_info[index].capabilities = SPDM_KEY_PAIR_CAP_MASK;
    m_key_pair_info[index].key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].pqc_asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].assoc_cert_slot_mask = 0x03;
    m_key_pair_info[index].current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    m_key_pair_info[index].current_pqc_asym_algo = 0;
    m_key_pair_info[index].public_key_info_len = (uint16_t)sizeof(public_key_info_rsa);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info,
                     m_key_pair_info[index].public_key_info_len,
                     public_key_info_rsa, m_key_pair_info[index].public_key_info_len);
    index++;
#endif

#if (LIBSPDM_RSA_SSA_3072_SUPPORT || LIBSPDM_RSA_PSS_3072_SUPPORT)
    /*key_pair_id 2*/
    m_key_pair_info[index].capabilities = SPDM_KEY_PAIR_CAP_MASK;
    m_key_pair_info[index].key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].pqc_asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].assoc_cert_slot_mask = 0x03;
    m_key_pair_info[index].current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA3072;
    m_key_pair_info[index].current_pqc_asym_algo = 0;
    m_key_pair_info[index].public_key_info_len = (uint16_t)sizeof(public_key_info_rsa);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info,
                     m_key_pair_info[index].public_key_info_len,
                     public_key_info_rsa, m_key_pair_info[index].public_key_info_len);
    index++;
#endif

#if (LIBSPDM_RSA_SSA_4096_SUPPORT || LIBSPDM_RSA_PSS_4096_SUPPORT)
    /*key_pair_id 3*/
    m_key_pair_info[index].capabilities = SPDM_KEY_PAIR_CAP_MASK;
    m_key_pair_info[index].key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].pqc_asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].assoc_cert_slot_mask = 0x03;
    m_key_pair_info[index].current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA4096;
    m_key_pair_info[index].current_pqc_asym_algo = 0;
    m_key_pair_info[index].public_key_info_len = (uint16_t)sizeof(public_key_info_rsa);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info,
                     m_key_pair_info[index].public_key_info_len,
                     public_key_info_rsa, m_key_pair_info[index].public_key_info_len);
    index++;
#endif

#if LIBSPDM_ECDSA_P256_SUPPORT
    /*key_pair_id 4*/
    m_key_pair_info[index].capabilities = SPDM_KEY_PAIR_CAP_MASK;
    m_key_pair_info[index].key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].pqc_asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].assoc_cert_slot_mask = 0x03;
    m_key_pair_info[index].current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_ECC256;
    m_key_pair_info[index].current_pqc_asym_algo = 0;
    m_key_pair_info[index].public_key_info_len = (uint16_t)sizeof(public_key_info_ecp256);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info,
                     m_key_pair_info[index].public_key_info_len,
                     public_key_info_ecp256, m_key_pair_info[index].public_key_info_len);
    index++;
#endif

#if LIBSPDM_ECDSA_P384_SUPPORT
    /*key_pair_id 5*/
    m_key_pair_info[index].capabilities = SPDM_KEY_PAIR_CAP_MASK;
    m_key_pair_info[index].key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].pqc_asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].assoc_cert_slot_mask = 0x03;
    m_key_pair_info[index].current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_ECC384;
    m_key_pair_info[index].current_pqc_asym_algo = 0;
    m_key_pair_info[index].public_key_info_len = (uint16_t)sizeof(public_key_info_ecp384);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info,
                     m_key_pair_info[index].public_key_info_len,
                     public_key_info_ecp384, m_key_pair_info[index].public_key_info_len);
    index++;
#endif

#if LIBSPDM_ECDSA_P521_SUPPORT
    /*key_pair_id 6*/
    m_key_pair_info[index].capabilities = SPDM_KEY_PAIR_CAP_MASK;
    m_key_pair_info[index].key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].pqc_asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].assoc_cert_slot_mask = 0x03;
    m_key_pair_info[index].current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_ECC521;
    m_key_pair_info[index].current_pqc_asym_algo = 0;
    m_key_pair_info[index].public_key_info_len = (uint16_t)sizeof(public_key_info_ecp521);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info,
                     m_key_pair_info[index].public_key_info_len,
                     public_key_info_ecp521, m_key_pair_info[index].public_key_info_len);
    index++;
#endif

#if LIBSPDM_SM2_DSA_P256_SUPPORT
    /*key_pair_id 7*/
    m_key_pair_info[index].capabilities = SPDM_KEY_PAIR_CAP_MASK;
    m_key_pair_info[index].key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].pqc_asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].assoc_cert_slot_mask = 0x03;
    m_key_pair_info[index].current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_SM2;
    m_key_pair_info[index].current_pqc_asym_algo = 0;
    m_key_pair_info[index].public_key_info_len = (uint16_t)sizeof(public_key_info_sm2);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info,
                     m_key_pair_info[index].public_key_info_len,
                     public_key_info_sm2, m_key_pair_info[index].public_key_info_len);
    index++;
#endif

#if LIBSPDM_EDDSA_ED25519_SUPPORT
    /*key_pair_id 8*/
    m_key_pair_info[index].capabilities = SPDM_KEY_PAIR_CAP_MASK;
    m_key_pair_info[index].key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].pqc_asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].assoc_cert_slot_mask = 0x03;
    m_key_pair_info[index].current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_ED25519;
    m_key_pair_info[index].current_pqc_asym_algo = 0;
    m_key_pair_info[index].public_key_info_len = (uint16_t)sizeof(public_key_info_ed25519);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info,
                     m_key_pair_info[index].public_key_info_len,
                     public_key_info_ed25519, m_key_pair_info[index].public_key_info_len);
    index++;
#endif

#if LIBSPDM_EDDSA_ED448_SUPPORT
    /*key_pair_id 9*/
    m_key_pair_info[index].capabilities = SPDM_KEY_PAIR_CAP_MASK;
    m_key_pair_info[index].key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].pqc_asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].assoc_cert_slot_mask = 0x03;
    m_key_pair_info[index].current_asym_algo = SPDM_KEY_PAIR_ASYM_ALGO_CAP_ED448;
    m_key_pair_info[index].current_pqc_asym_algo = 0;
    m_key_pair_info[index].public_key_info_len = (uint16_t)sizeof(public_key_info_ed448);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info,
                     m_key_pair_info[index].public_key_info_len,
                     public_key_info_ed448, m_key_pair_info[index].public_key_info_len);
    index++;
#endif

#if LIBSPDM_ML_DSA_44_SUPPORT
    /*key_pair_id 10 (PQC)*/
    m_key_pair_info[index].capabilities = SPDM_KEY_PAIR_CAP_MASK;
    m_key_pair_info[index].key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].pqc_asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].assoc_cert_slot_mask = 0x03;
    m_key_pair_info[index].current_asym_algo = 0;
    m_key_pair_info[index].current_pqc_asym_algo = SPDM_KEY_PAIR_PQC_ASYM_ALGO_CAP_ML_DSA_44;
    m_key_pair_info[index].public_key_info_len = (uint16_t)sizeof(public_key_info_mldsa44);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info, m_key_pair_info[index].public_key_info_len,
                     public_key_info_mldsa44, sizeof(public_key_info_mldsa44));
    index++;
#endif

#if LIBSPDM_ML_DSA_65_SUPPORT
    /*key_pair_id 11 (PQC)*/
    m_key_pair_info[index].capabilities = SPDM_KEY_PAIR_CAP_MASK;
    m_key_pair_info[index].key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].pqc_asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].assoc_cert_slot_mask = 0x03;
    m_key_pair_info[index].current_asym_algo = 0;
    m_key_pair_info[index].current_pqc_asym_algo = SPDM_KEY_PAIR_PQC_ASYM_ALGO_CAP_ML_DSA_65;
    m_key_pair_info[index].public_key_info_len = (uint16_t)sizeof(public_key_info_mldsa65);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info, m_key_pair_info[index].public_key_info_len,
                     public_key_info_mldsa65, sizeof(public_key_info_mldsa65));
    index++;
#endif

#if LIBSPDM_ML_DSA_87_SUPPORT
    /*key_pair_id 12 (PQC)*/
    m_key_pair_info[index].capabilities = SPDM_KEY_PAIR_CAP_MASK;
    m_key_pair_info[index].key_usage_capabilities = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].current_key_usage = SPDM_KEY_USAGE_BIT_MASK_KEY_EX_USE;
    m_key_pair_info[index].asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].pqc_asym_algo_capabilities = LIBSPDM_SUPPORTED_KEY_PAIR_PQC_ASYM_ALGO_CAP_MASK;
    m_key_pair_info[index].assoc_cert_slot_mask = 0x03;
    m_key_pair_info[index].current_asym_algo = 0;
    m_key_pair_info[index].current_pqc_asym_algo = SPDM_KEY_PAIR_PQC_ASYM_ALGO_CAP_ML_DSA_87;
    m_key_pair_info[index].public_key_info_len = (uint16_t)sizeof(public_key_info_mldsa87);
    libspdm_copy_mem(m_key_pair_info[index].public_key_info, m_key_pair_info[index].public_key_info_len,
                     public_key_info_mldsa87, sizeof(public_key_info_mldsa87));
    index++;
#endif

#if (LIBSPDM_HYBRID_MLDSA87_ECDSA_P384_SUPPORT) && (LIBSPDM_ML_DSA_87_SUPPORT) && \
    (LIBSPDM_ECDSA_P384_SUPPORT)
    /*key_pair_id 13 (hybrid ML-DSA-87 + ECDSA-P384)*/
    libspdm_init_hybrid_key_pair_info(index, SPDM_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_MLDSA87_ECDSA_P384,
                                      public_key_info_mldsa87, sizeof(public_key_info_mldsa87),
                                      public_key_info_ecp384, sizeof(public_key_info_ecp384));
    index++;
#endif

#if (LIBSPDM_HYBRID_MLDSA87_ED448_SUPPORT) && (LIBSPDM_ML_DSA_87_SUPPORT) && \
    (LIBSPDM_EDDSA_ED448_SUPPORT)
    /*key_pair_id 14 (hybrid ML-DSA-87 + Ed448)*/
    libspdm_init_hybrid_key_pair_info(index, SPDM_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_MLDSA87_ED448,
                                      public_key_info_mldsa87, sizeof(public_key_info_mldsa87),
                                      public_key_info_ed448, sizeof(public_key_info_ed448));
    index++;
#endif

#if (LIBSPDM_HYBRID_MLDSA87_RSA3072_PSS_SUPPORT) && (LIBSPDM_ML_DSA_87_SUPPORT) && \
    (LIBSPDM_RSA_PSS_3072_SUPPORT)
    /*key_pair_id 15 (hybrid ML-DSA-87 + RSA-3072-PSS)*/
    libspdm_init_hybrid_key_pair_info(index, SPDM_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_MLDSA87_RSA3072_PSS,
                                      public_key_info_mldsa87, sizeof(public_key_info_mldsa87),
                                      public_key_info_rsa, sizeof(public_key_info_rsa));
    index++;
#endif

#if (LIBSPDM_HYBRID_MLDSA87_RSA4096_PSS_SUPPORT) && (LIBSPDM_ML_DSA_87_SUPPORT) && \
    (LIBSPDM_RSA_PSS_4096_SUPPORT)
    /*key_pair_id 16 (hybrid ML-DSA-87 + RSA-4096-PSS)*/
    libspdm_init_hybrid_key_pair_info(index, SPDM_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_MLDSA87_RSA4096_PSS,
                                      public_key_info_mldsa87, sizeof(public_key_info_mldsa87),
                                      public_key_info_rsa, sizeof(public_key_info_rsa));
    index++;
#endif

    /* Every key pair supports the hybrid asymmetric algorithms that are enabled. */
    {
        uint8_t i;
        for (i = 0; i < index; i++) {
            m_key_pair_info[i].hybrid_asym_algo_capabilities =
                LIBSPDM_SUPPORTED_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_MASK;
        }
    }

    /* Multi-key example: for EACH primary key pair above (one per supported algorithm, backing
     * slots 0 and 1), append a SECONDARY key pair of the SAME algorithm that backs slot 4
     * (bundle_responder.certchain4.der / end_responder4.key). This shows two key pairs of one
     * algorithm backing different slots. KeyPairIDs stay contiguous 1..TotalKeyPairs: the primaries
     * are 1..num_primary and their secondaries are num_primary+1..2*num_primary. (SlotID 4 is a
     * NON-CONTIGUOUS slot, since slots 2 and 3 are left empty.) */
    {
        uint8_t num_primary = index;
        uint8_t i;
        for (i = 0; i < num_primary; i++) {
            m_key_pair_info[index] = m_key_pair_info[i];
            m_key_pair_info[index].assoc_cert_slot_mask = 0x10;
            index++;
        }
    }

    m_total_key_pair_count = index;
}

static uint8_t libspdm_get_total_key_pairs (void)
{
    if (m_total_key_pair_count == 0) {
        libspdm_init_key_pair_info();
    }
    return m_total_key_pair_count;
}

/* Convert a NEGOTIATE_ALGORITHMS base asymmetric algorithm (Table 113 wire bit, the encoding used
 * by connection_info.algorithm.base_asym_algo) to the key-pair capability encoding (Table 112,
 * the encoding stored in m_key_pair_info[].current_asym_algo). They are different bit layouts. */
static uint32_t libspdm_base_asym_algo_to_key_pair_cap(uint32_t base_asym_algo)
{
    switch (base_asym_algo) {
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_2048:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_2048:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA2048;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_3072:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_3072:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA3072;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSASSA_4096:
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_RSAPSS_4096:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_RSA4096;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P256:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_ECC256;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P384:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_ECC384;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_ECDSA_ECC_NIST_P521:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_ECC521;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_TPM_ALG_SM2_ECC_SM2_P256:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_SM2;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED25519:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_ED25519;
    case SPDM_ALGORITHMS_BASE_ASYM_ALGO_EDDSA_ED448:
        return SPDM_KEY_PAIR_ASYM_ALGO_CAP_ED448;
    default:
        return 0;
    }
}

/* Return the device-global KeyPairID (1..TotalKeyPairs) for the key pair that backs (slot_id) under
 * the connection's negotiated algorithm, which is the hybrid asymmetric algorithm if
 * hybrid_asym_algo is not 0, else the PQC asymmetric algorithm if pqc_asym_algo is not 0, else the
 * traditional asymmetric algorithm. The hybrid and PQC bitmaps (Table 114 and 122) use the same
 * encoding for both NEGOTIATE_ALGORITHMS and KEY_PAIR_INFO, so they are matched directly; the
 * traditional algorithm is converted to the key-pair capability encoding first.
 *
 * This is how the emu and the signing path obtain a REAL, algorithm-matched, contiguous KeyPairID
 * (per DSP0274, KeyPairIDs are 1..TotalKeyPairs without gaps and each has one fixed algorithm) --
 * the primary key pair of the negotiated algorithm backs slots 0/1 and its secondary backs slot 4.
 * Returns 0 if no matching key pair exists. */
uint8_t libspdm_get_key_pair_id_by_slot_hybrid(uint32_t base_asym_algo, uint32_t pqc_asym_algo,
                                               uint32_t hybrid_asym_algo, uint8_t slot_id)
{
    uint8_t index;
    uint32_t key_pair_asym_algo;

    if (m_total_key_pair_count == 0) {
        libspdm_init_key_pair_info();
    }

    key_pair_asym_algo = libspdm_base_asym_algo_to_key_pair_cap(base_asym_algo);

    for (index = 0; index < m_total_key_pair_count; index++) {
        if ((m_key_pair_info[index].assoc_cert_slot_mask & (1 << slot_id)) == 0) {
            continue;
        }
        if ((hybrid_asym_algo != 0) &&
            (m_key_pair_info[index].current_hybrid_asym_algo == hybrid_asym_algo)) {
            return (uint8_t)(index + 1);
        }
        if ((pqc_asym_algo != 0) &&
            (m_key_pair_info[index].current_pqc_asym_algo == pqc_asym_algo)) {
            return (uint8_t)(index + 1);
        }
        if ((base_asym_algo != 0) &&
            (m_key_pair_info[index].current_asym_algo == key_pair_asym_algo)) {
            return (uint8_t)(index + 1);
        }
    }
    return 0;
}

uint8_t libspdm_get_key_pair_id_by_slot(uint32_t base_asym_algo, uint32_t pqc_asym_algo,
                                        uint8_t slot_id)
{
    return libspdm_get_key_pair_id_by_slot_hybrid(base_asym_algo, pqc_asym_algo, 0, slot_id);
}

/* Return true if the key pair of key_pair_id backs slot_id. A hybrid algorithm has the KeyPairID of
 * one key pair, and the signing path asks for the leaf key of each of its two components with it, so
 * the key of a component is selected by the slot that the key pair backs, not by the algorithm of
 * the key pair. */
bool libspdm_is_key_pair_assoc_with_slot(uint8_t key_pair_id, uint8_t slot_id)
{
    if (m_total_key_pair_count == 0) {
        libspdm_init_key_pair_info();
    }

    if ((key_pair_id == 0) || (key_pair_id > m_total_key_pair_count)) {
        return false;
    }
    return (m_key_pair_info[key_pair_id - 1].assoc_cert_slot_mask & (1 << slot_id)) != 0;
}

/**
 * read the key pair info of the key_pair_id.
 *
 * @param  spdm_context               A pointer to the SPDM context.
 * @param  key_pair_id                Indicate which key pair ID's information to retrieve.
 *
 * @param  total_key_pairs            Indicate the total number of key pairs on the Responder.
 * @param  capabilities               Indicate the capabilities of the requested key pairs.
 * @param  key_usage_capabilities     Indicate the key usages the responder allows.
 * @param  current_key_usage          Indicate the currently configured key usage for the requested key pairs ID.
 * @param  asym_algo_capabilities     Indicate the asymmetric algorithms the Responder supports for this key pair ID.
 * @param  current_asym_algo          Indicate the currently configured asymmetric algorithm for this key pair ID.
 * @param  assoc_cert_slot_mask       This field is a bit mask representing the currently associated certificate slots.
 * @param  public_key_info_len        On input, indicate the size in bytes of the destination buffer to store.
 *                                    On output, indicate the size in bytes of the public_key_info.
 *                                    It can be NULL, if public_key_info is not required.
 * @param  public_key_info            A pointer to a destination buffer to store the public_key_info.
 *                                    It can be NULL, if public_key_info is not required.
 *
 * @retval true  get key pair info successfully.
 * @retval false get key pair info failed.
 **/
static bool libspdm_read_key_pair_info_all(
    uint8_t key_pair_id,
    uint8_t *total_key_pairs,
    uint16_t *capabilities,
    uint16_t *key_usage_capabilities,
    uint16_t *current_key_usage,
    uint32_t *asym_algo_capabilities,
    uint32_t *current_asym_algo,
    uint32_t *pqc_asym_algo_capabilities,
    uint32_t *current_pqc_asym_algo,
    uint32_t *hybrid_asym_algo_capabilities,
    uint32_t *current_hybrid_asym_algo,
    uint8_t *assoc_cert_slot_mask,
    uint16_t *public_key_info_len,
    uint8_t *public_key_info)
{
    *total_key_pairs = libspdm_get_total_key_pairs();

    /*check: KeyPairID is 1-based and indexes m_key_pair_info[key_pair_id - 1]*/
    if ((key_pair_id == 0) || (key_pair_id > *total_key_pairs)) {
        return false;
    }

    if (public_key_info_len != NULL) {
        if (*public_key_info_len < m_key_pair_info[key_pair_id - 1].public_key_info_len) {
            return false;
        }
    }

    /*output*/
    *capabilities = m_key_pair_info[key_pair_id - 1].capabilities;
    *key_usage_capabilities = m_key_pair_info[key_pair_id - 1].key_usage_capabilities;
    *current_key_usage = m_key_pair_info[key_pair_id - 1].current_key_usage;
    *asym_algo_capabilities = m_key_pair_info[key_pair_id - 1].asym_algo_capabilities;
    *current_asym_algo = m_key_pair_info[key_pair_id - 1].current_asym_algo;
    if (pqc_asym_algo_capabilities != NULL) {
        *pqc_asym_algo_capabilities = m_key_pair_info[key_pair_id - 1].pqc_asym_algo_capabilities;
    }
    if (current_pqc_asym_algo != NULL) {
        *current_pqc_asym_algo = m_key_pair_info[key_pair_id - 1].current_pqc_asym_algo;
    }
    if (hybrid_asym_algo_capabilities != NULL) {
        *hybrid_asym_algo_capabilities =
            m_key_pair_info[key_pair_id - 1].hybrid_asym_algo_capabilities;
    }
    if (current_hybrid_asym_algo != NULL) {
        *current_hybrid_asym_algo = m_key_pair_info[key_pair_id - 1].current_hybrid_asym_algo;
    }
    *assoc_cert_slot_mask = m_key_pair_info[key_pair_id - 1].assoc_cert_slot_mask;

    if (public_key_info_len != NULL) {
        *public_key_info_len = m_key_pair_info[key_pair_id - 1].public_key_info_len;
        if (public_key_info != NULL) {
            libspdm_copy_mem(public_key_info, *public_key_info_len,
                             m_key_pair_info[key_pair_id - 1].public_key_info, *public_key_info_len);
        }
    }

    return true;
}

bool libspdm_read_key_pair_info(
    void *spdm_context,
    const uint32_t *session_id,
    uint8_t key_pair_id,
    uint8_t *total_key_pairs,
    uint16_t *capabilities,
    uint16_t *key_usage_capabilities,
    uint16_t *current_key_usage,
    uint32_t *asym_algo_capabilities,
    uint32_t *current_asym_algo,
    uint32_t *pqc_asym_algo_capabilities,
    uint32_t *current_pqc_asym_algo,
    uint8_t *assoc_cert_slot_mask,
    uint16_t *public_key_info_len,
    uint8_t *public_key_info)
{
    return libspdm_read_key_pair_info_all(
        key_pair_id, total_key_pairs, capabilities, key_usage_capabilities, current_key_usage,
        asym_algo_capabilities, current_asym_algo, pqc_asym_algo_capabilities,
        current_pqc_asym_algo, NULL, NULL, assoc_cert_slot_mask, public_key_info_len,
        public_key_info);
}

bool libspdm_read_key_pair_info_hybrid(
    void *spdm_context,
    const uint32_t *session_id,
    uint8_t key_pair_id,
    uint8_t *total_key_pairs,
    uint16_t *capabilities,
    uint16_t *key_usage_capabilities,
    uint16_t *current_key_usage,
    uint32_t *asym_algo_capabilities,
    uint32_t *current_asym_algo,
    uint32_t *pqc_asym_algo_capabilities,
    uint32_t *current_pqc_asym_algo,
    uint32_t *hybrid_asym_algo_capabilities,
    uint32_t *current_hybrid_asym_algo,
    uint8_t *assoc_cert_slot_mask,
    uint16_t *public_key_info_len,
    uint8_t *public_key_info)
{
    return libspdm_read_key_pair_info_all(
        key_pair_id, total_key_pairs, capabilities, key_usage_capabilities, current_key_usage,
        asym_algo_capabilities, current_asym_algo, pqc_asym_algo_capabilities,
        current_pqc_asym_algo, hybrid_asym_algo_capabilities, current_hybrid_asym_algo,
        assoc_cert_slot_mask, public_key_info_len, public_key_info);
}
#endif /* LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP */

#if LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP

typedef struct
{
    uint8_t key_pair_id;
    uint8_t operation;
    uint16_t desired_key_usage;
    uint32_t desired_asym_algo;
    uint32_t desired_pqc_asym_algo;
    uint32_t desired_hybrid_asym_algo;
    uint8_t desired_assoc_cert_slot_mask;
} libspdm_cached_key_pair_info_data_t;


bool libspdm_read_cached_last_set_key_pair_info_request(uint8_t **last_set_key_pair_info_request,
                                                        size_t *last_set_key_pair_info_request_len)
{
    bool res;
    char file[] = "cached_last_set_key_pair_info_request";

    res = libspdm_read_input_file(file, (void **)last_set_key_pair_info_request,
                                  last_set_key_pair_info_request_len);

    return res;
}

bool libspdm_cache_last_set_key_pair_info_request(const uint8_t *last_set_key_pair_info_request,
                                                  size_t last_set_key_pair_info_request_len)
{
    bool res;
    char file[] = "cached_last_set_key_pair_info_request";

    res = libspdm_write_output_file(file, last_set_key_pair_info_request,
                                    last_set_key_pair_info_request_len);

    return res;
}

static bool libspdm_write_key_pair_info_all(
    uint8_t key_pair_id,
    uint8_t operation,
    uint16_t desired_key_usage,
    uint32_t desired_asym_algo,
    uint32_t desired_pqc_asym_algo,
    uint32_t desired_hybrid_asym_algo,
    uint8_t desired_assoc_cert_slot_mask,
    bool *need_reset)
{
    bool result;
    libspdm_cached_key_pair_info_data_t *cached_key_pair_info;
    libspdm_cached_key_pair_info_data_t current_key_pair_info;
    size_t cached_key_pair_info_len;

    /*check: KeyPairID is 1-based and indexes m_key_pair_info[key_pair_id - 1]*/
    if ((key_pair_id == 0) || (key_pair_id > libspdm_get_total_key_pairs())) {
        return false;
    }

    cached_key_pair_info_len = 0;
    if (*need_reset) {
        result = libspdm_read_cached_last_set_key_pair_info_request(
            (uint8_t **)&cached_key_pair_info,
            &cached_key_pair_info_len);

        if ((result) &&
            (cached_key_pair_info_len == sizeof(libspdm_cached_key_pair_info_data_t)) &&
            (cached_key_pair_info->operation == operation) &&
            (cached_key_pair_info->key_pair_id == key_pair_id) &&
            (cached_key_pair_info->desired_key_usage == desired_key_usage) &&
            (cached_key_pair_info->desired_asym_algo == desired_asym_algo) &&
            (cached_key_pair_info->desired_pqc_asym_algo == desired_pqc_asym_algo) &&
            (cached_key_pair_info->desired_hybrid_asym_algo == desired_hybrid_asym_algo) &&
            (cached_key_pair_info->desired_assoc_cert_slot_mask == desired_assoc_cert_slot_mask)) {
            if (operation == SPDM_SET_KEY_PAIR_INFO_ERASE_OPERATION) {
                m_key_pair_info[key_pair_id - 1].current_key_usage = 0;
                m_key_pair_info[key_pair_id - 1].current_asym_algo = 0;
                m_key_pair_info[key_pair_id - 1].current_pqc_asym_algo = 0;
                m_key_pair_info[key_pair_id - 1].current_hybrid_asym_algo = 0;
                m_key_pair_info[key_pair_id - 1].assoc_cert_slot_mask = 0;
            } else if (operation == SPDM_SET_KEY_PAIR_INFO_GENERATE_OPERATION) {
                m_key_pair_info[key_pair_id - 1].current_key_usage = desired_key_usage;
                m_key_pair_info[key_pair_id - 1].current_asym_algo = desired_asym_algo;
                m_key_pair_info[key_pair_id - 1].current_pqc_asym_algo = desired_pqc_asym_algo;
                m_key_pair_info[key_pair_id - 1].current_hybrid_asym_algo =
                    desired_hybrid_asym_algo;
                m_key_pair_info[key_pair_id - 1].assoc_cert_slot_mask =
                    desired_assoc_cert_slot_mask;
            } else if (operation == SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION) {
                if (desired_key_usage != 0) {
                    m_key_pair_info[key_pair_id - 1].current_key_usage = desired_key_usage;
                }
                if (desired_asym_algo != 0) {
                    m_key_pair_info[key_pair_id - 1].current_asym_algo = desired_asym_algo;
                }
                if (desired_pqc_asym_algo != 0) {
                    m_key_pair_info[key_pair_id - 1].current_pqc_asym_algo = desired_pqc_asym_algo;
                }
                if (desired_hybrid_asym_algo != 0) {
                    m_key_pair_info[key_pair_id - 1].current_hybrid_asym_algo =
                        desired_hybrid_asym_algo;
                }
                m_key_pair_info[key_pair_id - 1].assoc_cert_slot_mask =
                    desired_assoc_cert_slot_mask;
            } else {
                free(cached_key_pair_info);
                return false;
            }

            /*device don't need reset this time*/
            *need_reset = false;
            free(cached_key_pair_info);
            return true;
        } else {
            if (cached_key_pair_info != NULL) {
                free(cached_key_pair_info);
            }

            /* The whole struct is written to a file, so zero its padding too. */
            libspdm_zero_mem(&current_key_pair_info, sizeof(current_key_pair_info));
            current_key_pair_info.operation = operation;
            current_key_pair_info.key_pair_id = key_pair_id;
            current_key_pair_info.desired_key_usage = desired_key_usage;
            current_key_pair_info.desired_asym_algo = desired_asym_algo;
            current_key_pair_info.desired_pqc_asym_algo = desired_pqc_asym_algo;
            current_key_pair_info.desired_hybrid_asym_algo = desired_hybrid_asym_algo;
            current_key_pair_info.desired_assoc_cert_slot_mask = desired_assoc_cert_slot_mask;
            /*device need reset this time: cache the last_set_key_pair_info_request */
            result = libspdm_cache_last_set_key_pair_info_request(
                (const uint8_t *)&current_key_pair_info,
                sizeof(libspdm_cached_key_pair_info_data_t));
            if (!result) {
                return result;
            }

            /*device need reset this time*/
            *need_reset = true;
            return true;
        }
    } else {
        if (operation == SPDM_SET_KEY_PAIR_INFO_ERASE_OPERATION) {
            m_key_pair_info[key_pair_id - 1].current_key_usage = 0;
            m_key_pair_info[key_pair_id - 1].current_asym_algo = 0;
            m_key_pair_info[key_pair_id - 1].current_pqc_asym_algo = 0;
            m_key_pair_info[key_pair_id - 1].current_hybrid_asym_algo = 0;
            m_key_pair_info[key_pair_id - 1].assoc_cert_slot_mask = 0;
        } else if (operation == SPDM_SET_KEY_PAIR_INFO_GENERATE_OPERATION) {
            m_key_pair_info[key_pair_id - 1].current_key_usage = desired_key_usage;
            m_key_pair_info[key_pair_id - 1].current_asym_algo = desired_asym_algo;
            m_key_pair_info[key_pair_id - 1].current_pqc_asym_algo = desired_pqc_asym_algo;
            m_key_pair_info[key_pair_id - 1].current_hybrid_asym_algo =
                desired_hybrid_asym_algo;
            m_key_pair_info[key_pair_id - 1].assoc_cert_slot_mask = desired_assoc_cert_slot_mask;
        } else if (operation == SPDM_SET_KEY_PAIR_INFO_CHANGE_OPERATION) {
            if (desired_key_usage != 0) {
                m_key_pair_info[key_pair_id - 1].current_key_usage = desired_key_usage;
            }
            if (desired_asym_algo != 0) {
                m_key_pair_info[key_pair_id - 1].current_asym_algo = desired_asym_algo;
            }
            if (desired_pqc_asym_algo != 0) {
                m_key_pair_info[key_pair_id - 1].current_pqc_asym_algo = desired_pqc_asym_algo;
            }
            if (desired_hybrid_asym_algo != 0) {
                m_key_pair_info[key_pair_id - 1].current_hybrid_asym_algo =
                    desired_hybrid_asym_algo;
            }
            m_key_pair_info[key_pair_id - 1].assoc_cert_slot_mask = desired_assoc_cert_slot_mask;
        } else {
            return false;
        }

        return true;
    }
}
bool libspdm_write_key_pair_info(
    void *spdm_context,
    const uint32_t *session_id,
    uint8_t key_pair_id,
    uint8_t operation,
    uint16_t desired_key_usage,
    uint32_t desired_asym_algo,
    uint32_t desired_pqc_asym_algo,
    uint8_t desired_assoc_cert_slot_mask,
    bool *need_reset)
{
    return libspdm_write_key_pair_info_all(key_pair_id, operation, desired_key_usage,
                                           desired_asym_algo, desired_pqc_asym_algo, 0,
                                           desired_assoc_cert_slot_mask, need_reset);
}

bool libspdm_write_key_pair_info_hybrid(
    void *spdm_context,
    const uint32_t *session_id,
    uint8_t key_pair_id,
    uint8_t operation,
    uint16_t desired_key_usage,
    uint32_t desired_asym_algo,
    uint32_t desired_pqc_asym_algo,
    uint32_t desired_hybrid_asym_algo,
    uint8_t desired_assoc_cert_slot_mask,
    bool *need_reset)
{
    return libspdm_write_key_pair_info_all(key_pair_id, operation, desired_key_usage,
                                           desired_asym_algo, desired_pqc_asym_algo,
                                           desired_hybrid_asym_algo,
                                           desired_assoc_cert_slot_mask, need_reset);
}
#endif /* #if LIBSPDM_ENABLE_CAPABILITY_SET_KEY_PAIR_INFO_CAP */
