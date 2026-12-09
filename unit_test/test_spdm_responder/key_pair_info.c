/**
 *  Copyright Notice:
 *  Copyright 2024-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_responder_lib.h"
#include "internal/libspdm_requester_lib.h"

#if LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP

spdm_get_key_pair_info_request_t m_libspdm_get_key_pair_info_request1 = {
    { SPDM_MESSAGE_VERSION_13, SPDM_GET_KEY_PAIR_INFO, 0, 0 },
    4
};
size_t m_libspdm_get_key_pair_info_request1_size = sizeof(m_libspdm_get_key_pair_info_request1);

/**
 * Test 1: Successful response to get key pair info with key pair id 4
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, and correct response message size and fields
 **/
static void rsp_key_pair_info_case1(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_key_pair_info_response_t *spdm_response;
    uint8_t key_pair_id;
    uint16_t public_key_info_len;
    uint8_t public_key_info_ecp256[] = {0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x03, 0x01, 0x07};

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x1;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    key_pair_id = 4;
    public_key_info_len = sizeof(public_key_info_ecp256);

    response_size = sizeof(response);

    status = libspdm_get_response_key_pair_info(
        spdm_context, m_libspdm_get_key_pair_info_request1_size,
        &m_libspdm_get_key_pair_info_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_key_pair_info_response_t) + public_key_info_len);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_KEY_PAIR_INFO);
    assert_int_equal(spdm_response->key_pair_id, key_pair_id);
}

/**
 * Test 2:
 * An SPDM endpoint shall contain KeyPairID s starting from 1 to TotalKeyPairs inclusive and without gaps.
 * KeyPairID is set to 0.
 * Expected Behavior:  Generate error response message
 **/
static void rsp_key_pair_info_case2(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_key_pair_info_response_t *spdm_response;
    uint8_t key_pair_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x2;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    /* An SPDM endpoint shall contain KeyPairID s starting from 1 to TotalKeyPairs inclusive and without gaps.
     * KeyPairID is set to 0.*/
    key_pair_id = 0;
    m_libspdm_get_key_pair_info_request1.key_pair_id = key_pair_id;

    response_size = sizeof(response);

    status = libspdm_get_response_key_pair_info(
        spdm_context, m_libspdm_get_key_pair_info_request1_size,
        &m_libspdm_get_key_pair_info_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
}

/**
 * Test 3: The key_pair_id is greater than the total key pairs
 * Expected Behavior:  Generate error response message
 **/
static void rsp_key_pair_info_case3(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_key_pair_info_response_t *spdm_response;
    uint8_t key_pair_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x3;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    /* key_pair_id > total_key_pairs (0xFF exceeds any possible TotalKeyPairs) */
    key_pair_id = 0xFF;
    m_libspdm_get_key_pair_info_request1.key_pair_id = key_pair_id;

    response_size = sizeof(response);

    status = libspdm_get_response_key_pair_info(
        spdm_context, m_libspdm_get_key_pair_info_request1_size,
        &m_libspdm_get_key_pair_info_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_INVALID_REQUEST);
    assert_int_equal(spdm_response->header.param2, 0);
}

/**
 * Test 4: not set KEY_PAIR_INFO
 * Expected Behavior:  Generate error response message
 **/
static void rsp_key_pair_info_case4(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_key_pair_info_response_t *spdm_response;
    uint8_t key_pair_id;

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x4;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_13 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    /* not set KEY_PAIR_INFO*/
    spdm_context->local_context.capability.flags &=
        ~SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    key_pair_id = 1;
    m_libspdm_get_key_pair_info_request1.key_pair_id = key_pair_id;

    response_size = sizeof(response);

    status = libspdm_get_response_key_pair_info(
        spdm_context, m_libspdm_get_key_pair_info_request1_size,
        &m_libspdm_get_key_pair_info_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_ERROR);
    assert_int_equal(spdm_response->header.param1, SPDM_ERROR_CODE_UNSUPPORTED_REQUEST);
    assert_int_equal(spdm_response->header.param2, SPDM_GET_KEY_PAIR_INFO);
}

/**
 * Test 5: Successful response to get key pair info with key pair id 4 in SPDM 1.4.
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, and the response carries the
 * SPDM 1.4 PQC tail (PqcAsymAlgoCapLen + PqcAsymAlgoCapabilities + CurrentPqcAsymAlgoLen +
 * CurrentPqcAsymAlgo = 10 bytes) exactly, with no extra trailing bytes.
 **/
static void rsp_key_pair_info_case5(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_key_pair_info_response_t *spdm_response;
    uint8_t key_pair_id;
    uint16_t public_key_info_len;
    const uint8_t *ptr;
    const size_t pqc_tail_size = sizeof(uint8_t) + sizeof(uint32_t) +
                                 sizeof(uint8_t) + sizeof(uint32_t);
    uint8_t public_key_info_ecp256[] = {0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x03, 0x01, 0x07};

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x5;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_14 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    key_pair_id = 4;
    public_key_info_len = sizeof(public_key_info_ecp256);

    m_libspdm_get_key_pair_info_request1.header.spdm_version = SPDM_MESSAGE_VERSION_14;
    m_libspdm_get_key_pair_info_request1.key_pair_id = key_pair_id;

    response_size = sizeof(response);

    status = libspdm_get_response_key_pair_info(
        spdm_context, m_libspdm_get_key_pair_info_request1_size,
        &m_libspdm_get_key_pair_info_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    /* The response shall be exactly the header + public key info + the 10-byte PQC tail. */
    assert_int_equal(response_size,
                     sizeof(spdm_key_pair_info_response_t) + public_key_info_len + pqc_tail_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_KEY_PAIR_INFO);
    assert_int_equal(spdm_response->key_pair_id, key_pair_id);
    assert_int_equal(spdm_response->public_key_info_len, public_key_info_len);

    /* Verify the PQC tail length prefixes are both 4 (sizeof(uint32_t)). */
    ptr = (const uint8_t *)spdm_response + sizeof(spdm_key_pair_info_response_t) +
          public_key_info_len;
    assert_int_equal(ptr[0], sizeof(uint32_t));
    assert_int_equal(ptr[sizeof(uint8_t) + sizeof(uint32_t)], sizeof(uint32_t));

    /* restore request version for subsequent runs */
    m_libspdm_get_key_pair_info_request1.header.spdm_version = SPDM_MESSAGE_VERSION_13;
}

/**
 * Test 6: Successful response to get key pair info with a key pair of a non-hybrid algorithm in
 * SPDM 1.5.
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, and the response carries the PQC
 * tail and the SPDM 1.5 hybrid tail (HybridAsymAlgoCapabilities + CurrentHybridAsymAlgo = 8 bytes)
 * exactly. No hybrid algorithm is configured for the key pair.
 **/
static void rsp_key_pair_info_case6(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_key_pair_info_response_t *spdm_response;
    uint8_t key_pair_id;
    uint16_t public_key_info_len;
    const uint8_t *ptr;
    const size_t tail_size = sizeof(uint8_t) + sizeof(uint32_t) +
                             sizeof(uint8_t) + sizeof(uint32_t) +
                             sizeof(uint32_t) + sizeof(uint32_t);
    uint8_t public_key_info_ecp256[] = {0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D,
                                        0x03, 0x01, 0x07};

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x6;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_15 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    key_pair_id = 4;
    public_key_info_len = sizeof(public_key_info_ecp256);

    m_libspdm_get_key_pair_info_request1.header.spdm_version = SPDM_MESSAGE_VERSION_15;
    m_libspdm_get_key_pair_info_request1.key_pair_id = key_pair_id;

    response_size = sizeof(response);

    status = libspdm_get_response_key_pair_info(
        spdm_context, m_libspdm_get_key_pair_info_request1_size,
        &m_libspdm_get_key_pair_info_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size,
                     sizeof(spdm_key_pair_info_response_t) + public_key_info_len + tail_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->header.request_response_code, SPDM_KEY_PAIR_INFO);
    assert_int_equal(spdm_response->key_pair_id, key_pair_id);

    /* The key pair has no hybrid asymmetric algorithm configured. */
    ptr = (const uint8_t *)spdm_response + sizeof(spdm_key_pair_info_response_t) +
          public_key_info_len + sizeof(uint8_t) + sizeof(uint32_t) +
          sizeof(uint8_t) + sizeof(uint32_t);
    assert_int_equal(libspdm_read_uint32(ptr + sizeof(uint32_t)), 0);

    /* restore request version for subsequent runs */
    m_libspdm_get_key_pair_info_request1.header.spdm_version = SPDM_MESSAGE_VERSION_13;
}

#if (LIBSPDM_HYBRID_MLDSA87_ECDSA_P384_SUPPORT) && (LIBSPDM_ML_DSA_87_SUPPORT) && \
    (LIBSPDM_ECDSA_P384_SUPPORT)
/**
 * Test 7: Successful response to get key pair info with the key pair of a hybrid asymmetric
 * algorithm in SPDM 1.5.
 * Expected Behavior: get a LIBSPDM_STATUS_SUCCESS return code, and the response reports the hybrid
 * asymmetric algorithm as the current algorithm, and no other algorithm. The PublicKeyInfo is
 * the PQC AlgorithmIdentifier followed by the traditional one.
 **/
static void rsp_key_pair_info_case7(void **state)
{
    libspdm_return_t status;
    libspdm_test_context_t *spdm_test_context;
    libspdm_context_t *spdm_context;
    size_t response_size;
    uint8_t response[LIBSPDM_MAX_SPDM_MSG_SIZE];
    spdm_key_pair_info_response_t *spdm_response;
    uint8_t key_pair_id;
    const uint8_t *ptr;
    const size_t tail_size = sizeof(uint8_t) + sizeof(uint32_t) +
                             sizeof(uint8_t) + sizeof(uint32_t) +
                             sizeof(uint32_t) + sizeof(uint32_t);
    /* ML-DSA-87 (13 bytes) followed by ECDSA-P384 (18 bytes) */
    const uint8_t public_key_info_hybrid[] = {
        0x30, 0x0A, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
        0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05,
        0x2B, 0x81, 0x04, 0x00, 0x22};

    spdm_test_context = *state;
    spdm_context = spdm_test_context->spdm_context;
    spdm_test_context->case_id = 0x7;
    spdm_context->connection_info.version = SPDM_MESSAGE_VERSION_15 <<
                                            SPDM_VERSION_NUMBER_SHIFT_BIT;
    spdm_context->connection_info.connection_state = LIBSPDM_CONNECTION_STATE_AUTHENTICATED;
    spdm_context->connection_info.algorithm.base_asym_algo = m_libspdm_use_asym_algo;
    spdm_context->local_context.capability.flags |=
        SPDM_GET_CAPABILITIES_RESPONSE_FLAGS_GET_KEY_PAIR_INFO_CAP;

    key_pair_id = libspdm_get_key_pair_id_by_slot_hybrid(
        0, 0, SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_ECDSA_P384, 0);
    assert_int_not_equal(key_pair_id, 0);

    m_libspdm_get_key_pair_info_request1.header.spdm_version = SPDM_MESSAGE_VERSION_15;
    m_libspdm_get_key_pair_info_request1.key_pair_id = key_pair_id;

    response_size = sizeof(response);

    status = libspdm_get_response_key_pair_info(
        spdm_context, m_libspdm_get_key_pair_info_request1_size,
        &m_libspdm_get_key_pair_info_request1, &response_size, response);
    assert_int_equal(status, LIBSPDM_STATUS_SUCCESS);
    assert_int_equal(response_size, sizeof(spdm_key_pair_info_response_t) +
                     sizeof(public_key_info_hybrid) + tail_size);
    spdm_response = (void *)response;
    assert_int_equal(spdm_response->key_pair_id, key_pair_id);
    assert_int_equal(spdm_response->current_asym_algo, 0);
    assert_int_equal(spdm_response->public_key_info_len, sizeof(public_key_info_hybrid));
    assert_memory_equal((const uint8_t *)(spdm_response + 1), public_key_info_hybrid,
                        sizeof(public_key_info_hybrid));

    ptr = (const uint8_t *)(spdm_response + 1) + sizeof(public_key_info_hybrid);
    /* The current PQC algorithm is none. */
    assert_int_equal(libspdm_read_uint32(ptr + sizeof(uint8_t) + sizeof(uint32_t) +
                                         sizeof(uint8_t)), 0);
    ptr += sizeof(uint8_t) + sizeof(uint32_t) + sizeof(uint8_t) + sizeof(uint32_t);
    assert_int_equal(libspdm_read_uint32(ptr) &
                     SPDM_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_MLDSA87_ECDSA_P384,
                     SPDM_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_MLDSA87_ECDSA_P384);
    assert_int_equal(libspdm_read_uint32(ptr + sizeof(uint32_t)),
                     SPDM_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_MLDSA87_ECDSA_P384);

    /* restore request version for subsequent runs */
    m_libspdm_get_key_pair_info_request1.header.spdm_version = SPDM_MESSAGE_VERSION_13;
}
#endif

int libspdm_rsp_key_pair_info_test(void)
{
    const struct CMUnitTest test_cases[] = {
        /* Success Case to get key pair info*/
        cmocka_unit_test(rsp_key_pair_info_case1),
        /* The KeyPairID is at least 1 , KeyPairID is set to 0.*/
        cmocka_unit_test(rsp_key_pair_info_case2),
        /* KeyPairID > total_key_pairs*/
        cmocka_unit_test(rsp_key_pair_info_case3),
        /* capability not set KEY_PAIR_INFO*/
        cmocka_unit_test(rsp_key_pair_info_case4),
        /* Success Case to get key pair info in SPDM 1.4 (exact PQC tail size)*/
        cmocka_unit_test(rsp_key_pair_info_case5),
        /* Success Case to get key pair info in SPDM 1.5 (exact hybrid tail size)*/
        cmocka_unit_test(rsp_key_pair_info_case6),
#if (LIBSPDM_HYBRID_MLDSA87_ECDSA_P384_SUPPORT) && (LIBSPDM_ML_DSA_87_SUPPORT) && \
    (LIBSPDM_ECDSA_P384_SUPPORT)
        /* Success Case to get the key pair info of a hybrid asymmetric algorithm in SPDM 1.5*/
        cmocka_unit_test(rsp_key_pair_info_case7),
#endif
    };

    libspdm_test_context_t test_context = {
        LIBSPDM_TEST_CONTEXT_VERSION,
        false,
    };
    libspdm_setup_test_context(&test_context);

    return cmocka_run_group_tests(test_cases,
                                  libspdm_unit_test_group_setup,
                                  libspdm_unit_test_group_teardown);
}

#endif /* LIBSPDM_ENABLE_CAPABILITY_GET_KEY_PAIR_INFO_CAP*/
