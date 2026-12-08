/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "spdm_unit_test.h"
#include "internal/libspdm_secured_message_lib.h"
#include "internal/libspdm_crypt_lib.h"

/* The largest sizes that the context's arrays hold in this configuration. */
#define AEAD_KEY_SIZE LIBSPDM_MAX_AEAD_KEY_SIZE
#define AEAD_IV_SIZE LIBSPDM_MAX_AEAD_IV_SIZE
#define SESSION_KEYS_SIZE (sizeof(libspdm_secure_session_keys_struct_t) + \
                           (AEAD_KEY_SIZE + AEAD_IV_SIZE + sizeof(uint64_t)) * 2)

static libspdm_secured_message_context_t m_secured_message_context;
static libspdm_secured_message_context_t m_peer_secured_message_context;

/* Sets the AEAD sizes, and application data keys, salts and sequence numbers derived from seed. */
static void set_application_secret(libspdm_secured_message_context_t *secured_message_context,
                                   uint8_t seed)
{
    uint8_t index;

    libspdm_zero_mem(secured_message_context, sizeof(*secured_message_context));
    secured_message_context->aead_key_size = AEAD_KEY_SIZE;
    secured_message_context->aead_iv_size = AEAD_IV_SIZE;
    for (index = 0; index < AEAD_KEY_SIZE; index++) {
        secured_message_context->application_secret.request_data_encryption_key[index] =
            (uint8_t)(seed + index);
        secured_message_context->application_secret.response_data_encryption_key[index] =
            (uint8_t)(seed + 0x40 + index);
    }
    for (index = 0; index < AEAD_IV_SIZE; index++) {
        secured_message_context->application_secret.request_data_salt[index] =
            (uint8_t)(seed + 0x80 + index);
        secured_message_context->application_secret.response_data_salt[index] =
            (uint8_t)(seed + 0xC0 + index);
    }
    secured_message_context->application_secret.request_data_sequence_number = seed + 1;
    secured_message_context->application_secret.response_data_sequence_number = seed + 2;
}

/**
 * Test 1: Export the session keys of one secured message context and import them into another.
 * Expected Behavior: both calls succeed, and the importing context holds the exporting context's
 * application data keys, salts and sequence numbers.
 **/
static void libspdm_test_secured_message_context_data_case1(void **state)
{
    uint8_t session_keys[SESSION_KEYS_SIZE];
    size_t session_keys_size;
    libspdm_session_info_struct_application_secret_t *exported;
    libspdm_session_info_struct_application_secret_t *imported;

    set_application_secret(&m_secured_message_context, 0x01);
    set_application_secret(&m_peer_secured_message_context, 0x20);

    session_keys_size = sizeof(session_keys);
    assert_true(libspdm_secured_message_export_session_keys(&m_secured_message_context,
                                                            session_keys, &session_keys_size));
    assert_int_equal(session_keys_size, sizeof(session_keys));

    assert_true(libspdm_secured_message_import_session_keys(&m_peer_secured_message_context,
                                                            session_keys, session_keys_size));

    exported = &m_secured_message_context.application_secret;
    imported = &m_peer_secured_message_context.application_secret;
    assert_memory_equal(imported->request_data_encryption_key,
                        exported->request_data_encryption_key, AEAD_KEY_SIZE);
    assert_memory_equal(imported->request_data_salt, exported->request_data_salt, AEAD_IV_SIZE);
    assert_int_equal(imported->request_data_sequence_number,
                     exported->request_data_sequence_number);
    assert_memory_equal(imported->response_data_encryption_key,
                        exported->response_data_encryption_key, AEAD_KEY_SIZE);
    assert_memory_equal(imported->response_data_salt, exported->response_data_salt, AEAD_IV_SIZE);
    assert_int_equal(imported->response_data_sequence_number,
                     exported->response_data_sequence_number);
}

/**
 * Test 2: Export the session keys into a buffer that is one byte too small.
 * Expected Behavior: libspdm_secured_message_export_session_keys returns false and returns the
 * required size.
 **/
static void libspdm_test_secured_message_context_data_case2(void **state)
{
    uint8_t session_keys[SESSION_KEYS_SIZE];
    size_t session_keys_size;

    set_application_secret(&m_secured_message_context, 0x01);

    session_keys_size = sizeof(session_keys) - 1;
    assert_false(libspdm_secured_message_export_session_keys(&m_secured_message_context,
                                                             session_keys, &session_keys_size));
    assert_int_equal(session_keys_size, sizeof(session_keys));
}

/**
 * Test 3: Import session keys whose size does not match the context's AEAD key and IV sizes.
 * Expected Behavior: libspdm_secured_message_import_session_keys returns false and leaves the
 * context's application data keys unchanged.
 **/
static void libspdm_test_secured_message_context_data_case3(void **state)
{
    uint8_t session_keys[SESSION_KEYS_SIZE];
    size_t session_keys_size;
    uint8_t request_data_encryption_key[AEAD_KEY_SIZE];

    set_application_secret(&m_secured_message_context, 0x01);
    set_application_secret(&m_peer_secured_message_context, 0x20);

    session_keys_size = sizeof(session_keys);
    assert_true(libspdm_secured_message_export_session_keys(&m_secured_message_context,
                                                            session_keys, &session_keys_size));
    libspdm_copy_mem(request_data_encryption_key, sizeof(request_data_encryption_key),
                     m_peer_secured_message_context.application_secret
                     .request_data_encryption_key, AEAD_KEY_SIZE);

    /* {ERROR} The session keys are one byte shorter than the context requires. */
    assert_false(libspdm_secured_message_import_session_keys(&m_peer_secured_message_context,
                                                             session_keys,
                                                             session_keys_size - 1));
    assert_memory_equal(m_peer_secured_message_context.application_secret
                        .request_data_encryption_key,
                        request_data_encryption_key, AEAD_KEY_SIZE);
}

/**
 * Test 4: Import a shared secret of the size that the context expects.
 * Expected Behavior: libspdm_secured_message_import_shared_secret returns true, and the context
 * holds the shared secret and its size.
 **/
static void libspdm_test_secured_message_context_data_case4(void **state)
{
    uint8_t shared_secret[LIBSPDM_MAX_SHARED_KEY_SIZE];

    libspdm_zero_mem(&m_secured_message_context, sizeof(m_secured_message_context));
    m_secured_message_context.shared_key_size = sizeof(shared_secret);
    libspdm_set_mem(shared_secret, sizeof(shared_secret), 0x5A);

    assert_true(libspdm_secured_message_import_shared_secret(&m_secured_message_context,
                                                             shared_secret,
                                                             sizeof(shared_secret)));
    assert_int_equal(m_secured_message_context.shared_key_size, sizeof(shared_secret));
    assert_memory_equal(m_secured_message_context.master_secret.shared_secret, shared_secret,
                        sizeof(shared_secret));
}

/**
 * Test 5: Import a shared secret that is larger than the context expects.
 * Expected Behavior: libspdm_secured_message_import_shared_secret returns false and leaves the
 * context's shared secret size unchanged.
 **/
static void libspdm_test_secured_message_context_data_case5(void **state)
{
    uint8_t shared_secret[LIBSPDM_MAX_SHARED_KEY_SIZE];

    libspdm_zero_mem(&m_secured_message_context, sizeof(m_secured_message_context));
    /* {ERROR} The shared secret is one byte larger than the context expects. */
    m_secured_message_context.shared_key_size = sizeof(shared_secret) - 1;
    libspdm_set_mem(shared_secret, sizeof(shared_secret), 0x5A);

    assert_false(libspdm_secured_message_import_shared_secret(&m_secured_message_context,
                                                              shared_secret,
                                                              sizeof(shared_secret)));
    assert_int_equal(m_secured_message_context.shared_key_size, sizeof(shared_secret) - 1);
}

/**
 * Test 6: Export the session keys into a buffer that is one byte larger than they are, then import
 * them.
 * Expected Behavior: libspdm_secured_message_export_session_keys returns true and the size of the
 * session keys rather than the size of the buffer, and
 * libspdm_secured_message_import_session_keys accepts that size.
 **/
static void libspdm_test_secured_message_context_data_case6(void **state)
{
    uint8_t session_keys[SESSION_KEYS_SIZE + 1];
    size_t session_keys_size;

    set_application_secret(&m_secured_message_context, 0x01);
    set_application_secret(&m_peer_secured_message_context, 0x20);

    session_keys_size = sizeof(session_keys);
    assert_true(libspdm_secured_message_export_session_keys(&m_secured_message_context,
                                                            session_keys, &session_keys_size));
    assert_int_equal(session_keys_size, SESSION_KEYS_SIZE);

    assert_true(libspdm_secured_message_import_session_keys(&m_peer_secured_message_context,
                                                            session_keys, session_keys_size));
}

/* The key exchange of the initiator and the responder, which is a DHE, KEM or hybrid KEM key
 * exchange. Both compute the same shared secret, and the sizes are the ones of the algorithm. */
static void libspdm_test_key_exchange(uint16_t dhe_named_group, uint32_t kem_alg,
                                      uint32_t hybrid_kem_alg, size_t expected_encap_key_size,
                                      size_t expected_cipher_text_size,
                                      size_t expected_shared_secret_size)
{
    const spdm_version_number_t version = SPDM_MESSAGE_VERSION_15 <<
                                          SPDM_VERSION_NUMBER_SHIFT_BIT;
    uint8_t request_data[LIBSPDM_REQ_EXCHANGE_DATA_MAX_SIZE];
    uint8_t response_data[LIBSPDM_RSP_EXCHANGE_DATA_MAX_SIZE];
    size_t request_data_size;
    size_t response_data_size;
    libspdm_secured_message_key_exchange_context_t initiator;
    libspdm_secured_message_key_exchange_context_t responder;

    assert_int_equal(libspdm_secured_message_key_exchange_get_encap_key_size(
                         dhe_named_group, kem_alg, hybrid_kem_alg),
                     expected_encap_key_size);
    assert_int_equal(libspdm_secured_message_key_exchange_get_cipher_text_size(
                         dhe_named_group, kem_alg, hybrid_kem_alg),
                     expected_cipher_text_size);

    assert_true(libspdm_secured_message_key_exchange_new(&initiator, version, dhe_named_group,
                                                         kem_alg, hybrid_kem_alg, true));
    assert_true(libspdm_secured_message_key_exchange_new(&responder, version, dhe_named_group,
                                                         kem_alg, hybrid_kem_alg, false));

    /* KEY_EXCHANGE ExchangeData. */
    request_data_size = sizeof(request_data);
    assert_true(libspdm_secured_message_key_exchange_generate_key(&initiator, request_data,
                                                         &request_data_size));
    assert_int_equal(request_data_size, expected_encap_key_size);

    /* KEY_EXCHANGE_RSP ExchangeData and the shared secret of the responder. */
    libspdm_zero_mem(&m_secured_message_context, sizeof(m_secured_message_context));
    response_data_size = sizeof(response_data);
    assert_true(libspdm_secured_message_key_exchange_encapsulate(
                    &responder, request_data, request_data_size,
                    response_data, &response_data_size, &m_secured_message_context));
    assert_int_equal(response_data_size, expected_cipher_text_size);
    assert_int_equal(m_secured_message_context.shared_key_size, expected_shared_secret_size);

    /* The shared secret of the initiator. */
    libspdm_zero_mem(&m_peer_secured_message_context, sizeof(m_peer_secured_message_context));
    assert_true(libspdm_secured_message_key_exchange_decapsulate(
                    &initiator, response_data, response_data_size,
                    &m_peer_secured_message_context));
    assert_int_equal(m_peer_secured_message_context.shared_key_size,
                     m_secured_message_context.shared_key_size);
    assert_memory_equal(m_peer_secured_message_context.master_secret.shared_secret,
                        m_secured_message_context.master_secret.shared_secret,
                        m_secured_message_context.shared_key_size);

    /* A cipher text, or an encapsulation key, of a wrong size fails. */
    assert_false(libspdm_secured_message_key_exchange_decapsulate(
                     &initiator, response_data, response_data_size - 1,
                     &m_peer_secured_message_context));
    response_data_size = sizeof(response_data);
    assert_false(libspdm_secured_message_key_exchange_encapsulate(
                     &responder, request_data, request_data_size - 1,
                     response_data, &response_data_size, &m_secured_message_context));

    /* A buffer that is too small fails and returns the required size. */
    request_data_size = expected_encap_key_size - 1;
    assert_false(libspdm_secured_message_key_exchange_generate_key(&initiator, request_data,
                                                          &request_data_size));
    assert_int_equal(request_data_size, expected_encap_key_size);

    libspdm_secured_message_key_exchange_free(&initiator);
    libspdm_secured_message_key_exchange_free(&responder);
    assert_null(initiator.kem_context);
    assert_null(initiator.dhe_context);
}

/**
 * Test 7: the key exchange of a hybrid KEM algorithm, which is a KEM key exchange followed by a
 *         DHE key exchange.
 * Expected behavior: the initiator and the responder compute the same shared secret, which is the
 *                    KEM shared secret followed by the DHE shared secret, and the ExchangeData has
 *                    the KEM data followed by the DHE data.
 **/
static void libspdm_test_secured_message_hybrid_kem_case7(void **state)
{
#if (LIBSPDM_ML_KEM_1024_SUPPORT) && \
    (((LIBSPDM_HYBRID_MLKEM1024_ECDHE_P384_SUPPORT) && (LIBSPDM_ECDHE_P384_SUPPORT)) || \
     ((LIBSPDM_HYBRID_MLKEM1024_ECDHE_P521_SUPPORT) && (LIBSPDM_ECDHE_P521_SUPPORT)))
    static const uint32_t hybrid_kem_algs[] = {
#if ((LIBSPDM_HYBRID_MLKEM1024_ECDHE_P384_SUPPORT) && (LIBSPDM_ECDHE_P384_SUPPORT))
        SPDM_ALGORITHMS_HYBRID_KEM_ALG_MLKEM1024_ECDH_P384,
#endif
#if ((LIBSPDM_HYBRID_MLKEM1024_ECDHE_P521_SUPPORT) && (LIBSPDM_ECDHE_P521_SUPPORT))
        SPDM_ALGORITHMS_HYBRID_KEM_ALG_MLKEM1024_ECDH_P521,
#endif
    };
    uint32_t kem_alg;
    uint16_t dhe_named_group;
    size_t index;

    for (index = 0; index < LIBSPDM_ARRAY_SIZE(hybrid_kem_algs); index++) {
        assert_true(libspdm_get_hybrid_kem_component_algo(hybrid_kem_algs[index], &kem_alg,
                                                          &dhe_named_group));
        assert_int_equal(kem_alg, SPDM_ALGORITHMS_KEM_ALG_ML_KEM_1024);

        /* The sizes are the KEM size followed by the DHE size. */
        libspdm_test_key_exchange(
            0, 0, hybrid_kem_algs[index],
            libspdm_get_kem_encap_key_size(kem_alg) + libspdm_get_dhe_pub_key_size(dhe_named_group),
            libspdm_get_kem_cipher_text_size(kem_alg) +
            libspdm_get_dhe_pub_key_size(dhe_named_group),
            libspdm_get_kem_shared_secret_size(kem_alg) +
            libspdm_get_dhe_shared_secret_size(dhe_named_group));

        assert_int_equal(libspdm_get_hybrid_kem_encap_key_size(hybrid_kem_algs[index]),
                         libspdm_get_kem_encap_key_size(kem_alg) +
                         libspdm_get_dhe_pub_key_size(dhe_named_group));
        assert_int_equal(libspdm_get_hybrid_kem_cipher_text_size(hybrid_kem_algs[index]),
                         libspdm_get_kem_cipher_text_size(kem_alg) +
                         libspdm_get_dhe_pub_key_size(dhe_named_group));
        assert_int_equal(libspdm_get_hybrid_kem_shared_secret_size(hybrid_kem_algs[index]),
                         libspdm_get_kem_shared_secret_size(kem_alg) +
                         libspdm_get_dhe_shared_secret_size(dhe_named_group));
    }

    /* An unknown hybrid KEM algorithm has no size. */
    assert_int_equal(libspdm_get_hybrid_kem_encap_key_size(0), 0);
    assert_int_equal(libspdm_get_hybrid_kem_cipher_text_size(0), 0);
    assert_int_equal(libspdm_get_hybrid_kem_shared_secret_size(0), 0);
#else
    skip();
#endif
}

/**
 * Test 8: the key exchange of a DHE algorithm and of a KEM algorithm, with the same functions as
 *         the hybrid KEM algorithm.
 * Expected behavior: the initiator and the responder compute the same shared secret, and the
 *                    ExchangeData is the DHE public key, or the KEM data.
 **/
static void libspdm_test_secured_message_kem_case8(void **state)
{
#if LIBSPDM_ECDHE_P384_SUPPORT
    libspdm_test_key_exchange(
        SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1, 0, 0,
        libspdm_get_dhe_pub_key_size(SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1),
        libspdm_get_dhe_pub_key_size(SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1),
        libspdm_get_dhe_shared_secret_size(SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1));
#endif
#if LIBSPDM_ML_KEM_1024_SUPPORT
    libspdm_test_key_exchange(
        0, SPDM_ALGORITHMS_KEM_ALG_ML_KEM_1024, 0,
        libspdm_get_kem_encap_key_size(SPDM_ALGORITHMS_KEM_ALG_ML_KEM_1024),
        libspdm_get_kem_cipher_text_size(SPDM_ALGORITHMS_KEM_ALG_ML_KEM_1024),
        libspdm_get_kem_shared_secret_size(SPDM_ALGORITHMS_KEM_ALG_ML_KEM_1024));
#endif
#if !(LIBSPDM_ECDHE_P384_SUPPORT) && !(LIBSPDM_ML_KEM_1024_SUPPORT)
    skip();
#endif
}
static libspdm_test_context_t m_libspdm_secured_message_context_data_test_context = {
    LIBSPDM_TEST_CONTEXT_VERSION,
    true,
    NULL,
    NULL,
};

/**
 * Test 9: the secured message context of a hybrid KEM algorithm.
 * Expected behavior: the shared key size is that of the hybrid KEM, so a shared secret of that size
 *                    can be imported, and without a hybrid KEM it is the one of the DHE.
 **/
static void libspdm_test_secured_message_hybrid_set_algorithms_case9(void **state)
{
#if (LIBSPDM_HYBRID_MLKEM1024_ECDHE_P384_SUPPORT) && (LIBSPDM_ML_KEM_1024_SUPPORT) && \
    (LIBSPDM_ECDHE_P384_SUPPORT)
    uint8_t shared_secret[LIBSPDM_MAX_SHARED_KEY_SIZE];
    size_t shared_secret_size;

    shared_secret_size = libspdm_get_hybrid_kem_shared_secret_size(
        SPDM_ALGORITHMS_HYBRID_KEM_ALG_MLKEM1024_ECDH_P384);
    assert_int_not_equal(shared_secret_size, 0);
    libspdm_set_mem(shared_secret, sizeof(shared_secret), 0x5A);

    libspdm_zero_mem(&m_secured_message_context, sizeof(m_secured_message_context));
    libspdm_secured_message_set_algorithms(
        &m_secured_message_context, SPDM_MESSAGE_VERSION_15 << SPDM_VERSION_NUMBER_SHIFT_BIT,
        SECURED_SPDM_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384, 0, 0,
        SPDM_ALGORITHMS_HYBRID_KEM_ALG_MLKEM1024_ECDH_P384,
        SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM, SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM);
    assert_int_equal(m_secured_message_context.hybrid_kem_alg,
                     SPDM_ALGORITHMS_HYBRID_KEM_ALG_MLKEM1024_ECDH_P384);
    assert_int_equal(m_secured_message_context.shared_key_size, shared_secret_size);

    /* A shared secret that is larger than the one of the hybrid KEM is not imported. */
    assert_false(libspdm_secured_message_import_shared_secret(
                     &m_secured_message_context, shared_secret, shared_secret_size + 1));
    assert_true(libspdm_secured_message_import_shared_secret(
                    &m_secured_message_context, shared_secret, shared_secret_size));
    assert_memory_equal(m_secured_message_context.master_secret.shared_secret, shared_secret,
                        shared_secret_size);

    /* Without a hybrid KEM, the shared key size is that of the DHE. */
    libspdm_zero_mem(&m_secured_message_context, sizeof(m_secured_message_context));
    libspdm_secured_message_set_algorithms(
        &m_secured_message_context, SPDM_MESSAGE_VERSION_15 << SPDM_VERSION_NUMBER_SHIFT_BIT,
        SECURED_SPDM_VERSION_12 << SPDM_VERSION_NUMBER_SHIFT_BIT,
        SPDM_ALGORITHMS_BASE_HASH_ALGO_TPM_ALG_SHA_384,
        SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1, 0, 0,
        SPDM_ALGORITHMS_AEAD_CIPHER_SUITE_AES_256_GCM, SPDM_ALGORITHMS_KEY_SCHEDULE_SPDM);
    assert_int_equal(m_secured_message_context.hybrid_kem_alg, 0);
    assert_int_equal(m_secured_message_context.shared_key_size,
                     libspdm_get_dhe_shared_secret_size(
                         SPDM_ALGORITHMS_DHE_NAMED_GROUP_SECP_384_R1));
#else
    skip();
#endif
}

int libspdm_secured_message_context_data_test_main(void)
{
    const struct CMUnitTest spdm_secured_message_context_data_tests[] = {
        cmocka_unit_test(libspdm_test_secured_message_context_data_case1),
        cmocka_unit_test(libspdm_test_secured_message_context_data_case2),
        cmocka_unit_test(libspdm_test_secured_message_context_data_case3),
        cmocka_unit_test(libspdm_test_secured_message_context_data_case4),
        cmocka_unit_test(libspdm_test_secured_message_context_data_case5),
        cmocka_unit_test(libspdm_test_secured_message_context_data_case6),
        cmocka_unit_test(libspdm_test_secured_message_hybrid_kem_case7),
        cmocka_unit_test(libspdm_test_secured_message_kem_case8),
        cmocka_unit_test(libspdm_test_secured_message_hybrid_set_algorithms_case9),
    };

    libspdm_setup_test_context(&m_libspdm_secured_message_context_data_test_context);

    return cmocka_run_group_tests(spdm_secured_message_context_data_tests,
                                  libspdm_unit_test_group_setup,
                                  libspdm_unit_test_group_teardown);
}
