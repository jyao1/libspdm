/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_secured_message_lib.h"

/* The key exchange is a DHE key exchange, a KEM key exchange, or a hybrid key exchange that is a
 * KEM key exchange followed by a DHE key exchange. The contexts that are not NULL tell which. */

uint32_t libspdm_secured_message_key_exchange_get_encap_key_size(
    uint16_t dhe_named_group, uint32_t kem_alg, uint32_t hybrid_kem_alg)
{
    if (hybrid_kem_alg != 0) {
        return libspdm_get_hybrid_kem_encap_key_size(hybrid_kem_alg);
    }
    if (kem_alg != 0) {
        return libspdm_get_kem_encap_key_size(kem_alg);
    }
    return libspdm_get_dhe_pub_key_size(dhe_named_group);
}

uint32_t libspdm_secured_message_key_exchange_get_cipher_text_size(
    uint16_t dhe_named_group, uint32_t kem_alg, uint32_t hybrid_kem_alg)
{
    if (hybrid_kem_alg != 0) {
        return libspdm_get_hybrid_kem_cipher_text_size(hybrid_kem_alg);
    }
    if (kem_alg != 0) {
        return libspdm_get_kem_cipher_text_size(kem_alg);
    }
    return libspdm_get_dhe_pub_key_size(dhe_named_group);
}

bool libspdm_secured_message_key_exchange_new(
    libspdm_secured_message_key_exchange_context_t *context,
    spdm_version_number_t spdm_version, uint16_t dhe_named_group, uint32_t kem_alg,
    uint32_t hybrid_kem_alg, bool is_initiator)
{
    libspdm_zero_mem(context, sizeof(*context));

    if (hybrid_kem_alg != 0) {
        if (!libspdm_get_hybrid_kem_component_algo(hybrid_kem_alg, &context->kem_alg,
                                                   &context->dhe_named_group)) {
            return false;
        }
    } else if (kem_alg != 0) {
        context->kem_alg = kem_alg;
    } else {
        context->dhe_named_group = dhe_named_group;
    }

    if (context->kem_alg != 0) {
        context->kem_context = libspdm_kem_new(spdm_version, context->kem_alg, is_initiator);
        if (context->kem_context == NULL) {
            libspdm_secured_message_key_exchange_free(context);
            return false;
        }
    }
    if (context->dhe_named_group != 0) {
        context->dhe_context = libspdm_dhe_new(spdm_version, context->dhe_named_group,
                                               is_initiator);
        if (context->dhe_context == NULL) {
            libspdm_secured_message_key_exchange_free(context);
            return false;
        }
    }
    return true;
}

void libspdm_secured_message_key_exchange_free(
    libspdm_secured_message_key_exchange_context_t *context)
{
    if (context->kem_context != NULL) {
        libspdm_kem_free(context->kem_alg, context->kem_context);
    }
    if (context->dhe_context != NULL) {
        libspdm_dhe_free(context->dhe_named_group, context->dhe_context);
    }
    libspdm_zero_mem(context, sizeof(*context));
}

/* The sizes of the KEM part and of the DHE part of the data. A part that is not used has size 0. */
static void libspdm_secured_message_key_exchange_get_part_sizes(
    const libspdm_secured_message_key_exchange_context_t *context, bool is_encap_key,
    size_t *kem_size, size_t *dhe_size)
{
    *kem_size = 0;
    *dhe_size = 0;
    if (context->kem_context != NULL) {
        *kem_size = is_encap_key ? libspdm_get_kem_encap_key_size(context->kem_alg) :
                    libspdm_get_kem_cipher_text_size(context->kem_alg);
    }
    if (context->dhe_context != NULL) {
        *dhe_size = libspdm_get_dhe_pub_key_size(context->dhe_named_group);
    }
}

/* Store the KEM shared secret, if any, followed by the DHE shared secret, if any. */
static void libspdm_secured_message_set_shared_secret(
    libspdm_secured_message_context_t *secured_message_context,
    const uint8_t *kem_secret, size_t kem_secret_size,
    const uint8_t *dhe_secret, size_t dhe_secret_size)
{
    libspdm_copy_mem(secured_message_context->master_secret.shared_secret,
                     sizeof(secured_message_context->master_secret.shared_secret),
                     kem_secret, kem_secret_size);
    libspdm_copy_mem(secured_message_context->master_secret.shared_secret + kem_secret_size,
                     sizeof(secured_message_context->master_secret.shared_secret) -
                     kem_secret_size,
                     dhe_secret, dhe_secret_size);
    secured_message_context->shared_key_size = kem_secret_size + dhe_secret_size;
}

bool libspdm_secured_message_key_exchange_generate_key(
    libspdm_secured_message_key_exchange_context_t *context,
    uint8_t *encap_key, size_t *encap_key_size)
{
    size_t kem_size;
    size_t dhe_size;
    size_t capacity;

    libspdm_secured_message_key_exchange_get_part_sizes(context, true, &kem_size, &dhe_size);
    if ((kem_size == 0) && (dhe_size == 0)) {
        return false;
    }
    if (*encap_key_size < kem_size + dhe_size) {
        *encap_key_size = kem_size + dhe_size;
        return false;
    }

    capacity = *encap_key_size;
    if (context->kem_context != NULL) {
        kem_size = capacity;
        if (!libspdm_kem_generate_key(context->kem_alg, context->kem_context,
                                      encap_key, &kem_size)) {
            return false;
        }
    }
    if (context->dhe_context != NULL) {
        dhe_size = capacity - kem_size;
        if (!libspdm_dhe_generate_key(context->dhe_named_group, context->dhe_context,
                                      encap_key + kem_size, &dhe_size)) {
            return false;
        }
    }
    *encap_key_size = kem_size + dhe_size;
    return true;
}

bool libspdm_secured_message_key_exchange_encapsulate(
    libspdm_secured_message_key_exchange_context_t *context,
    const uint8_t *peer_encap_key, size_t peer_encap_key_size,
    uint8_t *cipher_text, size_t *cipher_text_size,
    void *spdm_secured_message_context)
{
    size_t kem_encap_key_size;
    size_t kem_cipher_text_size;
    size_t dhe_size;
    size_t capacity;
    size_t kem_secret_size;
    size_t dhe_secret_size;
    uint8_t kem_secret[LIBSPDM_MAX_KEM_SS_SIZE];
    uint8_t dhe_secret[LIBSPDM_MAX_DHE_SS_SIZE];
    bool result;

    libspdm_secured_message_key_exchange_get_part_sizes(context, true, &kem_encap_key_size,
                                                        &dhe_size);
    libspdm_secured_message_key_exchange_get_part_sizes(context, false, &kem_cipher_text_size,
                                                        &dhe_size);
    if ((kem_cipher_text_size == 0) && (dhe_size == 0)) {
        return false;
    }
    if (peer_encap_key_size != kem_encap_key_size + dhe_size) {
        return false;
    }
    if (*cipher_text_size < kem_cipher_text_size + dhe_size) {
        *cipher_text_size = kem_cipher_text_size + dhe_size;
        return false;
    }

    capacity = *cipher_text_size;
    kem_secret_size = 0;
    dhe_secret_size = 0;
    result = false;

    if (context->kem_context != NULL) {
        kem_cipher_text_size = capacity;
        kem_secret_size = sizeof(kem_secret);
        if (!libspdm_kem_encapsulate(context->kem_alg, context->kem_context,
                                     peer_encap_key, kem_encap_key_size,
                                     cipher_text, &kem_cipher_text_size,
                                     kem_secret, &kem_secret_size)) {
            goto done;
        }
    }
    if (context->dhe_context != NULL) {
        dhe_size = capacity - kem_cipher_text_size;
        if (!libspdm_dhe_generate_key(context->dhe_named_group, context->dhe_context,
                                      cipher_text + kem_cipher_text_size, &dhe_size)) {
            goto done;
        }
        dhe_secret_size = sizeof(dhe_secret);
        if (!libspdm_dhe_compute_key(context->dhe_named_group, context->dhe_context,
                                     peer_encap_key + kem_encap_key_size,
                                     peer_encap_key_size - kem_encap_key_size,
                                     dhe_secret, &dhe_secret_size)) {
            goto done;
        }
    }

    libspdm_secured_message_set_shared_secret(spdm_secured_message_context,
                                              kem_secret, kem_secret_size,
                                              dhe_secret, dhe_secret_size);
    *cipher_text_size = kem_cipher_text_size + dhe_size;
    result = true;

done:
    libspdm_zero_mem(kem_secret, sizeof(kem_secret));
    libspdm_zero_mem(dhe_secret, sizeof(dhe_secret));
    return result;
}

bool libspdm_secured_message_key_exchange_decapsulate(
    libspdm_secured_message_key_exchange_context_t *context,
    const uint8_t *peer_cipher_text, size_t peer_cipher_text_size,
    void *spdm_secured_message_context)
{
    size_t kem_cipher_text_size;
    size_t dhe_size;
    size_t kem_secret_size;
    size_t dhe_secret_size;
    uint8_t kem_secret[LIBSPDM_MAX_KEM_SS_SIZE];
    uint8_t dhe_secret[LIBSPDM_MAX_DHE_SS_SIZE];
    bool result;

    libspdm_secured_message_key_exchange_get_part_sizes(context, false, &kem_cipher_text_size,
                                                        &dhe_size);
    if ((kem_cipher_text_size == 0) && (dhe_size == 0)) {
        return false;
    }
    if (peer_cipher_text_size != kem_cipher_text_size + dhe_size) {
        return false;
    }

    kem_secret_size = 0;
    dhe_secret_size = 0;
    result = false;

    if (context->kem_context != NULL) {
        kem_secret_size = sizeof(kem_secret);
        if (!libspdm_kem_decapsulate(context->kem_alg, context->kem_context,
                                     peer_cipher_text, kem_cipher_text_size,
                                     kem_secret, &kem_secret_size)) {
            goto done;
        }
    }
    if (context->dhe_context != NULL) {
        dhe_secret_size = sizeof(dhe_secret);
        if (!libspdm_dhe_compute_key(context->dhe_named_group, context->dhe_context,
                                     peer_cipher_text + kem_cipher_text_size, dhe_size,
                                     dhe_secret, &dhe_secret_size)) {
            goto done;
        }
    }

    libspdm_secured_message_set_shared_secret(spdm_secured_message_context,
                                              kem_secret, kem_secret_size,
                                              dhe_secret, dhe_secret_size);
    result = true;

done:
    libspdm_zero_mem(kem_secret, sizeof(kem_secret));
    libspdm_zero_mem(dhe_secret, sizeof(dhe_secret));
    return result;
}
