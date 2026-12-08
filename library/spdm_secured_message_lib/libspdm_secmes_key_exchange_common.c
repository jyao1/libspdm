/**
 *  Copyright Notice:
 *  Copyright 2021-2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal/libspdm_secured_message_lib.h"

/* The key exchange is a DHE key exchange, a KEM key exchange, or a hybrid key exchange that is a
 * KEM key exchange followed by a DHE key exchange. hybrid_kem_alg, and else the contexts that are
 * not NULL, tell which. */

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

/* The hybrid KEM contexts are the KEM context and the DHE context of the key exchange context. */
static void libspdm_secured_message_key_exchange_get_hybrid_context(
    const libspdm_secured_message_key_exchange_context_t *context,
    libspdm_hybrid_kem_context_t *hybrid_context)
{
    hybrid_context->kem_context = context->kem_context;
    hybrid_context->dhe_context = context->dhe_context;
}

bool libspdm_secured_message_key_exchange_new(
    libspdm_secured_message_key_exchange_context_t *context,
    spdm_version_number_t spdm_version, uint16_t dhe_named_group, uint32_t kem_alg,
    uint32_t hybrid_kem_alg, bool is_initiator)
{
    libspdm_hybrid_kem_context_t hybrid_context;

    libspdm_zero_mem(context, sizeof(*context));

    if (hybrid_kem_alg != 0) {
        context->hybrid_kem_alg = hybrid_kem_alg;
        if (!libspdm_hybrid_kem_new(spdm_version, hybrid_kem_alg, is_initiator,
                                    &hybrid_context)) {
            libspdm_zero_mem(context, sizeof(*context));
            return false;
        }
        context->kem_context = hybrid_context.kem_context;
        context->dhe_context = hybrid_context.dhe_context;
    } else if (kem_alg != 0) {
        context->kem_alg = kem_alg;
        context->kem_context = libspdm_kem_new(spdm_version, kem_alg, is_initiator);
        if (context->kem_context == NULL) {
            libspdm_zero_mem(context, sizeof(*context));
            return false;
        }
    } else {
        context->dhe_named_group = dhe_named_group;
        context->dhe_context = libspdm_dhe_new(spdm_version, dhe_named_group, is_initiator);
        if (context->dhe_context == NULL) {
            libspdm_zero_mem(context, sizeof(*context));
            return false;
        }
    }
    return true;
}

void libspdm_secured_message_key_exchange_free(
    libspdm_secured_message_key_exchange_context_t *context)
{
    libspdm_hybrid_kem_context_t hybrid_context;

    if (context->hybrid_kem_alg != 0) {
        libspdm_secured_message_key_exchange_get_hybrid_context(context, &hybrid_context);
        libspdm_hybrid_kem_free(context->hybrid_kem_alg, &hybrid_context);
    } else if (context->kem_context != NULL) {
        libspdm_kem_free(context->kem_alg, context->kem_context);
    } else if (context->dhe_context != NULL) {
        libspdm_dhe_free(context->dhe_named_group, context->dhe_context);
    }
    libspdm_zero_mem(context, sizeof(*context));
}

bool libspdm_secured_message_key_exchange_generate_key(
    libspdm_secured_message_key_exchange_context_t *context,
    uint8_t *encap_key, size_t *encap_key_size)
{
    libspdm_hybrid_kem_context_t hybrid_context;

    if (context->hybrid_kem_alg != 0) {
        libspdm_secured_message_key_exchange_get_hybrid_context(context, &hybrid_context);
        return libspdm_hybrid_kem_generate_key(context->hybrid_kem_alg, &hybrid_context,
                                               encap_key, encap_key_size);
    }
    if (context->kem_context != NULL) {
        return libspdm_kem_generate_key(context->kem_alg, context->kem_context,
                                        encap_key, encap_key_size);
    }
    if (context->dhe_context != NULL) {
        return libspdm_dhe_generate_key(context->dhe_named_group, context->dhe_context,
                                        encap_key, encap_key_size);
    }
    return false;
}

bool libspdm_secured_message_key_exchange_encapsulate(
    libspdm_secured_message_key_exchange_context_t *context,
    const uint8_t *peer_encap_key, size_t peer_encap_key_size,
    uint8_t *cipher_text, size_t *cipher_text_size,
    void *spdm_secured_message_context)
{
    libspdm_secured_message_context_t *secured_message_context;
    libspdm_hybrid_kem_context_t hybrid_context;
    size_t shared_secret_size;
    uint8_t dhe_secret[LIBSPDM_MAX_DHE_SS_SIZE];
    size_t dhe_secret_size;
    bool result;

    secured_message_context = spdm_secured_message_context;
    shared_secret_size = sizeof(secured_message_context->master_secret.shared_secret);

    if (context->hybrid_kem_alg != 0) {
        libspdm_secured_message_key_exchange_get_hybrid_context(context, &hybrid_context);
        result = libspdm_hybrid_kem_encapsulate(
            context->hybrid_kem_alg, &hybrid_context, peer_encap_key, peer_encap_key_size,
            cipher_text, cipher_text_size,
            secured_message_context->master_secret.shared_secret, &shared_secret_size);
    } else if (context->kem_context != NULL) {
        result = libspdm_kem_encapsulate(
            context->kem_alg, context->kem_context, peer_encap_key, peer_encap_key_size,
            cipher_text, cipher_text_size,
            secured_message_context->master_secret.shared_secret, &shared_secret_size);
    } else if (context->dhe_context != NULL) {
        /* The cipher text of a DHE key exchange is the public key of the responder. */
        dhe_secret_size = sizeof(dhe_secret);
        result = libspdm_dhe_generate_key(context->dhe_named_group, context->dhe_context,
                                          cipher_text, cipher_text_size) &&
                 libspdm_dhe_compute_key(context->dhe_named_group, context->dhe_context,
                                         peer_encap_key, peer_encap_key_size,
                                         dhe_secret, &dhe_secret_size);
        if (result) {
            shared_secret_size = dhe_secret_size;
            libspdm_copy_mem(secured_message_context->master_secret.shared_secret,
                             sizeof(secured_message_context->master_secret.shared_secret),
                             dhe_secret, dhe_secret_size);
        }
        libspdm_zero_mem(dhe_secret, sizeof(dhe_secret));
    } else {
        return false;
    }

    if (result) {
        secured_message_context->shared_key_size = shared_secret_size;
    }
    return result;
}

bool libspdm_secured_message_key_exchange_decapsulate(
    libspdm_secured_message_key_exchange_context_t *context,
    const uint8_t *peer_cipher_text, size_t peer_cipher_text_size,
    void *spdm_secured_message_context)
{
    libspdm_secured_message_context_t *secured_message_context;
    libspdm_hybrid_kem_context_t hybrid_context;
    size_t shared_secret_size;
    bool result;

    secured_message_context = spdm_secured_message_context;
    shared_secret_size = sizeof(secured_message_context->master_secret.shared_secret);

    if (context->hybrid_kem_alg != 0) {
        libspdm_secured_message_key_exchange_get_hybrid_context(context, &hybrid_context);
        result = libspdm_hybrid_kem_decapsulate(
            context->hybrid_kem_alg, &hybrid_context, peer_cipher_text, peer_cipher_text_size,
            secured_message_context->master_secret.shared_secret, &shared_secret_size);
    } else if (context->kem_context != NULL) {
        result = libspdm_kem_decapsulate(
            context->kem_alg, context->kem_context, peer_cipher_text, peer_cipher_text_size,
            secured_message_context->master_secret.shared_secret, &shared_secret_size);
    } else if (context->dhe_context != NULL) {
        result = libspdm_dhe_compute_key(
            context->dhe_named_group, context->dhe_context,
            peer_cipher_text, peer_cipher_text_size,
            secured_message_context->master_secret.shared_secret, &shared_secret_size);
    } else {
        return false;
    }

    if (result) {
        secured_message_context->shared_key_size = shared_secret_size;
    }
    return result;
}
