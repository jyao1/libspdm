/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal_crypt_lib.h"

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT

/**
 * Return the size in bytes of the signature of a composite algorithm.
 *
 * @return  0, because this interface is not supported.
 **/
size_t libspdm_composite_get_signature_size(size_t nid)
{
    return 0;
}

/**
 * Release the composite context.
 **/
void libspdm_composite_free(void *context)
{
}

/**
 * Carry out the composite signature verification.
 *
 * @retval  false  This interface is not supported.
 **/
bool libspdm_composite_verify(void *context,
                              const uint8_t *ctx_string, size_t ctx_string_size,
                              const uint8_t *message, size_t message_size,
                              const uint8_t *signature, size_t sig_size)
{
    return false;
}

#endif /* LIBSPDM_HYBRID_COMPOSITE_SUPPORT */
