/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal_crypt_lib.h"

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT

/**
 * Carry out the composite signature generation.
 *
 * @retval  false  This interface is not supported.
 **/
bool libspdm_composite_sign(void *context,
                            const uint8_t *ctx_string, size_t ctx_string_size,
                            const uint8_t *message, size_t message_size,
                            uint8_t *signature, size_t *sig_size)
{
    return false;
}

#endif /* LIBSPDM_HYBRID_COMPOSITE_SUPPORT */
