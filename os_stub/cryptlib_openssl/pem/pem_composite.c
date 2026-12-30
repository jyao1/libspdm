/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal_crypt_lib.h"

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT

/**
 * Retrieve the composite Private key from the password-protected PEM key data.
 *
 * @retval  false  This interface is not supported.
 **/
bool libspdm_composite_get_private_key_from_pem(const uint8_t *pem_data, size_t pem_size,
                                                const char *password, void **context)
{
    return false;
}

#endif /* LIBSPDM_HYBRID_COMPOSITE_SUPPORT */
