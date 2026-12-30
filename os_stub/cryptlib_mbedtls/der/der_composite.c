/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

#include "internal_crypt_lib.h"

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT

/**
 * Retrieve the composite public key from a DER-encoded SubjectPublicKeyInfo.
 *
 * @retval  false  This interface is not supported.
 **/
bool libspdm_composite_get_public_key_from_der(const uint8_t *der_data, size_t der_size,
                                               void **context)
{
    return false;
}

#endif /* LIBSPDM_HYBRID_COMPOSITE_SUPPORT */
