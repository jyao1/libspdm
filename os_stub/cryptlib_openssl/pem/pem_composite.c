/**
 *  Copyright Notice:
 *  Copyright 2026 DMTF. All rights reserved.
 *  License: BSD 3-Clause License. For full text see link: https://github.com/DMTF/libspdm/blob/main/LICENSE.md
 **/

/** @file
 * PEM (Privacy Enhanced Mail) format Handler Wrapper Implementation.
 **/

#include "internal_crypt_lib.h"
#include <openssl/pem.h>
#include "key_context.h"
#include "composite_internal.h"

int PasswordCallback(char *buf, const int size, const int flag, const void *key);

#if LIBSPDM_HYBRID_COMPOSITE_SUPPORT

/**
 * Retrieve the composite Private key from the password-protected PEM key data.
 *
 * @param[in]  pem_data     Pointer to the PEM-encoded key data to be retrieved.
 * @param[in]  pem_size     Size of the PEM key data in bytes.
 * @param[in]  password     NULL-terminated passphrase used for encrypted PEM key data.
 * @param[out] context      Pointer to newly generated composite context which contain the
 *                          retrieved composite private key component. Use
 *                          libspdm_composite_free() function to free the resource.
 *
 * @retval  true   composite Private key was retrieved successfully.
 * @retval  false  Invalid PEM key data or incorrect password.
 **/
bool libspdm_composite_get_private_key_from_pem(const uint8_t *pem_data, size_t pem_size,
                                                const char *password, void **context)
{
    BIO *pem_bio;
    EVP_PKEY *pkey;
    size_t nid;
    bool result;

    if ((pem_data == NULL) || (context == NULL) || (pem_size > INT_MAX) ||
        !libspdm_composite_init()) {
        return false;
    }

    pem_bio = BIO_new(BIO_s_mem());
    if (pem_bio == NULL) {
        return false;
    }
    result = false;
    if (BIO_write(pem_bio, pem_data, (int)pem_size) > 0) {
        pkey = PEM_read_bio_PrivateKey(pem_bio, NULL, (pem_password_cb *)&PasswordCallback,
                                       (void *)(size_t)password);
        if (pkey != NULL) {
            nid = libspdm_composite_get_key_nid(pkey);
            result = (nid != 0) && libspdm_composite_wrap_key(nid, pkey, context);
            if (!result) {
                EVP_PKEY_free(pkey);
            }
        }
    }
    BIO_free(pem_bio);
    return result;
}

#endif /* LIBSPDM_HYBRID_COMPOSITE_SUPPORT */
