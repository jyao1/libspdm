#!/bin/bash

# Auto gen cert script for the composite signature algorithms of RFC 10073.
#
# A composite algorithm has one key and one certificate, so each chain has one certificate per
# level. The sample certificates of the hybrid asymmetric algorithms use these directories if
# LIBSPDM_HYBRID_COMPOSITE_SUPPORT is 1.
#
# It needs openssl 3.5+, and a provider that serves the composite algorithms, such as
# hybrid-provider. Set OPENSSL_MODULES to the directory of the provider.
#
# It generates the chains of slot 0, slot 1 and slot 4, the alias chains of the responder, and the
# keys, for each algorithm.

set -e

# On Windows/MSYS (Git bash), keep openssl subject/path args from being mangled.
export MSYS2_ARG_CONV_EXCL="*"
export MSYS_NO_PATHCONV=1

OPENSSL=${OPENSSL:-openssl}
PROV="-provider default -provider hybrid"
if [ -n "$(command -v cygpath)" ]; then
    export OPENSSL_CONF=$(cygpath -m "$(pwd)/openssl.cnf")
else
    export OPENSSL_CONF=$(pwd)/openssl.cnf
fi
CNF=../openssl.cnf
CA_EXT=(-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign)

gen_composite () {
    mkdir -p $ALGO
    pushd $ALGO > /dev/null
    for name in ca inter end_requester end_responder end_requester4 end_responder4; do
        $OPENSSL req $PROV -noenc -newkey $ALGO -keyout $name.key -out $name.req -batch \
            -subj "/CN=DMTF libspdm $ALGO $name"
    done
    $OPENSSL req $PROV -x509 -days 3650 -key ca.key -out ca.cert -batch \
        -subj "/CN=DMTF libspdm $ALGO ca" "${CA_EXT[@]}"
    $OPENSSL x509 $PROV -req -in inter.req -out inter.cert -CA ca.cert -CAkey ca.key -days 3650 \
        -set_serial 1 -extensions v3_inter -extfile $CNF
    $OPENSSL x509 $PROV -req -in end_requester.req -out end_requester.cert -CA inter.cert \
        -CAkey inter.key -days 3650 -set_serial 2 -extensions v3_end -extfile $CNF
    $OPENSSL x509 $PROV -req -in end_responder.req -out end_responder.cert -CA inter.cert \
        -CAkey inter.key -days 3650 -set_serial 3 -extensions v3_end -extfile $CNF
    # slot 1: a new CA endorses the same intermediate key and leaf keys.
    $OPENSSL req $PROV -noenc -x509 -days 3650 -newkey $ALGO -keyout ca1.key -out ca1.cert \
        -batch -subj "/CN=DMTF libspdm $ALGO ca1" "${CA_EXT[@]}"
    $OPENSSL x509 $PROV -req -in inter.req -out inter1.cert -CA ca1.cert -CAkey ca1.key \
        -days 3650 -set_serial 1 -extensions v3_inter -extfile $CNF
    $OPENSSL x509 $PROV -req -in end_requester.req -out end_requester1.cert -CA inter1.cert \
        -CAkey inter.key -days 3650 -set_serial 2 -extensions v3_end -extfile $CNF
    $OPENSSL x509 $PROV -req -in end_responder.req -out end_responder1.cert -CA inter1.cert \
        -CAkey inter.key -days 3650 -set_serial 3 -extensions v3_end -extfile $CNF
    # slot 4: different leaf keys endorsed by the same CA and intermediate.
    $OPENSSL x509 $PROV -req -in end_requester4.req -out end_requester4.cert -CA inter.cert \
        -CAkey inter.key -days 3650 -set_serial 4 -extensions v3_end -extfile $CNF
    $OPENSSL x509 $PROV -req -in end_responder4.req -out end_responder4.cert -CA inter.cert \
        -CAkey inter.key -days 3650 -set_serial 5 -extensions v3_end -extfile $CNF
    for name in ca inter end_requester end_responder ca1 inter1 end_requester1 end_responder1 \
                end_requester4 end_responder4; do
        $OPENSSL x509 $PROV -in $name.cert -outform DER -out $name.cert.der
    done
    cat ca.cert.der inter.cert.der end_requester.cert.der > bundle_requester.certchain.der
    cat ca.cert.der inter.cert.der end_responder.cert.der > bundle_responder.certchain.der
    cat ca1.cert.der inter1.cert.der end_requester1.cert.der > bundle_requester.certchain1.der
    cat ca1.cert.der inter1.cert.der end_responder1.cert.der > bundle_responder.certchain1.der
    cat ca.cert.der inter.cert.der end_requester4.cert.der > bundle_requester.certchain4.der
    cat ca.cert.der inter.cert.der end_responder4.cert.der > bundle_responder.certchain4.der
    # alias cert of the responder: a partial chain, to the device certificate CA, and an entire one.
    $OPENSSL req $PROV -noenc -newkey $ALGO -keyout end_responder_alias_partial.key \
        -out end_responder_alias_partial.req -batch -subj "/CN=DMTF libspdm $ALGO alias cert"
    $OPENSSL x509 $PROV -req -in end_responder_alias_partial.req \
        -out end_responder_alias_cert_partial_set.cert -CA inter.cert -CAkey inter.key -days 3650 \
        -set_serial 6 -extensions v3_end_alias_part -extfile $CNF
    $OPENSSL x509 $PROV -req -in end_responder.req -out end_responder_alias.cert \
        -CA end_responder_alias_cert_partial_set.cert -CAkey end_responder_alias_partial.key \
        -days 3650 -set_serial 7 -extensions v3_end_alias_entire -extfile $CNF
    for name in end_responder_alias_cert_partial_set end_responder_alias; do
        $OPENSSL x509 $PROV -in $name.cert -outform DER -out $name.cert.der
    done
    cat ca.cert.der inter.cert.der end_responder_alias_cert_partial_set.cert.der \
        > bundle_responder.certchain_alias_cert_partial_set.der
    cat ca.cert.der inter.cert.der end_responder_alias_cert_partial_set.cert.der \
        end_responder_alias.cert.der > bundle_responder.certchain_alias.der
    # the public key, which is provisioned for the raw public key.
    $OPENSSL pkey $PROV -in end_requester.key -pubout -outform DER -out end_requester.key.pub.der
    $OPENSSL pkey $PROV -in end_responder.key -pubout -outform DER -out end_responder.key.pub.der
    $OPENSSL verify $PROV -CAfile ca.cert -untrusted inter.cert end_responder.cert
    $OPENSSL verify $PROV -CAfile ca.cert -untrusted inter.cert end_requester.cert
    $OPENSSL verify $PROV -CAfile ca1.cert -untrusted inter1.cert end_responder1.cert
    $OPENSSL verify $PROV -CAfile ca.cert -untrusted inter.cert end_responder4.cert
    $OPENSSL verify $PROV -CAfile ca.cert -untrusted inter.cert \
        end_responder_alias_cert_partial_set.cert
    cat inter.cert end_responder_alias_cert_partial_set.cert > alias_untrusted.pem
    $OPENSSL verify $PROV -CAfile ca.cert -untrusted alias_untrusted.pem end_responder_alias.cert
    rm -f *.req *.srl alias_untrusted.pem
    popd > /dev/null
}

for ALGO in mldsa87_ecdsa_p384 mldsa87_ed448 mldsa87_rsa3072_pss mldsa87_rsa4096_pss; do
    gen_composite
done
