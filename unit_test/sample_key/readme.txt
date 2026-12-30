==== Note ====
Please use auto_gen_cert.sh to gen all cert in sample_key, then the raw_data_key_gen.py and raw_data_key_gen_pqc.py need run to generate sync raw data key.
Note: the rsa3072_Expiration have 1 day valid time.

==== RSA ====
Generate a root key:

    openssl genrsa -out TestRoot.key 2048

Generate a self-signed root certificate:

    openssl req -extensions v3_ca -new -x509 -days 3650 -key TestRoot.key -out TestRoot.crt
    openssl x509 -in TestRoot.crt -out TestRoot.cer -outform DER
    openssl x509 -inform DER -in TestRoot.cer -outform PEM -out TestRoot.pub.pem

==== ECC ====
Generate a root key: prime256v1(secp256r1/NIST P-256) / secp384r1 / secp521r1

    openssl ecparam -out EccTestRoot.key -name prime256v1 -genkey

Generate a self-signed root certificate:

    openssl req -extensions v3_ca -new -x509 -days 3650 -key EccTestRoot.key -out EccTestRoot.crt
    openssl x509 -in EccTestRoot.crt -out EccTestRoot.cer -outform DER
    openssl x509 -inform DER -in EccTestRoot.cer -outform PEM -out EccTestRoot.pub.pem

==== EdDSA ====
Generate a root key: ED25519  / ED448

    openssl genpkey -algorithm ED25519 > ed25519.key

Generate a self-signed root certificate:

    openssl req -new -out ed25519.csr -key ed25519.key -config openssl-25519.cnf
    openssl x509 -req -days 700 -in ed25519.csr -signkey ed25519.key -out ed25519.crt

=== RSA Certificate Chains ===

NOTE: Use "//CN" for windows and use "/CN" for Linux system.
RECOMMEND: Use openssl 1.1.1k


=== long_chains Certificate Chains(ShorterMAXUINT16_xxx.cert/ShorterMAXINT16_xxx.cert/Shorter1024B_xxx.cert) ===

For CA cert:
openssl req -nodes -x509 -days 3650 -newkey rsa:2048 -keyout ShorterMAXUINT16_ca.key -out ShorterMAXUINT16_ca.cert -sha256 -subj "/CN=DMTF libspdm RSA CA"

For inter cert:
Generate the remain cert in order

Generate cert chain:
cat ShorterMAXUINT16_ca.cert.der ShorterMAXUINT16_inter*.cert.der ShorterMAXUINT16_end_responder.cert.der >ShorterMAXUINT16_bundle_responder.certchain.der


==== More cert_chain for ecp256/384/521 rsa2048/3072/4096 ed448/25519 sm2 to gen ====

NOTE: The bundle_requester.certchain1.der and bundle_requester.certchain.der have same leaf cert key.
As same as bundle_responder.certchain1.der.
Gen new ca1.key; use old inter.key and end.key.


=== Add test cert in ecp256===
Gen ecp256/end_requester_ca_false.cert.der is same with ecp256/end_requester.cert.der, expect the openssl.cnf is follow:
[ v3_end_with_false_basicConstraints]
basicConstraints = critical,CA:true

Gen ecp256/end_requester_without_basic_constraint.cert.der is same with ecp256/end_requester.cert.der, expect the
basicConstraints is excluded in openssl.cnf [ v3_end_without_basicConstraints].

=== Gen rsa3072_Expiration ===
Gen rsa3072_Expiration is same with rsa3072, expect the cert validaty time is 1 day.


==== More alias_cert model cert_chain to gen ====
NOTE: The bundle_responder.certchain_alias_cert_partial_set.der and bundle_requester.certchain.der have same ca_cert and inter cert.
The only different is: the basic constraints is: CA: ture in leaf cert of bundle_responder.certchain_alias_cert_partial_set.der.
This alias cert chain is partial, from root CA to device certificate CA.

The bundle_responder.certchain_alias.der is the entire cert_chain in the alias_cert mode.

==== PQC key generation ====

0. Sample DER / PEM public key and private key.

The example is from RFC9881

They are under:
```
mldsa44/privkeyseed.pem
mldsa44/pubkey.pem
mldsa44/pubkey.der
mldsa65/privkeyseed.pem
mldsa65/pubkey.pem
mldsa65/pubkey.der
mldsa87/privkeyseed.pem
mldsa87/pubkey.pem
mldsa87/pubkey.der
```

openssl command can be used to view or convert the PEM or DER content.
```
openssl base64 -in pubkey.pem -d > pubkey.der
openssl base64 -in pubkey.der -e
openssl asn1parse -in pubkey.pem -inform PEM
openssl asn1parse -in pubkey.der -inform DER -i -dump
```

1. Generate DER / PEM public certificate with OpenSSL 3.5.

OID definition:
RFC9881
RFC9909

```
export PQC_ALGO=mldsa44
export PQC_ALGO=mldsa65
export PQC_ALGO=mldsa87
export PQC_ALGO=slh-dsa-sha2-128s
export PQC_ALGO=slh-dsa-shake-128s
export PQC_ALGO=slh-dsa-sha2-128f
export PQC_ALGO=slh-dsa-shake-128f
export PQC_ALGO=slh-dsa-sha2-192s
export PQC_ALGO=slh-dsa-shake-192s
export PQC_ALGO=slh-dsa-sha2-192f
export PQC_ALGO=slh-dsa-shake-192f
export PQC_ALGO=slh-dsa-sha2-256s
export PQC_ALGO=slh-dsa-shake-256s
export PQC_ALGO=slh-dsa-sha2-256f
export PQC_ALGO=slh-dsa-shake-256f
```

Run below command after export the $PQC_ALGO.
```
mkdir $PQC_ALGO
cd $PQC_ALGO
../openssl req -nodes -x509 -days 3650 -newkey $PQC_ALGO -keyout ca.key -out ca.cert -subj "/CN=DMTF libspdm $PQC_ALGO ca"
../openssl req -nodes -newkey $PQC_ALGO -keyout inter.key -out inter.req -batch -subj "/CN=DMTF libspdm $PQC_ALGO intermediate cert"
../openssl req -nodes -newkey $PQC_ALGO -keyout end_requester.key -out end_requester.req -batch -subj "/CN=DMTF libspdm $PQC_ALGO requseter cert"
../openssl req -nodes -newkey $PQC_ALGO -keyout end_responder.key -out end_responder.req -batch -subj "/CN=DMTF libspdm $PQC_ALGO responder cert"
../openssl x509 -req -in inter.req -out inter.cert -CA ca.cert -CAkey ca.key -days 3650 -set_serial 1 -extensions v3_inter -extfile ../openssl.cnf
../openssl x509 -req -in end_requester.req -out end_requester.cert -CA inter.cert -CAkey inter.key -days 3650 -set_serial 2 -extensions v3_end -extfile ../openssl.cnf
../openssl x509 -req -in end_responder.req -out end_responder.cert -CA inter.cert -CAkey inter.key -days 3650 -set_serial 3 -extensions v3_end -extfile ../openssl.cnf
../openssl asn1parse -in ca.key -out ca.key.der
../openssl asn1parse -in inter.key -out inter.key.der
../openssl asn1parse -in end_requester.key -out end_requester.key.der
../openssl asn1parse -in end_responder.key -out end_responder.key.der
../openssl asn1parse -in ca.cert -out ca.cert.der
../openssl asn1parse -in inter.cert -out inter.cert.der
../openssl asn1parse -in end_requester.cert -out end_requester.cert.der
../openssl asn1parse -in end_responder.cert -out end_responder.cert.der
cat ca.cert.der inter.cert.der end_requester.cert.der > bundle_requester.certchain.der
cat ca.cert.der inter.cert.der end_responder.cert.der > bundle_responder.certchain.der
../openssl x509 -in ca.cert.der -inform DER -text
../openssl x509 -in inter.cert.der -inform DER -text
../openssl x509 -in end_requester.cert.der -inform DER -text
../openssl x509 -in end_responder.cert.der -inform DER -text
# second slot
../openssl req -nodes -x509 -days 3650 -newkey $PQC_ALGO -keyout ca1.key -out ca1.cert -subj "/CN=DMTF libspdm $PQC_ALGO ca1"
../openssl x509 -req -in inter.req -out inter1.cert -CA ca1.cert -CAkey ca1.key -days 3650 -set_serial 1 -extensions v3_inter -extfile ../openssl.cnf
../openssl x509 -req -in end_requester.req -out end_requester1.cert -CA inter1.cert -CAkey inter.key -days 3650 -set_serial 2 -extensions v3_end -extfile ../openssl.cnf
../openssl x509 -req -in end_responder.req -out end_responder1.cert -CA inter1.cert -CAkey inter.key -days 3650 -set_serial 3 -extensions v3_end -extfile ../openssl.cnf
../openssl asn1parse -in ca1.key -out ca1.key.der
../openssl asn1parse -in ca1.cert -out ca1.cert.der
../openssl asn1parse -in inter1.cert -out inter1.cert.der
../openssl asn1parse -in end_requester1.cert -out end_requester1.cert.der
../openssl asn1parse -in end_responder1.cert -out end_responder1.cert.der
cat ca1.cert.der inter1.cert.der end_requester1.cert.der > bundle_requester.certchain1.der
cat ca1.cert.der inter1.cert.der end_responder1.cert.der > bundle_responder.certchain1.der
../openssl x509 -in ca1.cert.der -inform DER -text
../openssl x509 -in inter1.cert.der -inform DER -text
../openssl x509 -in end_requester1.cert.der -inform DER -text
../openssl x509 -in end_responder1.cert.der -inform DER -text
# alias cert
../openssl req -nodes -newkey $PQC_ALGO -keyout end_responder_alias_partial.key -out end_responder_alias_partial.req -batch -subj "/CN=DMTF libspdm $PQC_ALGO alias cert"
../openssl x509 -req -in end_responder_alias_partial.req -out end_responder_alias_cert_partial_set.cert -CA inter.cert -CAkey inter.key -days 3650 -set_serial 3 -extensions v3_end_alias_part -extfile ../openssl.cnf
../openssl asn1parse -in end_responder_alias_partial.key -out end_responder_alias_partial.key.der
../openssl asn1parse -in end_responder_alias_cert_partial_set.cert -out end_responder_alias_cert_partial_set.cert.der
cat ca.cert.der inter.cert.der end_responder_alias_cert_partial_set.cert.der > bundle_responder.certchain_alias_cert_partial_set.der
../openssl x509 -req -in end_responder.req -out end_responder_alias.cert -CA end_responder_alias_cert_partial_set.cert -CAkey end_responder_alias_partial.key -sha256 -days 3650 -set_serial 4 -extensions v3_end_alias_entire -extfile ../openssl.cnf
../openssl asn1parse -in end_responder_alias.cert -out end_responder_alias.cert.der
cat ca.cert.der inter.cert.der end_responder_alias_cert_partial_set.cert.der end_responder_alias.cert.der > bundle_responder.certchain_alias.der
cd ..
```

2. Raw public key and private key generation:

User can use `raw_data_key_gen_pqc.py` program to generate raw private and public binary key from the generated end_requester.key.der and end_responder.key.der.
```
cd libspdm/build
make
cd bin
python raw_data_key_gen_pqc.py
cd ..
```

They are under:
```
mldsa44/end_requester.key.priv.raw
mldsa44/end_requester.key.pub.der
mldsa44/end_responder.key.priv.raw
mldsa44/end_responder.key.pub.der
mldsa65/end_requester.key.priv.raw
mldsa65/end_requester.key.pub.der
mldsa65/end_responder.key.priv.raw
mldsa65/end_responder.key.pub.der
mldsa87/end_requester.key.priv.raw
mldsa87/end_requester.key.pub.der
mldsa87/end_responder.key.priv.raw
mldsa87/end_responder.key.pub.der
```

==== Composite ML-DSA (mldsa87_ecdsa_p384, mldsa87_ed448, mldsa87_rsa3072_pss, mldsa87_rsa4096_pss) ====

The composite algorithms of RFC 10073 are served by the OpenSSL provider hybrid-provider, so
auto_gen_composite_cert.sh needs OpenSSL 3.5+ and that provider. The steps below were done on
Windows with Visual Studio 2022. The result is in the directory of each algorithm: slot 0, 1 and 4
chains of the requester and the responder, the keys, and the alias chains of the responder.

Step 1. Get OpenSSL 3.5+ with the headers and the import library, built with Visual Studio.
        This was OpenSSL 3.5.1 built with the target VC-WIN64A in C:\home\openssl. The files are
        libcrypto.lib, include\openssl, libcrypto-3-x64.dll and apps\openssl.exe. The OpenSSL of
        MSYS2 (/mingw64) has no headers, so it cannot build the provider.

Step 2. Get hybrid-provider. This was commit 0d76fc851c18c7f4cf2c0b86663605b458ba23c3.

    git clone https://github.com/baentsch/hybrid-provider.git C:\home\hybrid-provider

Step 3. Build the provider with Visual Studio. The source is not modified. hybrid-provider targets
        Linux, so two cmake options are needed on MSVC:
        - HAVE_ASN1_STRING_GET_LENGTH=0. The cmake feature test is a false positive on MSVC,
          because MSVC accepts the implicit declaration of ASN1_STRING_get_length(), which
          OpenSSL 3.5 does not have. The link fails with unresolved ASN1_STRING_set1_data.
        - -Dstrtok_r=strtok_s. MSVC has no strtok_r. The link fails with unresolved strtok_r.
        HYBRID_COMPOSITE=ON builds the composite algorithms.
        Run it in Git Bash. MSYS2_ARG_CONV_EXCL stops Git Bash from changing the "-D" arguments.

    export MSYS2_ARG_CONV_EXCL="*"
    cd /c/home/hybrid-provider
    mkdir build_vs && cd build_vs
    cmake .. -G "Visual Studio 17 2022" -A x64 -DOPENSSL_ROOT_DIR=C:/home/openssl \
        -DHYBRID_COMPOSITE=ON -DHAVE_ASN1_STRING_GET_LENGTH=0 -DCMAKE_C_FLAGS=-Dstrtok_r=strtok_s
    cmake --build . --config Release --target hybrid-provider

        The target name is hybrid-provider (the "hybrid" target does not exist). The output is
        build_vs\Release\hybrid.dll. The warnings C4047 and C4090 can be ignored.

Step 4. Check the provider with the same openssl.exe that it was built against. Set
        OPENSSL_MODULES to the directory of hybrid.dll. It shall list mldsa87_ecdsa_p384,
        mldsa87_ed448, mldsa87_rsa3072_pss and mldsa87_rsa4096_pss.

    export PATH="/c/home/openssl:/c/home/openssl/apps:$PATH"
    export OPENSSL_MODULES="C:/home/hybrid-provider/build_vs/Release"
    openssl version
    openssl list -provider default -provider hybrid -signature-algorithms | grep mldsa87_

Step 5. Run the script in this directory, with the same PATH and OPENSSL_MODULES. It takes about
        30 seconds. It makes new keys and certificates, so it replaces the old ones. Every
        "openssl verify" at the end of each algorithm shall print OK, including the two alias
        chains.

    cd unit_test/sample_key
    bash ./auto_gen_composite_cert.sh

        The script generates, in each directory:
        - slot 0:  ca, inter, end_requester, end_responder (cert, cert.der, key) and
                   bundle_requester.certchain.der, bundle_responder.certchain.der
        - slot 1:  ca1, inter1, end_requester1, end_responder1 (the same leaf keys, a new CA) and
                   bundle_*.certchain1.der
        - slot 4:  end_requester4, end_responder4 (new leaf keys) and bundle_*.certchain4.der
        - raw public keys: end_requester.key.pub.der, end_responder.key.pub.der
        - alias chains of the responder:
          end_responder_alias_cert_partial_set.cert is signed by inter. The chain
          bundle_responder.certchain_alias_cert_partial_set.der is ca, inter and that
          certificate (the partial chain, to the device certificate CA).
          end_responder_alias.cert has the key of end_responder and is signed by
          end_responder_alias_partial.key. The chain bundle_responder.certchain_alias.der is
          ca, inter, the partial certificate and end_responder_alias.cert (the entire chain).

Step 6. The sample HAL uses these directories if LIBSPDM_HYBRID_COMPOSITE_IN_USE is 1. Build with
        -DCRYPTO=openssl -DLIBSPDM_HYBRID_COMPOSITE=ON -DLIBSPDM_HYBRID_COMPOSITE_IN_USE=ON, and
        set OPENSSL_MODULES at run time, because libspdm loads the "default" and the "hybrid"
        providers on the first use of a composite key.

Note: the script needs "-provider default -provider hybrid" for every openssl command, because the
composite keys, certificates and requests are served by the hybrid provider. If the script fails,
check OPENSSL_MODULES and PATH first.
