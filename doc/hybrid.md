# Hybrid Algorithms

SPDM 1.5 defines hybrid algorithms, which combine a post-quantum (PQC) algorithm with a traditional
one. libspdm supports them from SPDM 1.5.

## Algorithms

| Purpose | Algorithm | Macro |
|---|---|---|
| Signature | ML-DSA-87 + ECDSA-P384 | `SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_ECDSA_P384` |
| Signature | ML-DSA-87 + Ed448 | `SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_ED448` |
| Signature | ML-DSA-87 + RSASSA-PSS-3072 | `SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_RSA3072_PSS` |
| Signature | ML-DSA-87 + RSASSA-PSS-4096 | `SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_MLDSA87_RSA4096_PSS` |
| Key exchange | ML-KEM-1024 + ECDHE-P384 | `SPDM_ALGORITHMS_HYBRID_KEM_ALG_MLKEM1024_ECDH_P384` |
| Key exchange | ML-KEM-1024 + ECDHE-P521 | `SPDM_ALGORITHMS_HYBRID_KEM_ALG_MLKEM1024_ECDH_P521` |

The Integrator selects them with `LIBSPDM_DATA_HYBRID_ASYM_ALGO`, `LIBSPDM_DATA_REQ_HYBRID_ASYM_ALG`
and `LIBSPDM_DATA_HYBRID_KEM_ALG`. Each is enabled at build time by a
`LIBSPDM_HYBRID_*_SUPPORT` macro in `spdm_lib_config.h`.

The `_hybrid` HAL functions in `include/hal/library` are declared only if a hybrid signature
algorithm is enabled. `LIBSPDM_HYBRID_SUPPORT`, which is derived from the macros of the hybrid
signature algorithms, tells that. An Integrator that enables none of them does not implement them.

A hybrid algorithm is negotiated only in SPDM 1.5, as the PQC algorithms are only from SPDM 1.4. A
`NEGOTIATE_ALGORITHMS` request or response of an older version that has such an algorithm table is
rejected.

At most one of the traditional, PQC and hybrid algorithms is selected for the same purpose. If more
than one is available, `LIBSPDM_DATA_ALGO_PRIORITY_PQC_FIRST` decides between PQC and traditional,
and `LIBSPDM_DATA_ALGO_PRIORITY_ALL` (`uint8_t`) decides about the hybrid algorithm:

- 0 (default): no hybrid algorithm is selected, and `LIBSPDM_DATA_ALGO_PRIORITY_PQC_FIRST` decides.
- 1 to 6: the order of the three, and `LIBSPDM_DATA_ALGO_PRIORITY_PQC_FIRST` is ignored.

| Value | Order |
|---|---|
| 1 | hybrid > PQC > traditional |
| 2 | hybrid > traditional > PQC |
| 3 | PQC > hybrid > traditional |
| 4 | PQC > traditional > hybrid |
| 5 | traditional > hybrid > PQC |
| 6 | traditional > PQC > hybrid |

Other values are reserved.

A hybrid algorithm needs both its PQC and its traditional component, and a crypto library that has
them. For example, ML-DSA-87 + ECDSA-P384 needs `LIBSPDM_ML_DSA_87_SUPPORT` and
`LIBSPDM_ECDSA_P384_SUPPORT`, and ML-KEM-1024 + ECDHE-P384 needs `LIBSPDM_ML_KEM_1024_SUPPORT` and
`LIBSPDM_ECDHE_P384_SUPPORT`. The mbedtls library has no PQC algorithm, so the hybrid algorithms are
not available with it. Use OpenSSL.

## Signature

A hybrid signature is two signatures of the same message, the PQC signature followed by the
traditional signature. The signature is valid only if both are valid.

| Algorithm | Signature size in bytes |
|---|---|
| ML-DSA-87 + ECDSA-P384 | 4723 |
| ML-DSA-87 + Ed448 | 4741 |
| ML-DSA-87 + RSASSA-PSS-3072 | 5011 |
| ML-DSA-87 + RSASSA-PSS-4096 | 5139 |

libspdm signs by calling `libspdm_responder_data_sign_hybrid` or
`libspdm_requester_data_sign_hybrid` once for one message. The HAL returns the PQC signature
followed by the traditional signature. The sample library does that by calling
`libspdm_responder_data_sign` or `libspdm_requester_data_sign` twice, once with only the PQC
algorithm set and once with only the traditional algorithm set. Each call returns a signature of
exactly the size of its algorithm.

A hybrid signature is larger than 4 KB. A Responder that sends it, such as in `CHALLENGE_AUTH`,
`MEASUREMENTS`, `KEY_EXCHANGE_RSP`, `FINISH_RSP` or `ENDPOINT_INFO`, and the Requester that receives
it, need `CHUNK_CAP` or a `DataTransferSize` that is large enough. Otherwise the Responder returns
`ERROR(ResponseTooLarge)`. `LIBSPDM_MAX_CERT_CHAIN_SIZE` shall also be large enough for the two
certificate chains.

## Dual Certificate Chain

The hybrid algorithms of this document have two components, and a hybrid signature is verified
with two public keys, so a certificate slot of a hybrid connection holds two certificate chains.
How many chains a slot has is decided only by the crypto library. The common, requester and
responder libraries do not assume it. They use `libspdm_get_cert_chain_by_index_hybrid`,
`libspdm_get_cert_chain_buffer_size_hybrid` and `libspdm_verify_set_cert_chain_buffer_hybrid`.

- The slot buffer is the PQC certificate chain followed by the traditional certificate chain. Each
  chain has its own `spdm_cert_chain_t` header and root hash.
- `GET_CERTIFICATE` and `SET_CERTIFICATE` transfer the two chains as one buffer. The certificate
  chain digest is the hash of the whole buffer.
- The two chains are split by the `Length` field of the header of the first chain. The buffer must
  be exactly two chains. The crypto library does the split, and the verification of both chains, in
  `libspdm_verify_certificate_chain_buffer_hybrid` and `libspdm_verify_cert_chain_data_hybrid`. See
  [Crypto Library](#crypto-library).
- `SET_CERTIFICATE` verifies both chains as well, and a request whose two chains are not valid gets
  `ERROR(Unspecified)`, like any other certificate chain that fails the verification. The check is
  done only if `LIBSPDM_CERT_PARSE_SUPPORT` is enabled.
- The leaf certificate of each chain gives one of the two public keys.
- The root certificate of each chain must be trusted, so the Integrator provisions both roots with
  `LIBSPDM_DATA_PEER_PUBLIC_ROOT_CERT`. `libspdm_get_certificate_ex_hybrid` returns the trust anchor
  of the first chain in `trust_anchor` and that of the second chain in `trust_anchor_2nd`.

The sample library has `libspdm_read_hybrid_responder_public_certificate_chain_per_slot` and
`libspdm_read_hybrid_requester_public_certificate_chain_per_slot`, which return the two chains as
one buffer.

The sample library has `libspdm_read_hybrid_responder_public_certificate_chain_alias_cert` and
`libspdm_read_hybrid_responder_public_certificate_chain_alias_cert_till_dev_cert_ca`, which return
the entire alias chains, and the partial alias chains from the root CA to the device certificate CA,
of the two components as one buffer.

Limitations:
- The crypto library rejects a slot of the algorithms of this document that does not have exactly
  two certificate chains.
- libspdm does not check that the two chains belong to the same endpoint.

## Dual Raw Public Key

If the public key of a peer is provisioned instead of a certificate chain (slot `0xFF`, or slot
`0xF` for mutual authentication), a hybrid algorithm needs two public keys too. The raw public key,
which `LIBSPDM_DATA_PEER_PUBLIC_KEY` and `LIBSPDM_DATA_LOCAL_PUBLIC_KEY` register, is then the
DER-encoded PQC public key followed by the DER-encoded traditional public key. See
[raw_public_key.md](raw_public_key.md) for the format of each key.

- libspdm splits the buffer by the length of the first DER-encoded key. The buffer must be exactly
  two keys.
- The PQC signature is verified with the first key and the traditional signature with the second
  key.
- The buffer is used as it is where SPDM uses the raw public key, such as the public key hash and
  the transcript, so those cover both keys.
- The sample library has `libspdm_read_hybrid_responder_public_key` and
  `libspdm_read_hybrid_requester_public_key`, which return the two public keys as one buffer.

Limitations:
- One single raw public key that holds a hybrid public key, as RFC 7250 defines it, is not
  supported. libspdm rejects a provisioned public key that is not exactly two raw public keys.

## Key Exchange

A hybrid key exchange is an ML-KEM-1024 key encapsulation and an ECDHE key exchange.

- The exchange data of `KEY_EXCHANGE` is the ML-KEM-1024 encapsulation key followed by the ECDHE
  public key.
- The exchange data of `KEY_EXCHANGE_RSP` is the ML-KEM-1024 cipher text followed by the ECDHE
  public key.
- The shared secret is the ML-KEM shared secret followed by the ECDHE shared secret.

The crypto library does all of it in `libspdm_hybrid_kem_new`, `libspdm_hybrid_kem_generate_key`,
`libspdm_hybrid_kem_encapsulate`, `libspdm_hybrid_kem_decapsulate` and `libspdm_hybrid_kem_free`.
See [Crypto Library](#crypto-library).

## Crypto Library

The crypto library hides how a hybrid algorithm is built from its PQC and traditional components,
whether as one composite algorithm or as two separate ones. A caller passes only
`hybrid_asym_algo`, `req_hybrid_asym_alg` or `hybrid_kem_alg`. The functions that return the
components of a hybrid algorithm, and the functions that split a CSR, a public key or a certificate
chain buffer in two, are internal to libspdm (`include/internal/libspdm_crypt_lib.h`). The functions
that return a certificate chain of a slot and the size of the chains are not, because libspdm does
not assume the number of the chains.

The functions in `include/library/spdm_crypt_lib.h` follow the ones of the PQC algorithms. The
existing functions are unchanged. A function that has the hybrid algorithm in addition to the
traditional and PQC algorithms has the `_hybrid` suffix, and it is a superset of the existing one:
if `hybrid_asym_algo` is 0 it does what the existing function does.

libspdm does not allocate memory, so the caller owns the context of a hybrid key. The
`libspdm_hybrid_asym_context_t` holds the contexts of the PQC and traditional components, and the
`libspdm_hybrid_kem_context_t` holds the KEM and DHE contexts. The functions fill them and release
them.

| Purpose | Functions |
|---|---|
| Signature size | `libspdm_get_hybrid_asym_signature_size`, `libspdm_get_req_hybrid_asym_signature_size` |
| Public key | `libspdm_hybrid_asym_get_public_key_from_x509`, `libspdm_hybrid_asym_get_public_key_from_der`, `libspdm_hybrid_asym_free`, and the `libspdm_req_hybrid_asym_*` ones |
| Sign and verify | `libspdm_hybrid_asym_sign`, `libspdm_hybrid_asym_sign_hash`, `libspdm_hybrid_asym_verify`, `libspdm_hybrid_asym_verify_hash`, and the `libspdm_req_hybrid_asym_*` ones |
| Key exchange sizes | `libspdm_get_hybrid_kem_encap_key_size`, `libspdm_get_hybrid_kem_cipher_text_size`, `libspdm_get_hybrid_kem_shared_secret_size` |
| Key exchange | `libspdm_hybrid_kem_new`, `libspdm_hybrid_kem_free`, `libspdm_hybrid_kem_generate_key`, `libspdm_hybrid_kem_encapsulate`, `libspdm_hybrid_kem_decapsulate` |
| Leaf public key of a certificate chain | `libspdm_get_hybrid_leaf_cert_public_key_from_cert_chain` |
| Certificate chain | `libspdm_verify_certificate_chain_buffer_hybrid`, `libspdm_verify_cert_chain_data_hybrid`, `libspdm_verify_set_cert_chain_buffer_hybrid`, `libspdm_get_cert_chain_by_index_hybrid`, `libspdm_get_cert_chain_buffer_size_hybrid` |
| Leaf certificate | `libspdm_x509_certificate_check_hybrid`, `libspdm_x509_set_cert_certificate_check_hybrid` |

- The certificates, and the public keys, of a hybrid algorithm are passed as one buffer, the PQC one
  followed by the traditional one.
- `libspdm_verify_cert_chain_data_hybrid` has no `spdm_cert_chain_t` header, so it splits the two
  chains at the second root certificate. `libspdm_verify_certificate_chain_buffer_hybrid` splits
  them by the `Length` field of the header of the first chain.
- A signature is the PQC signature followed by the traditional signature, and both shall be valid.
- A requester function (`libspdm_req_hybrid_asym_*`) uses the signing context of the Requester.

## Certificate Signing Request and SET_CERTIFICATE

For a hybrid algorithm, libspdm calls `libspdm_gen_csr_hybrid` with `{base_asym_algo,
pqc_asym_algo, hybrid_asym_algo}`, and `libspdm_gen_csr` otherwise.
- `libspdm_gen_csr_hybrid` may return two CSRs, the PQC CSR followed by the traditional CSR. libspdm
  does not parse them.
- `libspdm_update_local_cert_chain_hybrid` receives two certificate chains, the PQC one first.

## Multiple Keys

With multiple keys (`MULTI_KEY_CONN`), a slot of a hybrid algorithm has one `KeyPairID`, and the two
key pairs of its two components are bound to it. libspdm calls `libspdm_responder_data_sign_hybrid`
or `libspdm_requester_data_sign_hybrid` once with that `key_pair_id`, and the HAL selects the leaf
key of each component by it. The sample library selects the key of slot 4 by the slot that the key
pair of the `KeyPairID` backs, whatever the algorithm of the key pair is.

The sample library has `libspdm_get_key_pair_id_by_slot`, which returns the `KeyPairID` that backs
a slot for a traditional, a PQC or a hybrid asymmetric algorithm.

## GET_KEY_PAIR_INFO and SET_KEY_PAIR_INFO

A key pair can have a hybrid asymmetric algorithm. From SPDM 1.5, `KEY_PAIR_INFO` also has
`HybridAsymAlgoCapabilities` and `CurrentHybridAsymAlgo`, and `SET_KEY_PAIR_INFO` also has
`DesiredHybridAsymAlgo`. They use the `SPDM_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_*` encoding, which has the
same bits as `SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_*`. The total number of bits that are set in the
current algorithms, and in the desired algorithms, is no more than one. The traditional, PQC and
hybrid algorithms are counted together.

The Requester rejects a `KEY_PAIR_INFO` response in which none of the traditional, PQC and hybrid
capabilities is set, or in which more than one of the traditional, PQC and hybrid current
algorithms is set. A Responder that supports only PQC or only hybrid algorithms is valid.

The existing functions are unchanged. The Requester API of the existing functions does not return
the hybrid fields, and does not send a desired hybrid algorithm. The Requester uses the functions
in [Requester API](#requester-api) for them.

The Responder calls the HAL function with the hybrid fields for an SPDM 1.5 connection, if a hybrid
asymmetric algorithm is enabled, and otherwise the existing HAL function. The Integrator who enables
a hybrid asymmetric algorithm shall implement `libspdm_read_key_pair_info_hybrid` and
`libspdm_write_key_pair_info_hybrid`. Before SPDM 1.5 a response has no hybrid field.

The sample library has a key pair of each hybrid asymmetric algorithm, and the `PublicKeyInfo` of it
is the `AlgorithmIdentifier` of the PQC key followed by that of the traditional key.

## Requester API

`include/library/spdm_requester_lib.h` has these new functions. The existing functions are
unchanged, so an existing Requester builds and behaves as before.

| Existing function | New function | What the new function adds |
|---|---|---|
| `libspdm_get_certificate_ex` | `libspdm_get_certificate_ex_hybrid` | `trust_anchor_2nd` and `trust_anchor_2nd_size`, which return the trust anchor of the second certificate chain of the slot, if it has one. `trust_anchor` is the one of the first chain. |
| `libspdm_get_key_pair_info` | `libspdm_get_key_pair_info_hybrid` | `hybrid_asym_algo_capabilities` and `current_hybrid_asym_algo`, which are 0 before SPDM 1.5, and can be NULL. |
| `libspdm_set_key_pair_info` | `libspdm_set_key_pair_info_hybrid` | `desired_hybrid_asym_algo`, which is not sent before SPDM 1.5. No more than one of the desired algorithms can be set. |

## HAL Summary

For a hybrid asymmetric algorithm, the Integrator implements the HAL as follows. The functions are
declared if `LIBSPDM_HYBRID_SUPPORT` is true.

| HAL function | Hybrid behavior |
|---|---|
| `libspdm_responder_data_sign_hybrid`, `libspdm_requester_data_sign_hybrid` | Called once. It returns the signature of the hybrid asymmetric algorithm. For the algorithms of this document it is the PQC signature followed by the traditional signature. |
| `libspdm_gen_csr_hybrid` | Called with `hybrid_asym_algo`. It may return one CSR, or two CSRs, the PQC one first. |
| `libspdm_update_local_cert_chain_hybrid` | Called with `hybrid_asym_algo`, and the certificate chain(s) of the slot in one buffer. |
| `libspdm_read_key_pair_info_hybrid` | Reports the hybrid fields of a key pair. |
| `libspdm_write_key_pair_info_hybrid` | Writes the desired hybrid algorithm of a key pair. |
