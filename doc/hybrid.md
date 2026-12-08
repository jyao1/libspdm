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

At most one of the traditional, PQC and hybrid algorithms is selected for the same purpose. If more
than one is available, `LIBSPDM_DATA_ALGO_PRIORITY_PQC_FIRST` decides, and the hybrid algorithm is
in the middle: PQC first is PQC, hybrid, traditional, and otherwise it is traditional, hybrid, PQC.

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

A hybrid signature is verified with two public keys, so a certificate slot of a hybrid connection
holds two certificate chains.

- The slot buffer is the PQC certificate chain followed by the traditional certificate chain. Each
  chain has its own `spdm_cert_chain_t` header and root hash.
- `GET_CERTIFICATE` and `SET_CERTIFICATE` transfer the two chains as one buffer. The certificate
  chain digest is the hash of the whole buffer.
- The two chains are split by the `Length` field of the header of the first chain. The buffer must
  be exactly two chains.
- The leaf certificate of each chain gives one of the two public keys.
- The root certificate of each chain must be trusted, so the Integrator provisions both roots with
  `LIBSPDM_DATA_PEER_PUBLIC_ROOT_CERT`. `libspdm_get_certificate_ex_hybrid` returns the trust anchor
  of the first chain in `trust_anchor` and that of the second chain in `trust_anchor_2nd`.

The sample library has `libspdm_read_hybrid_responder_public_certificate_chain_per_slot` and
`libspdm_read_hybrid_requester_public_certificate_chain_per_slot`, which return the two chains as
one buffer.

Limitations:
- A slot of a hybrid connection with one certificate chain is not supported. libspdm rejects it. It
  is not yet decided whether the specification allows it.
- libspdm does not check that the two chains belong to the same endpoint.
- The sample library has no alias certificate chain for a hybrid algorithm.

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

## Certificate Signing Request and SET_CERTIFICATE

For a hybrid algorithm, libspdm calls `libspdm_gen_csr_hybrid` with `{base_asym_algo,
pqc_asym_algo, hybrid_asym_algo}`, and `libspdm_gen_csr` otherwise.
- `libspdm_gen_csr_hybrid` may return two CSRs, the PQC CSR followed by the traditional CSR. libspdm
  does not parse them. The requester can split them with `libspdm_split_csr`.
- `libspdm_update_local_cert_chain_hybrid` receives two certificate chains, the PQC one first.

## Multiple Keys

With multiple keys (`MULTI_KEY_CONN`), a slot of a hybrid algorithm has one `KeyPairID`, and the two
key pairs of its two components are bound to it. libspdm calls `libspdm_responder_data_sign_hybrid`
or `libspdm_requester_data_sign_hybrid` once with that `key_pair_id`, and the HAL selects the leaf
key of each component by it. The sample library selects the key of slot 4 by the slot that the key
pair of the `KeyPairID` backs, whatever the algorithm of the key pair is.

The sample library has `libspdm_get_key_pair_id_by_slot_hybrid`, which returns the `KeyPairID` that
backs a slot for a traditional, a PQC or a hybrid asymmetric algorithm.

## GET_KEY_PAIR_INFO and SET_KEY_PAIR_INFO

A key pair can have a hybrid asymmetric algorithm. From SPDM 1.5, `KEY_PAIR_INFO` also has
`HybridAsymAlgoCapabilities` and `CurrentHybridAsymAlgo`, and `SET_KEY_PAIR_INFO` also has
`DesiredHybridAsymAlgo`. They use the `SPDM_KEY_PAIR_HYBRID_ASYM_ALGO_CAP_*` encoding, which has the
same bits as `SPDM_ALGORITHMS_HYBRID_ASYM_ALGO_*`. The total number of bits that are set in the
current algorithms, and in the desired algorithms, is no more than one.

| Layer | Existing function | Function with the hybrid fields |
|---|---|---|
| Requester API | `libspdm_get_key_pair_info` | `libspdm_get_key_pair_info_hybrid` |
| Requester API | `libspdm_set_key_pair_info` | `libspdm_set_key_pair_info_hybrid` |
| HAL | `libspdm_read_key_pair_info` | `libspdm_read_key_pair_info_hybrid` |
| HAL | `libspdm_write_key_pair_info` | `libspdm_write_key_pair_info_hybrid` |

The existing functions are unchanged. The Requester API of the existing functions does not return
the hybrid fields, and does not send a desired hybrid algorithm.

The Responder calls the HAL function with the hybrid fields for an SPDM 1.5 connection, if a hybrid
asymmetric algorithm is enabled, and otherwise the existing HAL function. The Integrator who enables
a hybrid asymmetric algorithm shall implement `libspdm_read_key_pair_info_hybrid` and
`libspdm_write_key_pair_info_hybrid`. Before SPDM 1.5 a response has no hybrid field.

The sample library has a key pair of each hybrid asymmetric algorithm, and the `PublicKeyInfo` of it
is the `AlgorithmIdentifier` of the PQC key followed by that of the traditional key.

## HAL Summary

For a hybrid asymmetric algorithm, the Integrator implements the HAL as follows.

| HAL function | Hybrid behavior |
|---|---|
| `libspdm_responder_data_sign_hybrid`, `libspdm_requester_data_sign_hybrid` | Called once. It returns the PQC signature followed by the traditional signature. |
| `libspdm_gen_csr_hybrid` | Called with `hybrid_asym_algo`. It may return two CSRs, the PQC one first. |
| `libspdm_update_local_cert_chain_hybrid` | Called with `hybrid_asym_algo`, and two chains in one buffer. |
| `libspdm_read_key_pair_info_hybrid` | Reports the hybrid fields of a key pair. |
| `libspdm_write_key_pair_info_hybrid` | Writes the desired hybrid algorithm of a key pair. |
