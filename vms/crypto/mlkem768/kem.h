#ifndef k768_KEM_H
#define k768_KEM_H
#include "params.h"
#include "vms_types.h"

#define k768_CRYPTO_SECRETKEYBYTES  KYBER_SECRETKEYBYTES
#define k768_CRYPTO_PUBLICKEYBYTES  KYBER_PUBLICKEYBYTES
#define k768_CRYPTO_CIPHERTEXTBYTES KYBER_CIPHERTEXTBYTES
#define k768_CRYPTO_BYTES           KYBER_SSBYTES

#define k768_CRYPTO_ALGNAME "ML-KEM-768"

int k768_crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins);

int k768_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);

int k768_crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins);

int k768_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);

int k768_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

#endif
