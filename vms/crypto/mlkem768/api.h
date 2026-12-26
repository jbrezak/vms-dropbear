#ifndef k768_API_H
#define k768_API_H

#include "vms_types.h"

#define k768_CRYPTO_SECRETKEYBYTES  2400
#define k768_CRYPTO_PUBLICKEYBYTES  1184
#define k768_CRYPTO_CIPHERTEXTBYTES 1088
#define k768_CRYPTO_BYTES           32
#define k768_CRYPTO_ALGNAME "ML-KEM-768"

int k768_crypto_kem_keypair(uint8_t *pk, uint8_t *sk);

int k768_crypto_kem_enc(uint8_t *ct, uint8_t *ss, const uint8_t *pk);

int k768_crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

#endif
