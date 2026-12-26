#ifndef SNTRUP761_H_
#define SNTRUP761_H_
#define crypto_kem_sntrup761_PUBLICKEYBYTES 1158
#define crypto_kem_sntrup761_SECRETKEYBYTES 1763
#define crypto_kem_sntrup761_CIPHERTEXTBYTES 1039
#define crypto_kem_sntrup761_BYTES 32
int crypto_kem_sntrup761_keypair(unsigned char *pk, unsigned char *sk);
int crypto_kem_sntrup761_enc(unsigned char *ct, unsigned char *ss,
                            const unsigned char *pk);
int crypto_kem_sntrup761_dec(unsigned char *ss, const unsigned char *ct,
                            const unsigned char *sk);
#endif
