/* Declaration-only stand-in for libtomcrypt (VMS spike).  The core compiles
 * against these names; the implementations will come from src/libtomcrypt
 * and sshd_sha256 behind the same signatures. */
#ifndef VMS_TOMCRYPT_SHIM_H
#define VMS_TOMCRYPT_SHIM_H
#include <stddef.h>
#include <string.h>
#include <inttypes.h>

typedef unsigned long ulong32;
#define CRYPT_OK 0
#define CRYPT_ERROR 1
#define CRYPT_NOP 2
#define CRYPT_BUFFER_OVERFLOW 6
#define CRYPT_INVALID_PACKET 7
#define CRYPT_INVALID_ARG 16
#define LTC_ENCRYPT 0
#define LTC_DECRYPT 1
#define LTC_ARGCHK(x)

#define LOAD32H(x,y) \
    do { (x) = ((unsigned long)((y)[0]&255)<<24)|((unsigned long)((y)[1]&255)<<16)| \
               ((unsigned long)((y)[2]&255)<<8)|((unsigned long)((y)[3]&255)); } while(0)
#define STORE32H(x,y) \
    do { (y)[0]=(unsigned char)(((x)>>24)&255); (y)[1]=(unsigned char)(((x)>>16)&255); \
         (y)[2]=(unsigned char)(((x)>>8)&255); (y)[3]=(unsigned char)((x)&255); } while(0)
#define STORE32L(x,y) \
    do { (y)[3]=(unsigned char)(((x)>>24)&255); (y)[2]=(unsigned char)(((x)>>16)&255); \
         (y)[1]=(unsigned char)(((x)>>8)&255); (y)[0]=(unsigned char)((x)&255); } while(0)
#define STORE64L(x,y) \
    do { (y)[7]=(unsigned char)(((x)>>56)&255); (y)[6]=(unsigned char)(((x)>>48)&255); \
         (y)[5]=(unsigned char)(((x)>>40)&255); (y)[4]=(unsigned char)(((x)>>32)&255); \
         (y)[3]=(unsigned char)(((x)>>24)&255); (y)[2]=(unsigned char)(((x)>>16)&255); \
         (y)[1]=(unsigned char)(((x)>>8)&255); (y)[0]=(unsigned char)((x)&255); } while(0)
#define STORE64H(x,y) \
    do { (y)[0]=(unsigned char)(((x)>>56)&255); (y)[1]=(unsigned char)(((x)>>48)&255); \
         (y)[2]=(unsigned char)(((x)>>40)&255); (y)[3]=(unsigned char)(((x)>>32)&255); \
         (y)[4]=(unsigned char)(((x)>>24)&255); (y)[5]=(unsigned char)(((x)>>16)&255); \
         (y)[6]=(unsigned char)(((x)>>8)&255); (y)[7]=(unsigned char)((x)&255); } while(0)

/* Hashes: SHA-256 and SHA-512 are supported (vms_tomcrypt.c); the sha1 descriptor is a
 * failing dummy so the algorithm tables compile. */
typedef union { unsigned long align; unsigned char opaque[256]; } hash_state;   /* SHA-512: 64 state + 128 block + counters */
struct ltc_hash_descriptor {
    const char *name;
    unsigned char ID;
    unsigned long hashsize;
    unsigned long blocksize;
    int (*init)(hash_state *);
    int (*process)(hash_state *, const unsigned char *, unsigned long);
    int (*done)(hash_state *, unsigned char *);
};
extern const struct ltc_hash_descriptor sha1_desc, sha256_desc, sha512_desc;
int sha256_init(hash_state *md);
int sha256_process(hash_state *md, const unsigned char *in, unsigned long inlen);
int sha256_done(hash_state *md, unsigned char *out);
int find_hash(const char *name);
int register_hash(const struct ltc_hash_descriptor *hash);

typedef union { unsigned long align; unsigned char opaque[256]; } hmac_state;
int hmac_init(hmac_state *hmac, int hash, const unsigned char *key, unsigned long keylen);
int hmac_process(hmac_state *hmac, const unsigned char *in, unsigned long inlen);
int hmac_done(hmac_state *hmac, unsigned char *out, unsigned long *outlen);

/* Ciphers. */
struct ltc_cipher_descriptor { const char *name; unsigned char ID; };
int register_cipher(const struct ltc_cipher_descriptor *cipher);
int find_cipher(const char *name);
int base64_encode(const unsigned char *in, unsigned long inlen, char *out, unsigned long *outlen);
int base64_decode(const char *in, unsigned long inlen, unsigned char *out, unsigned long *outlen);
typedef union { unsigned long align; unsigned char opaque[128]; } chacha_state;
typedef union { unsigned long align; unsigned char opaque[224]; } poly1305_state;
/* src/libtomcrypt's poly1305-donna exports poly1305_init/update/finish with a
 * different signature: give the LibTomCrypt-style names a prefix so both link. */
#define poly1305_init ltc_poly1305_init
#define poly1305_process ltc_poly1305_process
#define poly1305_done ltc_poly1305_done
int chacha_setup(chacha_state *st, const unsigned char *key, unsigned long keylen, int rounds);
int chacha_ivctr64(chacha_state *st, const unsigned char *iv, unsigned long ivlen, unsigned long counter);
int chacha_crypt(chacha_state *st, const unsigned char *in, unsigned long inlen, unsigned char *out);
int chacha_keystream(chacha_state *st, unsigned char *out, unsigned long outlen);
int poly1305_init(poly1305_state *st, const unsigned char *key, unsigned long keylen);
int poly1305_process(poly1305_state *st, const unsigned char *in, unsigned long inlen);
int poly1305_done(poly1305_state *st, unsigned char *mac, unsigned long *maclen);

/* PRNG. */
typedef union { unsigned long align; unsigned char opaque[64]; } prng_state;
struct ltc_prng_descriptor {
    const char *name;
    int export_size;
    int (*start)(prng_state *);
    int (*add_entropy)(const unsigned char *, unsigned long, prng_state *);
    int (*ready)(prng_state *);
    unsigned long (*read)(unsigned char *, unsigned long, prng_state *);
    int (*done)(prng_state *);
    int (*pexport)(unsigned char *, unsigned long *, prng_state *);
    int (*pimport)(const unsigned char *, unsigned long, prng_state *);
    int (*test)(void);
};
int register_prng(const struct ltc_prng_descriptor *prng);

#endif
