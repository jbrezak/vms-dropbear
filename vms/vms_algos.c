/* Algorithm adapters for the Dropbear core on VAX (VMS spike): the functions the
 * core calls by Dropbear/OpenSSH names, implemented on src/libtomcrypt's 32-bit
 * X25519, Ed25519 and ML-KEM-768 code. Host-testable with the shim KAT. */
#include <string.h>
#include "../vms/crypto/compact25519/compact_x25519.h"
#include "../vms/crypto/compact25519/compact_ed25519.h"
#include "../vms/crypto/mlkem768/api.h"
#include "../vms/crypto/mlkem768/vms_random.h"

/* Dropbear's RNG (dbrandom.c): ML-KEM draws its coins from it. */
extern void genrandom(unsigned char *buf, unsigned int len);

static int db_random(unsigned char *out, size_t len, void *ctx)
{
    (void)ctx;
    genrandom(out, (unsigned int)len);
    return 0;
}

/* sntrup761 is the library's own crypto_kem_sntrup761_* (the same names the core calls; Dropbear's
 * sntrup761.c is not built: its int64_t arithmetic does not compile here). Its coins come from the
 * same callback as ML-KEM's, set once at start-up (the library aborts, fail closed, if it is unset). */
void dropbear_vms_algos_init(void)
{
    vms_crypto_set_random(db_random, 0);
}

/* q = n * p on Curve25519 (RFC 7748). Dropbear rejects an all-zero result itself. */
void dropbear_curve25519_scalarmult(unsigned char *q, const unsigned char *n, const unsigned char *p)
{
    compact_x25519_shared(q, n, p);
}

/* sk is the 32-byte seed, pk the matching public key; the signature is 64 bytes. */
void dropbear_ed25519_sign(const unsigned char *m, unsigned long mlen,
                           unsigned char *s, unsigned long *slen,
                           const unsigned char *sk, const unsigned char *pk)
{
    unsigned char priv[ED25519_PRIVATE_KEY_SIZE];
    memcpy(priv, sk, 32);
    memcpy(priv + 32, pk, 32);
    compact_ed25519_sign(s, priv, m, mlen);
    memset(priv, 0, sizeof(priv));
    *slen = ED25519_SIGNATURE_SIZE;
}

/* Returns 0 for a valid signature, -1 otherwise (the tweetnacl convention). */
int dropbear_ed25519_verify(const unsigned char *m, unsigned long mlen,
                            const unsigned char *s, unsigned long slen,
                            const unsigned char *pk)
{
    if (slen < ED25519_SIGNATURE_SIZE) return -1;
    return compact_ed25519_verify(s, pk, m, mlen) ? 0 : -1;
}

int crypto_kem_mlkem768_keypair(unsigned char *pk, unsigned char *sk)
{
    vms_crypto_set_random(db_random, 0);
    return k768_crypto_kem_keypair(pk, sk);
}

int crypto_kem_mlkem768_enc(unsigned char *c, unsigned char *k, const unsigned char *pk)
{
    vms_crypto_set_random(db_random, 0);
    return k768_crypto_kem_enc(c, k, pk);
}

int crypto_kem_mlkem768_dec(unsigned char *k, const unsigned char *c, const unsigned char *sk)
{
    return k768_crypto_kem_dec(k, c, sk);
}
