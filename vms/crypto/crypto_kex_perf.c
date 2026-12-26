/* Time the primitives used in the VMS SSH client's key exchange. */
#include "compact25519/compact_x25519.h"
#include "compact25519/compact_ed25519.h"
#include "mlkem768/vms_random.h"
#include "sntrup761.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

static unsigned long rng_state = 0x13579BDFUL;
static unsigned long rng_calls, keygen_rng_calls;
static volatile unsigned int keep_result;
static unsigned char x_seed[32], x_priv[32], x_pub[32];
static unsigned char x_peer_seed[32], x_peer_priv[32], x_peer_pub[32];
static unsigned char x_shared[32], x_peer_shared[32];
static unsigned char ed_seed[32], ed_priv[64], ed_pub[32], ed_sig[64];
static unsigned char kem_pk[crypto_kem_sntrup761_PUBLICKEYBYTES];
static unsigned char kem_sk[crypto_kem_sntrup761_SECRETKEYBYTES];
static unsigned char kem_ct[crypto_kem_sntrup761_CIPHERTEXTBYTES];
static unsigned char kem_ss[crypto_kem_sntrup761_BYTES];
static unsigned char kem_check[crypto_kem_sntrup761_BYTES];
static unsigned char kem_pk_gen[crypto_kem_sntrup761_PUBLICKEYBYTES];
static unsigned char kem_sk_gen[crypto_kem_sntrup761_SECRETKEYBYTES];
static const char message[] = "VMS SSH client KEX benchmark";

static int test_random(unsigned char *out, size_t len, void *context)
{
    unsigned long *state = (unsigned long *)context;
    size_t i;
    rng_calls++;
    for (i = 0; i < len; i++) {
        *state = *state * 1664525UL + 1013904223UL;
        out[i] = (unsigned char)(*state >> 24);
    }
    return 0;
}

static int timed_op(const char *name, int (*op)(void))
{
    clock_t start, elapsed;
    unsigned long loops = 0;
    start = clock();
    if (start == (clock_t)-1) return -1;
    do {
        if (op() != 0) return -1;
        loops++;
        elapsed = clock() - start;
        if (elapsed == (clock_t)-1) return -1;
    } while (loops < 2 || elapsed < (clock_t)(CLOCKS_PER_SEC * 2));
    printf("KEX CRYPTO %-20s: %.1f ms/op (%lu ops)\n", name,
           1000.0 * (double)elapsed / (double)CLOCKS_PER_SEC / loops,
           loops);
    return 0;
}

static int op_x25519_keygen(void)
{
    unsigned char seed[32];
    memcpy(seed, x_seed, sizeof(seed));
    compact_x25519_keygen(x_priv, x_pub, seed);
    keep_result ^= x_pub[0];
    return 0;
}

static int op_x25519_shared(void)
{
    if (compact_x25519_shared_checked(x_shared, x_priv, x_peer_pub) != 0)
        return -1;
    keep_result ^= x_shared[0];
    return 0;
}

static int op_ed25519_verify(void)
{
    if (!compact_ed25519_verify(ed_sig, ed_pub, message,
                                sizeof(message) - 1)) return -1;
    keep_result ^= ed_sig[0];
    return 0;
}

static int op_sntrup_keygen(void)
{
    unsigned long before = rng_calls;
    if (crypto_kem_sntrup761_keypair(kem_pk_gen, kem_sk_gen) != 0) return -1;
    keygen_rng_calls = rng_calls - before;
    keep_result ^= kem_pk_gen[0];
    return 0;
}

static int op_sntrup_encaps(void)
{
    if (crypto_kem_sntrup761_enc(kem_ct, kem_ss, kem_pk) != 0) return -1;
    keep_result ^= kem_ss[0];
    return 0;
}

static int op_sntrup_decaps(void)
{
    if (crypto_kem_sntrup761_dec(kem_check, kem_ct, kem_sk) != 0 ||
        memcmp(kem_check, kem_ss, sizeof(kem_ss)) != 0) return -1;
    keep_result ^= kem_check[0];
    return 0;
}

int main(void)
{
    size_t i;
    for (i = 0; i < sizeof(x_seed); i++) {
        x_seed[i] = (unsigned char)(i + 1);
        x_peer_seed[i] = (unsigned char)(i + 65);
        ed_seed[i] = (unsigned char)(i + 129);
    }
    memcpy(x_priv, x_seed, sizeof(x_priv));
    memcpy(x_peer_priv, x_peer_seed, sizeof(x_peer_priv));
    compact_x25519_keygen(x_priv, x_pub, x_seed);
    compact_x25519_keygen(x_peer_priv, x_peer_pub, x_peer_seed);
    if (compact_x25519_shared_checked(x_shared, x_priv, x_peer_pub) != 0 ||
        compact_x25519_shared_checked(x_peer_shared, x_peer_priv, x_pub) != 0 ||
        memcmp(x_shared, x_peer_shared, sizeof(x_shared)) != 0) return 1;
    compact_ed25519_keygen(ed_priv, ed_pub, ed_seed);
    compact_ed25519_sign(ed_sig, ed_priv, message, sizeof(message) - 1);
    vms_crypto_set_random(test_random, &rng_state);
    if (crypto_kem_sntrup761_keypair(kem_pk, kem_sk) != 0 ||
        crypto_kem_sntrup761_enc(kem_ct, kem_ss, kem_pk) != 0 ||
        op_sntrup_decaps() != 0) return 1;

    if (timed_op("X25519 keygen", op_x25519_keygen) ||
        timed_op("X25519 shared", op_x25519_shared) ||
        timed_op("Ed25519 verify", op_ed25519_verify) ||
        timed_op("sntrup761 keygen", op_sntrup_keygen) ||
        timed_op("sntrup761 encaps", op_sntrup_encaps) ||
        timed_op("sntrup761 decaps", op_sntrup_decaps)) return 1;
    printf("KEX CRYPTO sntrup RNG callbacks/keygen: %lu\n",
           keygen_rng_calls);
    puts("KEX CRYPTO PERF PASS");
    return 0;
}
