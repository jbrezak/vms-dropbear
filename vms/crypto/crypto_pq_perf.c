/* Time SHA-3/SHAKE and ML-KEM-768 on the target.  Links against libtomcrypt. */
#include "crypto32.h"
#include "mlkem768/fips202.h"
#include "mlkem768/kem.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

static volatile unsigned int keep_result;

static unsigned char kpk[k768_CRYPTO_PUBLICKEYBYTES];
static unsigned char ksk[k768_CRYPTO_SECRETKEYBYTES];
static unsigned char kct[k768_CRYPTO_CIPHERTEXTBYTES];
static unsigned char kss[32], kss2[32], kcoins[64], kmsg[32];
static unsigned char hbuf[1024], hout[64];

/* Run op until about 3 s elapse (at least 2 runs); print ms per operation. */
static int timed_op(const char *name, int (*op)(void))
{
    clock_t start = clock(), elapsed;
    unsigned long loops = 0;
    if (start == (clock_t)-1) return -1;
    do {
        if (op()) return -1;
        loops++;
        elapsed = clock() - start;
    } while (loops < 2 || elapsed < (clock_t)(CLOCKS_PER_SEC * 3));
    printf("PQ %-18s: %.1f ms/op (%lu ops)\n", name,
           1000.0 * (double)elapsed / (double)CLOCKS_PER_SEC / (double)loops,
           loops);
    return 0;
}

static int op_sha3(void) { sha3_256(hout, hbuf, sizeof(hbuf)); keep_result ^= hout[0]; return 0; }
static int op_shake128(void)
{
    shake128ctx c;
    shake128_absorb(&c, hbuf, 34);
    shake128_squeezeblocks(hbuf, 3, &c);
    keep_result ^= hbuf[0];
    return 0;
}
static int op_keygen(void) { return k768_crypto_kem_keypair_derand(kpk, ksk, kcoins); }
static int op_encaps(void) { return k768_crypto_kem_enc_derand(kct, kss, kpk, kmsg); }
static int op_decaps(void)
{
    if (k768_crypto_kem_dec(kss2, kct, ksk)) return -1;
    return memcmp(kss, kss2, sizeof(kss)) ? -1 : 0;
}

int main(void)
{
    size_t i;
    for (i = 0; i < sizeof(kcoins); i++) kcoins[i] = (unsigned char)(i * 3);
    for (i = 0; i < sizeof(kmsg); i++) kmsg[i] = (unsigned char)i;
    memset(hbuf, 0x5a, sizeof(hbuf));
    if (timed_op("SHA3-256 1KB", op_sha3) ||
        timed_op("SHAKE128 3 blocks", op_shake128) ||
        timed_op("ML-KEM-768 keygen", op_keygen) ||
        timed_op("ML-KEM-768 encaps", op_encaps) ||
        timed_op("ML-KEM-768 decaps", op_decaps)) return 1;
    printf("CRYPTO PQ PERF PASS %u\n", keep_result);
    return 0;
}
