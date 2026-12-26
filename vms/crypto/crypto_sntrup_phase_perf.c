/* Time the private arithmetic phases of sntrup761 key generation on VAX. */
#include "sntrup761.c"
#include <stdio.h>
#include <time.h>

static unsigned long rng_state = 0x13579BDFUL;
static unsigned long rng_calls;
static unsigned long keypair_rng_calls;
static volatile int keep_result;
static small g[p], f[p], ginv[p];
static Fq finv[p], h[p];
static unsigned char pk[crypto_kem_sntrup761_PUBLICKEYBYTES];
static unsigned char sk[crypto_kem_sntrup761_SECRETKEYBYTES];

static int test_random(unsigned char *out, size_t len, void *context)
{
  unsigned long *state = (unsigned long *)context;
  size_t i;
  ++rng_calls;
  for (i = 0; i < len; ++i) {
    *state = *state * 1664525UL + 1013904223UL;
    out[i] = (unsigned char)(*state >> 24);
  }
  return 0;
}

static int op_small_random(void)
{
  Small_random(g);
  keep_result ^= g[0];
  return 0;
}

static int op_short_random(void)
{
  Short_random(f);
  keep_result ^= f[0];
  return 0;
}

static int op_r3_recip(void)
{
  keep_result ^= R3_recip(ginv, g);
  return 0;
}

static int op_rq_recip3(void)
{
  keep_result ^= Rq_recip3(finv, f);
  return 0;
}

static int op_rq_mult_small(void)
{
  Rq_mult_small(h, finv, g);
  keep_result ^= h[0];
  return 0;
}

static int op_keygen(void)
{
  KeyGen(h, f, ginv);
  keep_result ^= h[0];
  return 0;
}

static int op_keypair(void)
{
  unsigned long before = rng_calls;
  if (crypto_kem_sntrup761_keypair(pk, sk) != 0) return -1;
  keypair_rng_calls = rng_calls - before;
  keep_result ^= pk[0];
  return 0;
}

static int timed_op(const char *name, int (*op)(void))
{
  clock_t start = clock(), elapsed;
  unsigned long loops = 0;
  if (start == (clock_t)-1) return -1;
  do {
    if (op() != 0) return -1;
    ++loops;
    elapsed = clock() - start;
    if (elapsed == (clock_t)-1) return -1;
  } while (loops < 2 || elapsed < (clock_t)(CLOCKS_PER_SEC * 2));
  printf("SNTRUP PHASE %-16s: %.1f ms/op (%lu ops)\n", name,
         1000.0 * (double)elapsed / (double)CLOCKS_PER_SEC / loops, loops);
  return 0;
}

int main(void)
{
  vms_crypto_set_random(test_random, &rng_state);
  Small_random(g);
  Short_random(f);
  if (timed_op("Small_random", op_small_random) ||
      timed_op("Short_random", op_short_random) ||
      timed_op("R3_recip", op_r3_recip) ||
      timed_op("Rq_recip3", op_rq_recip3) ||
      timed_op("Rq_mult_small", op_rq_mult_small) ||
      timed_op("KeyGen", op_keygen) ||
      timed_op("KEM keypair", op_keypair)) return 1;
  printf("SNTRUP PHASE RNG callbacks/keypair: %lu\n", keypair_rng_calls);
  puts("SNTRUP PHASE PERF PASS");
  return 0;
}
