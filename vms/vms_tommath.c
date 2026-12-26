/* LibTommath subset for the Dropbear core on VAX (VMS spike).
 *
 * Without RSA, DSS or DH the core uses mp_int only as a holder for the key
 * exchange secret and its SSH mpint encoding, so an unsigned big-endian
 * magnitude with comparison is enough. Digits are 32-bit, least significant
 * first. Plain C, host-testable with the shim KAT.
 */
#include <stdlib.h>
#include <string.h>
#include "../vms/include/tommath.h"

static void burn(void *p, size_t n)
{
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

static int mp_grow_to(mp_int *a, int digits)
{
    mp_digit *p;
    int n;
    if (digits <= a->alloc) return MP_OKAY;
    n = digits < 8 ? 8 : digits;
    p = (mp_digit *)malloc((size_t)n * sizeof(mp_digit));
    if (!p) return MP_MEM;
    memset(p, 0, (size_t)n * sizeof(mp_digit));
    if (a->dp) {
        memcpy(p, a->dp, (size_t)a->used * sizeof(mp_digit));
        burn(a->dp, (size_t)a->alloc * sizeof(mp_digit));
        free(a->dp);
    }
    a->dp = p;
    a->alloc = n;
    return MP_OKAY;
}

int mp_init(mp_int *a)
{
    a->used = 0; a->alloc = 0; a->sign = MP_ZPOS; a->dp = NULL;
    return mp_grow_to(a, 8);
}

void mp_clear(mp_int *a)
{
    if (a->dp) {
        burn(a->dp, (size_t)a->alloc * sizeof(mp_digit));
        free(a->dp);
    }
    a->dp = NULL; a->used = 0; a->alloc = 0; a->sign = MP_ZPOS;
}

void mp_zero(mp_int *a)
{
    if (a->dp) burn(a->dp, (size_t)a->alloc * sizeof(mp_digit));
    a->used = 0; a->sign = MP_ZPOS;
}

int mp_iszero(const mp_int *a) { return a->used == 0 ? MP_YES : MP_NO; }
int mp_isneg(const mp_int *a) { return a->sign == MP_NEG ? MP_YES : MP_NO; }

int mp_count_bits(const mp_int *a)
{
    mp_digit top;
    int bits;
    if (a->used == 0) return 0;
    top = a->dp[a->used - 1];
    bits = 0;
    while (top) { bits++; top >>= 1; }
    return (a->used - 1) * 32 + bits;
}

unsigned long mp_ubin_size(const mp_int *a)
{
    return (unsigned long)((mp_count_bits(a) + 7) / 8);
}

int mp_from_ubin(mp_int *a, const unsigned char *buf, unsigned long size)
{
    unsigned long i;
    int digits = (int)((size + 3) / 4), err;
    err = mp_grow_to(a, digits);
    if (err != MP_OKAY) return err;
    memset(a->dp, 0, (size_t)a->alloc * sizeof(mp_digit));
    for (i = 0; i < size; i++) {
        unsigned long pos = size - 1 - i;           /* byte weight 256^pos */
        a->dp[pos / 4] |= (mp_digit)buf[i] << (8 * (pos % 4));
    }
    a->used = digits;
    while (a->used > 0 && a->dp[a->used - 1] == 0) a->used--;
    a->sign = MP_ZPOS;
    return MP_OKAY;
}

int mp_to_ubin(const mp_int *a, unsigned char *buf, unsigned long maxlen, size_t *written)
{
    unsigned long n = mp_ubin_size(a), i;
    if (n > maxlen) return MP_VAL;
    for (i = 0; i < n; i++) {
        unsigned long pos = n - 1 - i;
        buf[i] = (unsigned char)((a->dp[pos / 4] >> (8 * (pos % 4))) & 255);
    }
    if (written) *written = n;
    return MP_OKAY;
}

static int cmp_mag(const mp_int *a, const mp_int *b)
{
    int i;
    if (a->used != b->used) return a->used > b->used ? MP_GT : MP_LT;
    for (i = a->used - 1; i >= 0; i--)
        if (a->dp[i] != b->dp[i]) return a->dp[i] > b->dp[i] ? MP_GT : MP_LT;
    return MP_EQ;
}

int mp_cmp(const mp_int *a, const mp_int *b)
{
    if (a->sign != b->sign) return a->sign == MP_NEG ? MP_LT : MP_GT;
    return a->sign == MP_NEG ? cmp_mag(b, a) : cmp_mag(a, b);
}

int mp_cmp_d(const mp_int *a, unsigned long b)
{
    if (a->sign == MP_NEG) return MP_LT;
    if (a->used > 1) return MP_GT;
    if (a->used == 0) return b ? MP_LT : MP_EQ;
    return a->dp[0] > (mp_digit)b ? MP_GT : (a->dp[0] < (mp_digit)b ? MP_LT : MP_EQ);
}

/* The random source is only for generating DH/DSS values, which are disabled. */
static mp_err (*rand_source)(void *, size_t);
void mp_rand_source(mp_err (*source)(void *, size_t)) { rand_source = source; }
