/* 32-bit support for the compact sntrup761 reference implementation.
 * Operations that compare secret data use fixed-width mask arithmetic.
 */
#ifndef VMS_SNTRUP761_COMPAT_H_
#define VMS_SNTRUP761_COMPAT_H_
#include "vms_types.h"
#include "sntrup761.h"
#include "mlkem768/randombytes.h"
#include "compact25519/c25519/sha512.h"

typedef int8_t int8;
typedef int16_t int16;
typedef int32_t int32;
typedef uint16_t uint16;
typedef uint32_t uint32;
typedef uint32_t crypto_uint32;

static int16_t crypto_int16_negative_mask(int16_t x)
{
    return (int16_t)(0 - ((uint16_t)x >> 15));
}

static int16_t crypto_int16_nonzero_mask(int16_t x)
{
    uint16_t u = (uint16_t)x;
    uint16_t neg = (uint16_t)(0U - u);
    return (int16_t)(0 - ((u | neg) >> 15));
}

static int32_t crypto_int32_negative_mask(int32_t x)
{
    return (int32_t)(0UL - ((uint32_t)x >> 31));
}

static uint32_t unsigned_lt(uint32_t a, uint32_t b)
{
    uint32_t d = a - b;
    return ((~a & b) | (~(a ^ b) & d)) >> 31;
}

static void crypto_int32_minmax(int32_t *px, int32_t *py)
{
    uint32_t x = (uint32_t)*px, y = (uint32_t)*py;
    uint32_t ax = x ^ 0x80000000UL, ay = y ^ 0x80000000UL;
    uint32_t mask = 0UL - unsigned_lt(ay, ax);
    uint32_t swap = (x ^ y) & mask;
    *px = (int32_t)(x ^ swap);
    *py = (int32_t)(y ^ swap);
}

/* Exact (x * v) >> 31 using 16x16 products and 32-bit carries. */
static uint32_t vms_mul_shift31(uint32_t x, uint32_t v)
{
    uint32_t x0 = x & 0xffffUL, x1 = x >> 16;
    uint32_t v0 = v & 0xffffUL, v1 = v >> 16;
    uint32_t p0 = x0 * v0, p1 = x0 * v1;
    uint32_t p2 = x1 * v0, p3 = x1 * v1;
    uint32_t middle = (p0 >> 16) + (p1 & 0xffffUL) + (p2 & 0xffffUL);
    uint32_t high = p3 + (p1 >> 16) + (p2 >> 16) + (middle >> 16);
    return (high << 1) | ((middle >> 15) & 1UL);
}

static int crypto_hash_sha512(unsigned char out[64],
                              const unsigned char *in, unsigned long len)
{
    struct sha512_state s;
    unsigned long i = 0;
    sha512_init(&s);
    while (len - i >= SHA512_BLOCK_SIZE) {
        sha512_block(&s, in + i);
        i += SHA512_BLOCK_SIZE;
    }
    sha512_final(&s, in + i, len);
    sha512_get(&s, out, 0, 64);
    return 0;
}
#endif
