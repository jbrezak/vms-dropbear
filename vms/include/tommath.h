/* Minimal stand-in for libtommath (VMS spike): the core only needs an
 * unsigned big-endian magnitude for the 32-byte key-exchange secret. */
#ifndef VMS_TOMMATH_SHIM_H
#define VMS_TOMMATH_SHIM_H
typedef unsigned long mp_digit;
typedef struct { int used; int alloc; int sign; mp_digit *dp; } mp_int;
typedef int mp_err;
#define MP_OKAY 0
#define MP_YES 1
#define MP_NO 0
#define MP_MEM (-2)
#define MP_VAL (-3)
#define MP_LT (-1)
#define MP_EQ 0
#define MP_GT 1
#define MP_ZPOS 0
#define MP_NEG 1
int mp_init(mp_int *a);
void mp_clear(mp_int *a);
int mp_count_bits(const mp_int *a);
int mp_iszero(const mp_int *a);
int mp_isneg(const mp_int *a);
int mp_from_ubin(mp_int *a, const unsigned char *buf, unsigned long size);
int mp_to_ubin(const mp_int *a, unsigned char *buf, unsigned long maxlen, size_t *written);
unsigned long mp_ubin_size(const mp_int *a);
int mp_cmp_d(const mp_int *a, unsigned long b);
int mp_cmp(const mp_int *a, const mp_int *b);
void mp_zero(mp_int *a);
void mp_rand_source(mp_err (*source)(void *, size_t));
#endif
