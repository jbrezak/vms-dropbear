#ifndef k768_REDUCE_H
#define k768_REDUCE_H
#include "params.h"
#include "vms_types.h"

#define MONT (-1044) // 2^16 mod q
#define QINV (-3327) // q^-1 mod 2^16

int16_t k768_montgomery_reduce(int32_t a);

/* VAX CALLS costs far more than the reduction itself.  These statement
 * macros assign the reduction of an expression to an lvalue; they match
 * k768_montgomery_reduce / k768_barrett_reduce exactly (same int16 casts). */
#define K768_MONT_REDUCE(res, expr) do { \
    int32_t mr_a_ = (int32_t)(expr); \
    int16_t mr_t_ = (int16_t)((int16_t)mr_a_ * QINV); \
    (res) = (int16_t)((mr_a_ - (int32_t)mr_t_ * KYBER_Q) >> 16); \
} while (0)
#define K768_BARRETT_REDUCE(res, expr) do { \
    int16_t br_a_ = (int16_t)(expr); \
    int16_t br_t_ = (int16_t)((((int32_t)20159 * br_a_) + (1L << 25)) >> 26); \
    (res) = (int16_t)(br_a_ - (int16_t)(br_t_ * KYBER_Q)); \
} while (0)

int16_t k768_barrett_reduce(int16_t a);

#endif
