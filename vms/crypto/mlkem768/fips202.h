/* SHA-3/SHAKE interface required by the PQClean ML-KEM-768 clean code.
 * Keccak lanes are pairs of 32-bit words; no 64-bit C integer is required.
 */
#ifndef VMS_FIPS202_32_H_
#define VMS_FIPS202_32_H_
#include <stddef.h>
#include "vms_types.h"

#define SHAKE128_RATE 168
#define SHAKE256_RATE 136

typedef struct {
    uint32_t lo, hi;
} keccak_word;

typedef struct {
    keccak_word lane[25];
    unsigned int pos;
    unsigned int rate;
} keccak_ctx;

typedef keccak_ctx shake128ctx;
typedef keccak_ctx shake256incctx;

void shake128_absorb(shake128ctx *state, const uint8_t *input, size_t inlen);
void shake128_squeezeblocks(uint8_t *output, size_t nblocks, shake128ctx *state);
void shake128_ctx_release(shake128ctx *state);
void shake256(uint8_t *output, size_t outlen, const uint8_t *input, size_t inlen);
void shake256_inc_init(shake256incctx *state);
void shake256_inc_absorb(shake256incctx *state, const uint8_t *input, size_t inlen);
void shake256_inc_finalize(shake256incctx *state);
void shake256_inc_squeeze(uint8_t *output, size_t outlen, shake256incctx *state);
void shake256_inc_ctx_release(shake256incctx *state);
void sha3_256(uint8_t *output, const uint8_t *input, size_t inlen);
void sha3_512(uint8_t *output, const uint8_t *input, size_t inlen);
#endif
