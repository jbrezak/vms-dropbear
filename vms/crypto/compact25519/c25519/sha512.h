/* SHA-512 interface used by compact25519. The implementation uses 32-bit words.
 * Based on the SHA-512 operations in RFC 6234, section 8.2.3.
 */
#ifndef C25519_SHA512_H_
#define C25519_SHA512_H_

#include "vms_types.h"
#include <stddef.h>
#include <string.h>

struct sha512_word {
    uint32_t hi;
    uint32_t lo;
};

struct sha512_state {
    struct sha512_word h[8];
};

extern const struct sha512_state sha512_initial_state;

#define SHA512_BLOCK_SIZE 128
#define SHA512_HASH_SIZE 64

#define sha512_init(s) memcpy((s), &sha512_initial_state, sizeof(*(s)))

void sha512_block(struct sha512_state *s, const uint8_t *blk);
void sha512_final(struct sha512_state *s, const uint8_t *blk, size_t total_size);
void sha512_get(const struct sha512_state *s, uint8_t *hash,
                unsigned int offset, unsigned int len);

#endif
