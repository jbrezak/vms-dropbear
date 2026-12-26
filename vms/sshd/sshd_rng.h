#ifndef SSHD_RNG_H
#define SSHD_RNG_H
#include <stddef.h>
#include "vms_types.h"
typedef struct {
    unsigned char key[32], nonce[12];
    uint32_t counter;
    int ready;
} sshd_rng;
/* Entropy provider must supply 44 unpredictable bytes. No time-only fallback. */
int sshd_rng_init(sshd_rng *r, int (*entropy)(unsigned char *, size_t, void *), void *arg);
int sshd_rng_bytes(sshd_rng *r, unsigned char *out, size_t len);
void sshd_rng_clear(sshd_rng *r);
#endif
