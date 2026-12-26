#ifndef SSHD_SHA256_32_H
#define SSHD_SHA256_32_H
#include <stddef.h>
#include "vms_types.h"
typedef struct {
    uint32_t h[8];
    uint32_t bytes_lo, bytes_hi;
    unsigned int used;
    unsigned char block[64];
} sshd_sha256;
void sshd_sha256_init(sshd_sha256 *s);
void sshd_sha256_update(sshd_sha256 *s, const void *data, size_t len);
void sshd_sha256_final(sshd_sha256 *s, unsigned char digest[32]);
#endif
