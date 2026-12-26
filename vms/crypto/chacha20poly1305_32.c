/* RFC 8439 ChaCha20-Poly1305 using 32-bit words and poly1305-donna-16.
 * The SSH chacha20-poly1305@openssh.com packet construction is distinct.
 */
#include "crypto32.h"
#include "poly1305_donna/poly1305-donna.h"
#include "vms_types.h"
#include <string.h>

/* VAX is little-endian and allows unaligned longword access. */
#if defined(__VAX) || defined(__vax) || defined(__vax__) || defined(vax)
#define VMS_LE_FAST 1
#endif

#ifdef VMS_LE_FAST
#define load32(p) (*(const uint32_t *)(p))
#define store32(p, v) (*(uint32_t *)(p) = (v))
#else
static uint32_t load32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}
#endif

#define ROTL(x,n) (((x) << (n)) | ((x) >> (32 - (n))))

#define QR(a,b,c,d) do { \
    a += b; d ^= a; d = ROTL(d,16); \
    c += d; b ^= c; b = ROTL(b,12); \
    a += b; d ^= a; d = ROTL(d,8); \
    c += d; b ^= c; b = ROTL(b,7); \
} while (0)

#ifdef VMS_LE_FAST
/* MACRO-32 (vms/crypto/vax/chacha_vax.mar): ROTL-based, x0..x11 in
 * registers.  Define VMS_NO_CHACHA_MAR to fall back to the C version below. */
#ifndef VMS_NO_CHACHA_MAR
#define VMS_CHACHA_MAR 1
void vms_chacha_block_words(unsigned char out[64], const unsigned char key[32],
                            uint32_t w12, uint32_t w13,
                            uint32_t w14, uint32_t w15);
#define chacha_block_words vms_chacha_block_words
#endif
#endif

#ifndef VMS_CHACHA_MAR
static void chacha_block_words(unsigned char out[64], const unsigned char key[32],
                               uint32_t w12, uint32_t w13,
                               uint32_t w14, uint32_t w15)
{
    uint32_t x0, x1, x2, x3, x4, x5, x6, x7;
    uint32_t x8, x9, x10, x11, x12, x13, x14, x15;
    uint32_t k0 = load32(key), k1 = load32(key + 4), k2 = load32(key + 8);
    uint32_t k3 = load32(key + 12), k4 = load32(key + 16);
    uint32_t k5 = load32(key + 20), k6 = load32(key + 24);
    uint32_t k7 = load32(key + 28);
    int i;
    x0 = 0x61707865UL; x1 = 0x3320646eUL; x2 = 0x79622d32UL; x3 = 0x6b206574UL;
    x4 = k0; x5 = k1; x6 = k2; x7 = k3; x8 = k4; x9 = k5; x10 = k6; x11 = k7;
    x12 = w12; x13 = w13; x14 = w14; x15 = w15;
    for (i = 0; i < 10; i++) {
        QR(x0, x4, x8, x12);
        QR(x1, x5, x9, x13);
        QR(x2, x6, x10, x14);
        QR(x3, x7, x11, x15);
        QR(x0, x5, x10, x15);
        QR(x1, x6, x11, x12);
        QR(x2, x7, x8, x13);
        QR(x3, x4, x9, x14);
    }
    store32(out,      x0 + 0x61707865UL); store32(out + 4,  x1 + 0x3320646eUL);
    store32(out + 8,  x2 + 0x79622d32UL); store32(out + 12, x3 + 0x6b206574UL);
    store32(out + 16, x4 + k0);  store32(out + 20, x5 + k1);
    store32(out + 24, x6 + k2);  store32(out + 28, x7 + k3);
    store32(out + 32, x8 + k4);  store32(out + 36, x9 + k5);
    store32(out + 40, x10 + k6); store32(out + 44, x11 + k7);
    store32(out + 48, x12 + w12); store32(out + 52, x13 + w13);
    store32(out + 56, x14 + w14); store32(out + 60, x15 + w15);
}
#endif /* !VMS_CHACHA_MAR */

/* out = in ^ block, n bytes (n <= 64) */
static void xor_block(unsigned char *out, const unsigned char *in,
                      const unsigned char *block, size_t n)
{
    size_t i;
#ifdef VMS_LE_FAST
    if (n == 64) {
        for (i = 0; i < 64; i += 4)
            store32(out + i, load32(in + i) ^ load32(block + i));
        return;
    }
#endif
    for (i = 0; i < n; i++) out[i] = in[i] ^ block[i];
}

static void chacha_block(unsigned char out[64], const unsigned char key[32],
                         const unsigned char nonce[12], uint32_t counter)
{
    chacha_block_words(out, key, counter, load32(nonce),
                       load32(nonce + 4), load32(nonce + 8));
}

void vms_chacha20_block(unsigned char out[64], const unsigned char key[32],
                        const unsigned char nonce[12], unsigned long counter)
{
    chacha_block(out, key, nonce, (uint32_t)counter);
}

static void chacha_xor(unsigned char *out, const unsigned char *in, size_t len,
                       const unsigned char key[32], const unsigned char nonce[12])
{
    unsigned char block[64];
    uint32_t counter = 1;
    size_t n;
    while (len) {
        chacha_block(block, key, nonce, counter++);
        n = len < sizeof(block) ? len : sizeof(block);
        xor_block(out, in, block, n);
        out += n; in += n; len -= n;
    }
    memset(block, 0, sizeof(block));
}

static void poly_pad(poly1305_context *ctx, size_t len)
{
    static const unsigned char zero[16] = {0};
    if (len & 15) poly1305_update(ctx, zero, 16 - (len & 15));
}

static void store_len(unsigned char out[8], size_t len)
{
    store32(out, (uint32_t)len);
    /* Two 16-bit shifts also work when size_t itself is only 32 bits. */
    store32(out + 4, (uint32_t)((len >> 16) >> 16));
}

static void make_tag(unsigned char tag[16], const unsigned char key[32],
                     const unsigned char nonce[12], const unsigned char *aad,
                     size_t aad_len, const unsigned char *ct, size_t ct_len)
{
    unsigned char block[64], lengths[16];
    poly1305_context ctx;
    chacha_block(block, key, nonce, 0);
    poly1305_init(&ctx, block);
    if (aad_len) poly1305_update(&ctx, aad, aad_len);
    poly_pad(&ctx, aad_len);
    if (ct_len) poly1305_update(&ctx, ct, ct_len);
    poly_pad(&ctx, ct_len);
    store_len(lengths, aad_len);
    store_len(lengths + 8, ct_len);
    poly1305_update(&ctx, lengths, sizeof(lengths));
    poly1305_finish(&ctx, tag);
    memset(block, 0, sizeof(block));
}

/* Read every tag byte before deciding whether authentication succeeded.
 * Volatile loads prevent a compiler from replacing this with early-exit memcmp.
 */
static unsigned int tag_diff16(const unsigned char expected[16],
                               const unsigned char received[16])
{
    const volatile unsigned char *a = expected, *b = received;
    unsigned int diff = 0, i;
    for (i = 0; i < 16; i++) diff |= (unsigned int)(a[i] ^ b[i]);
    return diff;
}

static int valid_len(size_t n)
{
    /* Counter zero produces the Poly1305 key; counter 1 starts ciphertext. */
    return ((n >> 6) >> 16 >> 16) == 0;
}

int vms_chacha20poly1305_encrypt(const unsigned char key[32],
    const unsigned char nonce[12], const unsigned char *aad, size_t aad_len,
    const unsigned char *plaintext, size_t plaintext_len,
    unsigned char *ciphertext, unsigned char tag[16])
{
    if (!valid_len(plaintext_len)) return -1;
    chacha_xor(ciphertext, plaintext, plaintext_len, key, nonce);
    make_tag(tag, key, nonce, aad, aad_len, ciphertext, plaintext_len);
    return 0;
}

int vms_chacha20poly1305_decrypt(const unsigned char key[32],
    const unsigned char nonce[12], const unsigned char *aad, size_t aad_len,
    const unsigned char *ciphertext, size_t ciphertext_len,
    const unsigned char tag[16], unsigned char *plaintext)
{
    unsigned char expected[16];
    unsigned int diff;
    if (!valid_len(ciphertext_len)) return -1;
    make_tag(expected, key, nonce, aad, aad_len, ciphertext, ciphertext_len);
    diff = tag_diff16(expected, tag);
    memset(expected, 0, sizeof(expected));
    if (diff) return -1;
    chacha_xor(plaintext, ciphertext, ciphertext_len, key, nonce);
    return 0;
}

static uint32_t ssh_nonce_word(unsigned long sequence)
{
    uint32_t n = (uint32_t)sequence;
    return (n >> 24) | ((n >> 8) & 0x0000ff00UL) |
           ((n << 8) & 0x00ff0000UL) | (n << 24);
}

static void ssh_xor(unsigned char *out, const unsigned char *in, size_t len,
                    const unsigned char key[32], uint32_t nonce,
                    uint32_t counter)
{
    unsigned char block[64];
    size_t n;
    while (len) {
        chacha_block_words(block, key, counter++, 0, 0, nonce);
        n = len < sizeof(block) ? len : sizeof(block);
        xor_block(out, in, block, n);
        out += n; in += n; len -= n;
    }
    memset(block, 0, sizeof(block));
}

static void ssh_poly_key(unsigned char poly_key[32],
                         const unsigned char key[32], uint32_t nonce)
{
    unsigned char block[64];
    chacha_block_words(block, key, 0, 0, 0, nonce);
    memcpy(poly_key, block, 32);
    memset(block, 0, sizeof(block));
}

int vms_ssh_chachapoly_encrypt(const unsigned char key[64],
    unsigned long sequence, const unsigned char *input, size_t payload_len,
    unsigned char *output, unsigned char tag[16])
{
    unsigned char poly_key[32];
    uint32_t nonce = ssh_nonce_word(sequence);
    if (payload_len > (size_t)-1 - 4 || !valid_len(payload_len)) return -1;
    ssh_poly_key(poly_key, key, nonce);
    ssh_xor(output, input, 4, key + 32, nonce, 0);
    ssh_xor(output + 4, input + 4, payload_len, key, nonce, 1);
    poly1305_auth(tag, output, payload_len + 4, poly_key);
    memset(poly_key, 0, sizeof(poly_key));
    return 0;
}

int vms_ssh_chachapoly_decrypt(const unsigned char key[64],
    unsigned long sequence, const unsigned char *input, size_t payload_len,
    const unsigned char tag[16], unsigned char *output)
{
    unsigned char poly_key[32], expected[16];
    uint32_t nonce = ssh_nonce_word(sequence);
    unsigned int diff;
    if (payload_len > (size_t)-1 - 4 || !valid_len(payload_len)) return -1;
    ssh_poly_key(poly_key, key, nonce);
    poly1305_auth(expected, input, payload_len + 4, poly_key);
    diff = tag_diff16(expected, tag);
    memset(poly_key, 0, sizeof(poly_key));
    memset(expected, 0, sizeof(expected));
    if (diff) return -1;
    ssh_xor(output, input, 4, key + 32, nonce, 0);
    ssh_xor(output + 4, input + 4, payload_len, key, nonce, 1);
    return 0;
}

void vms_ssh_chachapoly_get_length(const unsigned char key[64],
    unsigned long sequence, const unsigned char encrypted_length[4],
    unsigned char length[4])
{
    ssh_xor(length, encrypted_length, 4, key + 32,
            ssh_nonce_word(sequence), 0);
}
