/* SHA-512 using pairs of 32-bit words. RFC 6234 section 8.2.3 provides
 * the 32-bit arithmetic model; constants are from FIPS 180-4.
 */
#include "sha512.h"

typedef struct sha512_word word;

const struct sha512_state sha512_initial_state = {{
    {0x6a09e667UL, 0xf3bcc908UL}, {0xbb67ae85UL, 0x84caa73bUL},
    {0x3c6ef372UL, 0xfe94f82bUL}, {0xa54ff53aUL, 0x5f1d36f1UL},
    {0x510e527fUL, 0xade682d1UL}, {0x9b05688cUL, 0x2b3e6c1fUL},
    {0x1f83d9abUL, 0xfb41bd6bUL}, {0x5be0cd19UL, 0x137e2179UL}
}};

static const word k[80] = {
#include "sha512_k.h"
};

static word add(word a, word b)
{
    word r;
    r.lo = a.lo + b.lo;
    r.hi = a.hi + b.hi + (r.lo < a.lo);
    return r;
}

static word x_or(word a, word b)
{
    word r;
    r.hi = a.hi ^ b.hi;
    r.lo = a.lo ^ b.lo;
    return r;
}

static word rotr(word a, unsigned int n)
{
    word r;
    if (n >= 32) {
        uint32_t t = a.hi;
        a.hi = a.lo;
        a.lo = t;
        n -= 32;
    }
    if (n == 0) return a;
    r.hi = (a.hi >> n) | (a.lo << (32 - n));
    r.lo = (a.lo >> n) | (a.hi << (32 - n));
    return r;
}

static word shr(word a, unsigned int n)
{
    word r;
    if (n >= 32) {
        r.hi = 0;
        r.lo = a.hi >> (n - 32);
    } else if (n == 0) {
        r = a;
    } else {
        r.hi = a.hi >> n;
        r.lo = (a.lo >> n) | (a.hi << (32 - n));
    }
    return r;
}

static word big0(word a)
{
    return x_or(x_or(rotr(a, 28), rotr(a, 34)), rotr(a, 39));
}

static word big1(word a)
{
    return x_or(x_or(rotr(a, 14), rotr(a, 18)), rotr(a, 41));
}

static word small0(word a)
{
    return x_or(x_or(rotr(a, 1), rotr(a, 8)), shr(a, 7));
}

static word small1(word a)
{
    return x_or(x_or(rotr(a, 19), rotr(a, 61)), shr(a, 6));
}

static word choose(word a, word b, word c)
{
    word r;
    r.hi = (a.hi & b.hi) ^ (~a.hi & c.hi);
    r.lo = (a.lo & b.lo) ^ (~a.lo & c.lo);
    return r;
}

static word majority(word a, word b, word c)
{
    word r;
    r.hi = (a.hi & b.hi) ^ (a.hi & c.hi) ^ (b.hi & c.hi);
    r.lo = (a.lo & b.lo) ^ (a.lo & c.lo) ^ (b.lo & c.lo);
    return r;
}

static uint32_t load32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void store32(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

void sha512_block(struct sha512_state *s, const uint8_t *blk)
{
    word w[16], a, b, c, d, e, f, g, h, t1, t2;
    int i;
    for (i = 0; i < 16; i++) {
        w[i].hi = load32(blk + 8 * i);
        w[i].lo = load32(blk + 8 * i + 4);
    }
    a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
    e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
    for (i = 0; i < 80; i++) {
        word wi;
        if (i >= 16) {
            w[i & 15] = add(add(add(small1(w[(i - 2) & 15]),
                                      w[(i - 7) & 15]),
                                  small0(w[(i - 15) & 15])), w[i & 15]);
        }
        wi = w[i & 15];
        t1 = add(add(add(add(h, big1(e)), choose(e, f, g)), k[i]), wi);
        t2 = add(big0(a), majority(a, b, c));
        h = g; g = f; f = e; e = add(d, t1);
        d = c; c = b; b = a; a = add(t1, t2);
    }
    s->h[0] = add(s->h[0], a); s->h[1] = add(s->h[1], b);
    s->h[2] = add(s->h[2], c); s->h[3] = add(s->h[3], d);
    s->h[4] = add(s->h[4], e); s->h[5] = add(s->h[5], f);
    s->h[6] = add(s->h[6], g); s->h[7] = add(s->h[7], h);
}

void sha512_final(struct sha512_state *s, const uint8_t *blk, size_t total_size)
{
    uint8_t tmp[SHA512_BLOCK_SIZE];
    size_t last = total_size & (SHA512_BLOCK_SIZE - 1);
    memset(tmp, 0, sizeof(tmp));
    if (last) memcpy(tmp, blk, last);
    tmp[last] = 0x80;
    if (last > 111) {
        sha512_block(s, tmp);
        memset(tmp, 0, sizeof(tmp));
    }
    /* VAX size_t is 32 bits; the 128-bit bit count has zero high half. */
    store32(tmp + 120, (uint32_t)(total_size >> 29));
    store32(tmp + 124, (uint32_t)(total_size << 3));
    sha512_block(s, tmp);
}

void sha512_get(const struct sha512_state *s, uint8_t *hash,
                unsigned int offset, unsigned int len)
{
    uint8_t all[SHA512_HASH_SIZE];
    unsigned int i;
    if (offset > SHA512_HASH_SIZE) return;
    if (len > SHA512_HASH_SIZE - offset) len = SHA512_HASH_SIZE - offset;
    for (i = 0; i < 8; i++) {
        store32(all + i * 8, s->h[i].hi);
        store32(all + i * 8 + 4, s->h[i].lo);
    }
    memcpy(hash, all + offset, len);
}
