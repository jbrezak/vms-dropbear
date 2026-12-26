/* Keccak-f[1600] with low/high 32-bit lane halves, and the SHA-3/SHAKE
 * sponge functions used by ML-KEM-768. Round constants from FIPS 202.
 */
#include "fips202.h"
#include <string.h>

static const keccak_word rc[24] = {
#include "keccak_rc.h"
};

static const unsigned char rho[25] = {
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20,
    3, 10, 43, 25, 39, 41, 45, 15, 21, 8,
    18, 2, 61, 56, 14
};

/* Keccak-f[1600], one round fully unrolled with constant rotation counts
 * (generated; theta, rho+pi, chi).  VAX CALLS and generic % 5 indexing were
 * the dominant cost of the earlier loop form.  Do not hand-edit the round
 * body; regenerate it. */
static void keccak_f(keccak_word a[25])
{
    keccak_word b[25], c0, c1, c2, c3, c4, d0, d1, d2, d3, d4;
    unsigned int round;
    for (round = 0; round < 24; round++) {
        c0.lo = a[0].lo ^ a[5].lo ^ a[10].lo ^ a[15].lo ^ a[20].lo;
        c0.hi = a[0].hi ^ a[5].hi ^ a[10].hi ^ a[15].hi ^ a[20].hi;
        c1.lo = a[1].lo ^ a[6].lo ^ a[11].lo ^ a[16].lo ^ a[21].lo;
        c1.hi = a[1].hi ^ a[6].hi ^ a[11].hi ^ a[16].hi ^ a[21].hi;
        c2.lo = a[2].lo ^ a[7].lo ^ a[12].lo ^ a[17].lo ^ a[22].lo;
        c2.hi = a[2].hi ^ a[7].hi ^ a[12].hi ^ a[17].hi ^ a[22].hi;
        c3.lo = a[3].lo ^ a[8].lo ^ a[13].lo ^ a[18].lo ^ a[23].lo;
        c3.hi = a[3].hi ^ a[8].hi ^ a[13].hi ^ a[18].hi ^ a[23].hi;
        c4.lo = a[4].lo ^ a[9].lo ^ a[14].lo ^ a[19].lo ^ a[24].lo;
        c4.hi = a[4].hi ^ a[9].hi ^ a[14].hi ^ a[19].hi ^ a[24].hi;
        d0.lo = c4.lo ^ ((c1.lo << 1) | (c1.hi >> 31));
        d0.hi = c4.hi ^ ((c1.hi << 1) | (c1.lo >> 31));
        d1.lo = c0.lo ^ ((c2.lo << 1) | (c2.hi >> 31));
        d1.hi = c0.hi ^ ((c2.hi << 1) | (c2.lo >> 31));
        d2.lo = c1.lo ^ ((c3.lo << 1) | (c3.hi >> 31));
        d2.hi = c1.hi ^ ((c3.hi << 1) | (c3.lo >> 31));
        d3.lo = c2.lo ^ ((c4.lo << 1) | (c4.hi >> 31));
        d3.hi = c2.hi ^ ((c4.hi << 1) | (c4.lo >> 31));
        d4.lo = c3.lo ^ ((c0.lo << 1) | (c0.hi >> 31));
        d4.hi = c3.hi ^ ((c0.hi << 1) | (c0.lo >> 31));
        a[0].lo ^= d0.lo; a[0].hi ^= d0.hi;
        a[5].lo ^= d0.lo; a[5].hi ^= d0.hi;
        a[10].lo ^= d0.lo; a[10].hi ^= d0.hi;
        a[15].lo ^= d0.lo; a[15].hi ^= d0.hi;
        a[20].lo ^= d0.lo; a[20].hi ^= d0.hi;
        a[1].lo ^= d1.lo; a[1].hi ^= d1.hi;
        a[6].lo ^= d1.lo; a[6].hi ^= d1.hi;
        a[11].lo ^= d1.lo; a[11].hi ^= d1.hi;
        a[16].lo ^= d1.lo; a[16].hi ^= d1.hi;
        a[21].lo ^= d1.lo; a[21].hi ^= d1.hi;
        a[2].lo ^= d2.lo; a[2].hi ^= d2.hi;
        a[7].lo ^= d2.lo; a[7].hi ^= d2.hi;
        a[12].lo ^= d2.lo; a[12].hi ^= d2.hi;
        a[17].lo ^= d2.lo; a[17].hi ^= d2.hi;
        a[22].lo ^= d2.lo; a[22].hi ^= d2.hi;
        a[3].lo ^= d3.lo; a[3].hi ^= d3.hi;
        a[8].lo ^= d3.lo; a[8].hi ^= d3.hi;
        a[13].lo ^= d3.lo; a[13].hi ^= d3.hi;
        a[18].lo ^= d3.lo; a[18].hi ^= d3.hi;
        a[23].lo ^= d3.lo; a[23].hi ^= d3.hi;
        a[4].lo ^= d4.lo; a[4].hi ^= d4.hi;
        a[9].lo ^= d4.lo; a[9].hi ^= d4.hi;
        a[14].lo ^= d4.lo; a[14].hi ^= d4.hi;
        a[19].lo ^= d4.lo; a[19].hi ^= d4.hi;
        a[24].lo ^= d4.lo; a[24].hi ^= d4.hi;
        b[0].lo = a[0].lo;
        b[0].hi = a[0].hi;
        b[16].lo = (a[5].hi << 4) | (a[5].lo >> 28);
        b[16].hi = (a[5].lo << 4) | (a[5].hi >> 28);
        b[7].lo = (a[10].lo << 3) | (a[10].hi >> 29);
        b[7].hi = (a[10].hi << 3) | (a[10].lo >> 29);
        b[23].lo = (a[15].hi << 9) | (a[15].lo >> 23);
        b[23].hi = (a[15].lo << 9) | (a[15].hi >> 23);
        b[14].lo = (a[20].lo << 18) | (a[20].hi >> 14);
        b[14].hi = (a[20].hi << 18) | (a[20].lo >> 14);
        b[10].lo = (a[1].lo << 1) | (a[1].hi >> 31);
        b[10].hi = (a[1].hi << 1) | (a[1].lo >> 31);
        b[1].lo = (a[6].hi << 12) | (a[6].lo >> 20);
        b[1].hi = (a[6].lo << 12) | (a[6].hi >> 20);
        b[17].lo = (a[11].lo << 10) | (a[11].hi >> 22);
        b[17].hi = (a[11].hi << 10) | (a[11].lo >> 22);
        b[8].lo = (a[16].hi << 13) | (a[16].lo >> 19);
        b[8].hi = (a[16].lo << 13) | (a[16].hi >> 19);
        b[24].lo = (a[21].lo << 2) | (a[21].hi >> 30);
        b[24].hi = (a[21].hi << 2) | (a[21].lo >> 30);
        b[20].lo = (a[2].hi << 30) | (a[2].lo >> 2);
        b[20].hi = (a[2].lo << 30) | (a[2].hi >> 2);
        b[11].lo = (a[7].lo << 6) | (a[7].hi >> 26);
        b[11].hi = (a[7].hi << 6) | (a[7].lo >> 26);
        b[2].lo = (a[12].hi << 11) | (a[12].lo >> 21);
        b[2].hi = (a[12].lo << 11) | (a[12].hi >> 21);
        b[18].lo = (a[17].lo << 15) | (a[17].hi >> 17);
        b[18].hi = (a[17].hi << 15) | (a[17].lo >> 17);
        b[9].lo = (a[22].hi << 29) | (a[22].lo >> 3);
        b[9].hi = (a[22].lo << 29) | (a[22].hi >> 3);
        b[5].lo = (a[3].lo << 28) | (a[3].hi >> 4);
        b[5].hi = (a[3].hi << 28) | (a[3].lo >> 4);
        b[21].lo = (a[8].hi << 23) | (a[8].lo >> 9);
        b[21].hi = (a[8].lo << 23) | (a[8].hi >> 9);
        b[12].lo = (a[13].lo << 25) | (a[13].hi >> 7);
        b[12].hi = (a[13].hi << 25) | (a[13].lo >> 7);
        b[3].lo = (a[18].lo << 21) | (a[18].hi >> 11);
        b[3].hi = (a[18].hi << 21) | (a[18].lo >> 11);
        b[19].lo = (a[23].hi << 24) | (a[23].lo >> 8);
        b[19].hi = (a[23].lo << 24) | (a[23].hi >> 8);
        b[15].lo = (a[4].lo << 27) | (a[4].hi >> 5);
        b[15].hi = (a[4].hi << 27) | (a[4].lo >> 5);
        b[6].lo = (a[9].lo << 20) | (a[9].hi >> 12);
        b[6].hi = (a[9].hi << 20) | (a[9].lo >> 12);
        b[22].lo = (a[14].hi << 7) | (a[14].lo >> 25);
        b[22].hi = (a[14].lo << 7) | (a[14].hi >> 25);
        b[13].lo = (a[19].lo << 8) | (a[19].hi >> 24);
        b[13].hi = (a[19].hi << 8) | (a[19].lo >> 24);
        b[4].lo = (a[24].lo << 14) | (a[24].hi >> 18);
        b[4].hi = (a[24].hi << 14) | (a[24].lo >> 18);
        a[0].lo = b[0].lo ^ (~b[1].lo & b[2].lo);
        a[0].hi = b[0].hi ^ (~b[1].hi & b[2].hi);
        a[1].lo = b[1].lo ^ (~b[2].lo & b[3].lo);
        a[1].hi = b[1].hi ^ (~b[2].hi & b[3].hi);
        a[2].lo = b[2].lo ^ (~b[3].lo & b[4].lo);
        a[2].hi = b[2].hi ^ (~b[3].hi & b[4].hi);
        a[3].lo = b[3].lo ^ (~b[4].lo & b[0].lo);
        a[3].hi = b[3].hi ^ (~b[4].hi & b[0].hi);
        a[4].lo = b[4].lo ^ (~b[0].lo & b[1].lo);
        a[4].hi = b[4].hi ^ (~b[0].hi & b[1].hi);
        a[5].lo = b[5].lo ^ (~b[6].lo & b[7].lo);
        a[5].hi = b[5].hi ^ (~b[6].hi & b[7].hi);
        a[6].lo = b[6].lo ^ (~b[7].lo & b[8].lo);
        a[6].hi = b[6].hi ^ (~b[7].hi & b[8].hi);
        a[7].lo = b[7].lo ^ (~b[8].lo & b[9].lo);
        a[7].hi = b[7].hi ^ (~b[8].hi & b[9].hi);
        a[8].lo = b[8].lo ^ (~b[9].lo & b[5].lo);
        a[8].hi = b[8].hi ^ (~b[9].hi & b[5].hi);
        a[9].lo = b[9].lo ^ (~b[5].lo & b[6].lo);
        a[9].hi = b[9].hi ^ (~b[5].hi & b[6].hi);
        a[10].lo = b[10].lo ^ (~b[11].lo & b[12].lo);
        a[10].hi = b[10].hi ^ (~b[11].hi & b[12].hi);
        a[11].lo = b[11].lo ^ (~b[12].lo & b[13].lo);
        a[11].hi = b[11].hi ^ (~b[12].hi & b[13].hi);
        a[12].lo = b[12].lo ^ (~b[13].lo & b[14].lo);
        a[12].hi = b[12].hi ^ (~b[13].hi & b[14].hi);
        a[13].lo = b[13].lo ^ (~b[14].lo & b[10].lo);
        a[13].hi = b[13].hi ^ (~b[14].hi & b[10].hi);
        a[14].lo = b[14].lo ^ (~b[10].lo & b[11].lo);
        a[14].hi = b[14].hi ^ (~b[10].hi & b[11].hi);
        a[15].lo = b[15].lo ^ (~b[16].lo & b[17].lo);
        a[15].hi = b[15].hi ^ (~b[16].hi & b[17].hi);
        a[16].lo = b[16].lo ^ (~b[17].lo & b[18].lo);
        a[16].hi = b[16].hi ^ (~b[17].hi & b[18].hi);
        a[17].lo = b[17].lo ^ (~b[18].lo & b[19].lo);
        a[17].hi = b[17].hi ^ (~b[18].hi & b[19].hi);
        a[18].lo = b[18].lo ^ (~b[19].lo & b[15].lo);
        a[18].hi = b[18].hi ^ (~b[19].hi & b[15].hi);
        a[19].lo = b[19].lo ^ (~b[15].lo & b[16].lo);
        a[19].hi = b[19].hi ^ (~b[15].hi & b[16].hi);
        a[20].lo = b[20].lo ^ (~b[21].lo & b[22].lo);
        a[20].hi = b[20].hi ^ (~b[21].hi & b[22].hi);
        a[21].lo = b[21].lo ^ (~b[22].lo & b[23].lo);
        a[21].hi = b[21].hi ^ (~b[22].hi & b[23].hi);
        a[22].lo = b[22].lo ^ (~b[23].lo & b[24].lo);
        a[22].hi = b[22].hi ^ (~b[23].hi & b[24].hi);
        a[23].lo = b[23].lo ^ (~b[24].lo & b[20].lo);
        a[23].hi = b[23].hi ^ (~b[24].hi & b[20].hi);
        a[24].lo = b[24].lo ^ (~b[20].lo & b[21].lo);
        a[24].hi = b[24].hi ^ (~b[20].hi & b[21].hi);
        a[0].lo ^= rc[round].lo;
        a[0].hi ^= rc[round].hi;
    }
}

static void reset(keccak_ctx *s, unsigned int rate)
{
    memset(s, 0, sizeof(*s));
    s->rate = rate;
}

static void xor_byte(keccak_ctx *s, unsigned int pos, uint8_t v)
{
    keccak_word *w = &s->lane[pos >> 3];
    unsigned int shift = (pos & 3) << 3;
    if (pos & 4) w->hi ^= (uint32_t)v << shift;
    else w->lo ^= (uint32_t)v << shift;
}

static uint8_t get_byte(const keccak_ctx *s, unsigned int pos)
{
    const keccak_word *w = &s->lane[pos >> 3];
    unsigned int shift = (pos & 3) << 3;
    return (uint8_t)(((pos & 4) ? w->hi : w->lo) >> shift);
}

static uint32_t ld32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void st32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void absorb(keccak_ctx *s, const uint8_t *in, size_t len)
{
    while (len) {
        /* Whole lanes while lane-aligned: two longword XORs, no per-byte
         * shift/branch.  Rate is a multiple of 8 so a lane never straddles
         * the permutation boundary. */
        if (!(s->pos & 7) && len >= 8) {
            keccak_word *w = &s->lane[s->pos >> 3];
            w->lo ^= ld32(in);
            w->hi ^= ld32(in + 4);
            in += 8; len -= 8; s->pos += 8;
            if (s->pos == s->rate) {
                keccak_f(s->lane);
                s->pos = 0;
            }
            continue;
        }
        len--;
        xor_byte(s, s->pos++, *in++);
        if (s->pos == s->rate) {
            keccak_f(s->lane);
            s->pos = 0;
        }
    }
}

static void finalize(keccak_ctx *s, uint8_t suffix)
{
    xor_byte(s, s->pos, suffix);
    xor_byte(s, s->rate - 1, 0x80);
    keccak_f(s->lane);
    s->pos = 0;
}

static void squeeze(keccak_ctx *s, uint8_t *out, size_t len)
{
    while (len) {
        if (s->pos == s->rate) {
            keccak_f(s->lane);
            s->pos = 0;
        }
        if (!(s->pos & 7) && len >= 8) {
            const keccak_word *w = &s->lane[s->pos >> 3];
            st32(out, w->lo);
            st32(out + 4, w->hi);
            out += 8; len -= 8; s->pos += 8;
            continue;
        }
        len--;
        *out++ = get_byte(s, s->pos++);
    }
}

void shake128_absorb(shake128ctx *s, const uint8_t *in, size_t len)
{
    reset(s, SHAKE128_RATE);
    absorb(s, in, len);
    finalize(s, 0x1f);
}

void shake128_squeezeblocks(uint8_t *out, size_t blocks, shake128ctx *s)
{
    while (blocks--) {
        squeeze(s, out, SHAKE128_RATE);
        out += SHAKE128_RATE;
    }
}

void shake128_ctx_release(shake128ctx *s) { memset(s, 0, sizeof(*s)); }

void shake256_inc_init(shake256incctx *s) { reset(s, SHAKE256_RATE); }
void shake256_inc_absorb(shake256incctx *s, const uint8_t *in, size_t len)
{ absorb(s, in, len); }
void shake256_inc_finalize(shake256incctx *s) { finalize(s, 0x1f); }
void shake256_inc_squeeze(uint8_t *out, size_t len, shake256incctx *s)
{ squeeze(s, out, len); }
void shake256_inc_ctx_release(shake256incctx *s) { memset(s, 0, sizeof(*s)); }

void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
    keccak_ctx s;
    reset(&s, SHAKE256_RATE);
    absorb(&s, in, inlen);
    finalize(&s, 0x1f);
    squeeze(&s, out, outlen);
    memset(&s, 0, sizeof(s));
}

void sha3_256(uint8_t *out, const uint8_t *in, size_t len)
{
    keccak_ctx s;
    reset(&s, 136);
    absorb(&s, in, len);
    finalize(&s, 0x06);
    squeeze(&s, out, 32);
    memset(&s, 0, sizeof(s));
}

void sha3_512(uint8_t *out, const uint8_t *in, size_t len)
{
    keccak_ctx s;
    reset(&s, 72);
    absorb(&s, in, len);
    finalize(&s, 0x06);
    squeeze(&s, out, 64);
    memset(&s, 0, sizeof(s));
}
