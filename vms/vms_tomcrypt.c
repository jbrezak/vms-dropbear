/* LibTomCrypt subset for the Dropbear core on VAX (VMS spike).
 *
 * Dropbear calls hashes, HMAC, ChaCha20, Poly1305, the cipher/hash registries and
 * base64 through LibTomCrypt names. This file implements exactly that subset on
 * top of vms/sshd/sha256_32.c and src/libtomcrypt (32-bit code only). It does not
 * include Dropbear headers, so it also builds on the host for the shim KAT.
 */
#include <string.h>
#include "../vms/crypto/poly1305_donna/poly1305-donna.h"
#include "../vms/sshd/sha256_32.h"
#include "../vms/crypto/compact25519/c25519/sha512.h"

/* donna's names collide with the LibTomCrypt names the shim header renames, so
 * wrap them before the shim header defines the renaming macros. */
static void donna_init(poly1305_context *c, const unsigned char *k) { poly1305_init(c, k); }
static void donna_update(poly1305_context *c, const unsigned char *m, size_t n) { poly1305_update(c, m, n); }
static void donna_finish(poly1305_context *c, unsigned char *mac) { poly1305_finish(c, mac); }

#include "../vms/include/tomcrypt.h"

extern void vms_chacha20_block(unsigned char out[64], const unsigned char key[32],
                               const unsigned char nonce[12], unsigned long counter);

typedef char sha256_state_fits[sizeof(sshd_sha256) <= sizeof(hash_state) ? 1 : -1];
/* SHA-512 for the sntrup761x25519-sha512 key exchange (exchange hash and K), on the 32-bit
 * compact25519 block function. The descriptor is the only way the core reaches it. */
typedef struct {
    struct sha512_state st;
    unsigned char buf[SHA512_BLOCK_SIZE];
    unsigned long fill, total;
} vms_sha512;
typedef char sha512_state_fits[sizeof(vms_sha512) <= sizeof(hash_state) ? 1 : -1];
typedef char poly_state_fits[sizeof(poly1305_context) <= sizeof(poly1305_state) ? 1 : -1];

static void wipe(void *p, size_t n)
{
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

/* ---- SHA-256 and the dummy descriptors ---- */
int sha256_init(hash_state *md) { sshd_sha256_init((sshd_sha256 *)md); return CRYPT_OK; }
int sha256_process(hash_state *md, const unsigned char *in, unsigned long inlen)
{ sshd_sha256_update((sshd_sha256 *)md, in, inlen); return CRYPT_OK; }
int sha256_done(hash_state *md, unsigned char *out) { sshd_sha256_final((sshd_sha256 *)md, out); return CRYPT_OK; }

static int sha512_init_fn(hash_state *md)
{
    vms_sha512 *c = (vms_sha512 *)md;
    sha512_init(&c->st);
    c->fill = 0;
    c->total = 0;
    return CRYPT_OK;
}

static int sha512_process_fn(hash_state *md, const unsigned char *in, unsigned long inlen)
{
    vms_sha512 *c = (vms_sha512 *)md;
    unsigned long n;
    c->total += inlen;
    while (inlen) {
        n = SHA512_BLOCK_SIZE - c->fill;
        if (n > inlen) n = inlen;
        memcpy(c->buf + c->fill, in, n);
        c->fill += n; in += n; inlen -= n;
        if (c->fill == SHA512_BLOCK_SIZE) { sha512_block(&c->st, c->buf); c->fill = 0; }
    }
    return CRYPT_OK;
}

static int sha512_done_fn(hash_state *md, unsigned char *out)
{
    vms_sha512 *c = (vms_sha512 *)md;
    sha512_final(&c->st, c->buf, c->total);    /* c->buf holds the last total % 128 bytes */
    sha512_get(&c->st, out, 0, SHA512_HASH_SIZE);
    wipe(c, sizeof(*c));
    return CRYPT_OK;
}

/* SHA-1 is switched off in localoptions.h; its descriptor exists so the algorithm
 * tables link and fails if anything ever calls it. */
static int unsupported_init(hash_state *md) { (void)md; return CRYPT_ERROR; }
static int unsupported_process(hash_state *md, const unsigned char *in, unsigned long n) { (void)md; (void)in; (void)n; return CRYPT_ERROR; }
static int unsupported_done(hash_state *md, unsigned char *out) { (void)md; (void)out; return CRYPT_ERROR; }

const struct ltc_hash_descriptor sha256_desc = { "sha256", 0, 32, 64, sha256_init, sha256_process, sha256_done };
const struct ltc_hash_descriptor sha1_desc = { "sha1", 1, 20, 64, unsupported_init, unsupported_process, unsupported_done };
const struct ltc_hash_descriptor sha512_desc = { "sha512", 2, 64, 128, sha512_init_fn, sha512_process_fn, sha512_done_fn };

/* ---- registries ---- */
#define MAX_REG 8
static const struct ltc_hash_descriptor *hash_reg[MAX_REG];
static const struct ltc_cipher_descriptor *cipher_reg[MAX_REG];

int register_hash(const struct ltc_hash_descriptor *h)
{
    int i;
    if (!h) return -1;
    for (i = 0; i < MAX_REG; i++) {
        if (hash_reg[i] == h) return i;
        if (!hash_reg[i]) { hash_reg[i] = h; return i; }
    }
    return -1;
}

int find_hash(const char *name)
{
    int i;
    if (!name) return -1;
    for (i = 0; i < MAX_REG; i++)
        if (hash_reg[i] && strcmp(hash_reg[i]->name, name) == 0) return i;
    return -1;
}

int register_cipher(const struct ltc_cipher_descriptor *c)
{
    int i;
    if (!c) return -1;
    for (i = 0; i < MAX_REG; i++) {
        if (cipher_reg[i] == c) return i;
        if (!cipher_reg[i]) { cipher_reg[i] = c; return i; }
    }
    return -1;
}

int find_cipher(const char *name)
{
    int i;
    if (!name) return -1;
    for (i = 0; i < MAX_REG; i++)
        if (cipher_reg[i] && cipher_reg[i]->name && strcmp(cipher_reg[i]->name, name) == 0) return i;
    return -1;
}

/* ---- HMAC-SHA256 (RFC 2104); the only MAC the build enables ---- */
typedef struct { sshd_sha256 inner; unsigned char opad[64]; } hmac_impl;
typedef char hmac_state_fits[sizeof(hmac_impl) <= sizeof(hmac_state) ? 1 : -1];

int hmac_init(hmac_state *hmac, int hash, const unsigned char *key, unsigned long keylen)
{
    hmac_impl *h = (hmac_impl *)hmac;
    unsigned char k[64], ipad[64];
    sshd_sha256 t;
    int i;
    if (!hmac || !key || hash < 0 || hash >= MAX_REG || hash_reg[hash] != &sha256_desc) return CRYPT_INVALID_ARG;
    memset(k, 0, sizeof(k));
    if (keylen > 64) {
        sshd_sha256_init(&t);
        sshd_sha256_update(&t, key, keylen);
        sshd_sha256_final(&t, k);
        wipe(&t, sizeof(t));
    } else {
        memcpy(k, key, keylen);
    }
    for (i = 0; i < 64; i++) { ipad[i] = (unsigned char)(k[i] ^ 0x36); h->opad[i] = (unsigned char)(k[i] ^ 0x5c); }
    sshd_sha256_init(&h->inner);
    sshd_sha256_update(&h->inner, ipad, 64);
    wipe(k, sizeof(k));
    wipe(ipad, sizeof(ipad));
    return CRYPT_OK;
}

int hmac_process(hmac_state *hmac, const unsigned char *in, unsigned long inlen)
{
    if (!hmac || (!in && inlen)) return CRYPT_INVALID_ARG;
    sshd_sha256_update(&((hmac_impl *)hmac)->inner, in, inlen);
    return CRYPT_OK;
}

int hmac_done(hmac_state *hmac, unsigned char *out, unsigned long *outlen)
{
    hmac_impl *h = (hmac_impl *)hmac;
    unsigned char digest[32];
    sshd_sha256 outer;
    if (!hmac || !out) return CRYPT_INVALID_ARG;
    if (outlen && *outlen < 32) { *outlen = 32; return CRYPT_BUFFER_OVERFLOW; }
    sshd_sha256_final(&h->inner, digest);
    sshd_sha256_init(&outer);
    sshd_sha256_update(&outer, h->opad, 64);
    sshd_sha256_update(&outer, digest, 32);
    sshd_sha256_final(&outer, out);
    if (outlen) *outlen = 32;
    wipe(digest, sizeof(digest));
    wipe(&outer, sizeof(outer));
    wipe(h, sizeof(*h));
    return CRYPT_OK;
}

/* ---- ChaCha20 as LibTomCrypt exposes it (the OpenSSH 64-bit nonce form) ----
 * Counter below 2^32, so the 8-byte IV maps onto the IETF layout as nonce =
 * 00 00 00 00 || iv. */
typedef struct {
    unsigned char key[32], nonce[12], buf[64];
    unsigned long counter;
    unsigned int pos;
} chacha_impl;
typedef char chacha_state_fits[sizeof(chacha_impl) <= sizeof(chacha_state) ? 1 : -1];

int chacha_setup(chacha_state *st, const unsigned char *key, unsigned long keylen, int rounds)
{
    chacha_impl *c = (chacha_impl *)st;
    if (!st || !key || keylen != 32 || rounds != 20) return CRYPT_INVALID_ARG;
    memset(c, 0, sizeof(*c));
    memcpy(c->key, key, 32);
    c->pos = 64;
    return CRYPT_OK;
}

int chacha_ivctr64(chacha_state *st, const unsigned char *iv, unsigned long ivlen, unsigned long counter)
{
    chacha_impl *c = (chacha_impl *)st;
    if (!st || !iv || ivlen != 8) return CRYPT_INVALID_ARG;
    memset(c->nonce, 0, 4);
    memcpy(c->nonce + 4, iv, 8);
    c->counter = counter;
    c->pos = 64;
    return CRYPT_OK;
}

static void chacha_refill(chacha_impl *c)
{
    vms_chacha20_block(c->buf, c->key, c->nonce, c->counter++);
    c->pos = 0;
}

int chacha_keystream(chacha_state *st, unsigned char *out, unsigned long outlen)
{
    chacha_impl *c = (chacha_impl *)st;
    unsigned long n;
    if (!st || (!out && outlen)) return CRYPT_INVALID_ARG;
    while (outlen) {
        if (c->pos == 64) chacha_refill(c);
        n = 64 - c->pos;
        if (n > outlen) n = outlen;
        memcpy(out, c->buf + c->pos, n);
        c->pos += (unsigned int)n; out += n; outlen -= n;
    }
    return CRYPT_OK;
}

int chacha_crypt(chacha_state *st, const unsigned char *in, unsigned long inlen, unsigned char *out)
{
    chacha_impl *c = (chacha_impl *)st;
    unsigned long i, n;
    if (!st || (!in && inlen) || (!out && inlen)) return CRYPT_INVALID_ARG;
    while (inlen) {
        if (c->pos == 64) chacha_refill(c);
        n = 64 - c->pos;
        if (n > inlen) n = inlen;
        for (i = 0; i < n; i++) out[i] = (unsigned char)(in[i] ^ c->buf[c->pos + i]);
        c->pos += (unsigned int)n; in += n; out += n; inlen -= n;
    }
    return CRYPT_OK;
}

/* ---- Poly1305 (donna) ---- */
int poly1305_init(poly1305_state *st, const unsigned char *key, unsigned long keylen)
{
    if (!st || !key || keylen != 32) return CRYPT_INVALID_ARG;
    donna_init((poly1305_context *)st, key);
    return CRYPT_OK;
}

int poly1305_process(poly1305_state *st, const unsigned char *in, unsigned long inlen)
{
    if (!st || (!in && inlen)) return CRYPT_INVALID_ARG;
    donna_update((poly1305_context *)st, in, inlen);
    return CRYPT_OK;
}

int poly1305_done(poly1305_state *st, unsigned char *mac, unsigned long *maclen)
{
    if (!st || !mac || !maclen || *maclen < 16) return CRYPT_INVALID_ARG;
    donna_finish((poly1305_context *)st, mac);
    *maclen = 16;
    return CRYPT_OK;
}

/* ---- base64 (RFC 4648, with padding), LibTomCrypt calling convention ---- */
static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int base64_encode(const unsigned char *in, unsigned long inlen, char *out, unsigned long *outlen)
{
    unsigned long need = 4 * ((inlen + 2) / 3), i;
    unsigned long v;
    if (!in || !out || !outlen) return CRYPT_INVALID_ARG;
    if (*outlen < need + 1) { *outlen = need + 1; return CRYPT_BUFFER_OVERFLOW; }
    for (i = 0; i + 2 < inlen; i += 3) {
        v = ((unsigned long)in[i] << 16) | ((unsigned long)in[i + 1] << 8) | in[i + 2];
        *out++ = b64[(v >> 18) & 63]; *out++ = b64[(v >> 12) & 63];
        *out++ = b64[(v >> 6) & 63];  *out++ = b64[v & 63];
    }
    if (inlen - i == 1) {
        v = (unsigned long)in[i] << 16;
        *out++ = b64[(v >> 18) & 63]; *out++ = b64[(v >> 12) & 63]; *out++ = '='; *out++ = '=';
    } else if (inlen - i == 2) {
        v = ((unsigned long)in[i] << 16) | ((unsigned long)in[i + 1] << 8);
        *out++ = b64[(v >> 18) & 63]; *out++ = b64[(v >> 12) & 63]; *out++ = b64[(v >> 6) & 63]; *out++ = '=';
    }
    *out = '\0';
    *outlen = need;
    return CRYPT_OK;
}

int base64_decode(const char *in, unsigned long inlen, unsigned char *out, unsigned long *outlen)
{
    unsigned long acc = 0, n = 0, i;
    int bits = 0, v;
    const char *p;
    if (!in || !out || !outlen) return CRYPT_INVALID_ARG;
    for (i = 0; i < inlen; i++) {
        char c = in[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') break;
        p = c ? strchr(b64, c) : 0;
        if (!p) return CRYPT_INVALID_PACKET;
        v = (int)(p - b64);
        acc = ((acc << 6) | (unsigned long)v) & 0xffffffUL;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n >= *outlen) { *outlen = n + 1; return CRYPT_BUFFER_OVERFLOW; }
            out[n++] = (unsigned char)((acc >> bits) & 255);
        }
    }
    *outlen = n;
    return CRYPT_OK;
}
