/* Host key provisioning for the Dropbear core on VAX (VMS spike).
 *
 * sshkeygen writes the host key as a 32-byte Ed25519 seed (64 hex digits). Dropbear's
 * readhostkey() parses its own private key blob, so a seed file is rewritten in
 * memory as that blob and the unmodified parser takes over. */
#include "../src/includes.h"
#include "../src/buffer.h"
#include "../vms/include/vms_hooks.h"
/* The compact25519 headers typedef the fixed-width integers again and clash with
 * <inttypes.h> here, so declare the two entry points directly (as sshd.c does). */
extern void compact_ed25519_keygen(unsigned char *private_key, unsigned char *public_key, unsigned char *random_seed);
extern void *compact_wipe(void *data, size_t length);
#define ED25519_PRIVATE_KEY_SIZE 64
#define ED25519_PUBLIC_KEY_SIZE 32

static int hexv(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* An unencrypted OpenSSH private key file ("-----BEGIN OPENSSH PRIVATE KEY-----", ssh-keygen's default format) holding one Ed25519 key:
 * the seed is the first 32 of the 64 private bytes. Returns 1 and the seed in out, 0 if this is not such a file (logs when it is an
 * OpenSSH key that cannot be used: encrypted, or another key type). */
static int b64v(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static unsigned int be32(const unsigned char *p) { return ((unsigned)p[0] << 24) | ((unsigned)p[1] << 16) | ((unsigned)p[2] << 8) | p[3]; }

static int openssh_seed(const buffer *buf, unsigned char seed[32])
{
    static const char begin[] = "-----BEGIN OPENSSH PRIVATE KEY-----";
    unsigned char blob[1024];
    unsigned int i, n = 0, acc = 0, bits = 0, pos, len;
    const unsigned char *p = buf->data, *end = buf->data + buf->len;
    if (buf->len < sizeof(begin) || memcmp(p, begin, sizeof(begin) - 1) != 0) return 0;
    p += sizeof(begin) - 1;
    while (p < end && *p != '-') {                       /* the base64 body up to "-----END" */
        int v = b64v(*p++);
        if (v < 0) continue;                             /* newlines, CR, padding */
        acc = (acc << 6) | (unsigned)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n >= sizeof(blob)) return 0;
            blob[n++] = (unsigned char)(acc >> bits);
        }
    }
    if (n < 15 + 4 || memcmp(blob, "openssh-key-v1", 15) != 0) return 0;
    pos = 15;
    /* ciphername, kdfname, kdfoptions, number of keys, public key blob, private section */
    for (i = 0; i < 3; i++) {
        if (pos + 4 > n) return 0;
        len = be32(blob + pos);
        if (i == 0 && !(len == 4 && pos + 8 <= n && memcmp(blob + pos + 4, "none", 4) == 0)) {
            dropbear_log(LOG_WARNING, "OpenSSH key is encrypted (a passphrase): not supported, use ssh-keygen -p to remove it or make a key with SSHKEYGEN");
            return 0;
        }
        if (len > n - pos - 4) return 0;
        pos += 4 + len;
    }
    if (pos + 4 > n || be32(blob + pos) != 1) return 0;
    pos += 4;
    if (pos + 4 > n) return 0;
    len = be32(blob + pos);                              /* public key blob */
    if (len > n - pos - 4) return 0;
    pos += 4 + len;
    if (pos + 4 > n) return 0;
    len = be32(blob + pos);                              /* private section */
    pos += 4;
    if (len > n - pos || len < 8 + 4 + 11) return 0;
    pos += 8;                                            /* the two check integers */
    if (be32(blob + pos) != 11 || memcmp(blob + pos + 4, "ssh-ed25519", 11) != 0) {
        dropbear_log(LOG_WARNING, "OpenSSH key is not an Ed25519 key: only Ed25519 is supported");
        return 0;
    }
    pos += 4 + 11;
    if (pos + 4 > n || be32(blob + pos) != 32) return 0;
    pos += 4 + 32;                                       /* the public key */
    if (pos + 4 > n || be32(blob + pos) != 64 || pos + 4 + 64 > n) return 0;
    memcpy(seed, blob + pos + 4, 32);
    compact_wipe(blob, sizeof(blob));
    return 1;
}

int vms_seed_to_privkey(buffer *buf)
{
    unsigned char seed[32], priv[ED25519_PRIVATE_KEY_SIZE], pub[ED25519_PUBLIC_KEY_SIZE];
    unsigned int i, digits = 0;
    int d;
    const unsigned char *p = buf->data;

    if (openssh_seed(buf, seed)) {
        /* an OpenSSH key file: seed taken from it */
    } else if (buf->len == 32) {
        memcpy(seed, p, 32);                        /* raw seed */
    } else {
        memset(seed, 0, sizeof(seed));
        for (i = 0; i < buf->len; i++) {
            if (p[i] == ' ' || p[i] == '\t' || p[i] == '\r' || p[i] == '\n') continue;
            d = hexv(p[i]);
            if (d < 0 || digits >= 64) return 0;    /* not a seed: maybe a Dropbear key file */
            if (digits & 1) seed[digits / 2] |= (unsigned char)d;
            else seed[digits / 2] = (unsigned char)(d << 4);
            digits++;
        }
        if (digits != 64) return 0;
    }
    compact_ed25519_keygen(priv, pub, seed);        /* wipes seed; priv keeps it */
    buf_setlen(buf, 0);
    buf_setpos(buf, 0);
    buf_putstring(buf, "ssh-ed25519", 11);
    buf_putint(buf, 64);
    buf_putbytes(buf, priv, 32);                    /* seed */
    buf_putbytes(buf, pub, 32);
    buf_setpos(buf, 0);
    compact_wipe(priv, sizeof(priv));
    compact_wipe(seed, sizeof(seed));
    return 1;
}
