/* sshkeygen: provisioning tool for the VAX sshd.
 *
 *   sshkeygen [-t ed25519] [-f seedfile] [-e entropyfile] [-C comment] [-w]
 *       Generate an Ed25519 host key: write the 32-byte seed (64 hex digits,
 *       protected 0600) to seedfile and the OpenSSH public key to seedfile.pub
 *       (the extension is replaced), and print the SHA256 fingerprint.
 *   sshkeygen [-k] -n file [-n file ...] [-w]
 *       With -k (keys; lowercase because DCL lowercases unquoted arguments) each file is made from typed keys instead: the program reads keys from the terminal (no echo)
 *       until sshd_keytime has credited 256 bits of key timing (irregular typing, a few bits a key; a script, a
 *       held key or a metronome earns nothing), then adds the system state as below. On an emulated VAX the session
 *       is a network one and the program says so: the credit holds against an attacker who cannot see the typing.
 *       Make entropy files: each gets 88 hex digits (44 bytes, protected 0600) drawn from
 *       the sshd RNG, seeded by sshd_vms_bootstrap_entropy (VMS process, clock and timing
 *       state; /dev/urandom on a host build). Use one as the -e file of a key generation and
 *       another as the sshd's pool. BOOTSTRAP QUALITY on VMS: weaker than entropy typed from
 *       a good external source (see sshd_vms_entropy.h); a warning is printed every time.
 *   sshkeygen -l -f file      print the fingerprint of a seed file or .pub file
 *   sshkeygen -y -f seedfile  print the OpenSSH public key line for a seed
 *   sshkeygen -i pubfile -f out
 *       Import an OpenSSH "ssh-ed25519 AAAA... comment" line: write the 32-byte
 *       public key as 64 hex digits (the form the sshd takes for user keys).
 *
 * seedfile defaults to the logical/environment name SSHD_HOST_SEED. The VMS
 * build has no random device: key generation defaults to the client pool
 * (SSH_RANDOM, or DEV:[LOGINDIR.SSH]RANDOM.DAT), the same pool used by SSH.EXE.
 * -e can override that default. The file has 88 hex
 * digits (44 bytes) and is a persistent pool: each draw ratchets it in place
 * (see sshd_pool.h), so it needs write access. The draw uses the same ChaCha20
 * RNG and process-state mixing as sshd. The host build (used for tests) reads
 * /dev/urandom when no entropy file is given.
 *
 * Exit status: 0 success, nonzero failure (EXIT_FAILURE).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#ifdef __VMS
#include <unixio.h>
#include <stat.h>
#else
#include <unistd.h>
#include <sys/stat.h>
#endif
#include "sshd_rng.h"
#include "sshd_pool.h"
#include "sshd_vms_entropy.h"
#include "sha256_32.h"
#include "../crypto/compact25519/compact_ed25519.h"
#include "../crypto/compact25519/compact_wipe.h"

#define KEYTYPE "ssh-ed25519"
#define KEYTYPE_LEN 11
#define BLOB_LEN (4 + KEYTYPE_LEN + 4 + 32)

static const char b64chars[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* Encode n bytes; with pad nonzero the output is '='-padded. out needs 4*(n/3+1)+1. */
static void base64_encode(const unsigned char *in, size_t n, char *out, int pad)
{
    size_t i;
    unsigned long v;
    for (i = 0; i + 2 < n; i += 3) {
        v = ((unsigned long)in[i] << 16) | ((unsigned long)in[i + 1] << 8) | in[i + 2];
        *out++ = b64chars[(v >> 18) & 63]; *out++ = b64chars[(v >> 12) & 63];
        *out++ = b64chars[(v >> 6) & 63];  *out++ = b64chars[v & 63];
    }
    if (n - i == 1) {
        v = (unsigned long)in[i] << 16;
        *out++ = b64chars[(v >> 18) & 63]; *out++ = b64chars[(v >> 12) & 63];
        if (pad) { *out++ = '='; *out++ = '='; }
    } else if (n - i == 2) {
        v = ((unsigned long)in[i] << 16) | ((unsigned long)in[i + 1] << 8);
        *out++ = b64chars[(v >> 18) & 63]; *out++ = b64chars[(v >> 12) & 63];
        *out++ = b64chars[(v >> 6) & 63];
        if (pad) *out++ = '=';
    }
    *out = '\0';
}

static int b64val(int c)
{
    const char *p;
    if (c == '\0') return -1;
    p = strchr(b64chars, c);
    return p ? (int)(p - b64chars) : -1;
}

/* Decode standard base64 (padding optional). Returns length or -1. */
static int base64_decode(const char *in, size_t inlen, unsigned char *out, size_t max)
{
    unsigned long acc = 0;
    int bits = 0, n = 0, v;
    size_t i;
    for (i = 0; i < inlen; i++) {
        if (in[i] == '=') break;
        v = b64val((unsigned char)in[i]);
        if (v < 0) return -1;
        acc = (acc << 6) | (unsigned long)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if ((size_t)n >= max) return -1;
            out[n++] = (unsigned char)((acc >> bits) & 255);
        }
    }
    return n;
}

static void put32(unsigned char *p, unsigned long v)
{
    p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);  p[3] = (unsigned char)v;
}

static void make_blob(const unsigned char pk[32], unsigned char blob[BLOB_LEN])
{
    put32(blob, KEYTYPE_LEN);
    memcpy(blob + 4, KEYTYPE, KEYTYPE_LEN);
    put32(blob + 4 + KEYTYPE_LEN, 32);
    memcpy(blob + 8 + KEYTYPE_LEN, pk, 32);
}

/* SHA256:<base64 without padding>, as ssh-keygen -l prints it. */
static void fingerprint(const unsigned char blob[BLOB_LEN], char out[64])
{
    sshd_sha256 h;
    unsigned char d[32];
    sshd_sha256_init(&h);
    sshd_sha256_update(&h, blob, BLOB_LEN);
    sshd_sha256_final(&h, d);
    strcpy(out, "SHA256:");
    base64_encode(d, 32, out + 7, 0);
}

static int hex_digit(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Read exactly n bytes written as 2n hex digits; whitespace is ignored. */
static int read_hex(FILE *f, unsigned char *out, size_t n)
{
    size_t digits = 0;
    int c, d;
    memset(out, 0, n);
    while ((c = fgetc(f)) != EOF) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        d = hex_digit(c);
        if (d < 0 || digits >= 2 * n) return -1;
        if (digits & 1) out[digits / 2] |= (unsigned char)d;
        else out[digits / 2] = (unsigned char)(d << 4);
        digits++;
    }
    return digits == 2 * n ? 0 : -1;
}

/* A seed or public key file is 64 hex digits (a raw 32-byte file is also taken). */
static int load32(const char *path, unsigned char out[32])
{
    FILE *f = fopen(path, "rb");
    int extra, rc;
    if (!f) return -1;
    if (fread(out, 1, 32, f) == 32) {
        extra = fgetc(f);
        if (extra == EOF) { fclose(f); return 0; }
    }
    rewind(f);
    rc = read_hex(f, out, 32);
    fclose(f);
    return rc;
}

static int entropy_provider(unsigned char *out, size_t n, void *arg)
{
    const char *path = (const char *)arg;
    int rc;
    if (n != 44) return -1;
#ifndef __VMS
    if (!path) {                       /* host build only: the kernel's random device */
        FILE *f = fopen("/dev/urandom", "rb");
        if (!f) return -1;
        rc = fread(out, 1, n, f) == n ? 0 : -1;
        fclose(f);
        if (rc == 0) sshd_vms_mix_entropy(out);
        return rc;
    }
#endif
    if (!path) return -1;              /* no random device on VMS: never fall back to the clock */
    rc = sshd_pool_draw(path, out);    /* consumes the pool: the file is ratcheted in place */
    if (rc == 0) sshd_vms_mix_entropy(out);
    return rc;
}

/* Create a new file (never overwriting unless overwrite is set). mode is the
 * Unix-style protection; the VMS build writes variable-length text records. */
static FILE *create_file(const char *path, int mode, int overwrite)
{
    int fd, flags = O_WRONLY | O_CREAT | (overwrite ? O_TRUNC : O_EXCL);
#ifdef __VMS
    fd = open(path, flags, mode, "rfm=var", "rat=cr");
#else
    fd = open(path, flags, mode);
#endif
    if (fd < 0) return NULL;
    return fdopen(fd, "w");
}

/* seed.hex -> seed.pub: replace the extension (VMS names cannot have two dots). */
static void pub_name(const char *path, char *out, size_t max)
{
    const char *dot = NULL, *p;
    size_t len;
    for (p = path; *p; p++) {
        if (*p == ']' || *p == '/' || *p == ':') dot = NULL;
        else if (*p == '.') dot = p;
    }
    len = dot ? (size_t)(dot - path) : strlen(path);
    if (len + 5 > max) len = max - 5;
    memcpy(out, path, len);
    strcpy(out + len, ".pub");
}

static void usage(void)
{
    fprintf(stderr,
        "usage: sshkeygen [-t ed25519] [-f seedfile] [-e entropyfile] [-c comment] [-w]\n"
        "       sshkeygen [-k] -n file [-n file ...] [-w]   make entropy files (88 hex digits each); -k: typed keys\n"
        "       sshkeygen -l -f file     fingerprint of a seed or .pub file\n"
        "       sshkeygen -y -f seedfile print the public key line\n"
        "       sshkeygen -i pubfile -f out   convert an OpenSSH public key to 64 hex digits\n");
}

/* Bootstrap entropy for -n: gathered from the VMS state (or /dev/urandom on a host build). */
static int typed_mode;                 /* -T: the entropy for -n files is typed at the terminal */

static int bootstrap_provider(unsigned char *out, size_t n, void *arg)
{
    int rc;
    (void)arg;
    if (n != 44) return -1;
    if (typed_mode) return sshd_vms_typed_entropy(out, 256);
#ifndef __VMS
    {
        FILE *f = fopen("/dev/urandom", "rb");
        if (!f) return -1;
        rc = fread(out, 1, n, f) == n ? 0 : -1;
        fclose(f);
        if (rc == 0) sshd_vms_mix_entropy(out);
        return rc;
    }
#else
    rc = sshd_vms_bootstrap_entropy(out);
    return rc;
#endif
}

/* Write one entropy file: 44 bytes from a fresh RNG, as 88 hex digits. */
static int cmd_entropy_file(const char *path, int overwrite)
{
    sshd_rng rng;
    unsigned char b[44];
    FILE *f;
    int i;

    if (!overwrite) {
        f = fopen(path, "rb");
        if (f) { fclose(f); fprintf(stderr, "sshkeygen: %s exists (use -w to overwrite)\n", path); return 1; }
    }
    if (sshd_rng_init(&rng, bootstrap_provider, NULL)) {
        fprintf(stderr, typed_mode ? "sshkeygen: typed entropy failed (VMS terminal needed)\n" : "sshkeygen: cannot gather entropy (a quiet system fails the health test)\n");
        return 1;
    }
    if (sshd_rng_bytes(&rng, b, sizeof(b))) { fprintf(stderr, "sshkeygen: RNG failure\n"); sshd_rng_clear(&rng); return 1; }
    sshd_rng_clear(&rng);
    f = create_file(path, 0600, overwrite);
    if (!f) { fprintf(stderr, "sshkeygen: cannot create %s\n", path); compact_wipe(b, sizeof(b)); return 1; }
    for (i = 0; i < 44; i++) fprintf(f, "%02x", b[i]);
    fprintf(f, "\n");
    compact_wipe(b, sizeof(b));
    if (fclose(f)) { fprintf(stderr, "sshkeygen: write error on %s\n", path); return 1; }
    printf("Entropy file %s written (88 hex digits)\n", path);
    return 0;
}

static int cmd_generate(const char *seedpath, const char *entropy, const char *comment, int overwrite)
{
    sshd_rng rng;
    unsigned char seed[32], priv[64], pk[32], blob[BLOB_LEN];
    char pubpath[256], b64[128], fp[64];
    FILE *f;
    int i, rc = 1;

    if (!overwrite) {
        f = fopen(seedpath, "rb");
        if (f) { fclose(f); fprintf(stderr, "sshkeygen: %s exists (use -w to overwrite)\n", seedpath); return 1; }
    }
    if (sshd_rng_init(&rng, entropy_provider, (void *)entropy)) {
        fprintf(stderr, "sshkeygen: no entropy: give -e <file with 88 hex digits> or define SSHD_ENTROPY_SOURCE\n");
        return 1;
    }
    if (sshd_rng_bytes(&rng, seed, sizeof(seed))) { fprintf(stderr, "sshkeygen: RNG failure\n"); sshd_rng_clear(&rng); return 1; }
    sshd_rng_clear(&rng);
    compact_ed25519_keygen(priv, pk, seed);
    memcpy(seed, priv, 32);        /* keygen wipes its seed argument; priv still holds it */
    make_blob(pk, blob);
    base64_encode(blob, BLOB_LEN, b64, 1);
    fingerprint(blob, fp);

    f = create_file(seedpath, 0600, overwrite);
    if (!f) { fprintf(stderr, "sshkeygen: cannot create %s\n", seedpath); goto done; }
    for (i = 0; i < 32; i++) fprintf(f, "%02x", seed[i]);
    fprintf(f, "\n");
    if (fclose(f)) { fprintf(stderr, "sshkeygen: write error on %s\n", seedpath); goto done; }

    pub_name(seedpath, pubpath, sizeof(pubpath));
    f = create_file(pubpath, 0644, 1);
    if (!f) { fprintf(stderr, "sshkeygen: cannot create %s\n", pubpath); goto done; }
    fprintf(f, "%s %s %s\n", KEYTYPE, b64, comment);
    if (fclose(f)) { fprintf(stderr, "sshkeygen: write error on %s\n", pubpath); goto done; }

    printf("Your host key seed is in %s\n", seedpath);
    printf("Your public key is in %s\n", pubpath);
    printf("256 %s %s (ED25519)\n", fp, comment);
    rc = 0;
done:
    compact_wipe(seed, sizeof(seed));
    compact_wipe(priv, sizeof(priv));
    return rc;
}

/* Derive the public key from a seed file. */
static int pub_from_seed(const char *path, unsigned char pk[32])
{
    unsigned char seed[32], priv[64];
    if (load32(path, seed)) return -1;
    compact_ed25519_keygen(priv, pk, seed);
    compact_wipe(seed, sizeof(seed));
    compact_wipe(priv, sizeof(priv));
    return 0;
}

/* Parse "ssh-ed25519 <base64> [comment]" into the 32-byte key. */
static int parse_publine(const char *line, unsigned char pk[32], char *comment, size_t cmax)
{
    unsigned char blob[BLOB_LEN + 8];
    const char *p = line, *b, *c;
    int n;
    if (strncmp(p, KEYTYPE, KEYTYPE_LEN) != 0 || (p[KEYTYPE_LEN] != ' ' && p[KEYTYPE_LEN] != '\t')) return -1;
    p += KEYTYPE_LEN;
    while (*p == ' ' || *p == '\t') p++;
    b = p;
    while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
    n = base64_decode(b, (size_t)(p - b), blob, sizeof(blob));
    if (n != BLOB_LEN) return -1;
    if (blob[0] || blob[1] || blob[2] || blob[3] != KEYTYPE_LEN || memcmp(blob + 4, KEYTYPE, KEYTYPE_LEN)) return -1;
    if (blob[4 + KEYTYPE_LEN] || blob[5 + KEYTYPE_LEN] || blob[6 + KEYTYPE_LEN] || blob[7 + KEYTYPE_LEN] != 32) return -1;
    memcpy(pk, blob + 8 + KEYTYPE_LEN, 32);
    while (*p == ' ' || *p == '\t') p++;
    c = p;
    while (*p && *p != '\n' && *p != '\r') p++;
    if ((size_t)(p - c) >= cmax) p = c + cmax - 1;
    memcpy(comment, c, (size_t)(p - c));
    comment[p - c] = '\0';
    return 0;
}

static int read_line(const char *path, char *buf, size_t max)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    if (!fgets(buf, (int)max, f)) { fclose(f); return -1; }
    fclose(f);
    return 0;
}

/* A .pub file, or a seed file: public key plus comment ("" for a seed). */
static int load_public(const char *path, unsigned char pk[32], char *comment, size_t cmax)
{
    char line[512];
    comment[0] = '\0';
    if (read_line(path, line, sizeof(line)) == 0 && parse_publine(line, pk, comment, cmax) == 0) return 0;
    return pub_from_seed(path, pk);
}

#ifdef __VMS
/* The SSHKEYGEN DCL verb (vms/SSHKEYGEN.CLD): the qualifiers become the options below. Detected by the defaulted /GENERATE qualifier, which
 * the command interpreter knows only when the verb ran; as a foreign command the arguments are used as they are. */
#include <descrip.h>
#include <climsgdef.h>
/* Run as a foreign command ($ X :== $SYS$SYSTEM:SSH.EXE) the verb is not the current command and CLI$PRESENT signals instead of returning:
 * catch that and report "absent" so the arguments are used as they are. */
#include <setjmp.h>
#include <signal.h>
static jmp_buf cli_jb;
static int cli_handler(void *sig, void *mech) { longjmp(cli_jb, 1); return 0; }
extern int CLI$PRESENT(), CLI$GET_VALUE();
static int cli_state(const char *name)
{
    struct { unsigned short length; unsigned char dtype, class_; char *pointer; } d;
    d.length = (unsigned short)strlen(name); d.dtype = 14; d.class_ = 1; d.pointer = (char *)name;
    {
        int st;
        if (setjmp(cli_jb)) return 0;
        VAXC$ESTABLISH((void *)cli_handler);
        st = CLI$PRESENT(&d);
        VAXC$ESTABLISH((void *)0);
        return st;
    }
}
static int cli_yes(const char *name) { int st = cli_state(name); return st == CLI$_PRESENT || st == CLI$_DEFAULTED; }
static char *cli_value(const char *name)
{
    struct { unsigned short length; unsigned char dtype, class_; char *pointer; } d, out;
    char buf[512];
    unsigned short got = 0;
    d.length = (unsigned short)strlen(name); d.dtype = 14; d.class_ = 1; d.pointer = (char *)name;
    out.length = sizeof(buf) - 1; out.dtype = 14; out.class_ = 1; out.pointer = buf;
    if (!(CLI$GET_VALUE(&d, &out, &got) & 1)) return NULL;
    buf[got] = 0;
    return strdup(buf);
}
static int dcl_args(int *argc, char ***argv)
{
    static char *a[40];
    int n = 0;
    char *v;
    if (cli_state("GENERATE") != CLI$_DEFAULTED && cli_state("GENERATE") != CLI$_PRESENT) return 0;
    a[n++] = "sshkeygen";
    if (cli_yes("OVERWRITE")) a[n++] = "-w";
    if (cli_yes("FINGERPRINT")) a[n++] = "-l";
    if (cli_yes("PUBLIC_KEY")) a[n++] = "-y";
    if (cli_yes("TYPED")) a[n++] = "-k";
    if (cli_yes("IMPORT") && (v = cli_value("IMPORT")) != NULL) { a[n++] = "-i"; a[n++] = v; }
    if (cli_yes("MAKE_ENTROPY")) while (n < 36 && (v = cli_value("MAKE_ENTROPY")) != NULL) { a[n++] = "-n"; a[n++] = v; }
    if (cli_yes("ENTROPY_FILE") && (v = cli_value("ENTROPY_FILE")) != NULL) { a[n++] = "-e"; a[n++] = v; }
    if (cli_yes("COMMENT") && (v = cli_value("COMMENT")) != NULL) { a[n++] = "-C"; a[n++] = v; }
    if (cli_yes("TYPE") && (v = cli_value("TYPE")) != NULL) { char *q; for (q = v; *q; q++) if (*q >= 'A' && *q <= 'Z') *q += 32; a[n++] = "-t"; a[n++] = v; }
    if (cli_yes("FILE") && (v = cli_value("FILE")) != NULL) { a[n++] = "-f"; a[n++] = v; }
    a[n] = NULL;
    *argc = n; *argv = a;
    return 1;
}
#endif

int main(int argc, char **argv)
{
#ifdef __VMS
    (void)dcl_args(&argc, &argv);
#endif
    const char *file = NULL, *entropy = NULL, *infile = NULL, *comment = "sshd@vax", *type = "ed25519";
    int mode = 'g', overwrite = 0, i, nfiles = 0, rc = 0;
    const char *newfiles[8];
    unsigned char pk[32], blob[BLOB_LEN];
    char b64[128], fp[64], cmt[128], line[512];
    FILE *f;

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-l")) mode = 'l';
        else if (!strcmp(a, "-y")) mode = 'y';
        else if (!strcmp(a, "-w")) overwrite = 1;
        else if (!strcmp(a, "-k")) typed_mode = 1;
        else if (!strcmp(a, "-n") && i + 1 < argc) {
            if (nfiles >= 8) { usage(); return EXIT_FAILURE; }
            mode = 'n'; newfiles[nfiles++] = argv[++i];
        }
        else if (!strcmp(a, "-i") && i + 1 < argc) { mode = 'i'; infile = argv[++i]; }
        else if (!strcmp(a, "-f") && i + 1 < argc) file = argv[++i];
        else if (!strcmp(a, "-e") && i + 1 < argc) entropy = argv[++i];
        else if ((!strcmp(a, "-C") || !strcmp(a, "-c")) && i + 1 < argc) comment = argv[++i];
        else if (!strcmp(a, "-t") && i + 1 < argc) type = argv[++i];
        else { usage(); return EXIT_FAILURE; }
    }
    if (strcmp(type, "ed25519") != 0) { fprintf(stderr, "sshkeygen: only ed25519 is supported\n"); return EXIT_FAILURE; }
    if (mode == 'n') {
        for (i = 0; i < nfiles; i++) rc |= cmd_entropy_file(newfiles[i], overwrite);
        if (typed_mode) fprintf(stderr, "sshkeygen: entropy from typed key timing (credited %d bits a file) plus system state.\n", 256);
        else fprintf(stderr,
            "sshkeygen: WARNING: bootstrap entropy. These files come from this system's own state\n"
            "(process table, clock, timing), not from a high-quality external source: acceptable for\n"
            "this phase, weaker than 88 hex digits you generate elsewhere and type at the console.\n"
            "Replace the host key later (new -n files from a better source) if it matters.\n");
        return rc ? EXIT_FAILURE : 0;
    }
    if (!file) file = getenv("SSHD_HOST_SEED");
    if (!file || !*file) { fprintf(stderr, "sshkeygen: no -f file and SSHD_HOST_SEED is not defined\n"); return EXIT_FAILURE; }
    if (!entropy) {
        entropy = getenv("SSH_RANDOM");
        if (!entropy || !*entropy) {
#ifdef __VMS
            {   /* DEV:[DIR] -> DEV:[DIR.SSH]RANDOM.DAT (SYS$LOGIN:[.SSH] is not valid when SYS$LOGIN names a directory) */
                static char pool[256];
                const char *login = getenv("SYS$LOGIN");
                size_t n = login ? strlen(login) : 0;
                if (n > 1 && n < sizeof(pool) - 20 && login[n - 1] == ']') {
                    memcpy(pool, login, n - 1);
                    strcpy(pool + n - 1, ".SSH]RANDOM.DAT");
                    entropy = pool;
                }
            }
#else
            entropy = NULL;
#endif
        }
    }

    switch (mode) {
    case 'g':
        return cmd_generate(file, entropy, comment, overwrite) ? EXIT_FAILURE : 0;
    case 'l':
        if (load_public(file, pk, cmt, sizeof(cmt))) { fprintf(stderr, "sshkeygen: cannot read a key from %s\n", file); return EXIT_FAILURE; }
        make_blob(pk, blob); fingerprint(blob, fp);
        printf("256 %s %s (ED25519)\n", fp, cmt[0] ? cmt : "no comment");
        return 0;
    case 'y':
        if (pub_from_seed(file, pk)) { fprintf(stderr, "sshkeygen: cannot read a seed from %s\n", file); return EXIT_FAILURE; }
        make_blob(pk, blob); base64_encode(blob, BLOB_LEN, b64, 1);
        printf("%s %s %s\n", KEYTYPE, b64, comment);
        return 0;
    case 'i':
        if (read_line(infile, line, sizeof(line)) || parse_publine(line, pk, cmt, sizeof(cmt))) {
            fprintf(stderr, "sshkeygen: %s is not an OpenSSH ssh-ed25519 public key line\n", infile);
            return EXIT_FAILURE;
        }
        if (!overwrite && (f = fopen(file, "rb")) != NULL) { fclose(f); fprintf(stderr, "sshkeygen: %s exists (use -w to overwrite)\n", file); return EXIT_FAILURE; }
        f = create_file(file, 0644, overwrite);
        if (!f) { fprintf(stderr, "sshkeygen: cannot create %s\n", file); return EXIT_FAILURE; }
        for (i = 0; i < 32; i++) fprintf(f, "%02x", pk[i]);
        fprintf(f, "\n");
        if (fclose(f)) { fprintf(stderr, "sshkeygen: write error on %s\n", file); return EXIT_FAILURE; }
        make_blob(pk, blob); fingerprint(blob, fp);
        printf("Public key written to %s\n256 %s %s (ED25519)\n", file, fp, cmt[0] ? cmt : "no comment");
        return 0;
    }
    return EXIT_FAILURE;
}
