/* Persistent ChaCha20 entropy pool (see sshd_pool.h). */
#include "sshd_pool.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#ifdef __VMS
#include <lib$routines.h>
#else
#include <sys/file.h>
#include <unistd.h>
#endif

extern void vms_chacha20_block(unsigned char out[64], const unsigned char key[32],
                               const unsigned char nonce[12], unsigned long counter);

static void wipe(void *p, size_t n)
{
    volatile unsigned char *q = (volatile unsigned char *)p;
    while (n--) *q++ = 0;
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Open for update and lock out other users of the file. */
static FILE *open_locked(const char *path)
{
    FILE *f = NULL;
    int tries;
#ifdef __VMS
    float quarter = 0.25f;
    for (tries = 0; tries < 40; tries++) {      /* shr=nil: others fail while we hold it */
        f = fopen(path, "r+", "shr=nil");
        if (f) break;
        lib$wait(&quarter);
    }
#else
    f = fopen(path, "r+");
    if (!f) return NULL;
    for (tries = 0; tries < 40; tries++) {
        if (flock(fileno(f), LOCK_EX | LOCK_NB) == 0) return f;
        usleep(250000);
    }
    fclose(f);
    f = NULL;
#endif
    (void)tries;
    return f;
}

int sshd_pool_draw(const char *path, unsigned char out[44])
{
    static const char digits[] = "0123456789abcdef";
    unsigned char st[44], b0[64], b1[64];
    char text[90];
    struct stat sb;
    FILE *f;
    int c, d, n = 0, i, rc = -1;

    if (stat(path, &sb) != 0) return -1;
    f = open_locked(path);
    if (!f) return -1;

    memset(st, 0, sizeof(st));
    while ((c = fgetc(f)) != EOF) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        d = hexval(c);
        if (d < 0 || n >= 88) goto done;
        if (n & 1) st[n / 2] |= (unsigned char)d;
        else st[n / 2] = (unsigned char)(d << 4);
        n++;
    }
    if (n != 88) goto done;

    vms_chacha20_block(b0, st, st + 32, 0);
    vms_chacha20_block(b1, st, st + 32, 1);
    for (i = 0; i < 44; i++) {
        text[2 * i] = digits[b1[i] >> 4];
        text[2 * i + 1] = digits[b1[i] & 15];
    }
    text[88] = '\n';
    text[89] = '\0';

    rewind(f);
    if (fputs(text, f) == EOF || fflush(f) != 0 || ferror(f)) goto done;
#ifndef __VMS
    if (ftruncate(fileno(f), 89) != 0) goto done;   /* drop leftovers of a non-canonical file */
#endif
    memcpy(out, b0, 44);
    rc = 0;
done:
    if (fclose(f) != 0 && rc == 0) { rc = -1; memset(out, 0, 44); }
    wipe(st, sizeof(st));
    wipe(b0, sizeof(b0));
    wipe(b1, sizeof(b1));
    wipe(text, sizeof(text));
    return rc;
}
