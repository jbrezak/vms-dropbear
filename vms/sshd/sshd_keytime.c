#include "sshd_keytime.h"
#include <string.h>

void sshd_keytime_init(sshd_keytime *k) { memset(k, 0, sizeof(*k)); }

static long labs_(long v) { return v < 0 ? -v : v; }

static int fls_(unsigned long v)      /* position of the highest set bit, 1-based; 0 for 0 */
{
    int n = 0;
    while (v) { n++; v >>= 1; }
    return n;
}

unsigned int sshd_keytime_add(sshd_keytime *k, unsigned long tick, unsigned char ch)
{
    long dt, d1, d2, d3, m;
    unsigned int credit = 0;
    int i, same = 0;

    k->keys++;
    if (k->started) {
        dt = (long)((tick - k->prev_tick) / KEYTIME_TICK);              /* wraps modulo 2^32 correctly */
        d1 = dt - k->dt;
        d2 = d1 - k->d1;
        d3 = d2 - k->d2;
        for (i = 0; i < 4; i++) if (k->last[i] == ch) same++;
        if (k->keys > KEYTIME_WARMUP && dt > 0 && same < 3) {           /* not within one tick, not a held key */
            m = labs_(d1);
            if (labs_(d2) < m) m = labs_(d2);
            if (labs_(d3) < m) m = labs_(d3);
            credit = (unsigned int)fls_((unsigned long)(m >> 1));       /* round down one bit, as Linux does */
            if (credit > KEYTIME_MAX_CREDIT) credit = KEYTIME_MAX_CREDIT;
        }
        k->dt = dt;
        k->d1 = d1;
        k->d2 = d2;
    } else {
        k->started = 1;
    }
    k->prev_tick = tick;
    memmove(k->last, k->last + 1, 3);
    k->last[3] = ch;
    k->credit += credit;
    return credit;
}
