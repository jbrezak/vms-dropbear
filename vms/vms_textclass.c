/* The text or binary rule.
 *
 * Text unless there is evidence of binary: NUL, 1..6, 14..25, 28..31 and 127 are binary; ESC and 7..13 are text; ^Z is text only as the last byte of
 * the whole file; bytes >= 128 are text only if the whole sample is valid UTF-8 (a sequence cut at the end of a partial sample is ignored).
 * Anything doubtful is binary. */
#include "vms_rmsfile.h"

int vms_text_classify(const unsigned char *s, unsigned int n, int final)
{
    unsigned int i, k, need;
    unsigned char b;
    for (i = 0; i < n; i++) {
        b = s[i];
        if (b == 0 || (b >= 1 && b <= 6) || (b >= 14 && b <= 25) || (b >= 28 && b <= 31) || b == 127) {
            if (!(b == 26 && final && i == n - 1)) return 0;
        }
    }
    for (i = 0; i < n; ) {
        b = s[i];
        if (b < 128) { i++; continue; }
        if (b >= 0xc2 && b <= 0xdf) need = 1;
        else if (b >= 0xe0 && b <= 0xef) need = 2;
        else if (b >= 0xf0 && b <= 0xf4) need = 3;
        else return 0;
        if (i + need > n - 1) {                             /* the sequence runs past the end of the sample */
            if (final) return 0;
            break;
        }
        for (k = 1; k <= need; k++) if ((s[i + k] & 0xc0) != 0x80) return 0;
        if (b == 0xe0 && s[i + 1] < 0xa0) return 0;         /* overlong */
        if (b == 0xed && s[i + 1] > 0x9f) return 0;         /* surrogates */
        if (b == 0xf0 && s[i + 1] < 0x90) return 0;
        if (b == 0xf4 && s[i + 1] > 0x8f) return 0;
        i += need + 1;
    }
    return 1;
}
