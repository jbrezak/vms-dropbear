/* Terminal type, size and mode handling. */
#include "sshd_term.h"
#include <string.h>

/* Extended words are what DCL's SET TERMINAL/DEVICE_TYPE sets on the target (V7.3): DEVDEPEND2,
 * then DEVDEPEND3 (only VT500 sets a bit, DEC_CRT5). */
static const sshd_term_type T_VT52  = { "VT52",   64,  0x00000000UL, 0, SSHD_TTM_MECHTAB };
static const sshd_term_type T_VT100 = { "VT100",  96,  0x29001000UL, 0, SSHD_TTM_MECHTAB };
static const sshd_term_type T_VT101 = { "VT101",  97,  0x29001000UL, 0, SSHD_TTM_MECHTAB };
static const sshd_term_type T_VT102 = { "VT102",  98,  0x39401000UL, 0, SSHD_TTM_MECHTAB };
static const sshd_term_type T_VT200 = { "VT200",  110, 0x79001000UL, 0, SSHD_TTM_MECHTAB };
static const sshd_term_type T_VT300 = { "VT300",  112, 0xF9001000UL, 0, SSHD_TTM_MECHTAB };
static const sshd_term_type T_VT400 = { "VT400",  113, 0xF9001400UL, 0, SSHD_TTM_MECHTAB };
static const sshd_term_type T_VT500 = { "VT500",  114, 0xF9001400UL, 0x4UL, SSHD_TTM_MECHTAB };

/* Mapping rules, tried in order after the name is lower-cased and its colour suffixes removed.
 * A rule matches a name equal to it, or the name followed by '-' (so "xterm" covers
 * "xterm-kitty"). Classes: xterm class = VT200, anything unknown =
 * VT102, extended with the VT4xx/VT5xx names the VMS Telnet server leaves unknown and the
 * modern terminal emulators, which all identify as xterm-compatible. */
typedef struct { const char *name; const sshd_term_type *type; } rule;

static const rule RULES[] = {
    { "vt52", &T_VT52 },
    { "vt100", &T_VT100 }, { "vt101", &T_VT101 }, { "vt102", &T_VT102 },
    { "vt200", &T_VT200 }, { "vt220", &T_VT200 }, { "vt240", &T_VT200 }, { "vt241", &T_VT200 },
    { "vt300", &T_VT300 }, { "vt320", &T_VT300 }, { "vt330", &T_VT300 }, { "vt340", &T_VT300 },
    { "vt400", &T_VT400 }, { "vt420", &T_VT400 },
    { "vt500", &T_VT500 }, { "vt510", &T_VT500 }, { "vt520", &T_VT500 }, { "vt525", &T_VT500 },
    /* xterm and the emulators that identify as xterm-compatible: VT200 class */
    { "xterm", &T_VT200 },      /* includes xterm-kitty, xterm-ghostty, xterm-new, ... */
    { "rxvt", &T_VT200 }, { "urxvt", &T_VT200 }, { "eterm", &T_VT200 },
    { "alacritty", &T_VT200 }, { "kitty", &T_VT200 }, { "wezterm", &T_VT200 },
    { "foot", &T_VT200 }, { "ghostty", &T_VT200 }, { "st", &T_VT200 }, { "stterm", &T_VT200 },
    { "konsole", &T_VT200 }, { "gnome", &T_VT200 }, { "vte", &T_VT200 },
    { "iterm", &T_VT200 }, { "iterm2", &T_VT200 }, { "mlterm", &T_VT200 },
    { "contour", &T_VT200 }, { "putty", &T_VT200 }, { "mintty", &T_VT200 },
    /* multiplexers, the Linux console and plain ANSI: the VT102 default, listed for clarity */
    { "screen", &T_VT102 }, { "tmux", &T_VT102 }, { "linux", &T_VT102 },
    { "ansi", &T_VT102 }, { "cygwin", &T_VT102 },
    { NULL, NULL }
};

static const char *SUFFIX[] = { "-256color", "-direct256", "-direct16", "-direct", "-88color", "-16color",
                                 "-8color", "-color", "-mono", NULL };

static unsigned long get32(const unsigned char *p)
{
    return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) | ((unsigned long)p[2] << 8) | p[3];
}

unsigned long sshd_term_clamp_cols(unsigned long v) { return v > SSHD_TERM_COLS_MAX ? SSHD_TERM_COLS_MAX : v; }
unsigned long sshd_term_clamp_rows(unsigned long v) { return v > SSHD_TERM_ROWS_MAX ? SSHD_TERM_ROWS_MAX : v; }

const sshd_term_type *sshd_term_map(const char *name)
{
    char n[SSHD_TERM_NAME_MAX + 1];
    size_t len, i, rl;
    int changed;
    const rule *r;
    const char **sfx;

    if (!name) return NULL;
    len = strlen(name);
    if (len > SSHD_TERM_NAME_MAX) len = SSHD_TERM_NAME_MAX;
    for (i = 0; i < len; i++) {
        char c = name[i];
        n[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    n[len] = '\0';
    do {                                     /* strip colour suffixes, even stacked */
        changed = 0;
        for (sfx = SUFFIX; *sfx; sfx++) {
            size_t sl = strlen(*sfx);
            len = strlen(n);
            if (len > sl && strcmp(n + len - sl, *sfx) == 0) { n[len - sl] = '\0'; changed = 1; }
        }
    } while (changed);
    if (n[0] == '\0' || strcmp(n, "dumb") == 0 || strcmp(n, "unknown") == 0 || strcmp(n, "network") == 0)
        return NULL;
    for (r = RULES; r->name; r++) {
        rl = strlen(r->name);
        if (strncmp(n, r->name, rl) == 0 && (n[rl] == '\0' || n[rl] == '-')) return r->type;
    }
    return &T_VT102;                         /* the default */
}

static const char *COLOR256[] = { "alacritty", "kitty", "xterm-kitty", "wezterm", "foot", "ghostty", "xterm-ghostty", NULL };

unsigned long sshd_term_colors(const char *name)
{
    char n[SSHD_TERM_NAME_MAX + 1];
    size_t len, i;
    const char **f;

    if (!name) return 0;
    len = strlen(name);
    if (len > SSHD_TERM_NAME_MAX) len = SSHD_TERM_NAME_MAX;
    for (i = 0; i < len; i++) {
        char c = name[i];
        n[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    n[len] = '\0';
    if (strstr(n, "-mono") != NULL) return 0;
    if (strstr(n, "-direct") != NULL) return 16777216UL;
    if (strstr(n, "256color") != NULL) return 256;
    if (strstr(n, "88color") != NULL) return 88;
    if (strstr(n, "16color") != NULL) return 16;
    if (strstr(n, "8color") != NULL) return 8;
    if (len > 6 && strcmp(n + len - 6, "-color") == 0) return 8;
    for (f = COLOR256; *f; f++)
        if (strcmp(n, *f) == 0) return 256;
    return 0;
}

int sshd_term_parse_ptyreq(const unsigned char *p, size_t len, sshd_term *t)
{
    unsigned long n, modes_len, i;
    size_t copy;

    memset(t, 0, sizeof(*t));
    t->echo = -1;
    if (len < 4) return -1;
    n = get32(p); p += 4; len -= 4;
    if (n > 1024 || n > len) return -1;      /* TERM: a sane bound, and it must be present */
    copy = n > SSHD_TERM_NAME_MAX ? SSHD_TERM_NAME_MAX : (size_t)n;
    memcpy(t->name, p, copy);
    t->name[copy] = '\0';
    p += n; len -= (size_t)n;
    if (len < 16) return -1;
    t->cols = sshd_term_clamp_cols(get32(p));
    t->rows = sshd_term_clamp_rows(get32(p + 4));
    p += 16; len -= 16;                      /* pixel width and height are ignored */
    t->type = sshd_term_map(t->name);
    t->colors = sshd_term_colors(t->name);

    if (len >= 4) {                          /* modes: never fails the request */
        modes_len = get32(p); p += 4; len -= 4;
        if (modes_len > len) modes_len = len;
        for (i = 0; i + 5 <= modes_len; ) {
            unsigned op = p[i];
            if (op == 0 || op >= 160) break;
            if (op == 53) t->echo = get32(p + i + 1) ? 1 : 0;     /* ECHO */
            t->modes_seen++;
            i += 5;
        }
    }
    return 0;
}

int sshd_term_parse_window_change(const unsigned char *p, size_t len, unsigned long *cols, unsigned long *rows)
{
    if (len < 16) return -1;
    *cols = sshd_term_clamp_cols(get32(p));
    *rows = sshd_term_clamp_rows(get32(p + 4));
    return 0;
}

void sshd_term_chars_for(const sshd_term *t, int eight_bit, sshd_term_chars *c)
{
    memset(c, 0, sizeof(*c));
    c->cols = t->cols;
    c->rows = t->rows;
    c->colors = t->colors;
    if (t->type) {
        c->type_set = 1;
        c->type = t->type->type;
        c->ext_set = 1;
        c->ext = t->type->ext;
        c->ext3_set = 1;
        c->ext3 = t->type->ext3;
        c->basic_set |= t->type->basic_set;
        if (eight_bit) c->basic_set |= SSHD_TTM_EIGHTBIT;
        else c->basic_clear |= SSHD_TTM_EIGHTBIT;
    } else if (eight_bit) {
        c->basic_set |= SSHD_TTM_EIGHTBIT;
    }
    if (t->echo == 0) c->basic_set |= SSHD_TTM_NOECHO;
}
