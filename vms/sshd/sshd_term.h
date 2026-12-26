#ifndef SSHD_TERM_H
#define SSHD_TERM_H
/* Terminal type, size and mode handling shared by both SSH servers.
 * Plain C with no VMS calls, so it is unit-tested on the host (vms/test/sshd_term_host.c).
 * The VMS side applies the result with vms/sshd/sshd_pty.c. */
#include <stddef.h>

#define SSHD_TERM_NAME_MAX 64
#define SSHD_TERM_COLS_MAX 511      /* VMS page width: 1 to 511 */
#define SSHD_TERM_ROWS_MAX 255      /* VMS page length: 0 to 255 */

/* Basic characteristic bits and the page-length byte (values from the target's $TTDEF). */
#define SSHD_TTM_NOECHO   0x00000002UL
#define SSHD_TTM_MECHTAB  0x00000100UL
#define SSHD_TTM_EIGHTBIT 0x00008000UL
#define SSHD_TTM_PAGE     0xFF000000UL
#define SSHD_TT_PAGE_SHIFT 24

/* A VMS terminal type: the TT$_ value and the extended characteristics word that
 * SET TERMINAL/DEVICE_TYPE sets for it, read back from the target (vms/test/term_types_probe.py). */
typedef struct {
    const char *name;           /* VMS name, for logs */
    unsigned char type;         /* TT$_VT100 and so on */
    unsigned long ext;          /* extended characteristics (DEVDEPEND2) */
    unsigned long ext3;         /* third characteristics longword (DEVDEPEND3): DEC_CRT5 for VT500 */
    unsigned long basic_set;    /* basic bits DCL sets for the type, without EIGHTBIT */
} sshd_term_type;

typedef struct {
    char name[SSHD_TERM_NAME_MAX + 1];   /* TERM as sent, truncated */
    unsigned long cols, rows;            /* clamped; 0 = not given */
    int echo;                            /* terminal mode ECHO: -1 not sent, 0 off, 1 on */
    int modes_seen;                      /* mode opcodes read */
    unsigned long colors;                /* colours the TERM name indicates: 0 none/unknown, 8, 16, 88, 256, 16777216 */
    const sshd_term_type *type;          /* mapping result; NULL = leave the terminal type alone */
} sshd_term;

/* What to change on the terminal: the VMS side senses the characteristics, applies this, and
 * sets them back. A zero cols or rows leaves that dimension alone. */
typedef struct {
    int type_set;
    unsigned char type;
    int ext_set;
    unsigned long ext;
    int ext3_set;               /* the third word is set too (16-byte characteristics buffer) */
    unsigned long ext3;
    unsigned long basic_set, basic_clear;
    unsigned long colors;       /* informational: VMS V7.3 has no ANSI colour characteristic to set */
    unsigned long cols, rows;
} sshd_term_chars;

/* RFC 4254 6.2 pty-req payload after the want_reply byte: string TERM, uint32 cols, rows,
 * pixel width, pixel height, string modes. Returns 0 on success, -1 when the TERM string or
 * the four dimensions are truncated or malformed. A short or damaged modes string never fails
 * the request: the modes read so far are used. */
int sshd_term_parse_ptyreq(const unsigned char *p, size_t len, sshd_term *t);

/* RFC 4254 6.7 window-change payload after the want_reply byte: uint32 cols, rows, pixel
 * width, pixel height. A zero dimension comes back as 0 (ignore it); others are clamped.
 * Returns 0, or -1 when the payload is shorter than 16 bytes. */
int sshd_term_parse_window_change(const unsigned char *p, size_t len, unsigned long *cols, unsigned long *rows);

/* TERM name to a VMS terminal type; NULL for dumb/unknown (leave the terminal alone). */
const sshd_term_type *sshd_term_map(const char *name);

/* Colours a TERM name indicates: by suffix (-8color/-color 8, -16color, -88color, -256color,
 * -direct, -mono 0) or, without a suffix, for the emulators whose terminfo entries always have 256
 * colours (alacritty, kitty, wezterm, foot, ghostty). 0 when the name says nothing. */
unsigned long sshd_term_colors(const char *name);

unsigned long sshd_term_clamp_cols(unsigned long v);   /* 0 stays 0 */
unsigned long sshd_term_clamp_rows(unsigned long v);

/* Fill c from a parsed request. eight_bit nonzero sets EIGHTBIT (site option); otherwise it
 * is left clear on every mapped type, as the VMS Telnet server does. */
void sshd_term_chars_for(const sshd_term *t, int eight_bit, sshd_term_chars *c);

#endif
