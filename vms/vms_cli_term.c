/* Interactive terminal adapter for the VMS SSH client. */
#include "../src/includes.h"
#include "../vms/include/vms_hooks.h"
#include <iodef.h>
#include <ttdef.h>
#include <tt2def.h>
#include <dvidef.h>

extern int SYS$ASSIGN(), SYS$DASSGN(), SYS$QIO(), SYS$QIOW(), SYS$CANCEL();
extern int SYS$GETDVIW();

typedef struct { unsigned short status, count; unsigned long info; } cli_iosb;
typedef struct {
    unsigned char class_, type;
    short buffer_size;
    unsigned long basic_chars, extended_chars;
} cli_ttchars;
static struct { unsigned short len; unsigned char dtype, class_; char *ptr; }
    command_dsc = { 11, 14, 1, "SYS$COMMAND" };
static unsigned long input_terminators[2] = { 0, 0 };

int vms_cli_term_size(unsigned int *cols, unsigned int *rows)
{
    unsigned short chan = 0;
    struct {
        unsigned short length, code;
        void *buffer;
        unsigned long *retlen;
    } items[3];
    cli_iosb iosb;
    unsigned long width = 0, dependent = 0;
    int s, result = -1;

    if (!cols || !rows) return -1;
    s = SYS$ASSIGN(&command_dsc, &chan, 0, 0);
    if (!(s & 1)) return -1;
    memset(items, 0, sizeof(items));
    memset(&iosb, 0, sizeof(iosb));
    items[0].length = sizeof(width);
    items[0].code = DVI$_DEVBUFSIZ;
    items[0].buffer = &width;
    items[1].length = sizeof(dependent);
    items[1].code = DVI$_DEVDEPEND;
    items[1].buffer = &dependent;
    s = SYS$GETDVIW(0, chan, 0, items, &iosb, 0, 0, 0);
    if ((s & 1) && (iosb.status & 1) && width &&
        ((dependent >> 24) & 0xff)) {
        *cols = width;
        *rows = (dependent >> 24) & 0xff;
        result = 0;
    }
    (void)SYS$DASSGN(chan);
    return result;
}

const char *vms_cli_term_type(void)
{
    static const char *const names[] = {
        "vt52", "vt100", "vt101", "vt102", "vt200", "vt300", "vt400", "vt500"
    };
    /* DVI$_DEVTYPE values from $TTDEF: VT200/300/400/500 series. */
    static const unsigned long types[] = { 64, 96, 97, 98, 110, 112, 113, 114 };
    unsigned short chan = 0;
    struct {
        unsigned short length, code;
        void *buffer;
        unsigned long *retlen;
    } items[2];
    cli_iosb iosb;
    unsigned long type = 0;
    unsigned int i;
    int s;

    s = SYS$ASSIGN(&command_dsc, &chan, 0, 0);
    if (!(s & 1)) return "vt100";
    memset(items, 0, sizeof(items));
    memset(&iosb, 0, sizeof(iosb));
    items[0].length = sizeof(type);
    items[0].code = DVI$_DEVTYPE;
    items[0].buffer = &type;
    s = SYS$GETDVIW(0, chan, 0, items, &iosb, 0, 0, 0);
    (void)SYS$DASSGN(chan);
    if (!(s & 1) || !(iosb.status & 1)) return "vt100";
    for (i = 0; i < sizeof(types) / sizeof(types[0]); ++i)
        if (type == types[i]) return names[i];
    return "vt100";
}

static struct {
    unsigned short chan;
    unsigned long in_efn, out_efn;
    cli_ttchars saved, raw;
    cli_iosb in_iosb, out_iosb;
    unsigned char in_byte;
    unsigned char out_buf[4096];
    unsigned int out_len;
    int active, input_posted, output_busy, eof;
} term;

static int post_input(void)
{
    int s;
    if (!term.active || term.input_posted || term.eof) return 0;
    memset(&term.in_iosb, 0, sizeof(term.in_iosb));
    s = SYS$QIO(term.in_efn, term.chan,
        IO$_READVBLK | IO$M_NOECHO | IO$M_NOFILTR,
        &term.in_iosb, 0, 0, &term.in_byte, 1, 0,
        input_terminators, 0, 0);
    if (!(s & 1)) { errno = EIO; return -1; }
    term.input_posted = 1;
    return 0;
}

/* A DCL exit handler puts the terminal back when the image is stopped from outside (Ctrl/Y then STOP or EXIT, STOP/ID, a fatal error)
 * without going through the normal cleanup. It runs at image rundown, with the channel still assigned. */
static struct { void *fwd; int (*handler)(); int argcount; int *status; int status_val; } exh;
static int exh_declared;
static int term_exit_handler(void)
{
    if (term.chan && term.active) {
        (void)SYS$CANCEL(term.chan);
        (void)SYS$QIOW(0, term.chan, IO$_SETMODE, 0, 0, 0, &term.saved, sizeof(term.saved), 0, 0, 0, 0);
        term.active = 0;
    }
    return 1;
}

int vms_cli_term_init(void)
{
    int s;
    if (term.active) return 0;
    memset(&term, 0, sizeof(term));
    term.in_efn = vms_io_efn(3);
    term.out_efn = vms_io_efn(4);
    if (!term.in_efn || !term.out_efn) { errno = EIO; return -1; }
    s = SYS$ASSIGN(&command_dsc, &term.chan, 0, 0);
    if (!(s & 1)) { errno = EIO; return -1; }
    s = SYS$QIOW(0, term.chan, IO$_SENSEMODE, 0, 0, 0,
                 &term.saved, sizeof(term.saved), 0, 0, 0, 0);
    if (!(s & 1)) goto fail;
    term.raw = term.saved;
    term.raw.basic_chars |= TT$M_NOECHO | TT$M_HOSTSYNC;
    term.raw.extended_chars |= TT2$M_PASTHRU;
    term.raw.extended_chars &= ~TT2$M_LOCALECHO;
    s = SYS$QIOW(0, term.chan, IO$_SETMODE, 0, 0, 0,
                 &term.raw, sizeof(term.raw), 0, 0, 0, 0);
    if (!(s & 1)) goto fail;
    term.active = 1;
    if (!exh_declared) {
        exh.handler = term_exit_handler; exh.argcount = 1; exh.status = &exh.status_val;
        if (SYS$DCLEXH(&exh) & 1) exh_declared = 1;
    }
    if (post_input()) goto fail_restore;
    return 0;
fail_restore:
    (void)SYS$QIOW(0, term.chan, IO$_SETMODE, 0, 0, 0,
                   &term.saved, sizeof(term.saved), 0, 0, 0, 0);
fail:
    (void)SYS$DASSGN(term.chan);
    memset(&term, 0, sizeof(term));
    errno = EIO;
    return -1;
}

void vms_cli_term_cleanup(void)
{
    if (!term.chan) return;
    if (term.active) {
        (void)SYS$CANCEL(term.chan);
        (void)SYS$QIOW(0, term.chan, IO$_SETMODE, 0, 0, 0,
                       &term.saved, sizeof(term.saved), 0, 0, 0, 0);
    }
    (void)SYS$DASSGN(term.chan);
    memset(&term, 0, sizeof(term));
}

/* The remote command's standard input, when it does not come from the terminal (SSH /COPY_ID): a small file held in memory. */
static struct { char data[2048]; unsigned int len, off; int active; } input;

/* Only public keys are accepted: a private key named by mistake must never be sent. */
int vms_cli_input_keys(const char *path)
{
    char line[1024];
    size_t n;
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "ssh: cannot open %s\n", path); return -1; }
    input.len = input.off = 0;
    while (fgets(line, sizeof(line), f)) {
        n = strcspn(line, "\r\n");
        line[n] = 0;
        if (!n) continue;
        if (strncmp(line, "ssh-", 4) || strchr(line, '\'') || input.len + n + 2 > sizeof(input.data)) { input.len = 0; break; }
        memcpy(input.data + input.len, line, n);
        input.len += n;
        input.data[input.len++] = '\n';
    }
    fclose(f);
    if (!input.len) { fprintf(stderr, "ssh: %s is not an OpenSSH public key file\n", path); return -1; }
    input.active = 1;
    return 0;
}

int vms_cli_input_active(void) { return input.active; }

int vms_vfd_is(int fd) { return fd == VMS_VFD_RD || fd == VMS_VFD_WR; }

int vms_vfd_ready(int fd, int for_write)
{
    if (input.active && fd == VMS_VFD_RD && !for_write) return 1;
    if (!term.active) return 0;
    if (for_write || fd == VMS_VFD_WR) {
        if (term.output_busy && term.out_iosb.status) term.output_busy = 0;
        return !term.output_busy;
    }
    return term.in_iosb.status != 0 || term.eof;
}

int vms_vfd_pending(int fd)
{
    (void)fd;
    if (input.active) return input.off < input.len;
    return term.active && term.in_iosb.status != 0 && (term.in_iosb.status & 1)
        && term.in_iosb.count != 0;
}

int vms_vfd_read(int fd, void *buf, unsigned int len)
{
    unsigned int n;
    (void)fd;
    if (input.active) {
        n = input.len - input.off;
        if (n > len) n = len;
        memcpy(buf, input.data + input.off, n);
        input.off += n;
        return (int)n;
    }
    if (!term.active) { errno = EIO; return -1; }
    if (!len) return 0;
    if (!term.in_iosb.status) { errno = EAGAIN; return -1; }
    term.input_posted = 0;
    if (!(term.in_iosb.status & 1) || term.in_iosb.count == 0) {
        term.eof = 1;
        return 0;
    }
    n = 1;
    *(unsigned char *)buf = term.in_byte;
    if (post_input()) return -1;
    return (int)n;
}

int vms_vfd_write(int fd, const void *buf, unsigned int len)
{
    int s;
    unsigned int n = len > sizeof(term.out_buf) ? sizeof(term.out_buf) : len;
    (void)fd;
    if (!term.active) { errno = EIO; return -1; }
    if (term.output_busy) { errno = EAGAIN; return -1; }
    if (!n) return 0;
    memcpy(term.out_buf, buf, n);
    term.out_len = n;
    memset(&term.out_iosb, 0, sizeof(term.out_iosb));
    s = SYS$QIO(term.out_efn, term.chan, IO$_WRITEVBLK,
                &term.out_iosb, 0, 0, term.out_buf, n, 0, 0, 0, 0);
    if (!(s & 1)) { errno = EIO; return -1; }
    term.output_busy = 1;
    return (int)n;
}

void vms_vfd_close(int fd) { (void)fd; }
