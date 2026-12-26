/* scp, the server's side (vms/doc/scp.md 3). The session logs in as for any command (vms_chansession.c) and DCL runs a helper image,
 * SSH_SCP.EXE, with the names of two mailboxes. The SSH channel is connected to those, not to the terminal: they carry any byte, and
 * a write waits for its reader. */
#include "../src/includes.h"
#include "../src/dbutil.h"
#include "../vms/include/vms_hooks.h"
#include <iodef.h>
#include <ssdef.h>
#include <dvidef.h>

extern int SYS$CREMBX(), SYS$QIO(), SYS$CANCEL(), SYS$DASSGN(), SYS$GETDVIW();

#define MSG 4096
typedef struct { unsigned short status, count; unsigned long info; } mbx_iosb;

static struct {
    int active;
    unsigned short in_chan, out_chan;           /* in: to the helper; out: from it */
    mbx_iosb rd, wr;
    int rd_posted, rd_eof, wr_busy, eof_wanted, eof_sent;
    unsigned int rlen, roff;
    unsigned char rbuf[MSG], wbuf[MSG];
} m;

/* queue one I/O on a mailbox; 1 if it was accepted */
static int mbx_qio(unsigned short chan, int function, mbx_iosb *iosb, void *buf, unsigned int len)
{
    int s;
    memset(iosb, 0, sizeof(*iosb));
    vms_mbx_priv(1);
    s = SYS$QIO(0, chan, function, iosb, vms_io_wake, 0, buf, len, 0, 0, 0, 0);
    vms_mbx_priv(0);
    if (!(s & 1)) dropbear_log(LOG_WARNING, "scp: mailbox I/O refused, status %%X%08X", s);
    return s & 1;
}

/* "scp [-v] [-r] [-p] [-d] -t|-f [--] path": what an scp client asks the server to run */
static const char *scp_path(const char *cmd, char *flags, size_t cap)
{
    const char *p = cmd;
    int direction = 0;
    if (strncmp(p, "scp ", 4)) return NULL;
    p += 4;
    flags[0] = 0;
    while (*p == '-') {
        if (!strncmp(p, "-- ", 3)) { p += 3; break; }
        if (!p[1] || p[2] != ' ' || !strchr("vrpdtf", p[1]) || strlen(flags) + 6 > cap) return NULL;
        if (p[1] == 't' || p[1] == 'f') direction++;
        snprintf(flags + strlen(flags), cap - strlen(flags), " \"-%c\"", p[1]);
        p += 3;
    }
    return direction == 1 && *p ? p : NULL;
}

static int make_mailbox(unsigned short *chan, char *name, size_t cap)
{
    struct { unsigned short len, code; void *buf; unsigned short *ret; } item[2];
    mbx_iosb iosb;
    unsigned short len = 0;
    /* temporary; protection: nothing for group and world (it is made under the user's persona, so the user owns it) */
    if (!(SYS$CREMBX(0, chan, MSG, 2 * MSG, 0xFF00, 0, 0) & 1)) return -1;
    memset(item, 0, sizeof(item));
    item[0].len = (unsigned short)(cap - 1); item[0].code = DVI$_DEVNAM; item[0].buf = name; item[0].ret = &len;
    if (!(SYS$GETDVIW(0, *chan, 0, item, &iosb, 0, 0, 0) & 1) || !(iosb.status & 1) || !len) { SYS$DASSGN(*chan); return -1; }
    name[len] = 0;
    return 0;
}

int vms_scp_command(const char *cmd)
{
    char flags[40];
    return scp_path(cmd, flags, sizeof(flags)) != NULL;
}

/* Make the mailboxes as `user` and the DCL command that runs the helper on them. 0 on success. */
int vms_scp_start(const char *user, const char *cmd, char *line, size_t cap)
{
    char flags[40], in_name[64], out_name[64], path[512];
    const char *p = scp_path(cmd, flags, sizeof(flags)), *image = getenv("SSHD_SCP_IMAGE");
    size_t n = 0;
    int bad;
    if (!p || m.active || !vms_io_xefn()) return -1;
    if (strstr(p, "''")) return -1;                             /* DCL would substitute a symbol into the quoted string */
    for (; *p && n + 3 < sizeof(path); p++) { if (*p == '"') path[n++] = '"'; path[n++] = *p; }
    path[n] = 0;
    if (*p) return -1;
    if (!image || !*image) image = "SYS$SYSTEM:SSH_SCP.EXE";
    memset(&m, 0, sizeof(m));
    if (vms_login_begin(user)) return -1;
    bad = make_mailbox(&m.in_chan, in_name, sizeof(in_name));
    if (!bad && make_mailbox(&m.out_chan, out_name, sizeof(out_name))) { SYS$DASSGN(m.in_chan); bad = 1; }
    vms_login_end();
    if (bad) return -1;
    m.active = 1;
    if ((size_t)snprintf(line, cap, "MCR %s %s %s%s \"%s\"", image, in_name, out_name, flags, path) >= cap || strlen(line) > 250) {
        vms_scp_close();
        return -1;
    }
    return 0;
}

int vms_scp_active(void) { return m.active; }

static void service(void)
{
    if (!m.active) return;
    if (m.rd_posted && m.rd.status) {
        m.rd_posted = 0;
        if (m.rd.status & 1) { m.rlen = m.rd.count; m.roff = 0; }
        else m.rd_eof = 1;                                      /* SS$_ENDOFFILE: the helper has finished writing */
    }
    if (!m.rd_posted && !m.rd_eof && m.roff == m.rlen) {
        m.rlen = m.roff = 0;
        if (mbx_qio(m.out_chan, IO$_READVBLK, &m.rd, m.rbuf, MSG)) m.rd_posted = 1; else m.rd_eof = 1;
    }
    if (m.wr_busy && m.wr.status) m.wr_busy = 0;
    if (m.eof_wanted && !m.eof_sent && !m.wr_busy) {
        if (mbx_qio(m.in_chan, IO$_WRITEOF, &m.wr, 0, 0)) m.wr_busy = 1;
        m.eof_sent = 1;
    }
}

int vms_scp_readable(void) { service(); return m.roff < m.rlen; }

/* Bytes from the helper; 0 when there is nothing now. */
int vms_scp_read(void *buf, unsigned int len)
{
    unsigned int n;
    service();
    n = m.rlen - m.roff;
    if (n > len) n = len;
    if (n) { memcpy(buf, m.rbuf + m.roff, n); m.roff += n; service(); }
    return (int)n;
}

int vms_scp_writeready(void) { service(); return m.active && !m.wr_busy && !m.eof_wanted; }

/* Bytes for the helper; -1 with EAGAIN while it has not read the last ones. */
int vms_scp_write(const void *buf, unsigned int len)
{
    service();
    if (m.wr_busy) { errno = EAGAIN; return -1; }
    if (m.eof_wanted) { errno = EPIPE; return -1; }
    if (len > MSG) len = MSG;
    if (!len) return 0;
    memcpy(m.wbuf, buf, len);
    if (!mbx_qio(m.in_chan, IO$_WRITEVBLK, &m.wr, m.wbuf, len)) { errno = EPIPE; return -1; }
    m.wr_busy = 1;
    return (int)len;
}

void vms_scp_eof(void)
{
    if (!m.active) return;
    m.eof_wanted = 1;
    service();
}

void vms_scp_close(void)
{
    if (!m.active) return;
    SYS$CANCEL(m.in_chan); SYS$CANCEL(m.out_chan);
    SYS$DASSGN(m.in_chan); SYS$DASSGN(m.out_chan);
    memset(&m, 0, sizeof(m));
}
