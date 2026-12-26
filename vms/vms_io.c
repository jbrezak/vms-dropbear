/* Event-flag socket layer for the Dropbear loop on VAX (VMS spike, step E3).
 *
 * The SSH connection is driven with $QIO on the socket's VMS channel, as proven by
 * vms/test/sock_qio_probe.c: one read and one write outstanding, completions only set
 * event flags (no ASTs on the socket side), and the loop sleeps in a single
 * SYS$WFLOR. vms_select() replaces Dropbear's select() so the same sleep can also
 * wait on other flags (the PTD session, step E4) and on the timeout.
 *
 * vms_sock_read / vms_sock_write keep Dropbear's read()/write() contract: a short
 * count, 0 at end of stream, or -1 with EAGAIN when nothing can be done now. */
#include "../src/includes.h"
#include "../src/dbutil.h"
#include <iodef.h>
#include <ioctl.h>
#include <ssdef.h>
#include "../vms/include/vms_hooks.h"
#include "../src/session.h"

extern int SYS$QIO(), SYS$CLREF(), SYS$READEF(), SYS$WFLOR(), SYS$SETIMR(), SYS$CANTIM();
extern int LIB$GET_EF(), LIB$FREE_EF();
extern int SYS$QIOW(), SYS$SETEF(), SYS$CANCEL(), LIB$WAIT();

#define RX_BYTES 16384
#define TX_BYTES 8192
#define TIMER_ID 91

typedef struct { unsigned short status, count; unsigned long info; } io_iosb;

static struct {
    int up;
    unsigned short chan;
    unsigned long efn[VMS_IO_NEFN];
    io_iosb rx_iosb, tx_iosb;
    int rx_posted, tx_busy, eof, tx_error;
    unsigned char rx[RX_BYTES], tx[TX_BYTES];
    unsigned int rx_off, rx_len;
} io;

#define EF_RX 0
#define EF_TX 1
#define EF_TIMER 2

static unsigned long bit(unsigned long efn) { return 1UL << (efn & 31); }

/* ---- The other sockets: X11 data connections and the X11 listener ----
 *
 * They are driven the same way as the SSH socket, so the loop never has to poll: each data socket has at most one $QIO read and one
 * $QIO write outstanding, whose completion ASTs set one event flag (x_efn; the IOSBs are the truth). "Readable" means bytes or the end
 * of the stream are buffered, "writable" means no write is in flight. The listener uses a read attention AST (fires when a connection
 * is pending, at once if one already is: vms/test/attn_probe.c). select() must not be used on these sockets: with an attention request
 * outstanding it fails with EBUSY. Slots are never freed, so a late completion always finds its memory. */
#define XS_SLOTS 32
#define XS_BYTES 8192

typedef struct {
    int fd;                                     /* -1: free */
    unsigned short chan;
    int listener, armed;                        /* listener: attention request outstanding */
    volatile int fired;                         /* listener: the attention AST has been delivered */
    io_iosb rx_iosb, tx_iosb;
    int rx_posted, tx_busy, eof, tx_error;
    unsigned int rx_off, rx_len;
    unsigned char rx[XS_BYTES], tx[XS_BYTES];
} xsock;

static xsock *xs[XS_SLOTS];
static unsigned long x_efn;
static int x_efn_ok;

static void x_done(int unused) { (void)unused; SYS$SETEF(x_efn); }
static void x_attn(xsock *s) { s->fired = 1; SYS$SETEF(x_efn); }

static xsock *x_find(int fd)
{
    int i;
    if (fd < 0) return NULL;
    for (i = 0; i < XS_SLOTS; i++)
        if (xs[i] && xs[i]->fd == fd) return xs[i];
    return NULL;
}

static void x_rx_post(xsock *s)
{
    int status;
    if (s->listener || s->rx_posted || s->eof || s->rx_off < s->rx_len) return;
    s->rx_off = s->rx_len = 0;
    memset(&s->rx_iosb, 0, sizeof(s->rx_iosb));
    status = SYS$QIO(0, s->chan, IO$_READVBLK, &s->rx_iosb, x_done, 0, s->rx, XS_BYTES, 0, 0, 0, 0);
    if (status & 1) s->rx_posted = 1; else s->eof = 1;
}

/* collect what has finished on one socket */
static void x_service(xsock *s)
{
    if (s->rx_posted && s->rx_iosb.status != 0) {
        s->rx_posted = 0;
        if ((s->rx_iosb.status & 1) && s->rx_iosb.count) s->rx_len = s->rx_iosb.count;
        else s->eof = 1;                        /* closed by the peer, or failed: either way the stream is over */
    }
    if (s->tx_busy && s->tx_iosb.status != 0) {
        s->tx_busy = 0;
        if (!(s->tx_iosb.status & 1)) s->tx_error = 1;
    }
    if (!s->eof) x_rx_post(s);
}

static int x_add(int fd, int listener)
{
    int i, zero = 0;
    xsock *s;
    unsigned short chan;
    if (!x_efn_ok || fd < 0) return 0;
    chan = (unsigned short)decc$get_sdc(fd);
    if (!chan) return 0;
    for (i = 0; i < XS_SLOTS; i++)
        if (!xs[i] || xs[i]->fd < 0) break;
    if (i == XS_SLOTS) return 0;
    if (!xs[i]) xs[i] = (xsock *)m_malloc(sizeof(xsock));
    s = xs[i];
    memset(s, 0, sizeof(*s));
    s->fd = fd;
    s->chan = chan;
    s->listener = listener;
    if (!listener) {
        ioctl(fd, FIONBIO, &zero);              /* a non-blocking socket completes a $QIO read at once with EWOULDBLOCK */
        x_rx_post(s);
    }
    return 1;
}

unsigned long vms_io_xefn(void) { return x_efn_ok ? x_efn : 0; }
void vms_io_wake(int unused) { x_done(unused); }

int vms_xs_add(int fd) { return x_add(fd, 0); }
int vms_xs_listener(int fd) { return x_add(fd, 1); }
int vms_xs_is(int fd) { xsock *s = x_find(fd); return s && !s->listener; }

int vms_xs_read(int fd, void *buf, unsigned int len)
{
    xsock *s = x_find(fd);
    unsigned int n;
    if (!s) { errno = EBADF; return -1; }
    x_service(s);
    n = s->rx_len - s->rx_off;
    if (n) {
        if (n > len) n = len;
        memcpy(buf, s->rx + s->rx_off, n);
        s->rx_off += n;
        x_rx_post(s);
        return (int)n;
    }
    if (s->eof) return 0;
    errno = EAGAIN;
    return -1;
}

int vms_xs_write(int fd, const void *buf, unsigned int len)
{
    xsock *s = x_find(fd);
    int status;
    if (!s) { errno = EBADF; return -1; }
    x_service(s);
    if (s->tx_error) { errno = EPIPE; return -1; }
    if (s->tx_busy) { errno = EAGAIN; return -1; }
    if (len > XS_BYTES) len = XS_BYTES;
    memcpy(s->tx, buf, len);
    memset(&s->tx_iosb, 0, sizeof(s->tx_iosb));
    status = SYS$QIO(0, s->chan, IO$_WRITEVBLK, &s->tx_iosb, x_done, 0, s->tx, len, 0, 0, 0, 0);
    if (!(status & 1)) { s->tx_error = 1; errno = EPIPE; return -1; }
    s->tx_busy = 1;
    return (int)len;
}

/* Wait a moment for a write in flight, before the socket is shut down or closed (an X client that has stopped reading loses it). */
void vms_xs_flush(int fd)
{
    xsock *s = x_find(fd);
    float tick = 0.02F;
    int i;
    if (!s || s->listener) return;
    for (i = 0; i < 50 && s->tx_busy && s->tx_iosb.status == 0; i++) LIB$WAIT(&tick);
}

/* Forget a socket; the caller closes it next. */
void vms_xs_release(int fd)
{
    xsock *s = x_find(fd);
    if (!s) return;
    vms_xs_flush(fd);
    SYS$CANCEL(s->chan);
    s->fd = -1;
}

static int x_arm(xsock *s)
{
    io_iosb iosb;
    int status;
    if (s->armed) return 1;
    s->armed = 1;
    memset(&iosb, 0, sizeof(iosb));
    status = SYS$QIOW(0, s->chan, IO$_SETMODE | IO$M_READATTN, &iosb, 0, 0, x_attn, s, 0, 0, 0, 0);
    if (!(status & 1) || !(iosb.status & 1)) { s->armed = 0; return 0; }
    return 1;
}

static int x_readable(int fd)
{
    xsock *s = x_find(fd);
    if (!s) return 0;
    if (s->listener) {
        if (s->fired) { s->fired = 0; s->armed = 0; return 1; }
        x_arm(s);                               /* a pending connection fires it at once, which ends the wait */
        return 0;
    }
    x_service(s);
    return s->rx_off < s->rx_len || s->eof;
}

static int x_writable(int fd)
{
    xsock *s = x_find(fd);
    if (!s) return 0;
    x_service(s);
    return !s->tx_busy;
}

/* Optional wake trace (process logical DBEAR_IO_TRACE): a ring of the first wakes with
 * the reason bits and the time in milliseconds, printed at exit. Used to find latency. */
#define TRACE_MAX 600
static struct { unsigned long ms; unsigned char why; } trace_log[TRACE_MAX];
static int trace_on, trace_n;
static unsigned long wakes_total, wakes_imm;
extern int SYS$GETTIM();
static unsigned long now_ms(void)
{
    unsigned long t[2];
    SYS$GETTIM(t);
    return (t[0] / 10000UL) | (t[1] << 22);     /* low 100 ns units to ms, enough for deltas */
}
void vms_trace(unsigned char tag)
{
    if (trace_on && trace_n < TRACE_MAX) { trace_log[trace_n].ms = now_ms(); trace_log[trace_n].why = tag; trace_n++; }
}
static void trace_note(unsigned char why)
{
    if (trace_on && trace_n < TRACE_MAX) { trace_log[trace_n].ms = now_ms(); trace_log[trace_n].why = why; trace_n++; }
}
static void trace_dump(void)
{
    int i;
    fprintf(stderr, "io: %lu waits, %lu immediate\n", wakes_total, wakes_imm);
    for (i = 0; i < trace_n; i++)
        if (trace_log[i].why >= 0x40) fprintf(stderr, "io %4d +%6lu ms tag %c\n", i, trace_log[i].ms - trace_log[0].ms, trace_log[i].why);
        else fprintf(stderr, "io %4d +%6lu ms why %02x\n", i, trace_log[i].ms - trace_log[0].ms, trace_log[i].why);
}

int vms_io_init(int fd)
{
    int i, status;
    memset(&io, 0, sizeof(io));
    io.chan = (unsigned short)decc$get_sdc(fd);
    if (!io.chan) return -1;
    for (i = 0; i < VMS_IO_NEFN; i++) {
        status = LIB$GET_EF(&io.efn[i]);
        if (!(status & 1)) return -1;
    }
    for (i = 1; i < VMS_IO_NEFN; i++)      /* WFLOR needs one cluster */
        if ((io.efn[i] >> 5) != (io.efn[0] >> 5)) return -1;
    x_efn_ok = (LIB$GET_EF(&x_efn) & 1) && (x_efn >> 5) == (io.efn[0] >> 5);
    io.up = 1;
    if (getenv("DBEAR_IO_TRACE")) { trace_on = 1; atexit(trace_dump); }
    return 0;
}

unsigned long vms_io_efn(int i) { return io.efn[i]; }

/* While a PTD session runs the loop wakes at least this often (seconds, 0 = off): the end of the
 * user's process is noticed by polling the terminal's reference count (sshd_pty.c). */
static int poll_secs;
void vms_io_set_poll(int secs) { poll_secs = secs; }

static void rx_post(void)
{
    unsigned int room;
    int status;
    if (!io.up || io.rx_posted || io.eof) return;
    if (io.rx_off == io.rx_len) { io.rx_off = io.rx_len = 0; }
    else if (io.rx_off > 0 && RX_BYTES - io.rx_len < 1024) {
        memmove(io.rx, io.rx + io.rx_off, io.rx_len - io.rx_off);
        io.rx_len -= io.rx_off; io.rx_off = 0;
    }
    room = RX_BYTES - io.rx_len;
    if (room == 0) return;
    memset(&io.rx_iosb, 0, sizeof(io.rx_iosb));
    status = SYS$QIO(io.efn[EF_RX], io.chan, IO$_READVBLK, &io.rx_iosb, 0, 0,
                     io.rx + io.rx_len, room, 0, 0, 0, 0);
    if (status & 1) io.rx_posted = 1; else io.eof = 1;
}

/* Collect finished transfers (flags only wake the loop; the IOSBs are the truth). */
static void service(void)
{
    if (io.rx_posted && io.rx_iosb.status != 0) {
        io.rx_posted = 0;
        if (io.rx_iosb.status & 1) {
            if (io.rx_iosb.count == 0) io.eof = 1;
            else { io.rx_len += io.rx_iosb.count; vms_trace('r'); }
        } else if (io.rx_iosb.count == EWOULDBLOCK ||
                   io.rx_iosb.count == EAGAIN) {
            /* With a connected socket in NBIO mode, QIO reports errno in
             * IOSB word 2. No bytes were transferred; retry the async read. */
            if (trace_on) fprintf(stderr, "io: read would block\n");
        } else {
            io.eof = 1;
            if (trace_on) fprintf(stderr, "io: read error %u status %04x\n",
                                  io.rx_iosb.count, io.rx_iosb.status);
        }
    }
    if (io.tx_busy && io.tx_iosb.status != 0) {
        io.tx_busy = 0;
        if (!(io.tx_iosb.status & 1)) io.tx_error = 1;
    }
}

int vms_sock_read(int fd, void *buf, unsigned int len)
{
    unsigned int n;
    (void)fd;
    service();
    if (io.rx_off < io.rx_len) {
        n = io.rx_len - io.rx_off;
        if (n > len) n = len;
        memcpy(buf, io.rx + io.rx_off, n);
        io.rx_off += n;
        rx_post();
        return (int)n;
    }
    rx_post();
    if (io.eof) return 0;
    errno = EAGAIN;
    return -1;
}

int vms_sock_write(int fd, const void *buf, unsigned int len)
{
    unsigned int n;
    int status;
    (void)fd;
    service();
    if (io.tx_error) { errno = EPIPE; return -1; }
    if (io.tx_busy) { errno = EAGAIN; return -1; }
    n = len > TX_BYTES ? TX_BYTES : len;
    memcpy(io.tx, buf, n);
    memset(&io.tx_iosb, 0, sizeof(io.tx_iosb));
    vms_trace('S');
    status = SYS$QIO(io.efn[EF_TX], io.chan, IO$_WRITEVBLK, &io.tx_iosb, 0, 0,
                     io.tx, n, 0, 0, 0, 0);
    if (!(status & 1)) { io.tx_error = 1; errno = EPIPE; return -1; }
    io.tx_busy = 1;
    return (int)n;
}

/* select() for the SSH socket plus the PTD session's virtual descriptors. Returns the
 * number of ready descriptors, 0 on timeout. Flags 3 (PTD read done) and 4 (PTD event)
 * wake the sleep; 5 and 6 belong to sshd_pty's own bounded write wait. */
int vms_select(int sock_in, int sock_out, fd_set *rd, fd_set *wr, struct timeval *tv)
{
    int want_r, want_w, want_vr, want_vw, r_ready = 0, w_ready = 0, vr_ready = 0, vw_ready = 0;
    int other_w_ready = 0;
    int timed = 0, timer_set = 0, i, n;
    unsigned long mask, state, delta[2];
    fd_set other_write, xr, xready, xw, xwready, evr, evw, evready, evwready;
    struct timeval xtv;
    int any_x = 0, x_ready = 0, any_ev = 0, ev_ready = 0;

    if (tv && poll_secs && tv->tv_sec >= poll_secs) { tv->tv_sec = poll_secs; tv->tv_usec = 0; }
    if (ses.isserver) vms_throttle_install();        /* server-only rekey packet-table wrapper */
    /* Before the client connection callback, no socket QIO layer is installed.
     * TCP/IP Services documents O_NONBLOCK connect completion through select(). */
    if (!io.up && !ses.isserver && ses.conn_pending.first)
        return select(ses.maxfd + 1, rd, wr, NULL, tv);
    /* Other real descriptors: the X11 listener and data sockets are event driven (above). Anything else, in practice only a socket that is
     * still connecting (the client reaching its X server), is polled with select(), and while one exists the sleep is capped at 20 ms. */
    FD_ZERO(&xr); FD_ZERO(&xready); FD_ZERO(&xw); FD_ZERO(&xwready);
    FD_ZERO(&evr); FD_ZERO(&evw); FD_ZERO(&evready); FD_ZERO(&evwready);
    if (rd) {
        for (i = 0; i <= ses.maxfd; i++)
            if (i != sock_in && FD_ISSET(i, rd) && !vms_vfd_is(i)) {
                if (x_find(i)) { FD_SET(i, &evr); any_ev = 1; }
                else { FD_SET(i, &xr); any_x = 1; }
            }
    }
    /* A connecting socket is polled for writability too: treating it as always writable would spin the loop. */
    if (wr) {
        for (i = 0; i <= ses.maxfd; i++)
            if (i != sock_out && FD_ISSET(i, wr) && !vms_vfd_is(i)) {
                int ty; socklen_t tl = sizeof(ty);
                if (x_find(i)) { FD_SET(i, &evw); any_ev = 1; }
                else if (getsockopt(i, SOL_SOCKET, SO_TYPE, (char *)&ty, &tl) == 0) { FD_SET(i, &xw); any_x = 1; }
            }
    }
    if (any_x && (!tv || tv->tv_sec > 0 || tv->tv_usec > 20000)) { xtv.tv_sec = 0; xtv.tv_usec = 20000; tv = &xtv; }
    want_r = rd && sock_in >= 0 && FD_ISSET(sock_in, rd);
    want_w = wr && sock_out >= 0 && FD_ISSET(sock_out, wr);
    want_vr = rd && FD_ISSET(VMS_VFD_RD, rd);       /* session output available */
    want_vw = wr && FD_ISSET(VMS_VFD_WR, wr);       /* session input: always writable */
    FD_ZERO(&other_write);
    if (wr) {
        /* Ordinary output descriptors (notably SYS$OUTPUT/SYS$ERROR for
         * non-PTY exec) are ready for writing. Preserve them across the
         * event-flag wait; only socket readiness comes from QIO completions. */
        for (i = 0; i <= ses.maxfd; i++) {
            if (i != sock_out && FD_ISSET(i, wr) && !vms_vfd_is(i) && !FD_ISSET(i, &xw) && !FD_ISSET(i, &evw)) {
                FD_SET(i, &other_write);
                other_w_ready = 1;
            }
        }
    }
    service();
    rx_post();
    for (;;) {
        x_ready = 0;
        if (any_x) {
            struct timeval z;
            z.tv_sec = 0; z.tv_usec = 0;
            xready = xr; xwready = xw;
            x_ready = select(ses.maxfd + 1, &xready, &xwready, NULL, &z);
            if (x_ready < 0) { if (trace_on) fprintf(stderr, "io: x select errno %d\n", errno); x_ready = 0; FD_ZERO(&xready); FD_ZERO(&xwready); }
        }
        ev_ready = 0;
        if (any_ev) {
            FD_ZERO(&evready); FD_ZERO(&evwready);
            for (i = 0; i <= ses.maxfd; i++) {
                if (FD_ISSET(i, &evr) && x_readable(i)) { FD_SET(i, &evready); ev_ready++; }
                if (FD_ISSET(i, &evw) && x_writable(i)) { FD_SET(i, &evwready); ev_ready++; }
            }
        }
        r_ready = want_r && (io.rx_off < io.rx_len || io.eof);
        w_ready = want_w && !io.tx_busy;
        vr_ready = want_vr && vms_vfd_ready(VMS_VFD_RD, 0);
        vw_ready = want_vw && vms_vfd_ready(VMS_VFD_WR, 1);
        if (r_ready || w_ready || other_w_ready || vr_ready || vw_ready || x_ready || ev_ready || timed) { if (!timed) wakes_imm++; break; }
        if (tv && tv->tv_sec == 0 && tv->tv_usec == 0) break;      /* poll */
        mask = 0;
        if (io.rx_posted) mask |= bit(io.efn[EF_RX]);
        if (io.tx_busy) mask |= bit(io.efn[EF_TX]);
        mask |= bit(io.efn[3]) | bit(io.efn[4]);                  /* PTD read done, PTD event */
        if (any_ev || vms_scp_active()) mask |= bit(x_efn);
        if (tv) {
            delta[0] = (unsigned long)(-((long)tv->tv_sec * 10000000L + (long)tv->tv_usec * 10L));
            delta[1] = 0xFFFFFFFFUL;
            SYS$CLREF(io.efn[EF_TIMER]);
            SYS$SETIMR(io.efn[EF_TIMER], delta, 0, TIMER_ID, 0);
            timer_set = 1;
            mask |= bit(io.efn[EF_TIMER]);
        }
        if (!mask) break;                                           /* nothing could wake us */
        SYS$WFLOR(io.efn[0], mask);
        SYS$READEF(io.efn[0], &state);
        state &= mask;
        wakes_total++;
        if (trace_on) {
            unsigned char why = 0;
            if (state & bit(io.efn[EF_RX])) why |= 1;
            if (state & bit(io.efn[EF_TX])) why |= 2;
            if (state & bit(io.efn[3])) why |= 4;
            if (state & bit(io.efn[4])) why |= 8;
            if (state & bit(io.efn[EF_TIMER])) why |= 16;
            trace_note(why);
        }
        for (i = 0; i < VMS_IO_NEFN; i++)
            if (state & bit(io.efn[i])) SYS$CLREF(io.efn[i]);       /* clear before servicing */
        if ((any_ev || vms_scp_active()) && (state & bit(x_efn))) SYS$CLREF(x_efn);
        if (timer_set) { SYS$CANTIM(TIMER_ID, 0); timer_set = 0; }
        if (tv && (state & bit(io.efn[EF_TIMER]))) timed = 1;
        if (state & bit(io.efn[4])) timed = 1;     /* PTD event (read start/end, characteristics changed): run the loop handler */
        service();
        rx_post();
    }
    n = 0;
    if (rd) {
        FD_ZERO(rd);
        if (r_ready) { FD_SET(sock_in, rd); n++; }
        if (vr_ready) { FD_SET(VMS_VFD_RD, rd); n++; }
        for (i = 0; (x_ready || ev_ready) && i <= ses.maxfd; i++)
            if ((x_ready && FD_ISSET(i, &xready)) || (ev_ready && FD_ISSET(i, &evready))) { FD_SET(i, rd); n++; }
    }
    if (wr) {
        FD_ZERO(wr);
        for (i = 0; i <= ses.maxfd; i++)
            if (FD_ISSET(i, &other_write) || (x_ready && FD_ISSET(i, &xwready)) || (ev_ready && FD_ISSET(i, &evwready))) { FD_SET(i, wr); n++; }
        if (w_ready) { FD_SET(sock_out, wr); n++; }
        if (vw_ready) { FD_SET(VMS_VFD_WR, wr); n++; }
    }
    return n;
}

/* Wait (at most secs seconds) until the write in flight has completed, so a last packet is
 * on the wire before the process exits (rundown would cancel it). Returns 1 when the
 * socket's write side is idle, 0 on timeout or if the layer is not up. */
int vms_io_drain(int secs)
{
    unsigned long mask, state, delta[2];
    int timer_set = 0;
    if (!io.up) return 0;
    service();
    if (!io.tx_busy) return 1;
    delta[0] = (unsigned long)(-((long)secs * 10000000L));
    delta[1] = 0xFFFFFFFFUL;
    SYS$CLREF(io.efn[EF_TIMER]);
    SYS$SETIMR(io.efn[EF_TIMER], delta, 0, TIMER_ID, 0);
    timer_set = 1;
    mask = bit(io.efn[EF_TX]) | bit(io.efn[EF_TIMER]);
    while (io.tx_busy) {
        SYS$WFLOR(io.efn[0], mask);
        SYS$READEF(io.efn[0], &state);
        state &= mask;
        SYS$CLREF(io.efn[EF_TX]);                   /* clear before servicing: the IOSB is the truth */
        service();
        if (io.tx_busy && (state & bit(io.efn[EF_TIMER]))) break;
    }
    if (timer_set) SYS$CANTIM(TIMER_ID, 0);
    return !io.tx_busy;
}

/* Rekey thresholds (see localoptions.h). Defaults are upstream's; the logicals below can only
 * lower them, and not below a floor that keeps a hostile value from making the server rekey
 * continuously. */
unsigned int vms_rekey_data = 1U << 30;
long vms_rekey_timeout = 3600L * 8;

void vms_rekey_init(void)
{
    const char *v;
    unsigned long n;
    if ((v = getenv("SSHD_REKEY_BYTES")) != NULL && *v) {
        n = strtoul(v, NULL, 10);
        if (n >= 4096UL && n < (1UL << 30)) {
            vms_rekey_data = (unsigned int)n;
            fprintf(stderr, "dropbear_sshd: rekey after %lu bytes (SSHD_REKEY_BYTES)\n", n);
        }
    }
    if ((v = getenv("SSHD_REKEY_SECONDS")) != NULL && *v) {
        n = strtoul(v, NULL, 10);
        if (n >= 5UL && n < 3600UL * 8) {
            vms_rekey_timeout = (long)n;
            fprintf(stderr, "dropbear_sshd: rekey after %lu seconds (SSHD_REKEY_SECONDS)\n", n);
        }
    }
}
