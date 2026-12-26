/* X11 forwarding, client end (doc/x11.md section 11).
 *
 * "SSH /X11 host" (the -X option) sends an x11-req with a fresh random fake MIT-MAGIC-COOKIE-1. When an X program on the far side connects,
 * the server opens an "x11" channel to us; we connect to the display named by DECW$DISPLAY (host:n.s, TCP port 6000+n) and relay.
 * The first bytes of each channel are the X client's setup request: its cookie must be the fake one (otherwise the connection is refused),
 * and it is replaced by the real cookie, or removed. The real cookie comes from the logical name SSH_X11_COOKIE (32 hex digits) when the
 * display needs one; VAX V7.3 has no xauth, and the usual display here is the loopback listener of our own sshd (an "ssh -Y" session
 * from a workstation), which adds the workstation's cookie itself when the setup request carries none. A local X server on this machine
 * is a display like any other: DECW$DISPLAY "127.0.0.1:0" reaches it if it listens on TCP. */
#include "../src/includes.h"
#include "../src/dbutil.h"
#include "../src/buffer.h"
#include "../src/ssh.h"
#include "../src/packet.h"
#include "../src/channel.h"
#include "../src/session.h"
#include "../src/runopts.h"
#include "../src/netio.h"
#include "../src/dbrandom.h"
#include "../vms/include/vms_hooks.h"
#include <starlet.h>
#include <lnmdef.h>
#include <dvidef.h>
#include <jpidef.h>
#include <descrip.h>

static unsigned char fake_cookie[16], real_cookie[16];
static char fake_hex[33];
static int have_real, requested;
static char dhost[256];
static int dport, dscreen;

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}


/* DECW$DISPLAY set by "SET DISPLAY/CREATE" is a device (_WSA70:), not host:n.s. The sshd's own login block does that and keeps the real
 * address in the name table SSH$X11 under this terminal's name (see SSH_X11_SETUP.COM); read it the same way, for the same user. */
static int wsa_name(const char *d)
{
    if (*d == '_') d++;
    if (strncasecmp(d, "WSA", 3) != 0) return 0;
    d += 3;
    if (!*d) return 0;
    while (*d >= '0' && *d <= '9') d++;
    return *d == ':' && d[1] == 0;
}

static const char *table_display(char *out, size_t cap)
{
    struct { unsigned short len, code; void *addr; unsigned short *ret; } it[2];
    char dev[80], user[16], val[256], key[80], *p, *bar;
    unsigned short dl = 0, ul = 0, vl = 0;
    struct dsc { unsigned short length; unsigned char dtype, class_; char *pointer; } tab, nm, cmd;
    int st;
    char scmd[] = "SYS$COMMAND";
    char tname[] = "SSH$X11";
    memset(dev, 0, sizeof(dev)); memset(user, 0, sizeof(user));
    cmd.length = (unsigned short)strlen(scmd); cmd.dtype = 14; cmd.class_ = 1; cmd.pointer = scmd;
    it[0].len = sizeof(dev) - 1; it[0].code = DVI$_DEVNAM; it[0].addr = dev; it[0].ret = &dl;
    it[1].len = 0; it[1].code = 0; it[1].addr = 0; it[1].ret = 0;
    st = sys$getdviw(0, 0, &cmd, it, 0, 0, 0, 0);
    if (!(st & 1)) return "cannot find this terminal's name";
    dev[dl] = 0;
    it[0].len = sizeof(user) - 1; it[0].code = JPI$_USERNAME; it[0].addr = user; it[0].ret = &ul;
    st = sys$getjpiw(0, 0, 0, it, 0, 0, 0);
    if (!(st & 1)) return "cannot find the user name";
    user[ul] = 0;
    while (ul > 0 && user[ul - 1] == ' ') user[--ul] = 0;
    for (p = dev; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32;
    p = dev;
    if ((bar = strchr(p, '$')) != NULL) p = bar + 1;     /* "BG$..." style: the part after the dollar sign, as the login block does */
    if (*p == '_') p++;
    strncpy(key, p, sizeof(key) - 1); key[sizeof(key) - 1] = 0;
    { char *c = strchr(key, ':'); if (c) *c = 0; }
    tab.length = (unsigned short)strlen(tname); tab.dtype = 14; tab.class_ = 1; tab.pointer = tname;
    nm.length = (unsigned short)strlen(key); nm.dtype = 14; nm.class_ = 1; nm.pointer = key;
    it[0].len = sizeof(val) - 1; it[0].code = LNM$_STRING; it[0].addr = val; it[0].ret = &vl;
    st = sys$trnlnm(0, &tab, &nm, 0, it);
    if (!(st & 1)) return "no display recorded for this terminal in SSH$X11 (not an ssh -X or -Y session)";
    val[vl] = 0;
    if ((bar = strchr(val, '|')) != NULL) {
        *bar = 0;
        if (strcasecmp(val, user) != 0) return "the display recorded for this terminal belongs to another user";
        memmove(val, bar + 1, strlen(bar + 1) + 1);
    }
    strncpy(out, val, cap - 1); out[cap - 1] = 0;
    return NULL;
}

/* DECW$DISPLAY "host:n[.s]" -> host, 6000+n, s. Not supported: DECnet ("node::n"), local transports ("WSA0:", "LOCAL:0", ":0"). */
static const char *parse_display(void)
{
    const char *d = getenv("SSH_X11_DISPLAY");        /* explicit override: host:n[.s] */
    char tbl[256];
    const char *colon, *p;
    size_t hl;
    int n = 0, s = 0;
    if (!d || !*d) d = getenv("DECW$DISPLAY");
    if (!d || !*d) d = getenv("DISPLAY");
    if (!d || !*d) return "DECW$DISPLAY is not defined";
    if (wsa_name(d)) {
        const char *why = table_display(tbl, sizeof(tbl));
        if (why) return why;
        d = tbl;
    }
    colon = strrchr(d, ':');
    if (!colon || colon == d) return "DECW$DISPLAY names no TCP host (local display)";
    if (colon > d && colon[-1] == ':') return "DECW$DISPLAY is a DECnet display, not supported";
    hl = (size_t)(colon - d);
    if (hl >= sizeof(dhost)) return "DECW$DISPLAY host name too long";
    if (hl == 5 && strncasecmp(d, "LOCAL", 5) == 0) return "DECW$DISPLAY names no TCP host (local display)";
    p = colon + 1;
    if (*p < '0' || *p > '9') return "DECW$DISPLAY has no display number";
    while (*p >= '0' && *p <= '9') n = n * 10 + (*p++ - '0');
    if (*p == '.') { p++; while (*p >= '0' && *p <= '9') s = s * 10 + (*p++ - '0'); }
    memcpy(dhost, d, hl); dhost[hl] = 0;
    dport = 6000 + n;
    dscreen = s;
    return NULL;
}

void vms_cli_x11_request(const struct Channel *channel)
{
    const char *why = parse_display();
    const char *e;
    int i;
    if (why) {
        dropbear_log(LOG_WARNING, "X11 forwarding not requested: %s", why);
        return;
    }
    genrandom(fake_cookie, sizeof(fake_cookie));
    for (i = 0; i < 16; i++) sprintf(fake_hex + 2 * i, "%02x", fake_cookie[i]);
    e = getenv("SSH_X11_COOKIE");
    if (e && strlen(e) == 32) {
        for (i = 0; i < 16; i++) {
            int h = hexval(e[2 * i]), l = hexval(e[2 * i + 1]);
            if (h < 0 || l < 0) break;
            real_cookie[i] = (unsigned char)(h * 16 + l);
        }
        have_real = (i == 16);
    }
    start_send_channel_request(channel, "x11-req");
    buf_putbyte(ses.writepayload, 0);                      /* no reply wanted */
    buf_putbyte(ses.writepayload, 0);                      /* not single-connection */
    buf_putstring(ses.writepayload, "MIT-MAGIC-COOKIE-1", 18);
    buf_putstring(ses.writepayload, fake_hex, 32);
    buf_putint(ses.writepayload, (unsigned int)dscreen);
    encrypt_packet();
    requested = 1;
}

#define PAD4(n) (((n) + 3) & ~3)

/* The first data of a channel is the X client's setup request: check the fake cookie and swap in the real one (or none). */
static void x11_in(const struct Channel *channel, unsigned char *b, int *len)
{
    int le, nlen, dlen, total, trailing;
    if (channel->typedata == NULL) return;
    ((struct Channel *)channel)->typedata = NULL;
    if (*len < 12 || (b[0] != 'l' && b[0] != 'B')) goto refuse;
    le = b[0] == 'l';
    nlen = le ? (b[6] | (b[7] << 8)) : ((b[6] << 8) | b[7]);
    dlen = le ? (b[8] | (b[9] << 8)) : ((b[8] << 8) | b[9]);
    total = 12 + PAD4(nlen) + PAD4(dlen);
    if (*len < total) goto refuse;
    if (nlen != 18 || memcmp(b + 12, "MIT-MAGIC-COOKIE-1", 18) != 0 || dlen != 16 ||
        memcmp(b + 12 + PAD4(nlen), fake_cookie, 16) != 0) goto refuse;
    if (have_real) {
        memcpy(b + 12 + PAD4(nlen), real_cookie, 16);
        return;
    }
    trailing = *len - total;
    b[6] = b[7] = b[8] = b[9] = 0;
    memmove(b + 12, b + total, (size_t)trailing);
    *len = 12 + trailing;
    return;
refuse:
    dropbear_log(LOG_WARNING, "x11: connection refused (no valid authorization cookie)");
    *len = -1;
}

static int x11_open(struct Channel *channel)
{
    char *orig;
    unsigned int origport;
    char portstring[16];
    orig = buf_getstring(ses.payload, NULL);
    origport = buf_getint(ses.payload);
    (void)origport;
    m_free(orig);
    if (!requested) {
        dropbear_log(LOG_WARNING, "x11: server opened a channel we did not ask for, refused");
        return SSH_OPEN_ADMINISTRATIVELY_PROHIBITED;
    }
    channel->typedata = (void *)1;
    channel->write_mangler = x11_in;
    snprintf(portstring, sizeof(portstring), "%d", dport);
    channel->conn_pending = connect_remote(dhost, portstring, channel_connect_done, channel, NULL, NULL, DROPBEAR_PRIO_LOWDELAY);
    return SSH_OPEN_IN_PROGRESS;
}

const struct ChanType vms_cli_chan_x11 = { "x11", x11_open, NULL, NULL, NULL, NULL };
