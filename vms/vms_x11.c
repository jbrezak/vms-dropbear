/* X11 forwarding for the Dropbear core on VAX (doc/x11.md).
 *
 * The session's "x11-req" gives the fake MIT-MAGIC-COOKIE-1 the client expects. sshd listens on 127.0.0.1:6000+n and publishes the display string
 * ("127.0.0.1:n.s", never the cookie) in the shared logical name table SSH$X11 under the terminal's name; the user's login procedure reads it and
 * defines DECW$DISPLAY. VAX V7.3 Xlib sends its 12-byte setup request with no authorization, so the first bytes of each X11 channel are rewritten
 * into MIT-MAGIC-COOKIE-1 plus the fake cookie (48 bytes), which is what the SSH client end checks before it adds the real cookie. */
#include "../src/includes.h"
#include "../src/dbutil.h"
#include "../src/buffer.h"
#include "../src/ssh.h"
#include "../src/packet.h"
#include "../src/channel.h"
#include "../src/session.h"
#include "../src/listener.h"
#include "../vms/include/vms_hooks.h"
#include <lnmdef.h>

extern int SYS$CRELNM(), SYS$DELLNM();

struct x11_dsc { unsigned short len; unsigned char dtype, cls; char *ptr; };
struct x11_item { unsigned short len, code; void *addr; unsigned short *ret; };

#define X11_BASE 6010
#define X11_TABLE "SSH$X11"

static struct {
    struct Listener *lst;
    int port, screen, published, single, accepted, nopen;
    unsigned char cookie[16];
    char key[40], ckey[44];
    int cpub;
} x;

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* First bytes of an X11 channel: replace the authorization-less setup request. typedata is 1 until the first packet has been handled. */
/* Debug trace of the X11 byte streams: direction ('r' read from the X client, 'w' write to it), sizes and the first bytes. */
void vms_x11_trace(const struct Channel *channel, int dir, const unsigned char *b, unsigned int want, int got, int err)
{
    static int on = -1;
    char hex[200], asc[70];
    int i, n = got > 0 ? got : (int)want;
    if (on < 0) { const char *e = getenv("SSHD_X11_TRACE"); on = e && e[0] == '1'; }
    if (!on || !channel->type || strcmp(channel->type->name, "x11") != 0) return;
    if (n > 60) n = 60;
    for (i = 0; i < n; i++) { sprintf(hex + 3 * i, "%02x ", b[i]); asc[i] = (b[i] >= 32 && b[i] < 127) ? (char)b[i] : '.'; }
    hex[3 * n] = 0; asc[n] = 0;
    dropbear_log(LOG_INFO, "x11 ch%u %c %u/%d e%d: %s |%s|", channel->index, dir, want, got, got < 0 ? err : 0, hex, asc);
}

static void x11_mangle(const struct Channel *channel, const unsigned char *bytes, int *len)
{
    unsigned char *b = (unsigned char *)bytes;
    int le;
    vms_x11_trace(channel, 'r', b, (unsigned)*len, *len, 0);
    if (channel->typedata == NULL) return;
    ((struct Channel *)channel)->typedata = NULL;
    if (*len != 12 || (b[0] != 'l' && b[0] != 'B')) {
        dropbear_log(LOG_WARNING, "x11: first packet is %d bytes (expected a 12-byte setup request), passed unchanged", *len);
        return;
    }
    le = b[0] == 'l';
    if (b[6] || b[7] || b[8] || b[9]) return;           /* already carries authorization */
    if (le) { b[6] = 18; b[7] = 0; b[8] = 16; b[9] = 0; }
    else    { b[6] = 0; b[7] = 18; b[8] = 0; b[9] = 16; }
    memset(b + 12, 0, 36);
    memcpy(b + 12, "MIT-MAGIC-COOKIE-1", 18);
    memcpy(b + 32, x.cookie, 16);
    *len = 48;
}

static int x11_init(struct Channel *channel)
{
    channel->prio = DROPBEAR_PRIO_LOWDELAY;
    channel->typedata = (void *)1;
    channel->read_mangler = x11_mangle;
    return 0;
}

static void x11_cleanup_chan(const struct Channel *channel)
{
    (void)channel;
    if (x.nopen > 0) x.nopen--;
}

static const struct ChanType chan_x11 = { "x11", x11_init, NULL, NULL, NULL, x11_cleanup_chan };

#define X11_MAX_CHANNELS 16     /* DECterm opens 2; a local process opening many would exhaust the session's quotas */

/* SSHD_X11_MAX (a logical name or environment variable) overrides the limit, for testing */
static int x11_max(void)
{
    const char *e = getenv("SSHD_X11_MAX");
    int n = e ? atoi(e) : 0;
    return n > 0 ? n : X11_MAX_CHANNELS;
}

static void x11_accept(const struct Listener *listener, int sock)
{
    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);
    int fd;
    (void)listener;
    fd = accept(sock, (struct sockaddr *)&addr, &alen);
    if (fd < 0) return;
    /* The X11 listener is on loopback and rewrites the setup so any local process that connects gets the user's display: so every connection is
     * logged with its peer port, a "single connection" request (ssh -X sets it only for one-shot use) allows exactly one, and the number open
     * at once is capped. */
    if ((x.single && x.accepted >= 1) || x.nopen >= x11_max()) {
        dropbear_log(LOG_WARNING, "x11: connection from port %d refused (%s)", (int)ntohs(addr.sin_port), x.single ? "single-connection request used" : "too many open");
        close(fd);
        return;
    }
    if (!vms_xs_add(fd)) {       /* event-driven I/O (vms_io.c): an X client that stops reading cannot stall the loop */
        dropbear_log(LOG_WARNING, "x11: no I/O slot for the connection from port %d", (int)ntohs(addr.sin_port));
        close(fd);
        return;
    }
    if (send_msg_channel_open_init(fd, &chan_x11) == DROPBEAR_SUCCESS) {
        const char *ip = inet_ntoa(addr.sin_addr);
        buf_putstring(ses.writepayload, ip, strlen(ip));
        buf_putint(ses.writepayload, ntohs(addr.sin_port));
        encrypt_packet();
        x.accepted++;
        x.nopen++;
        dropbear_log(LOG_INFO, "x11: channel opened for the local connection from port %d", (int)ntohs(addr.sin_port));
    } else {
        dropbear_log(LOG_WARNING, "x11: channel open refused");
        vms_xs_release(fd);
        close(fd);
    }
}

/* Parse the rest of an x11-req (single-connection flag, protocol, hex cookie, screen) and start listening. */
int vms_x11_request(void)
{
    int single, fd = -1, port, i;
    unsigned int plen, clen;
    char *proto, *hex;
    struct sockaddr_in a;
    int ok = DROPBEAR_FAILURE;

    single = buf_getbool(ses.payload);
    proto = buf_getstring(ses.payload, &plen);
    hex = buf_getstring(ses.payload, &clen);
    x.screen = (int)buf_getint(ses.payload);
    x.single = single;
    if (x.lst || plen != 18 || strcmp(proto, "MIT-MAGIC-COOKIE-1") != 0 || clen != 32) {
        dropbear_log(LOG_WARNING, "x11-req refused (protocol %s, cookie length %u)", proto, clen);
        goto done;
    }
    for (i = 0; i < 16; i++) {
        int h = hexval(hex[2 * i]), l = hexval(hex[2 * i + 1]);
        if (h < 0 || l < 0) goto done;
        x.cookie[i] = (unsigned char)(h * 16 + l);
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) goto done;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    for (port = X11_BASE; port < X11_BASE + 200; port++) {
        a.sin_port = htons((unsigned short)port);
        if (bind(fd, (struct sockaddr *)&a, sizeof(a)) == 0) break;
        if (errno != EADDRINUSE) { port = X11_BASE + 200; break; }
    }
    if (port >= X11_BASE + 200 || listen(fd, 5) < 0) goto done;
    setnonblocking(fd);
    if (!vms_xs_listener(fd)) goto done;
    x.lst = new_listener(&fd, 1, LISTENER_TYPE_DEFAULT, NULL, x11_accept, NULL);
    if (!x.lst) { vms_xs_release(fd); goto done; }
    x.port = port;
    fd = -1;
    dropbear_log(LOG_INFO, "x11: listening on 127.0.0.1:%d (display %d.%d)", port, port - 6000, x.screen);
    ok = DROPBEAR_SUCCESS;
done:
    if (fd >= 0) close(fd);
    m_free(proto);
    m_free(hex);
    return ok;
}

/* Delete the entry for a key (ignored if there is none). Entries are written at user mode, so only the same mode deletes them. */
static void del_key(const char *key)
{
    struct x11_dsc td, nd;
    unsigned char mode = 2;
    td.len = (unsigned short)strlen(X11_TABLE); td.dtype = 14; td.cls = 1; td.ptr = X11_TABLE;
    nd.len = (unsigned short)strlen(key); nd.dtype = 14; nd.cls = 1; nd.ptr = (char *)key;
    SYS$DELLNM(&td, &nd, &mode);
}

static void del_entry(void) { del_key(x.key); }

static int put_key(const char *key, const char *value)
{
    struct x11_dsc td, nd;
    struct x11_item it[2];
    unsigned char mode = 2;
    td.len = (unsigned short)strlen(X11_TABLE); td.dtype = 14; td.cls = 1; td.ptr = X11_TABLE;
    nd.len = (unsigned short)strlen(key); nd.dtype = 14; nd.cls = 1; nd.ptr = (char *)key;
    it[0].len = (unsigned short)strlen(value); it[0].code = LNM$_STRING; it[0].addr = (void *)value; it[0].ret = 0;
    it[1].len = 0; it[1].code = 0; it[1].addr = 0; it[1].ret = 0;
    return SYS$CRELNM(0, &td, &nd, &mode, it);
}

/* "USER|client-address client-port server-address server-port" under <terminal>_C: the SYLOGIN block turns it into SSH_CLIENT and SSH_CONNECTION
 * (job logical names, like OpenSSH's environment variables). */
static void publish_conn(const char *user)
{
    struct sockaddr_in a;
    socklen_t l;
    char value[100], cip[20] = "", sip[20] = "";
    int cport = 0, sport = 0, fd = ses.sock_in, st;
    l = sizeof(a);
    if (getpeername(fd, (struct sockaddr *)&a, &l) == 0 && a.sin_family == AF_INET) { strncpy(cip, inet_ntoa(a.sin_addr), sizeof(cip) - 1); cport = ntohs(a.sin_port); }
    l = sizeof(a);
    if (getsockname(fd, (struct sockaddr *)&a, &l) == 0 && a.sin_family == AF_INET) { strncpy(sip, inet_ntoa(a.sin_addr), sizeof(sip) - 1); sport = ntohs(a.sin_port); }
    if (!cip[0]) return;
    sprintf(x.ckey, "%.38s_C", x.key);
    del_key(x.ckey);
    sprintf(value, "%.12s|%s %d %s %d", user ? user : "", cip, cport, sip, sport);
    st = put_key(x.ckey, value);
    x.cpub = (st & 1) != 0;
}

/* Publish "127.0.0.1:n.s" under the terminal's name (device like _FTA141: or _VAXEN$FTA141:). Without an x11-req, remove whatever an earlier
 * sshd that died without cleaning up left under this terminal name, so a later login on the same FTAn cannot pick up a dead display. */
void vms_x11_publish(const char *device, const char *user)
{
    char value[60];
    const char *d = device, *q;
    int st, n = 0;
    if ((q = strrchr(d, '$')) != NULL) d = q + 1;
    while (*d == '_') d++;
    for (; *d && *d != ':' && n < (int)sizeof(x.key) - 1; d++) x.key[n++] = *d;
    x.key[n] = 0;
    if (!n) return;
    del_entry();
    if (user && *user) publish_conn(user);
    if (!x.lst) return;
    /* with a known user the value is USER|display and the SYLOGIN block uses it only for that user */
    if (user && *user) sprintf(value, "%.12s|127.0.0.1:%d.%d", user, x.port - 6000, x.screen);
    else sprintf(value, "127.0.0.1:%d.%d", x.port - 6000, x.screen);
    st = put_key(x.key, value);
    x.published = (st & 1) != 0;
    dropbear_log(LOG_INFO, "x11: %s = %s in %s, status %08x", x.key, value, X11_TABLE, (unsigned)st);
}

void vms_x11_cleanup(void)
{
    if (x.cpub) { del_key(x.ckey); x.cpub = 0; }
    if (x.published) {
        del_entry();
        x.published = 0;
    }
    if (x.lst) { vms_xs_release(x.lst->socks[0]); remove_listener(x.lst); x.lst = NULL; }
    memset(x.cookie, 0, sizeof(x.cookie));
    x.accepted = 0; x.nopen = 0; x.single = 0;
}
