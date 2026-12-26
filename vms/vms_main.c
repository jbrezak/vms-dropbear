/* Entry point of the Dropbear-engine SSH server on VAX (VMS spike, steps E2/E3).
 *
 *   dropbear_sshd [host-seed-file [port [bind-address]]]
 *
 * Mirrors vms/sshd/sshd.c: a one-connection listener (default port 2223) or, with the
 * process logical SSHD_AUX_SERVICE=1, the TCP/IP auxiliary-server socket. The host key
 * comes from the seed file (SSHD_HOST_SEED), randomness from the entropy pool file
 * (SSHD_ENTROPY_SOURCE, see vms/sshd/sshd_pool.h). SSH "none" authentication is
 * allowed only in the anonymous/LOGINOUT test modes (SSHD_TEST_ANON_PTY=1 or
 * SSHD_TEST_LOGINOUT=1). */
#include "../src/includes.h"
#include "../src/dbutil.h"
#include "../src/session.h"
#include "../src/runopts.h"
#include "../src/dbrandom.h"
#include "../src/netio.h"
#include "../src/crypto_desc.h"
#include "../vms/include/vms_hooks.h"
#include "../vms/sshd/sshd_pool.h"
#include "../vms/sshd/sshd_vms_entropy.h"

static void load_vms_banner(void);

/* ---- hooks ---- */

int vms_entropy_draw(unsigned char out[44])
{
    const char *name = getenv("SSHD_ENTROPY_SOURCE");
    if (!name || !*name) return -1;
    if (sshd_pool_draw(name, out) != 0) return -1;
    sshd_vms_mix_entropy(out);
    sshd_vms_mix_system_state(out);          /* uniqueness per connection: OpenSSL-style counters, about 0.1 s, not credited */
    return 0;
}

int vms_auth_none_allowed(void)
{
    /* "none" only for the lab: SSHD_ALLOW_NONE=1 (or the older test switches). An installed service authenticates with a VMS password or a key. */
    const char *a = getenv("SSHD_TEST_ANON_PTY");
    const char *l = getenv("SSHD_TEST_LOGINOUT");
    const char *n = getenv("SSHD_ALLOW_NONE");
    return (a && a[0] == '1') || (l && l[0] == '1') || (n && n[0] == '1');
}

/* ---- startup ---- */

extern void dropbear_vms_algos_init(void);
extern void vms_dropbear_exit(int exitcode, const char *format, va_list param);   /* vms_algos.c: the coin source of ML-KEM and sntrup761 */

static void setup(const char *seedpath)
{
    char *args[8];
    int n = 0;
    _dropbear_exit = vms_dropbear_exit;   /* svr_dropbear_exit, after a DISCONNECT with a reason (vms_disconnect.c) */
    _dropbear_log = svr_dropbear_log;
    vms_priv_init();                  /* IMPERSONATE and SYSPRV off until an authentication or launch window opens them */
    args[n++] = "dropbear_sshd";
    args[n++] = "-i";                 /* one connection on an inherited socket */
    args[n++] = "-E";                 /* log to stderr (the service log) */
    args[n++] = "-r";
    args[n++] = (char *)seedpath;
    args[n] = NULL;
    svr_getopts(n, args);
    load_vms_banner();
    crypto_init();
    load_all_hostkeys();
    seedrandom();
    dropbear_vms_algos_init();
    vms_rekey_init();
    vms_throttle_init();
}

/* The system's login announcement as the SSH authentication banner (SSH_MSG_USERAUTH_BANNER, shown by the client before it asks for a password).
 * The text is SYS$ANNOUNCE: either the text itself or the name of a file; SSHD_BANNER (a logical name) replaces it, and the value NONE turns the
 * banner off. Lines end with CR LF on the wire. */
static void load_vms_banner(void)
{
    const char *v = getenv("SSHD_BANNER");
    char text[4096];
    unsigned int n = 0, i;
    int is_file = 0;
    FILE *f;
    if (svr_opts.banner) return;                       /* -b given */
    if (!v || !*v) v = getenv("SYS$ANNOUNCE");
    if (!v || !*v || strcasecmp(v, "NONE") == 0) return;
    if (*v == '@') { v++; is_file = 1; }
    else if (!strchr(v, ' ') && strchr(v, ':') && (f = fopen(v, "r")) != NULL) { fclose(f); is_file = 1; }
    if (is_file) {
        if ((f = fopen(v, "r")) == NULL) { dropbear_log(LOG_WARNING, "banner file '%s' cannot be opened", v); return; }
        n = (unsigned int)fread(text, 1, sizeof(text) - 2, f);
        fclose(f);
    } else {
        n = (unsigned int)strlen(v);
        if (n > sizeof(text) - 2) n = sizeof(text) - 2;
        memcpy(text, v, n);
    }
    while (n && (text[n - 1] == '\n' || text[n - 1] == '\r' || text[n - 1] == ' ')) n--;
    if (!n) return;
    svr_opts.banner = buf_new(2 * n + 4);
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)text[i];
        if (c == '\r') continue;
        if (c == '\n') buf_putbytes(svr_opts.banner, (const unsigned char *)"\r\n", 2);
        else buf_putbytes(svr_opts.banner, &c, 1);
    }
    buf_putbytes(svr_opts.banner, (const unsigned char *)"\r\n", 2);
    buf_setpos(svr_opts.banner, 0);
}

/* TCP_NODELAY on the connection, checked and reported (Dropbear's own call ignores errors). */
static void nodelay(int fd)
{
    int one = 1;
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one)))
        fprintf(stderr, "dropbear_sshd: TCP_NODELAY not set (errno %d)\n", errno);
    else
        fprintf(stderr, "dropbear_sshd: TCP_NODELAY set (option %d)\n", (int)TCP_NODELAY);
}

int main(int argc, char **argv)
{
    int listener, client, one = 1;
    unsigned long port = 2223;
    char *end;
    struct sockaddr_in a;
    const char *seedpath = argc >= 2 ? argv[1] : getenv("SSHD_HOST_SEED");
    const char *aux = getenv("SSHD_AUX_SERVICE");

    if (!seedpath || !*seedpath || argc > 4) {
        fprintf(stderr, "usage: dropbear_sshd host-seed-file [port [bind-address]]\n");
        return 2;
    }
    setup(seedpath);

    if (aux && strcmp(aux, "1") == 0) {
        client = socket(TCPIP$C_AUXS, SOCK_STREAM, 0);
        if (client < 0) { perror("auxiliary socket"); return 1; }
        printf("dropbear_sshd accepted auxiliary socket\n");
        fflush(stdout);
        nodelay(client);
        if (vms_io_init(client)) { fprintf(stderr, "event flag setup failed\n"); return 1; }
        svr_session(client, -1);              /* does not return */
        return 0;
    }
    if (argc >= 3) {
        port = strtoul(argv[2], &end, 10);
        if (*end || !port || port > 65535) return 2;
    }
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    a.sin_addr.s_addr = inet_addr(argc == 4 ? argv[3] : "0.0.0.0");
    if (a.sin_addr.s_addr == (unsigned long)INADDR_NONE) return 2;
    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) { perror("socket"); return 1; }
    (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    if (bind(listener, (struct sockaddr *)&a, sizeof(a)) || listen(listener, 1)) {
        perror("bind/listen"); close(listener); return 1;
    }
    printf("dropbear_sshd listening on port %lu\n", port);
    fflush(stdout);
    client = accept(listener, 0, 0);
    if (client < 0) { perror("accept"); close(listener); return 1; }
    close(listener);
    nodelay(client);
    if (vms_io_init(client)) { fprintf(stderr, "event flag setup failed\n"); return 1; }
    svr_session(client, -1);                  /* does not return */
    return 0;
}
