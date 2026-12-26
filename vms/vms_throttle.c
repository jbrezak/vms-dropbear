/* Rekey throttling (backlog P1-5): a client that starts key exchanges back to back makes the server do an X25519 (or ML-KEM or
 * sntrup) key exchange and an Ed25519 signature each time, on a slow CPU, and the loop is blocked while it runs.
 * Upstream Dropbear does not limit this. This file counts the KEXINITs the *client* starts (a KEXINIT that arrives when
 * we have not sent ours; the reply to a rekey we started ourselves is not counted) in a sliding window and ends the
 * connection with a DISCONNECT (vms_disconnect.c maps the message to a reason) when there are more than the burst allows.
 *
 * No upstream file is patched: Dropbear's packet table is a static array, so a copy is made on the first pass through the
 * VMS loop (vms_select calls vms_throttle_install) with the KEXINIT entry replaced by the counting wrapper.
 *
 * Defaults: 4 client-initiated rekeys in 60 seconds. A normal client rekeys after 1 GB or about an hour (OpenSSH default),
 * Paramiko's rekey tests do two or three in a few seconds. The test listener can change them with the process logicals
 * SSHD_REKEY_BURST (1 or more) and SSHD_REKEY_WINDOW (1 second or more); nothing sets them in the installed service. */
#include "../src/includes.h"
#include "../src/session.h"
#include "../src/packet.h"
#include "../src/kex.h"
#include "../src/ssh.h"
#include "../src/dbutil.h"
#include "../vms/include/vms_hooks.h"

#define MAX_BURST 32

static unsigned int burst = 4;
static long window = 60;
static time_t stamps[MAX_BURST];
static unsigned int nstamps;
static int installed;
static packettype table[32];

void vms_throttle_init(void)
{
    const char *v;
    unsigned long n;
    if ((v = getenv("SSHD_REKEY_BURST")) != NULL && *v) {
        n = strtoul(v, NULL, 10);
        if (n >= 1 && n <= MAX_BURST) { burst = (unsigned int)n; fprintf(stderr, "dropbear_sshd: %lu client rekeys allowed (SSHD_REKEY_BURST)\n", n); }
    }
    if ((v = getenv("SSHD_REKEY_WINDOW")) != NULL && *v) {
        n = strtoul(v, NULL, 10);
        if (n >= 1 && n <= 86400UL) { window = (long)n; fprintf(stderr, "dropbear_sshd: per %lu seconds (SSHD_REKEY_WINDOW)\n", n); }
    }
}

static void throttled_kexinit(void)
{
    unsigned int i, kept = 0;
    time_t now;

    if (ses.kexstate.donefirstkex && !ses.kexstate.sentkexinit) {     /* the client started this key exchange */
        now = monotonic_now();
        for (i = 0; i < nstamps; i++)                                  /* forget the ones outside the window */
            if (now - stamps[i] < window) stamps[kept++] = stamps[i];
        nstamps = kept;
        if (nstamps >= burst)
            dropbear_exit("Too many rekey requests (%u in %ld seconds)", nstamps + 1, (long)window);
        stamps[nstamps++] = now;
    }
    recv_msg_kexinit();
}

/* Called from vms_select on every pass; the first call swaps the packet table. */
void vms_throttle_install(void)
{
    int i;
    if (installed || !ses.packettypes) return;
    installed = 1;
    for (i = 0; i < 31 && ses.packettypes[i].type != 0; i++) {
        table[i] = ses.packettypes[i];
        if (table[i].type == SSH_MSG_KEXINIT) table[i].handler = throttled_kexinit;
    }
    table[i].type = 0;
    table[i].handler = NULL;
    ses.packettypes = table;
}
