/* VMS client compatibility entry points. */
#include "../src/includes.h"
#include "../vms/include/vms_hooks.h"
#include "../vms/sshd/sshd_pool.h"
#include "../vms/sshd/sshd_vms_entropy.h"
#include <iodef.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>

extern int SYS$ASSIGN(), SYS$QIOW(), SYS$DASSGN();

static struct {
    unsigned short length;
    unsigned char dtype, class_;
    char *pointer;
} command_dsc = { 11, 14, 1, "SYS$COMMAND" };
static unsigned long input_terminators[2] = { 0, 0 };

/* DEC C has no getpass(). Read a bounded password without echo from the
 * user's command terminal, then restore normal line presentation. */
char *getpass(const char *prompt)
{
    static char password[256];
    unsigned short channel, iosb[4];
    unsigned short length = 0;
    unsigned char ch;
    unsigned long status;
    int overflow = 0;

    status = SYS$ASSIGN(&command_dsc, &channel, 0, 0);
    if (!(status & 1)) return NULL;
    if (prompt && *prompt) {
        status = SYS$QIOW(2, channel, IO$_WRITEVBLK, iosb, 0, 0,
                          (char *)prompt, strlen(prompt), 0, 0, 0, 0);
        if (!(status & 1) || !(iosb[0] & 1)) goto failed;
    }

    for (;;) {
        status = SYS$QIOW(2, channel,
                          IO$_READVBLK | IO$M_NOECHO | IO$M_NOFILTR,
                          iosb, 0, 0, &ch, 1, 0, input_terminators, 0, 0);
        if (!(status & 1) || !(iosb[0] & 1)) goto failed;
        if (iosb[1] == 0) continue;
        if (ch == '\r' || ch == '\n') break;
        if (!overflow && length < sizeof(password) - 1) {
            password[length++] = (char)ch;
        } else {
            overflow = 1;
        }
    }

    password[length] = '\0';
    (void)SYS$QIOW(2, channel, IO$_WRITEVBLK, iosb, 0, 0,
                   "\r\n", 2, 0, 0, 0, 0);
    (void)SYS$DASSGN(channel);
    if (overflow) {
        memset(password, 0, sizeof(password));
        return NULL;
    }
    return password;

failed:
    (void)SYS$DASSGN(channel);
    memset(password, 0, sizeof(password));
    return NULL;
}

/* Per-user client files live in SYS$LOGIN:[.SSH] (the directory sshd reads AUTHORIZED_KEYS from): KNOWN_HOSTS, CONFIG, ID_ED25519 and
 * ID_ED25519.PUB, RANDOM.DAT. The logical name SSH_CONFIG, if it names a directory, replaces SYS$LOGIN:[.SSH]. Returns a malloc'd path;
 * the directory is created on demand (owner only) when it is the default one. */
char *vms_ssh_file(const char *name)
{
    const char *dir = getenv("SSH_CONFIG");
    const char *login;
    char d[256], *path;
    if (dir && *dir) {
        size_t n = strlen(dir);
        path = malloc(n + strlen(name) + 2);
        if (!path) return NULL;
        strcpy(path, dir);
        if (dir[n - 1] != ':' && dir[n - 1] != ']') strcat(path, ":");   /* a logical name without its colon */
        strcat(path, name);
        return path;
    }
    login = getenv("SYS$LOGIN");                       /* e.g. DUA0:[JOHN] */
    if (login && *login && login[strlen(login) - 1] == ']' && strlen(login) < sizeof(d) - 8) {
        strcpy(d, login);
        d[strlen(d) - 1] = 0;
        strcat(d, ".SSH]");
        (void)mkdir(d, 0700);                          /* EEXIST is the normal case */
        path = malloc(strlen(d) + strlen(name) + 1);
        if (!path) return NULL;
        strcpy(path, d);
        strcat(path, name);
        return path;
    }
    path = malloc(strlen(name) + 24);                  /* no usable SYS$LOGIN: fall back to the logical name */
    if (!path) return NULL;
    strcpy(path, "SYS$LOGIN:[.SSH]");
    strcat(path, name);
    return path;
}

/* The VMS client must not borrow the server's entropy pool. Implemented in
 * the entropy milestone; fail closed until the per-user pool exists. */
int vms_entropy_draw(unsigned char out[44])        /* milestone 2: the per-user pool and first-run seeding */
{
    const char *path = getenv("SSH_RANDOM");
    char *dflt = NULL;
    int rc;
    if (!path || !*path) path = dflt = vms_ssh_file("RANDOM.DAT");
    rc = path ? sshd_pool_draw(path, out) : -1;
    free(dflt);
    if (rc != 0) return -1;
    sshd_vms_mix_entropy(out);
    sshd_vms_mix_system_state(out);
    return 0;
}

/* strtok_r (not in DEC C V7.3): the usual re-entrant tokenizer, used by the client's configuration file reader. (Here, not in vms_compat.c: that module pulls in server symbols the client does not have.) */
char *strtok_r(char *str, const char *delim, char **saveptr)
{
    char *start;
    if (str == NULL) str = *saveptr;
    if (str == NULL) return NULL;
    str += strspn(str, delim);
    if (*str == '\0') { *saveptr = NULL; return NULL; }
    start = str;
    str += strcspn(str, delim);
    if (*str) { *str = '\0'; *saveptr = str + 1; }
    else *saveptr = NULL;
    return start;
}

/* common-session.c's fill_passwd (server only, but compiled into the shared objects) calls this; the client never does. Defined here so the linker
 * does not pull vms_auth.c, and with it the whole server authentication, out of the library. */
int vms_username_ok(const char *in, char *out, size_t cap)
{
    (void)in; (void)out; (void)cap;
    return -1;
}

/* vms_io.c (shared with the client) asks whether an scp transfer is running; only the server has one. Defined here so the linker does not pull
 * vms_scpsrv.c, and through it vms_auth.c and the server's authentication, into the client. */
int vms_scp_active(void)
{
    return 0;
}

/* DCL exit status of the SSH command. exit(n) in DEC C makes 0 and 1 both "success", so a remote exit status of 1 would look like success.
 * Instead: success is SS$_NORMAL; anything else is a user-defined condition with the message text suppressed (STS$M_INHIB_MSG), facility
 * %X0FD, so DCL's $SEVERITY and $STATUS tell them apart:
 *   remote command or shell ended with status n (1..4095):  severity ERROR (2), n in the message number:  n = ($STATUS .AND. %X7FF8) / 8
 *   the connection or authentication failed locally:        severity FATAL (4), message number 0
 * (the customer bit %X8000 is set; the code n sits in bits 3 to 14). */
int vms_cli_exit_status(int code, int remote)
{
    if (remote) {
        if (code == 0) return 1;
        return 0x10000000 | 0x00FD0000 | 0x8000 | ((code & 0xFFF) << 3) | 2;
    }
    if (code == 0) return 1;
    return 0x10000000 | 0x00FD0000 | 0x8000 | 4;
}
