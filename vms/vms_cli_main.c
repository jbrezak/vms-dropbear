/* SSH.EXE entry point for OpenVMS.
 *
 * Two ways in. As the DCL verb SSH (vms/SSH.CLD) the command line is read with CLI$PRESENT and CLI$GET_VALUE and turned into
 * the argument vector that upstream's own parser (cli_getopts) expects, so no upstream parsing code changes. As a foreign command
 * (SSH :== $SSH.EXE, arguments as Dropbear's dbclient takes them, lowercased by DCL) the arguments are passed on unchanged: the tests use that. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <descrip.h>
#include <climsgdef.h>

extern int cli_main(int argc, char **argv);
extern void dropbear_vms_algos_init(void);
extern int CLI$PRESENT(), CLI$GET_VALUE();

/* Run as a foreign command ($ X :== $SYS$SYSTEM:SSH.EXE) the verb is not the current command and CLI$PRESENT signals instead of returning:
 * catch that and report "absent" so the arguments are used as they are. */
#include <setjmp.h>
#include <signal.h>
static jmp_buf cli_jb;
static int cli_handler(void *sig, void *mech) { longjmp(cli_jb, 1); return 0; }
#define MAXARGS 64
static char *args[MAXARGS];
static int nargs;
static int preserve;

static int present(const char *name)
{
    struct dsc { unsigned short length; unsigned char dtype, class_; char *pointer; } d;
    d.length = (unsigned short)strlen(name); d.dtype = 14; d.class_ = 1; d.pointer = (char *)name;
    {
        int st;
        if (setjmp(cli_jb)) return 0;
        VAXC$ESTABLISH((void *)cli_handler);
        st = CLI$PRESENT(&d);
        VAXC$ESTABLISH((void *)0);
        return st;
    }
}

static int yes(const char *name) { int s = present(name); return s == CLI$_PRESENT || s == CLI$_DEFAULTED; }

/* Next value of a qualifier or parameter into a malloc'd string, NULL when there are no more. */
static char *next_value(const char *name)
{
    struct dsc { unsigned short length; unsigned char dtype, class_; char *pointer; } d, out;
    char buf[1024];
    unsigned short got = 0;
    d.length = (unsigned short)strlen(name); d.dtype = 14; d.class_ = 1; d.pointer = (char *)name;
    out.length = sizeof(buf) - 1; out.dtype = 14; out.class_ = 1; out.pointer = buf;
    if (!(CLI$GET_VALUE(&d, &out, &got) & 1)) return NULL;
    buf[got] = 0;
    return strdup(buf);
}

/* DCL upper-cases what is not quoted: a name that has no lower-case letter at all is taken to have been typed unquoted. */
static void lower_if_shouted(char *s)
{
    char *p;
    if (preserve) return;
    for (p = s; *p; p++) if (islower((unsigned char)*p)) return;
    for (p = s; *p; p++) *p = (char)tolower((unsigned char)*p);
}

static void add(const char *s) { if (nargs < MAXARGS - 1) args[nargs++] = strdup(s); }
static void add2(const char *flag, char *val) { add(flag); add(val); }

/* The destination is "host", or "user@host" (quoted): the host part is always lowercased (names in DNS do not care). */
static void destination(char *dest, const char *user_opt)
{
    char *at = strrchr(dest, '@'), *p;
    char *host = at ? at + 1 : dest;
    for (p = host; *p; p++) *p = (char)tolower((unsigned char)*p);
    if (at) { *at = 0; lower_if_shouted(dest); *at = '@'; }
    (void)user_opt;
    add(dest);
}

extern char *vms_ssh_file(const char *name);
extern int vms_cli_input_keys(const char *path);

/* SSH /COPY_ID: what OpenSSH's ssh-copy-id does, a shell command that appends the keys on its standard input to AUTHORIZED_KEYS; a key
 * already there is not added again. This server recognises the command instead of running it (it has no sh). */
#define COPY_ID_COMMAND "exec sh -c 'cd; umask 077; AUTH_KEY_FILE=\".ssh/authorized_keys\"; mkdir -p .ssh && " \
    "{ [ -z \"`tail -1c \"${AUTH_KEY_FILE}\" 2>/dev/null`\" ] || echo >> \"${AUTH_KEY_FILE}\"; } && " \
    "while read -r k; do grep -qxF \"$k\" \"${AUTH_KEY_FILE}\" 2>/dev/null || printf \"%s\\n\" \"$k\" >> \"${AUTH_KEY_FILE}\" || exit 1; done; " \
    "echo Key installed.'"

static int build_from_dcl(void)
{
    char *v, *dest;
    int copy_id;
    args[nargs++] = strdup("ssh");
    preserve = yes("PRESERVE_CASE");
    if (yes("X11")) add("-X");
    if (yes("QUIET")) add("-q");
    if (yes("ACCEPT_HOST_KEY")) add("-y");
    copy_id = yes("COPY_ID");
    if (copy_id) {
        v = next_value("COPY_ID");
        if (!v || !*v) v = vms_ssh_file("ID_ED25519.PUB");
        if (!v || vms_cli_input_keys(v)) return -1;
        add("-T");
    } else if (present("PTY") == CLI$_PRESENT) add("-t");
    else if (present("PTY") == CLI$_NEGATED) add("-T");
    if (yes("USER") && (v = next_value("USER")) != NULL) { lower_if_shouted(v); add2("-l", v); }
    if (yes("PORT") && (v = next_value("PORT")) != NULL) add2("-p", v);
    if (yes("KEEPALIVE") && (v = next_value("KEEPALIVE")) != NULL) add2("-K", v);
    if (yes("IDENTITY")) while ((v = next_value("IDENTITY")) != NULL) add2("-i", v);
    if (yes("OPTION")) while ((v = next_value("OPTION")) != NULL) { lower_if_shouted(v); add2("-o", v); }
    if ((dest = next_value("DESTINATION")) == NULL) return -1;
    destination(dest, NULL);
    v = next_value("COMMAND");
    if (copy_id && v) { fprintf(stderr, "ssh: /COPY_ID takes no remote command\n"); return -1; }
    if (copy_id) add(COPY_ID_COMMAND);
    else if (v) add(v);                                       /* quoted: its case is the user's own */
    args[nargs] = NULL;
    return 0;
}

int main(int argc, char **argv)
{
    dropbear_vms_algos_init();
    /* Started by the SSH verb, DCL still hands over the command text as arguments, so ask the command interpreter first: it knows the
     * destination only when the verb ran. Otherwise (a foreign command) the arguments are Dropbear's own options. */
    if (present("DESTINATION") == CLI$_PRESENT) {
        if (build_from_dcl() != 0) return 2;
        return cli_main(nargs, args);
    }
    if (argc > 1) return cli_main(argc, argv);
    fprintf(stderr, "ssh: no destination (use: SSH \"user@host\" [\"command\"], or SSH host /USER=name; SSH_LOGIN.COM defines the command)\n");
    return 2;
}
