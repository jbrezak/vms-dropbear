/* Real authentication for the Dropbear core on VAX (doc/x11.md sections 5 and 8).
 *
 * sshd runs as TCPIP$SSH with NETMBX and TMPMBX enabled; IMPERSONATE, SYSPRV and SECURITY are authorized (UAF) but NOT default, so the
 * process starts without them. SECURITY is raised only around $SCAN_INTRUSION (VMS break-in detection). The other two are raised only inside a
 * "window" that the functions below open and close:
 *   - password check: $GETUAI + $HASH_PASSWORD (SYSPRV)
 *   - key file: the user's own SYS$LOGIN:[.SSH]AUTHORIZED_KEYS, opened with the user's persona and SYSPRV dropped, so VMS file protection
 *     applies as the user; the file stays open for reading after the persona is reverted
 *   - session launch (vms_chansession.c): persona assumed, PTD created, LOGINOUT started with PRC$M_NOPASSWORD
 * The persona is always reverted and the privileges dropped again before the loop goes back to network input; the revert is verified by
 * the process's user name, because $PERSONA_ASSUME(0) returns a status (0xFFA) that is not a plain success. */
#include "../src/includes.h"
#include "../src/dbutil.h"
#include "../src/buffer.h"
#include "../src/ssh.h"
#include "../src/packet.h"
#include "../src/session.h"
#include "../src/auth.h"
#include "../src/runopts.h"
#include "../vms/include/vms_hooks.h"
#include <descrip.h>
#include <jpidef.h>
#include <prvdef.h>
#include <uaidef.h>
#include <lnmdef.h>
#include <ssdef.h>
#include <ctype.h>
#include <fcntl.h>
#include <stat.h>
#include <unistd.h>
#include <ciadef.h>
#include <time.h>

extern int SYS$SETPRV(), SYS$GETUAI(), SYS$HASH_PASSWORD(), SYS$PERSONA_CREATE(), SYS$PERSONA_ASSUME(), SYS$PERSONA_DELETE();
extern int SYS$SCAN_INTRUSION();
globalvalue unsigned int SECSRV$_INTRUDER;
extern int SYS$GETJPIW(), SYS$GETTIM(), SYS$NUMTIM(), LIB$SUBX(), LIB$DAY_OF_WEEK(), SYS$CRELNM(), SYS$DELLNM(), SYS$TRNLNM();

#define PERSONA_ASSUME_ALL 7      /* PERSONA$M_ASSUME_SECURITY | ACCOUNTING | JOB_WIDE */
#define WIN_PRIVS (PRV$M_IMPERSONATE | PRV$M_SYSPRV)

int vms_real_login;
static int intr_evading(const char *user);
void vms_intr_report(const char *user, int user_exists);
void vms_intr_fail(const char *user, int user_exists);
void vms_intr_success(const char *user);               /* set when a password or key authenticated the user: the session is then launched with the persona */

struct item { unsigned short len, code; void *addr; unsigned short *ret; };

static int win_depth;
static char orig_user[16];
static unsigned long cur_persona;

static void mkdesc(struct dsc$descriptor_s *d, char *s, unsigned short n)
{
    d->dsc$w_length = n; d->dsc$b_dtype = DSC$K_DTYPE_T; d->dsc$b_class = DSC$K_CLASS_S; d->dsc$a_pointer = s;
}

/* The process's own user name, trimmed. */
static int own_user(char *out, size_t cap)
{
    char user[16];
    unsigned short ul = 0, iosb[4];
    struct item it[2];
    size_t n;
    it[0].len = 12; it[0].code = JPI$_USERNAME; it[0].addr = user; it[0].ret = &ul;
    it[1].len = 0; it[1].code = 0; it[1].addr = 0; it[1].ret = 0;
    if (!(SYS$GETJPIW(0, 0, 0, it, iosb, 0, 0) & 1)) return -1;
    n = ul;
    while (n > 0 && user[n - 1] == ' ') n--;
    if (n >= cap) n = cap - 1;
    memcpy(out, user, n);
    out[n] = 0;
    return 0;
}

static int own_privs(unsigned long *cur)
{
    unsigned long curpriv[2] = { 0, 0 };
    unsigned short iosb[4];
    struct item it[2];
    it[0].len = 8; it[0].code = JPI$_CURPRIV; it[0].addr = curpriv; it[0].ret = 0;
    it[1].len = 0; it[1].code = 0; it[1].addr = 0; it[1].ret = 0;
    if (!(SYS$GETJPIW(0, 0, 0, it, iosb, 0, 0) & 1)) return -1;
    *cur = curpriv[0];
    return 0;
}

static int priv_set(int on)
{
    unsigned long mask[2] = { WIN_PRIVS, 0 };
    return SYS$SETPRV(on, mask, 0, 0);
}

/* At start: remember the process's user name and make sure IMPERSONATE and SYSPRV are off. */
void vms_priv_init(void)
{
    unsigned long cur = 0;
    if (own_user(orig_user, sizeof(orig_user))) strcpy(orig_user, "?");
    priv_set(0);
    own_privs(&cur);
    dropbear_log(LOG_INFO, "privileges: user %s, current mask %08lx, IMPERSONATE %s, SYSPRV %s", orig_user, cur,
                 (cur & PRV$M_IMPERSONATE) ? "ON (unexpected)" : "off", (cur & PRV$M_SYSPRV) ? "ON (unexpected)" : "off");
}

/* Raise both privileges; nests. Returns 0 on success, -1 if they cannot be enabled (the account lacks them). */
int vms_priv_enter(void)
{
    unsigned long cur = 0;
    if (win_depth == 0) {
        priv_set(1);
        if (own_privs(&cur) || (cur & WIN_PRIVS) != WIN_PRIVS) {
            priv_set(0);
            dropbear_log(LOG_WARNING, "cannot enable IMPERSONATE and SYSPRV (current mask %08lx): authorize them on the service account", cur);
            return -1;
        }
    }
    win_depth++;
    return 0;
}

void vms_priv_leave(void)
{
    if (win_depth > 0 && --win_depth == 0) priv_set(0);
}

/* SYSPRV alone off/on inside a window (reading the user's file must not use system access). */
static void sysprv_set(int on)
{
    unsigned long mask[2] = { PRV$M_SYSPRV, 0 };
    SYS$SETPRV(on, mask, 0, 0);
}

/* The scp mailboxes belong to the user and are closed to group and world. VMS checks that on every I/O, so the server has SYSPRV
 * while it issues one (nothing else: not inside a persona window, which manages its own). */
void vms_mbx_priv(int on)
{
    if (win_depth == 0) sysprv_set(on);
}

/* ---- persona ---- */

static int persona_revert(void)
{
    unsigned long zero = 0;
    char now[16];
    SYS$PERSONA_ASSUME(&zero, 0);
    if (own_user(now, sizeof(now)) || strcmp(now, orig_user) != 0) {
        dropbear_exit("persona did not revert (user %s, expected %s)", now, orig_user);   /* never carry on as the wrong identity */
    }
    return 0;
}

static int persona_assume(const char *user)
{
    struct dsc$descriptor_s nd;
    char now[16];
    int st;
    if (!cur_persona) {
        mkdesc(&nd, (char *)user, (unsigned short)strlen(user));
        st = SYS$PERSONA_CREATE(&cur_persona, &nd, 0);
        if (!(st & 1)) { cur_persona = 0; dropbear_log(LOG_WARNING, "persona create for %s failed: %08x", user, (unsigned)st); return -1; }
    }
    st = SYS$PERSONA_ASSUME(&cur_persona, PERSONA_ASSUME_ALL);
    if (!(st & 1)) { dropbear_log(LOG_WARNING, "persona assume for %s failed: %08x", user, (unsigned)st); return -1; }
    if (own_user(now, sizeof(now)) || strcmp(now, user) != 0) {
        dropbear_log(LOG_WARNING, "persona assume for %s gave user %s", user, now);
        persona_revert();
        return -1;
    }
    return 0;
}

static void persona_drop(void)
{
    if (cur_persona) { SYS$PERSONA_DELETE(&cur_persona); cur_persona = 0; }
}

/* ---- the account (SYSUAF) ---- */

struct acct {
    unsigned char enc, enc2, pwdlen;
    unsigned short salt;
    unsigned long flags, primedays, pwd[2], pwd2[2], date[2], life[2], expir[2];
    unsigned char remote_p[3], remote_s[3];
    char defdev[40], defdir[80];
};

/* Needs the window. Returns 0 if the record was read. */
static int uai_read(const char *user, struct acct *a)
{
    struct dsc$descriptor_s ud;
    struct item it[16];
    int n = 0, st;
    memset(a, 0, sizeof(*a));
#define IT(l, c, p) do { it[n].len = (l); it[n].code = (c); it[n].addr = (p); it[n].ret = 0; n++; } while (0)
    IT(8, UAI$_PWD, a->pwd);
    IT(8, UAI$_PWD2, a->pwd2);
    IT(2, UAI$_SALT, &a->salt);
    IT(1, UAI$_ENCRYPT, &a->enc);
    IT(4, UAI$_FLAGS, &a->flags);
    IT(8, UAI$_PWD_DATE, a->date);
    IT(8, UAI$_PWD_LIFETIME, a->life);
    IT(8, UAI$_EXPIRATION, a->expir);
    IT(4, UAI$_PRIMEDAYS, &a->primedays);
    IT(3, UAI$_REMOTE_ACCESS_P, a->remote_p);
    IT(3, UAI$_REMOTE_ACCESS_S, a->remote_s);
    IT(39, UAI$_DEFDEV, a->defdev);
    IT(79, UAI$_DEFDIR, a->defdir);
#undef IT
    it[n].len = 0; it[n].code = 0; it[n].addr = 0; it[n].ret = 0;
    mkdesc(&ud, (char *)user, (unsigned short)strlen(user));
    st = SYS$GETUAI(0, 0, &ud, it, 0, 0, 0);
    return (st & 1) ? 0 : -1;
}

static int quad_lt(const unsigned long *a, const unsigned long *b)
{
    if (a[1] != b[1]) return a[1] < b[1];
    return a[0] < b[0];
}

/* Policy: no login for a disabled account, an expired account, or an expired password. Returns 0 if the account may log in, else a short reason. */
static const char *acct_refusal(const struct acct *a)
{
    unsigned long now[2], due[2];
    SYS$GETTIM(now);
    if (a->flags & UAI$M_DISACNT) return "account disabled (DISUSER)";
    if (a->flags & UAI$M_AUTOLOGIN) return "account is for automatic login only (AUTOLOGIN)";
    if (a->flags & UAI$M_PWD_EXPIRED) return "password expired";
    if (a->expir[0] || a->expir[1]) { if (!quad_lt(now, a->expir)) return "account expired"; }
    if (a->life[0] || a->life[1]) {
        LIB$SUBX(a->date, a->life, due);       /* the lifetime is a negative delta time */
        if (!quad_lt(now, due)) return "password lifetime exceeded";
    }
    /* Login hours. LOGINOUT with PRC$M_NOPASSWORD does not apply the access restrictions (probed on V7.3: NOINTERACTIVE and the access
     * classes are ignored), so sshd applies the REMOTE class itself, as for a TELNET login. A set bit in the 3-byte hour mask means the
     * hour is NOT allowed; a set bit in PRIMEDAYS means that weekday is a secondary day. */
    {
        unsigned short tv[7];
        unsigned long dow = 0;
        int hour, secondary;
        const unsigned char *m;
        SYS$NUMTIM(tv, 0);
        hour = tv[3];
        SYS$GETTIM(now);
        LIB$DAY_OF_WEEK(now, &dow);                       /* 1 = Monday */
        secondary = dow >= 1 && dow <= 7 && ((a->primedays >> (dow - 1)) & 1);
        m = secondary ? a->remote_s : a->remote_p;
        if (hour >= 0 && hour < 24 && ((m[hour / 8] >> (hour % 8)) & 1)) return "outside the permitted login hours (remote access)";
    }
    return 0;
}

/* A VMS user name: 1 to 12 of letters, digits, '_', '$'. Returns the upper-cased copy in out (cap 13), or -1. */
int vms_username_ok(const char *in, char *out, size_t cap)
{
    size_t i, n = strlen(in);
    if (n == 0 || n > 12 || cap < 13) return -1;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$')) return -1;
        out[i] = (char)c;
    }
    out[n] = 0;
    return 0;
}

/* ---- password ---- */

static int ct_equal(const unsigned long *a, const unsigned long *b)
{
    unsigned long d = (a[0] ^ b[0]) | (a[1] ^ b[1]);
    return d == 0;
}

/* Check a VMS password. Returns 1 if the account may log in with it. The reason for a refusal goes to the log only. */
static int known_user;          /* the last check_password found the account in SYSUAF */

static int check_password(const char *user, const char *pw, unsigned int pwlen)
{
    known_user = 0;
    struct acct a;
    struct dsc$descriptor_s pd, ud;
    char up[40];
    unsigned long h[2] = { 0, 0 };
    unsigned int i;
    const char *why;
    int ok = 0, st;
    if (pwlen == 0 || pwlen > 32) return 0;
    if (vms_priv_enter()) return 0;
    if (uai_read(user, &a)) { vms_priv_leave(); dropbear_log(LOG_WARNING, "password login for unknown user %s", user); return 0; }
    known_user = 1;
    why = acct_refusal(&a);
    if (why) { vms_priv_leave(); dropbear_log(LOG_WARNING, "password login refused for %s: %s", user, why); return 0; }
    if (a.pwd2[0] || a.pwd2[1]) { vms_priv_leave(); dropbear_log(LOG_WARNING, "password login refused for %s: secondary password set (not supported)", user); return 0; }
    for (i = 0; i < pwlen; i++) up[i] = (char)toupper((unsigned char)pw[i]);
    up[pwlen] = 0;
    mkdesc(&pd, up, (unsigned short)pwlen);
    mkdesc(&ud, (char *)user, (unsigned short)strlen(user));
    st = SYS$HASH_PASSWORD(&pd, a.enc, a.salt, &ud, h);
    m_burn(up, sizeof(up));
    vms_priv_leave();
    if (!(st & 1)) { dropbear_log(LOG_WARNING, "password hash failed for %s: %08x", user, (unsigned)st); return 0; }
    ok = ct_equal(h, a.pwd);
    return ok;
}

void svr_auth_password(int valid_user)
{
    char *password;
    unsigned int plen;
    int ok = 0;
    if (buf_getbool(ses.payload)) { send_msg_userauth_failure(0, 1); return; }      /* password change: not supported */
    password = buf_getstring(ses.payload, &plen);
    if (valid_user && plen <= DROPBEAR_MAX_PASSWORD_LEN) ok = check_password(ses.authstate.pw_name, password, plen);
    m_burn(password, plen);
    m_free(password);
    if (!valid_user) { send_msg_userauth_failure(0, 1); return; }
    if (ok && intr_evading(ses.authstate.pw_name)) ok = 0;   /* VMS break-in evasion: the right password is refused too */
    if (ok) {
        dropbear_log(LOG_NOTICE, "Password auth succeeded for '%s' from %s", ses.authstate.pw_name, svr_ses.addrstring);
        vms_real_login = 1;
        vms_intr_success(ses.authstate.pw_name);
        send_msg_userauth_success();
    } else {
        vms_intr_fail(ses.authstate.pw_name, known_user);
        dropbear_log(LOG_WARNING, "Bad password attempt for '%s' from %s", ses.authstate.pw_name, svr_ses.addrstring);
        send_msg_userauth_failure(0, 1);
    }
}

/* ---- public key ---- */

/* Open the user's SYS$LOGIN:[.SSH]AUTHORIZED_KEYS as the user. Returns a FILE or NULL (no file, no access, or the account may not log in). */
FILE *vms_auth_open_keyfile(const char *user)
{
    struct acct a;
    char path[160];
    int dl, rl;
    FILE *f = NULL;
    const char *why;
    if (vms_priv_enter()) return NULL;
    if (uai_read(user, &a)) { vms_priv_leave(); return NULL; }
    why = acct_refusal(&a);
    if (!why && intr_evading(user)) why = "break-in evasion";
    if (why) { vms_priv_leave(); dropbear_log(LOG_WARNING, "key login refused for %s: %s", user, why); return NULL; }
    dl = (unsigned char)a.defdev[0];
    rl = (unsigned char)a.defdir[0];
    if (dl <= 0 || dl > 38 || rl < 3 || rl > 78 || a.defdir[rl] != ']') { vms_priv_leave(); return NULL; }
    snprintf(path, sizeof(path), "%.*s%.*s.SSH]AUTHORIZED_KEYS", dl, a.defdev + 1, rl - 1, a.defdir + 1);
    if (persona_assume(user) == 0) {
        sysprv_set(0);                          /* the user's own access rights, not system access */
        f = fopen(path, "r");
        sysprv_set(1);
        persona_revert();
        persona_drop();
    }
    vms_priv_leave();
    if (!f) dropbear_log(LOG_INFO, "no readable %s for %s", path, user);
    return f;
}

/* One public key line, "ssh-ed25519 base64 [comment]", with no options. Returns the length of "type base64" (what identifies the key) or 0. */
static int key_line_ok(const char *l)
{
    const char *p = l + 12, *b = p;
    if (strncmp(l, "ssh-ed25519 ", 12)) return 0;
    while (isalnum((unsigned char)*p) || *p == '+' || *p == '/' || *p == '=') p++;
    if (p - b < 40 || p - b > 100 || (*p && *p != ' ')) return 0;
    for (b = p; *b; b++) if (((unsigned char)*b < 32 && *b != '\t') || *b == 127) return 0;
    return (int)(p - l);
}

static int key_present(const char *path, const char *line, int idlen)
{
    char have[600];
    int found = 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    while (!found && fgets(have, sizeof(have), f))
        found = !strncmp(have, line, (size_t)idlen) && (!have[idlen] || isspace((unsigned char)have[idlen]));
    fclose(f);
    return found;
}

/* ssh-copy-id: append the public keys in text (modified) to the user's AUTHORIZED_KEYS, as the user. Returns the number of keys now
 * present from the input, or -1 with a reason in msg. */
int vms_auth_install_keys(const char *user, char *text, char *msg, size_t cap)
{
    struct acct a;
    char dir[160], dirfile[160], path[180], *line, *next;
    int dl, rl, fd, idlen, count = 0, bad = 0;
    FILE *f;
    snprintf(msg, cap, "cannot use your login directory");
    if (vms_priv_enter()) return -1;
    if (uai_read(user, &a)) { vms_priv_leave(); return -1; }
    if (a.flags & (UAI$M_CAPTIVE | UAI$M_RESTRICTED)) {
        vms_priv_leave();
        snprintf(msg, cap, "keys cannot be installed for a CAPTIVE or RESTRICTED account");
        return -1;
    }
    dl = (unsigned char)a.defdev[0];
    rl = (unsigned char)a.defdir[0];
    if (dl <= 0 || dl > 38 || rl < 3 || rl > 78 || a.defdir[rl] != ']') { vms_priv_leave(); return -1; }
    snprintf(dir, sizeof(dir), "%.*s%.*s.SSH]", dl, a.defdev + 1, rl - 1, a.defdir + 1);
    snprintf(path, sizeof(path), "%sAUTHORIZED_KEYS.", dir);
    snprintf(dirfile, sizeof(dirfile), "%.*s%.*s]SSH.DIR", dl, a.defdev + 1, rl - 1, a.defdir + 1);
    if (persona_assume(user)) { vms_priv_leave(); return -1; }
    sysprv_set(0);                              /* the user's own access rights, not system access */
    /* fails if it exists, which is fine. mkdir's mode does not keep others out of a new directory on VMS: set it again */
    if (!mkdir(dir, 0700)) chmod(dirfile, 0700);
    fd = open(path, O_RDONLY);
    if (fd >= 0) close(fd);
    else {
        fd = open(path, O_WRONLY | O_CREAT, 0600);
        if (fd >= 0) close(fd);
    }
    for (line = text; line && *line; line = next) {
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        line[strcspn(line, "\r")] = 0;
        if (!*line) continue;
        idlen = key_line_ok(line);
        if (!idlen) { bad++; continue; }
        if (!key_present(path, line, idlen)) {
            f = fopen(path, "a");
            if (!f || fprintf(f, "%s\n", line) < 0 || fclose(f)) { count = -1; snprintf(msg, cap, "cannot write %s", path); break; }
            dropbear_log(LOG_INFO, "key added to %s for %s", path, user);
        }
        count++;
    }
    sysprv_set(1);
    persona_revert();
    persona_drop();
    vms_priv_leave();
    if (!count) { count = -1; snprintf(msg, cap, bad ? "no usable key: only ssh-ed25519 keys work here" : "no key received"); }
    return count;
}

/* ---- session launch (used by vms_chansession.c) ---- */

int vms_login_begin(const char *user)
{
    if (vms_priv_enter()) return -1;
    if (persona_assume(user)) { vms_priv_leave(); return -1; }
    return 0;
}

void vms_login_suspend(void) { persona_revert(); }

int vms_login_resume(const char *user) { return persona_assume(user); }

void vms_login_end(void)
{
    persona_revert();
    persona_drop();
    vms_priv_leave();
}

/* ---- failed-login counter (the sshd equivalent of SHOW INTRUSION) ----
 * VMS break-in detection (SCAN_INTRUSION) needs the SECURITY privilege, which this service does not hold, and LOGINOUT never sees these
 * attempts. The counts live in the shared name table SSH$FAIL (made by SSH_X11_SETUP.COM, writable by the service account), so every
 * connection process sees them, and SHOW LOGICAL/TABLE=SSH$FAIL * lists them: one entry per source address ("S_addr") and one per source
 * and existing user ("U_user_addr"), value "count|unix-seconds|last failure". Only an existing user gets a per-user entry, so guessing user
 * names cannot fill the table. More than SSHD_FAIL_MAX (5) failures for a user from one address, or SSHD_FAIL_SRC_MAX (20) from one address,
 * block further authentication from there until SSHD_FAIL_WINDOW (600) seconds after the last failure. A success clears the user entry. */
#define FAIL_TABLE "SSH$FAIL"

static long env_num(const char *name, long dflt)
{
    const char *e = getenv(name);
    long v = e ? atol(e) : 0;
    return v > 0 ? v : dflt;
}

/* The client's address without the port, safe for a logical name. */
static void src_addr(char *out, size_t cap)
{
    const char *a = svr_ses.addrstring ? svr_ses.addrstring : "";
    const char *c = strrchr(a, ':');
    size_t n = c ? (size_t)(c - a) : strlen(a), i;
    if (n >= cap) n = cap - 1;
    for (i = 0; i < n; i++) {
        char ch = a[i];
        out[i] = ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '.') ? ch : '_';
    }
    out[n] = 0;
    if (!n) strcpy(out, "unknown");
}

static int tbl_get(const char *name, long *count, long *last)
{
    struct dsc$descriptor_s td, nd;
    struct item it[2];
    char val[80];
    unsigned short vl = 0;
    int st;
    mkdesc(&td, FAIL_TABLE, (unsigned short)strlen(FAIL_TABLE));
    mkdesc(&nd, (char *)name, (unsigned short)strlen(name));
    it[0].len = sizeof(val) - 1; it[0].code = LNM$_STRING; it[0].addr = val; it[0].ret = &vl;
    it[1].len = 0; it[1].code = 0; it[1].addr = 0; it[1].ret = 0;
    st = SYS$TRNLNM(0, &td, &nd, 0, it);
    if (!(st & 1)) return -1;
    val[vl] = 0;
    return sscanf(val, "%ld|%ld", count, last) == 2 ? 0 : -1;
}

static void tbl_put(const char *name, long count, long last)
{
    struct dsc$descriptor_s td, nd;
    struct item it[2];
    char val[100], when[40];
    time_t t = (time_t)last;
    unsigned char mode = 2;
    strftime(when, sizeof(when), "%d-%b-%Y %H:%M:%S", localtime(&t));
    sprintf(val, "%ld|%ld|%s", count, last, when);
    mkdesc(&td, FAIL_TABLE, (unsigned short)strlen(FAIL_TABLE));
    mkdesc(&nd, (char *)name, (unsigned short)strlen(name));
    it[0].len = (unsigned short)strlen(val); it[0].code = LNM$_STRING; it[0].addr = val; it[0].ret = 0;
    it[1].len = 0; it[1].code = 0; it[1].addr = 0; it[1].ret = 0;
    SYS$CRELNM(0, &td, &nd, &mode, it);
}

static void tbl_del(const char *name)
{
    struct dsc$descriptor_s td, nd;
    unsigned char mode = 2;
    mkdesc(&td, FAIL_TABLE, (unsigned short)strlen(FAIL_TABLE));
    mkdesc(&nd, (char *)name, (unsigned short)strlen(name));
    SYS$DELLNM(&td, &nd, &mode);
}

static int over_limit(const char *name, long limit)
{
    long c, last;
    if (tbl_get(name, &c, &last)) return 0;
    return c >= limit && (long)time(0) - last < env_num("SSHD_FAIL_WINDOW", 600);
}

static void bump(const char *name)
{
    long c = 0, last = 0, now = (long)time(0);
    if (tbl_get(name, &c, &last) || now - last >= env_num("SSHD_FAIL_WINDOW", 600)) c = 0;
    tbl_put(name, c + 1, now);
}

/* ---- VMS break-in detection ----
 * A failure status records the attempt (SHOW INTRUSION, security auditing); a success status only asks whether this source is already an
 * intruder. LGI_BRK_LIM and the other LOGIN parameters decide when that is. Without SECURITY on the account nothing is recorded and no
 * one is evaded; the server's own counter below still applies. */
static unsigned int scan_intrusion(unsigned int logfail, const char *user, int real_user)
{
    struct dsc$descriptor_s ud, nd;
    union prvdef mask;                          /* SECURITY is in the second longword: set it by field name */
    char addr[48];
    unsigned int st;
    static int told;
    memset(&mask, 0, sizeof(mask));
    mask.prv$v_security = 1;
    src_addr(addr, sizeof(addr));
    mkdesc(&ud, (char *)user, (unsigned short)strlen(user));
    mkdesc(&nd, addr, (unsigned short)strlen(addr));
    /* A NETWORK job with a source node and user is recorded as "NETWORK node::user", so evasion applies to that address only. (A REMOTE
     * job without a terminal is recorded by user name alone: anyone could then lock the user out from everywhere.) The client's user name
     * is not known, so the login name stands for it. */
    SYS$SETPRV(1, &mask, 0, 0);
    st = SYS$SCAN_INTRUSION(logfail, &ud, JPI$K_NETWORK, 0, &nd, &ud, 0, 0, 0, 0, real_user ? CIA$M_REAL_USERNAME : 0);
    SYS$SETPRV(0, &mask, 0, 0);
    if (st == SS$_NOSECURITY && !told) {
        told = 1;
        dropbear_log(LOG_WARNING, "VMS break-in detection is not used: authorize SECURITY on the service account");
    }
    return st;
}

static int intr_evading(const char *user)
{
    if (scan_intrusion(SS$_NORMAL, user, 1) != SECSRV$_INTRUDER) return 0;
    dropbear_log(LOG_WARNING, "login for %s refused: VMS is evading this source (SHOW INTRUSION)", user);
    return 1;
}

/* 1 if this connection's address, or this user from this address, has failed too often recently. */
int vms_intr_blocked(const char *user)
{
    char addr[48], key[80];
    src_addr(addr, sizeof(addr));
    sprintf(key, "S_%s", addr);
    if (over_limit(key, env_num("SSHD_FAIL_SRC_MAX", 20))) return 1;
    if (user && *user) {
        sprintf(key, "U_%.12s_%s", user, addr);
        if (over_limit(key, env_num("SSHD_FAIL_MAX", 5))) return 1;
    }
    return 0;
}

/* A failed password. user_exists: the account is real (so a per-user entry is allowed). */
void vms_intr_fail(const char *user, int user_exists)
{
    char addr[48], key[80];
    src_addr(addr, sizeof(addr));
    sprintf(key, "S_%s", addr);
    bump(key);
    if (user_exists && user && *user) {
        sprintf(key, "U_%.12s_%s", user, addr);
        bump(key);
    }
    vms_intr_report(user, user_exists);
}

/* One failed password, for VMS alone (the server's own counter is separate). */
void vms_intr_report(const char *user, int user_exists)
{
    if (user && *user) {
        unsigned int st = scan_intrusion(SS$_INVLOGIN, user, user_exists);
        dropbear_log(LOG_INFO, "VMS intrusion report for %s: status %08x", user, st);
    }
}

void vms_intr_success(const char *user)
{
    char addr[48], key[80];
    if (!user || !*user) return;
    src_addr(addr, sizeof(addr));
    sprintf(key, "U_%.12s_%s", user, addr);
    tbl_del(key);
}
