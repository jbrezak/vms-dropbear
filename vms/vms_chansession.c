/* Session channel for the Dropbear core on VAX (VMS spike, step E4).
 *
 * Replaces upstream svr-chansession.c (fork/exec and Unix ptys). A "session" channel
 * with pty-req and shell starts a PTD terminal with SYS$SYSTEM:LOGINOUT.EXE behind it
 * (vms/sshd/sshd_pty.c), so the user logs in with LOGINOUT's own dialog, or gets an
 * anonymous same-UIC DCL in the test mode. The channel layer is unchanged: the channel's
 * readfd/writefd hold virtual descriptor numbers that vms_io.c and the four patched
 * call sites map onto the PTD.
 *
 * Supported requests: pty-req, shell, window-change (accepted, not applied). Everything
 * else (exec, subsystem, env, signal, x11, agent forwarding) is refused. One session
 * channel per connection. */
#include "../src/includes.h"
#include "../src/dbutil.h"
#include "../src/buffer.h"
#include "../src/ssh.h"
#include "../src/packet.h"
#include "../src/channel.h"
#include "../src/chansession.h"
#include "../src/session.h"
#include "../src/dbrandom.h"
#include "../vms/include/vms_hooks.h"
#include "../vms/sshd/sshd_pty.h"

#define OB_BYTES 1024
#define KEYIN_MAX 8192                        /* ssh-copy-id input */

struct vms_sess {
    sshd_pty pty;
    struct Channel *channel;
    int pty_req, started, exited, loginout, first_out;
    /* exec (RFC 4254 6.5): the command is typed into the terminal after the login, between two marker lines; only what lies between them is
     * sent to the client, and the second carries the command's $STATUS. */
    int exec, exec_state;                    /* exec_state: 0 before the first marker, 1 passing output, 2 finished */
    char m1[40], m2[40], mp[40];             /* the marker lines and the prompt token (random, so output cannot forge them) */
    unsigned int lines_sent, prompts_seen;   /* script lines typed; prompt tokens seen in the output */
    int line_open;                           /* the current script line is only partly typed */
    int lead_skip;                           /* drop the line break that ends the typed command line */
    char script[600];                        /* what is typed in after login */
    unsigned int script_len, script_off;
    unsigned char hold[56];                  /* a possible partial marker kept from one poll to the next */
    unsigned int hold_len;
    int exec_skipnl;                         /* the line end after the first marker is still to be dropped */
    unsigned long exec_status;
    unsigned char ob[OB_BYTES];
    unsigned int ob_len, ob_off;
    /* PTD input flow control: bytes handed to the terminal that it has not yet
     * consumed. The terminal has a small typeahead buffer; overrunning it loses
     * input (SS$_DATAOVERUN), which the SSH window cannot prevent on its own. */
    unsigned int in_flight, window_max;
    unsigned long epoch_seen;
    int input_open;                          /* the session has asked for input at least once */
    int held_text;                           /* input is waiting for that */
    int keyin;                               /* an ssh-copy-id request: no terminal, the input is collected and installed */
    int keyin_done, keyin_status, keyin_over, keyin_say;
    char keys[KEYIN_MAX + 1];
    unsigned int keys_len;
    int scp, scp_sent, scp_told;             /* the channel is on the scp mailboxes; the terminal's output is only kept in case of failure */
    char diag[240];
    unsigned int diag_len;
    /* terminal */
    sshd_term term;                          /* the parsed pty-req */
    unsigned long client_cols, client_rows;  /* the size the client last reported */
};

static struct vms_sess *cur;

/* ---- ssh-copy-id ----
 * OpenSSH installs keys by sending a POSIX shell command and the keys on its standard input. VMS has no sh: the command is recognised
 * and the server does the work itself, without DCL or a terminal. */
static int is_copy_id(const char *cmd)
{
    return !strncmp(cmd, "exec sh -c '", 12) && strstr(cmd, "umask 077;") && strstr(cmd, "AUTH_KEY_FILE=\".ssh/authorized_keys\";")
        && strstr(cmd, ">> \"${AUTH_KEY_FILE}\"");
}

/* end of the input: install, and leave a message for the client if that failed */
static void keyin_finish(struct vms_sess *s)
{
    char msg[120];
    int n;
    if (s->keyin_done) return;
    s->keys[s->keys_len] = 0;
    if (s->keyin_over) { n = -1; snprintf(msg, sizeof(msg), "too much input"); }
    else n = vms_auth_install_keys(ses.authstate.pw_name, s->keys, msg, sizeof(msg));
    s->keyin_status = n < 0;
    if (n < 0) {
        s->ob_len = (unsigned int)snprintf((char *)s->ob, sizeof(s->ob), "ssh-copy-id: %s\n", msg);
        s->ob_off = 0;
        dropbear_log(LOG_WARNING, "key install for %s failed: %s", ses.authstate.pw_name, msg);
    } else if (s->keyin_say) {                       /* our own client's command ends with this echo */
        s->ob_len = (unsigned int)snprintf((char *)s->ob, sizeof(s->ob), "Key installed.\n");
        s->ob_off = 0;
    }
    s->keyin_done = 1;
}


static int session_active(void) { return cur != NULL && cur->started; }

static unsigned int can_accept(void);
static void exec_pump(void);

/* ---- exec: the typed script and the marker filter ----
 * After the login the script is typed in one line at a time, each only when DCL has printed the prompt token the first line set
 * (so nothing is ever typed ahead of DCL and the terminal's type-ahead buffer cannot overrun):
 *   0 SET PROMPT="<P>"   1 SET NOON   2 SET TERMINAL/NOECHO   3 WRITE SYS$OUTPUT "<B>"   4 <command>   5 WRITE SYS$OUTPUT "<E> ''$STATUS'"   6 LOGOUT
 * The output filter drops everything before B, removes the prompt tokens, and ends at E (whose line carries the command's status). */
#define EXEC_CMD_LINE 4

static void exec_make_script(struct vms_sess *s, const char *cmd)
{
    unsigned char r[8];
    int i;
    char rnd[17];
    genrandom(r, sizeof(r));
    for (i = 0; i < 8; i++) sprintf(rnd + 2 * i, "%02X", r[i]);
    sprintf(s->mp, "~SSH-P-%s", rnd); sprintf(s->m1, "~SSH-B-%s", rnd); sprintf(s->m2, "~SSH-E-%s", rnd);
    s->script_len = (unsigned int)snprintf(s->script, sizeof(s->script),
        "SET PROMPT=\"%s\"\rSET NOON\rSET TERMINAL/NOECHO\rWRITE SYS$OUTPUT \"%s\"\r%s\rWRITE SYS$OUTPUT \"%s ''$STATUS'\"\rLOGOUT\r",
        s->mp, s->m1, cmd, s->m2);
    s->script_off = 0; s->lines_sent = 0; s->prompts_seen = 0; s->lead_skip = 0;
}

/* Type the next part of the script as the flow control and the prompt rule allow. */
static void exec_pump(void)
{
    unsigned int room, n, e;
    int active, stopped;
    unsigned long epoch;
    if (!cur || !cur->exec || cur->script_off >= cur->script_len || !session_active() || cur->exited) return;
    if (cur->line_open == 0) {                                    /* at the start of a line */
        if (cur->lines_sent == 0) {                               /* the first line: when the login has gone to a read */
            sshd_pty_input_state(&cur->pty, &active, &stopped, &epoch);
            if (!active || stopped) return;
        } else if (cur->prompts_seen < cur->lines_sent) return;   /* DCL has not asked for the next command yet */
    }
    room = can_accept();
    if (room == 0) return;
    for (e = cur->script_off; e < cur->script_len && cur->script[e] != '\r'; e++) ;
    e = e < cur->script_len ? e + 1 : e;                          /* include the CR */
    n = e - cur->script_off;
    if (n > room) n = room;
    if (sshd_pty_write(&cur->pty, (const unsigned char *)cur->script + cur->script_off, n)) return;
    cur->script_off += n;
    cur->in_flight += n;
    if (cur->script_off == e) { cur->lines_sent++; cur->line_open = 0; } else cur->line_open = 1;
}

static int exec_cmd_sent(void) { return !cur || !cur->exec || cur->lines_sent > EXEC_CMD_LINE; }

/* 1 if work+i starts with pat, 2 if the rest of work is a proper prefix of pat, else 0 */
static int tok_at(const unsigned char *work, unsigned int i, unsigned int total, const char *pat)
{
    unsigned int plen = (unsigned int)strlen(pat), avail = total - i;
    if (avail >= plen) return memcmp(work + i, pat, plen) == 0 ? 1 : 0;
    return memcmp(work + i, pat, avail) == 0 ? 2 : 0;
}

/* Filter the terminal output of an exec session in place. */
static void exec_filter(struct vms_sess *s)
{
    unsigned char work[OB_BYTES + 64];
    unsigned int total, i = 0, o = 0;
    unsigned char *out = s->ob;
    if (s->exec_state == 2) { s->ob_len = s->ob_off = 0; return; }
    memcpy(work, s->hold, s->hold_len);
    memcpy(work + s->hold_len, s->ob, s->ob_len);
    total = s->hold_len + s->ob_len;
    s->hold_len = 0;
    while (i < total) {
        if (work[i] == '~') {
            int t = tok_at(work, i, total, s->mp);
            if (t == 1) { s->prompts_seen++; i += (unsigned int)strlen(s->mp); if (s->exec_state == 1 && (s->prompts_seen == EXEC_CMD_LINE || s->prompts_seen == EXEC_CMD_LINE + 1)) s->lead_skip = 1; continue; }
            if (t == 2) goto holdtail;
            t = tok_at(work, i, total, s->exec_state == 0 ? s->m1 : s->m2);
            if (t == 2) goto holdtail;
            if (t == 1 && s->exec_state == 0) { i += (unsigned int)strlen(s->m1); s->exec_state = 1; s->exec_skipnl = 1; continue; }
            if (t == 1) {                                         /* the end marker: its status follows on the same line */
                unsigned int j = i + (unsigned int)strlen(s->m2), a, k = 0;
                char num[24];
                while (j < total && work[j] != '\r' && work[j] != '\n') j++;
                if (j >= total) goto holdtail;                    /* line not complete yet */
                a = i + (unsigned int)strlen(s->m2);
                while (a < j && work[a] == ' ') a++;
                if (a + 2 <= j && work[a] == '%' && (work[a + 1] == 'X' || work[a + 1] == 'x')) a += 2;
                while (a < j && k < sizeof(num) - 1) num[k++] = (char)work[a++];
                num[k] = 0;
                s->exec_status = strtoul(num, NULL, 16);
                s->exec_state = 2;
                break;
            }
        }
        if (s->exec_state == 0) { i++; continue; }                 /* before the first marker: the login's output, dropped */
        if (s->lead_skip) {                                        /* the line end of the typed command line */
            if (work[i] == '\r' || work[i] == 0) { i++; continue; }
            s->lead_skip = 0;
            if (work[i] == '\n') { i++; continue; }
        }
        if (s->exec_skipnl) {                                      /* the line end of the marker line */
            if (work[i] == '\r') { i++; continue; }
            if (work[i] == '\n') { s->exec_skipnl = 0; i++; continue; }
            s->exec_skipnl = 0;
        }
        if (work[i] == 0 || (work[i] == '\r' && !s->pty_req)) { i++; continue; }   /* fill characters never go out; without a pty the CR LF line ends become LF */
        out[o++] = work[i++];
    }
    s->ob_len = o; s->ob_off = 0;
    return;
holdtail:
    {
        unsigned int keep = total - i;
        if (keep > sizeof(s->hold)) keep = (unsigned int)sizeof(s->hold);
        memcpy(s->hold, work + i, keep);
        s->hold_len = keep;
    }
    s->ob_len = o; s->ob_off = 0;
}

static unsigned int exec_exit_code(struct vms_sess *s)
{
    unsigned long st = s->exec_status;
    unsigned int n;
    if (s->exec_state != 2) return 1;                     /* no status line: the session ended some other way */
    if (st & 1) return 0;
    n = (unsigned int)((st >> 3) & 0xFF);
    if (!n) n = (unsigned int)(st & 7);
    return n ? n : 1;
}

/* Pull terminal output into the staging buffer. Returns 1 when bytes are available or
 * the terminal ended (a read of 0 follows), 0 when there is nothing yet. */
static int fill_ob(void)
{
    size_t count = 0;
    if (!session_active()) return 1;
    if (cur->ob_off < cur->ob_len) return 1;
    if (cur->keyin) return cur->keyin_done;
    cur->ob_off = cur->ob_len = 0;
    if (sshd_pty_poll(&cur->pty, cur->ob, sizeof(cur->ob), &count)) {
        dropbear_log(LOG_WARNING, "terminal read failed");
        cur->pty.idle = 1;
        return 1;
    }
    cur->ob_len = (unsigned int)count;
    if (cur->exec && count) { exec_filter(cur); exec_pump(); }
    if (cur->scp) {                                   /* DCL's output is not part of the protocol */
        unsigned int n = sizeof(cur->diag) - 1 - cur->diag_len;
        if (n > cur->ob_len) n = cur->ob_len;
        memcpy(cur->diag + cur->diag_len, cur->ob, n);
        cur->diag_len += n;
        cur->ob_len = 0;
    }
    if (count && !cur->first_out) {
        cur->first_out = 1;
        if (cur->loginout) {
            /* Dialog logins: hold a terminal channel for resizes. Real (persona) logins resize through the PTD control channel instead. */
            sshd_pty_term_hold(&cur->pty);
        }
    }
    if (count) vms_trace('R');
    return cur->ob_len > 0 || cur->pty.idle;
}

static int scp_over(void) { return cur->pty.idle || cur->exec_state == 2; }

/* The helper's output; if it never said anything and the command failed, what DCL said, as an scp error message. */
static int scp_read(void *buf, unsigned int len)
{
    int n;
    fill_ob();
    n = vms_scp_read(buf, len);
    if (n > 0) { cur->scp_sent = 1; return n; }
    if (!scp_over()) { errno = EAGAIN; return -1; }
    if (cur->scp_sent || cur->scp_told || !exec_exit_code(cur)) return 0;
    cur->scp_told = 1;
    cur->diag[cur->diag_len] = 0;
    for (n = 0; cur->diag[n]; n++) if (cur->diag[n] == '\n' || cur->diag[n] == '\r') cur->diag[n] = ' ';
    n = snprintf((char *)cur->ob, sizeof(cur->ob), "\001scp: %s\n", cur->diag_len ? cur->diag : "the transfer program failed");
    if ((unsigned int)n > len) n = (int)len;
    memcpy(buf, cur->ob, n);
    return n;
}

int vms_vfd_is(int fd) { return fd == VMS_VFD_RD || fd == VMS_VFD_WR; }

/* The terminal can take more input when it is not stopped (XOFF) and either a read is
 * outstanding or one has started or ended since the last bytes were handed over (the
 * rule vms/sshd/sshd.c uses to return SSH window credit). */
static unsigned int can_accept(void)
{
    int active, stopped;
    unsigned long epoch;
    if (!session_active() || cur->exited) return 0;
    if (cur->keyin) return cur->keyin_done ? 0 : sizeof(cur->keys);
    sshd_pty_input_state(&cur->pty, &active, &stopped, &epoch);
    if (stopped) return 0;
    /* Nothing goes in before the first read: what is typed while LOGINOUT is still setting up the session is lost, or makes it ask
     * "Username:" and time out. The data stays on the channel meanwhile. */
    if (!cur->input_open) {
        if (!active) return 0;
        cur->input_open = 1;
    }
    if (active || epoch != cur->epoch_seen) {
        cur->in_flight = 0;
        cur->epoch_seen = epoch;
    }
    return cur->in_flight < cur->window_max ? cur->window_max - cur->in_flight : 0;
}

int vms_vfd_ready(int fd, int for_write)
{
    if (cur && cur->scp && session_active()) {
        if (for_write) return !cur->exited && vms_scp_writeready();
        fill_ob();
        return vms_scp_readable() || scp_over();
    }
    if (for_write) {
        if (cur && cur->exec && !exec_cmd_sent()) return 0;
        if (can_accept() > 0) return 1;
        /* before the first read, offer the fd once so that vms_vfd_write can see a Ctrl-C, Ctrl-T or Ctrl-Y and let it through */
        return session_active() && !cur->exited && !cur->input_open && !cur->held_text;
    }
    (void)fd;
    return fill_ob();
}

int vms_vfd_pending(int fd) { (void)fd; return session_active() && cur->ob_off < cur->ob_len; }

int vms_vfd_read(int fd, void *buf, unsigned int len)
{
    unsigned int n;
    (void)fd;
    if (!session_active()) return 0;
    if (cur->scp) return scp_read(buf, len);
    fill_ob();
    if (cur->ob_off < cur->ob_len) {
        n = cur->ob_len - cur->ob_off;
        if (n > len) n = len;
        memcpy(buf, cur->ob + cur->ob_off, n);
        cur->ob_off += n;
        return (int)n;
    }
    if (cur->keyin) { if (cur->keyin_done) return 0; errno = EAGAIN; return -1; }
    if (cur->pty.idle || cur->exec_state == 2) return 0;      /* the terminal process has ended, or the exec status line has been read */
    errno = EAGAIN;
    return -1;
}

int vms_vfd_write(int fd, const void *buf, unsigned int len)
{
    unsigned int room;
    (void)fd;
    if (!session_active() || cur->exited) { errno = EPIPE; return -1; }
    if (cur->keyin) {                                /* collected; more than fits is read and discarded */
        room = KEYIN_MAX - cur->keys_len;
        if (len > room) cur->keyin_over = 1;
        else room = len;
        memcpy(cur->keys + cur->keys_len, buf, room);
        cur->keys_len += room;
        return (int)len;
    }
    if (cur->scp) return vms_scp_write(buf, len);
    if (cur->exec && !exec_cmd_sent()) { errno = EAGAIN; return -1; }   /* the command is still being typed in */
    room = can_accept();
    if (room == 0) {
        unsigned char c = len ? *(const unsigned char *)buf : 0;
        if (cur->input_open || (c != 3 && c != 20 && c != 25)) {
            if (!cur->input_open) cur->held_text = 1;
            errno = EAGAIN;
            return -1;
        }
        room = 1;                        /* a login procedure that never reads must still be interruptible */
    }
    if (len > room) len = room;
    if (getenv("DBEAR_IO_TRACE")) {
        const unsigned char *p = (const unsigned char *)buf;
        unsigned int i, cr = 0, lf = 0;
        for (i = 0; i < len; i++) { if (p[i] == '\r') cr++; if (p[i] == '\n') lf++; }
        fprintf(stderr, "pty input: %u bytes, CR %u, LF %u, last %02x\n",
                len, cr, lf, len ? p[len - 1] : 0);
    }
    vms_trace('W');
    if (sshd_pty_write(&cur->pty, (const unsigned char *)buf, len)) { errno = EPIPE; return -1; }
    vms_trace('w');
    cur->in_flight += len;
    return (int)len;
}

void vms_vfd_close(int fd)
{
    if (fd == VMS_VFD_WR && session_active() && cur->keyin && !cur->exited) keyin_finish(cur);
    if (fd == VMS_VFD_WR && session_active() && cur->scp) vms_scp_eof();
}

/* ---- channel type ---- */

static int newchansess(struct Channel *channel)
{
    struct vms_sess *s;
    if (cur) return SSH_OPEN_RESOURCE_SHORTAGE;  /* one session per connection */
    s = (struct vms_sess *)m_malloc(sizeof(*s));
    s->channel = channel;
    channel->typedata = s;
    channel->prio = DROPBEAR_PRIO_LOWDELAY;
    cur = s;
    return 0;
}

static int pty_request(struct vms_sess *s)
{
    const unsigned char *p = ses.payload->data + ses.payload->pos;
    size_t n = ses.payload->len - ses.payload->pos;
    if (s->started || s->pty_req) return DROPBEAR_FAILURE;
    if (sshd_term_parse_ptyreq(p, n, &s->term) != 0) {
        dropbear_log(LOG_WARNING, "malformed pty-req");
        return DROPBEAR_FAILURE;
    }
    s->client_cols = s->term.cols;
    s->client_rows = s->term.rows;
    s->pty_req = 1;
    dropbear_log(LOG_INFO, "pty-req TERM %s %lux%lu -> %s, %lu colours, %d modes, echo %d",
                 s->term.name, s->term.cols, s->term.rows, s->term.type ? s->term.type->name : "type unchanged",
                 s->term.colors, s->term.modes_seen, s->term.echo);
    return DROPBEAR_SUCCESS;
}

/* The terminal type, size and modes are the PTD's initial characteristics (sshd_pty_open_chars).
 * VMS V7.3 has no ANSI colour characteristic (DCL accepts /ANSI_COLOR and changes nothing), so
 * colour is only logged. */
static int open_terminal(struct vms_sess *s)
{
    sshd_term_chars chars;
    const char *e = getenv("SSHD_TERM_8BIT");
    sshd_term_chars_for(&s->term, e && e[0] == '1', &chars);
    /* The anonymous DCL runs fine with a channel held from the start; LOGINOUT does not prompt with
     * one, so there it is assigned after the first output (fill_ob). */
    if (sshd_pty_open_chars(&s->pty, &chars, !s->loginout)) return -1;
    dropbear_log(LOG_INFO, "terminal %s %lux%lu", s->term.type ? s->term.type->name : "unchanged",
                 s->pty.tcols, s->pty.trows);
    return 0;
}

/* window-change (RFC 4254 6.7): no reply. A zero dimension is ignored, and a size equal to the
 * one the client reported last is ignored, so a client repeating its old size cannot undo a
 * deliberate SET TERMINAL/WIDTH on the VMS side. The newest size wins. */
static int window_change(struct vms_sess *s)
{
    const unsigned char *p = ses.payload->data + ses.payload->pos;
    size_t n = ses.payload->len - ses.payload->pos;
    unsigned long cols, rows;
    if (!s->pty_req) return DROPBEAR_FAILURE;
    if (sshd_term_parse_window_change(p, n, &cols, &rows) != 0) return DROPBEAR_SUCCESS;   /* malformed: ignored */
    if (cols == 0) cols = s->client_cols;
    if (rows == 0) rows = s->client_rows;
    if (cols == s->client_cols && rows == s->client_rows) return DROPBEAR_SUCCESS;
    s->client_cols = cols;
    s->client_rows = rows;
    if (!s->started) {                                /* before the shell: it goes in the creation */
        s->term.cols = cols;
        s->term.rows = rows;
    } else if (!s->exited) {
        sshd_pty_term_resize(&s->pty, cols, rows);        /* applied when the application's read completes */
    }
    return DROPBEAR_SUCCESS;
}

/* shell, or exec (the command is typed in by exec_pump; s->script is ready) */
static int start_session(struct Channel *channel, struct vms_sess *s, int exec)
{
    const char *l = getenv("SSHD_TEST_LOGINOUT");
    const char *a = getenv("SSHD_AUX_SERVICE");
    const char *user = ses.authstate.pw_name;
    int real = vms_real_login && user && *user;
    if (s->started) return DROPBEAR_FAILURE;
    if (!exec && !s->pty_req) return DROPBEAR_FAILURE;
    if (exec && !real) return DROPBEAR_FAILURE;         /* exec needs a real login */
    if (!s->pty_req) {                                  /* exec without a pty: a wide terminal so output is not wrapped */
        memset(&s->term, 0, sizeof(s->term));
        s->term.cols = 511;
        s->term.echo = 0;                               /* the terminal does not echo what is typed or sent as stdin */
    }
    s->exec = exec;
    s->loginout = (l && l[0] == '1') || (a && a[0] == '1') || real;
    if (real) {
        /* The user was authenticated by password or key: launch the session as that user, with no LOGINOUT dialog. The PTD has to be created
         * while the persona is assumed (LOGINOUT compares the terminal's creator with the process); the display entry is published in
         * between, with sshd's own identity, so it exists before SYLOGIN runs. */
        if (vms_login_begin(user)) {
            dropbear_log(LOG_WARNING, "cannot start the session as %s", user);
            return DROPBEAR_FAILURE;
        }
        if (open_terminal(s)) {
            vms_login_end();
            dropbear_log(LOG_WARNING, "PTD create failed");
            return DROPBEAR_FAILURE;
        }
        vms_login_suspend();
        vms_x11_publish(s->pty.device, user);
        if (vms_login_resume(user)) {
            vms_login_end();
            vms_x11_cleanup();
            sshd_pty_close(&s->pty);
            return DROPBEAR_FAILURE;
        }
        sshd_pty_set_efns(&s->pty, vms_io_efn(3), vms_io_efn(5), vms_io_efn(4), vms_io_efn(6));
        if (sshd_pty_start_shell_flags(&s->pty, 1, 0x2000UL /* PRC$M_NOPASSWORD */)) {
            vms_login_end();
            dropbear_log(LOG_WARNING, "terminal process start failed");
            sshd_pty_close(&s->pty);
            return DROPBEAR_FAILURE;
        }
        vms_login_end();
    } else {
        if (open_terminal(s)) {
            dropbear_log(LOG_WARNING, "PTD create failed");
            return DROPBEAR_FAILURE;
        }
        sshd_pty_set_efns(&s->pty, vms_io_efn(3), vms_io_efn(5), vms_io_efn(4), vms_io_efn(6));
        if (sshd_pty_start_shell(&s->pty, s->loginout)) {
            dropbear_log(LOG_WARNING, "terminal process start failed");
            sshd_pty_close(&s->pty);
            return DROPBEAR_FAILURE;
        }
    }
    {
        unsigned short size = 64;
        int active_now, stopped_now;
        sshd_pty_window_size(&size);             /* typeahead size less a margin, at most 64 */
        s->window_max = size ? size : 8;
        sshd_pty_input_state(&s->pty, &active_now, &stopped_now, &s->epoch_seen);
    }
    s->started = 1;
    if (!real) vms_x11_publish(s->pty.device, NULL);
    vms_io_set_poll(1);                          /* notice the end of the user's process (check_idle) */
    channel->readfd = VMS_VFD_RD;
    channel->writefd = VMS_VFD_WR;
    channel->errfd = -1;                         /* closed: the terminal has one stream */
    channel->bidir_fd = 0;
    dropbear_log(LOG_INFO, s->exec ? "exec session started as %s (persona login)" : real ? "session started as %s (persona login, no LOGINOUT prompt)" : s->loginout ? "LOGINOUT session started" : "anonymous session started", user ? user : "");
    return DROPBEAR_SUCCESS;
}

static int shell_request(struct Channel *channel, struct vms_sess *s) { return start_session(channel, s, 0); }

/* exec (RFC 4254 6.5): after the user's login the command is typed into the terminal between two marker lines (exec_make_script). */
static int exec_request(struct Channel *channel, struct vms_sess *s)
{
    unsigned int clen, i;
    char *cmd = buf_getstring(ses.payload, &clen);
    int ret = DROPBEAR_FAILURE;
    if (!s->started && !s->pty_req && vms_real_login && strlen(cmd) == clen && clen < 2000 && is_copy_id(cmd)) {
        s->keyin = s->started = 1;
        s->keyin_say = strstr(cmd, "echo Key installed.") != NULL;
        cur = s;
        channel->readfd = VMS_VFD_RD;
        channel->writefd = VMS_VFD_WR;
        channel->errfd = -1;
        channel->bidir_fd = 0;
        dropbear_log(LOG_INFO, "key install (ssh-copy-id) started for %s", ses.authstate.pw_name);
        ret = DROPBEAR_SUCCESS;
        goto out;
    }
    if (clen == 0 || clen > 300) { dropbear_log(LOG_WARNING, "exec refused: command length %u", clen); goto out; }
    for (i = 0; i < clen; i++)
        if ((unsigned char)cmd[i] < 32 || (unsigned char)cmd[i] == 127) { dropbear_log(LOG_WARNING, "exec refused: control character in the command"); goto out; }
    if (!s->started && !s->pty_req && vms_real_login && vms_scp_command(cmd)) {
        char line[256];
        if (vms_scp_start(ses.authstate.pw_name, cmd, line, sizeof(line))) { dropbear_log(LOG_WARNING, "scp refused: cannot set it up"); goto out; }
        exec_make_script(s, line);
        s->scp = 1;
        ret = start_session(channel, s, 1);
        if (ret != DROPBEAR_SUCCESS) { s->scp = 0; vms_scp_close(); }
        goto out;
    }
    exec_make_script(s, cmd);
    ret = start_session(channel, s, 1);
out:
    m_free(cmd);
    return ret;
}

static void chansessionrequest(struct Channel *channel)
{
    struct vms_sess *s = (struct vms_sess *)channel->typedata;
    unsigned int typelen;
    unsigned char wantreply;
    char *type;
    int ret = DROPBEAR_FAILURE;

    type = buf_getstring(ses.payload, &typelen);
    wantreply = buf_getbool(ses.payload);
    if (typelen == 7 && strncmp(type, "pty-req", 7) == 0) {
        ret = pty_request(s);
    } else if (typelen == 5 && strncmp(type, "shell", 5) == 0) {
        ret = shell_request(channel, s);
    } else if (typelen == 4 && strncmp(type, "exec", 4) == 0) {
        ret = exec_request(channel, s);
    } else if (typelen == 7 && strncmp(type, "x11-req", 7) == 0) {
        ret = s->started ? DROPBEAR_FAILURE : vms_x11_request();
    } else if (typelen == 13 && strncmp(type, "window-change", 13) == 0) {
        ret = window_change(s);
    }
    if (wantreply) {
        if (ret == DROPBEAR_SUCCESS) send_msg_channel_success(channel);
        else send_msg_channel_failure(channel);
    }
    m_free(type);
}

static int sesscheckclose(struct Channel *channel)
{
    struct vms_sess *s = (struct vms_sess *)channel->typedata;
    return s && s->exited;
}

static void closechansess(const struct Channel *channel)
{
    struct vms_sess *s = (struct vms_sess *)channel->typedata;
    if (!s || !s->exited) return;
    CHECKCLEARTOWRITE();
    buf_putbyte(ses.writepayload, SSH_MSG_CHANNEL_REQUEST);
    buf_putint(ses.writepayload, channel->remotechan);
    buf_putstring(ses.writepayload, "exit-status", 11);
    buf_putbyte(ses.writepayload, 0);
    buf_putint(ses.writepayload, s->keyin ? (s->keyin_done ? s->keyin_status : 1) : s->exec ? exec_exit_code(s) : 0);
    encrypt_packet();
}

static void cleanupchansess(const struct Channel *channel)
{
    struct vms_sess *s = (struct vms_sess *)channel->typedata;
    if (!s) return;
    vms_x11_cleanup();
    if (s->scp) vms_scp_close();
    if (s->started && !s->keyin) {
        vms_io_set_poll(0);
        sshd_pty_close(&s->pty);
        dropbear_log(LOG_INFO, s->loginout ? "LOGINOUT session closed" : "anonymous session closed");
    }
    if (cur == s) cur = NULL;
    m_free(s);
}

const struct ChanType svrchansess = {
    "session",
    newchansess,
    sesscheckclose,
    chansessionrequest,
    closechansess,
    cleanupchansess
};

void svr_chansessinitialise(void) { cur = NULL; }

/* Loop handler: notice that the terminal process has ended and let the channel layer
 * drain the remaining output, send exit-status, EOF and close. */
void svr_chansess_checksignal(void)
{
    if (!session_active() || cur->exited) return;
    if (cur->keyin) {
        if (cur->keyin_done && cur->ob_off >= cur->ob_len) {
            cur->exited = 1;
            cur->channel->flushing = 1;
            ses.channel_signal_pending = 1;
        }
        return;
    }
    {                                            /* terminal size and characteristics (asynchronous) */
        int changed;
        if (cur->pty.chars_changed) {            /* VMS (or our own SETMODE) changed a characteristic */
            cur->pty.chars_changed = 0;
            sshd_pty_term_refresh(&cur->pty);
        }
        sshd_pty_term_poll(&cur->pty, &changed);
        if (changed)
            dropbear_log(LOG_INFO, "terminal size is now %lux%lu", cur->pty.tcols, cur->pty.trows);
    }
    exec_pump();
    fill_ob();
    exec_pump();
    if ((cur->pty.idle || cur->exec_state == 2) && cur->ob_off >= cur->ob_len) {
        cur->exited = 1;
        cur->channel->flushing = 1;
        ses.channel_signal_pending = 1;          /* make channelio run check_close */
    }
}
