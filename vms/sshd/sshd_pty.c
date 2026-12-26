/* One PTD for a same-UIC DCL test or a LOGINOUT-managed VMS login. */
#include "sshd_pty.h"
#include <string.h>

#ifdef __VMS
#include <stdio.h>
#include <descrip.h>
#include <iodef.h>
#include <dvidef.h>
#include <prcdef.h>
#include <ptddef.h>
#include <ssdef.h>
#include <syidef.h>

extern int LIB$GET_VM_PAGE();
extern int LIB$FREE_VM_PAGE();
extern int LIB$WAIT();
extern int PTD$CREATE();
extern int PTD$READ();
extern int PTD$WRITE();
extern int PTD$CANCEL();
extern int PTD$DELETE();
extern int SYS$GETDVIW();
extern int SYS$GETSYIW();
extern int PTD$SET_EVENT_NOTIFICATION();
extern int SYS$CREPRC();
extern int SYS$ASSIGN();
extern int SYS$DASSGN();
extern int SYS$QIOW();
extern int SYS$QIO();
extern int SYS$CANCEL();
extern int SYS$DELPRC();
extern int SYS$SETEF();
extern int SYS$CLREF();
extern int SYS$READEF();
extern int SYS$WFLOR();
extern int SYS$SETIMR();
extern int SYS$CANTIM();

#define PTD_WRITE_TIMER_ID 78
#define PTD_WRITE_LIMIT_MS 5000L

struct ptd_buffer {
    unsigned short status, count;
    unsigned char data[508];
};
struct dvi_item {
    unsigned short length, code;
    void *buffer;
    unsigned long *retlen;
};
struct iosb {
    unsigned short status, count;
    unsigned long reserved;
};
/* The characteristics buffer: class, type, width, basic word (page length in the top byte),
 * extended word, third word. The same layout serves PTD$CREATE, IO$_SENSEMODE and IO$_SETMODE. */
struct term_buf {
    unsigned char cls, type;
    unsigned short width;
    unsigned long basic, ext, ext3;
};

/* AST routines only record the event and signal the session loop's flag;
 * they call nothing else. */
static void signal_flag(unsigned long efn)
{
    if (efn) SYS$SETEF(efn);
}

static void terminal_idle(sshd_pty *pty)
{
    pty->idle = 1;
    signal_flag(pty->ef_event);
}

static void write_done(sshd_pty *pty)
{
    pty->write_done = 1;
    signal_flag(pty->ef_write);
}

static void read_done(sshd_pty *pty)
{
    pty->read_asts++;
    signal_flag(pty->ef_read);
}

static void input_read_started(sshd_pty *pty)
{
    pty->read_active = 1;
    pty->input_epoch++;
    signal_flag(pty->ef_event);
}

static void input_read_ended(sshd_pty *pty)
{
    pty->read_active = 0;
    pty->input_epoch++;
    signal_flag(pty->ef_event);
}

static void input_xoff(sshd_pty *pty)
{
    pty->input_stopped = 1;
    signal_flag(pty->ef_event);
}

/* PTD$C_CHAR_CHANGED: the terminal driver changed a characteristic (ours, or a user running
 * SET TERMINAL). The session loop re-reads the size when it sees the flag. */
static void chars_changed(sshd_pty *pty)
{
    pty->chars_changed = 1;
    signal_flag(pty->ef_event);
}

static void input_xon(sshd_pty *pty)
{
    pty->input_stopped = 0;
    pty->input_epoch++;
    signal_flag(pty->ef_event);
}

void sshd_pty_set_efns(sshd_pty *pty, unsigned long ef_read,
                       unsigned long ef_write, unsigned long ef_event,
                       unsigned long ef_wtimer)
{
    pty->ef_read = ef_read;
    pty->ef_write = ef_write;
    pty->ef_event = ef_event;
    pty->ef_wtimer = ef_wtimer;
}

/* Wait for the PTD$WRITE completion AST on its event flag, bounded by the
 * same 5 s limit the polled loop used.  Replaces 10 ms LIB$WAIT ticks. */
static void wait_write_done(sshd_pty *pty)
{
    unsigned long delta[2], state = 0;
    delta[0] = (unsigned long)(-(PTD_WRITE_LIMIT_MS * 10000L));
    delta[1] = 0xFFFFFFFFUL;
    SYS$CLREF(pty->ef_wtimer);
    SYS$SETIMR(pty->ef_wtimer, delta, 0, PTD_WRITE_TIMER_ID, 0);
    while (!pty->write_done) {
        SYS$WFLOR(pty->ef_write,
                  (1UL << (pty->ef_write & 31)) |
                  (1UL << (pty->ef_wtimer & 31)));
        SYS$READEF(pty->ef_write, &state);
        if (state & (1UL << (pty->ef_wtimer & 31))) break;
    }
    SYS$CANTIM(PTD_WRITE_TIMER_ID, 0);
    SYS$CLREF(pty->ef_wtimer);
}

void sshd_pty_input_state(sshd_pty *pty, int *active, int *stopped,
                          unsigned long *epoch)
{
    *active = pty->read_active;
    *stopped = pty->input_stopped;
    *epoch = pty->input_epoch;
}

static int enable_input_events(sshd_pty *pty)
{
    int status;
    status = PTD$SET_EVENT_NOTIFICATION(pty->control, 0, 0, 0,
                                         PTD$C_ENABLE_READ);
    if (!(status & 1)) goto failed;
    status = PTD$SET_EVENT_NOTIFICATION(pty->control, input_read_started,
                                         pty, 0, PTD$C_START_READ);
    if (!(status & 1)) goto failed;
    status = PTD$SET_EVENT_NOTIFICATION(pty->control, input_read_ended,
                                         pty, 0, PTD$C_END_READ);
    if (!(status & 1)) goto failed;
    status = PTD$SET_EVENT_NOTIFICATION(pty->control, input_xoff,
                                         pty, 0, PTD$C_SEND_XOFF);
    if (!(status & 1)) goto failed;
    status = PTD$SET_EVENT_NOTIFICATION(pty->control, input_xon,
                                         pty, 0, PTD$C_SEND_XON);
    if (!(status & 1)) goto failed;
    status = PTD$SET_EVENT_NOTIFICATION(pty->control, chars_changed,
                                         pty, 0, PTD$C_CHAR_CHANGED);
    if (status & 1) return 0;
failed:
    printf("PTD input notification setup failed: %08x\n", (unsigned)status);
    return -1;
}

int sshd_pty_window_size(unsigned short *size)
{
    struct dvi_item items[2];
    struct iosb iosb;
    unsigned long typeahead = 0;
    int status;
    memset(items, 0, sizeof(items));
    memset(&iosb, 0, sizeof(iosb));
    items[0].length = sizeof(typeahead);
    items[0].code = SYI$_TTY_TYPAHDSZ;
    items[0].buffer = &typeahead;
    status = SYS$GETSYIW(0, 0, 0, items, &iosb, 0, 0);
    if (!(status & 1) || !(iosb.status & 1) || typeahead <= 8) {
        printf("terminal typeahead size unavailable: %08x %04x size %lu\n",
               (unsigned)status, (unsigned)iosb.status, typeahead);
        return -1;
    }
    typeahead -= 8; /* The terminal raises flow warnings eight bytes early. */
    if (typeahead > 64) typeahead = 64;
    *size = (unsigned short)typeahead;
    return 0;
}

static int queue_read(sshd_pty *pty)
{
    struct ptd_buffer *buffer = (struct ptd_buffer *)pty->pages;
    int status;
    memset(buffer, 0, sizeof(*buffer));
    /* With event flags the read completes through a flag-setting AST (and
     * the flag argument); otherwise the old unused flag 17 is passed. */
    status = PTD$READ(pty->ef_read ? pty->ef_read : 17, pty->control,
                      pty->ef_read ? read_done : 0, pty,
                      buffer, sizeof(buffer->data));
    if (!(status & 1)) return -1;
    pty->read_pending = 1;
    return 0;
}

/* A channel to the terminal for IO$_SENSEMODE/IO$_SETMODE (see sshd_pty.h): assigned before the
 * user's process starts and kept; the PTD no longer reports the terminal free at logout, so the end
 * of the session is found from the reference count (check_idle). */
static int term_open(sshd_pty *pty)
{
    struct dsc$descriptor_s dev;
    int status;
    if (pty->tchan) return 0;
    dev.dsc$w_length = (unsigned short)strlen(pty->device);
    dev.dsc$b_dtype = DSC$K_DTYPE_T;
    dev.dsc$b_class = DSC$K_CLASS_S;
    dev.dsc$a_pointer = pty->device;
    status = SYS$ASSIGN(&dev, &pty->tchan, 0, 0);
    if (!(status & 1)) {
        printf("terminal channel assign failed: %08x\n", (unsigned)status);
        pty->tchan = 0;
        return -1;
    }
    printf("terminal channel %u assigned to %s\n", (unsigned)pty->tchan, pty->device);
    return 0;
}

int sshd_pty_term_hold(sshd_pty *pty)
{
    struct dsc$descriptor_s dev;
    int status;
    if (pty->tchan) return 1;
    dev.dsc$w_length = (unsigned short)strlen(pty->device);
    dev.dsc$b_dtype = DSC$K_DTYPE_T;
    dev.dsc$b_class = DSC$K_CLASS_S;
    dev.dsc$a_pointer = pty->device;
    status = SYS$ASSIGN(&dev, &pty->tchan, 0, 0);
    if (!(status & 1)) pty->tchan = 0;
    return status;
}

/* With our channel open, the end of the user's process shows as the reference count of the
 * terminal falling back to one (ours). It must have been seen above one first, so the moment before
 * the process opens the terminal is not taken for the end. */
static void check_idle(sshd_pty *pty)
{
    struct dvi_item items[2];
    struct iosb iosb;
    unsigned long refcnt = 0;
    int status;
    if (!pty->tchan || !pty->pid || pty->idle) return;
    memset(items, 0, sizeof(items));
    memset(&iosb, 0, sizeof(iosb));
    items[0].length = sizeof(refcnt);
    items[0].code = DVI$_REFCNT;
    items[0].buffer = &refcnt;
    status = SYS$GETDVIW(0, pty->tchan, 0, items, &iosb, 0, 0, 0);
    if (!(status & 1) || !(iosb.status & 1)) return;
    if (refcnt > 1) pty->tusers_seen = 1;
    else if (pty->tusers_seen) terminal_idle(pty);
}

/* PTD$CREATE with an optional characteristics buffer (12, 16 or 20 bytes; the layout is the same
 * as for IO$_SENSEMODE). The buffer is the terminal's initial characteristics, so type and size
 * need no channel to the terminal and survive when the terminal is freed. */
static int open_with(sshd_pty *pty, struct term_buf *tb, unsigned short tblen, int hold)
{
    struct dvi_item items[2];
    struct iosb iosb;
    unsigned long pages = 2, length = 0;
    void *range[2];
    int status;
    memset(pty, 0, sizeof(*pty));
    status = LIB$GET_VM_PAGE(&pages, &pty->pages);
    if (!(status & 1)) return -1;
    range[0] = pty->pages;
    range[1] = pty->pages + 1023;
    if (tb) status = PTD$CREATE(&pty->control, 0, tb, tblen,
                                terminal_idle, pty, 0, range);
    else status = PTD$CREATE(&pty->control, 0, 0, 0,
                             terminal_idle, pty, 0, range);
    if (!(status & 1)) {
        printf("PTD create failed: %08x\n", (unsigned)status);
        sshd_pty_close(pty);
        return -1;
    }
    if (enable_input_events(pty)) { sshd_pty_close(pty); return -1; }
    memset(items, 0, sizeof(items));
    memset(&iosb, 0, sizeof(iosb));
    items[0].length = sizeof(pty->device) - 1;
    items[0].code = DVI$_TT_PHYDEVNAM;
    items[0].buffer = pty->device;
    items[0].retlen = &length;
    status = SYS$GETDVIW(0, pty->control, 0, items, &iosb, 0, 0, 0);
    if (!(status & 1) || !(iosb.status & 1) ||
        !length || length >= sizeof(pty->device)) {
        sshd_pty_close(pty); return -1;
    }
    pty->device[length] = '\0';
    if (!strstr(pty->device, "FTA")) { sshd_pty_close(pty); return -1; }
    pty->tchan = 0;
    pty->tbuflen = 16;
    if (tb) {                        /* what we asked for is what the terminal has */
        if (hold && term_open(pty)) { sshd_pty_close(pty); return -1; }   /* held for the session */
        memcpy(pty->tbuf, tb, sizeof(*tb));
        pty->tknown = 1;
        pty->tcols = tb->width;
        pty->trows = (tb->basic & SSHD_TTM_PAGE) >> SSHD_TT_PAGE_SHIFT;
    }
    printf("anonymous test PTD %s\n", pty->device);
    return 0;
}

int sshd_pty_open(sshd_pty *pty) { return open_with(pty, 0, 0, 0); }

/* System defaults of a new terminal (SYSGEN TTY_DEFCHAR and TTY_DEFCHAR2) as the base for the
 * buffer; the values a fresh PTD showed on the target are the fallback. */
static void system_defaults(unsigned long *basic, unsigned long *ext)
{
    struct { unsigned short length, code; void *buffer; void *retlen; } items[3];
    struct iosb iosb;
    unsigned long d1 = 0, d2 = 0;
    int status;
    memset(items, 0, sizeof(items));
    memset(&iosb, 0, sizeof(iosb));
    items[0].length = sizeof(d1); items[0].code = SYI$_TTY_DEFCHAR;  items[0].buffer = &d1;
    items[1].length = sizeof(d2); items[1].code = SYI$_TTY_DEFCHAR2; items[1].buffer = &d2;
    status = SYS$GETSYIW(0, 0, 0, items, &iosb, 0, 0);
    if ((status & 1) && (iosb.status & 1) && d1) { *basic = d1; *ext = d2; }
    else { *basic = 0x180012B0UL; *ext = 0x00001000UL; }
}

int sshd_pty_open_chars(sshd_pty *pty, const sshd_term_chars *c, int hold_channel)
{
    struct term_buf tb;
    unsigned long basic, ext;
    system_defaults(&basic, &ext);
    memset(&tb, 0, sizeof(tb));
    tb.cls = 66;                                    /* DC$_TERM */
    tb.type = c->type_set ? c->type : 0;
    tb.width = c->cols ? (unsigned short)c->cols : 80;
    basic = (basic | c->basic_set) & ~c->basic_clear;
    if (c->rows) basic = (basic & ~SSHD_TTM_PAGE) | (c->rows << SSHD_TT_PAGE_SHIFT);
    tb.basic = basic;
    tb.ext = c->ext_set ? c->ext : ext;
    tb.ext3 = c->ext3_set ? c->ext3 : 0;
    return open_with(pty, &tb, sizeof(tb), hold_channel);
}

/* The terminal's size and modes are changed through the channel to the terminal when sshd holds one (dialog and anonymous modes) and otherwise through
 * the PTD control channel: for a real login the user's process has the terminal allocated to its job, so SYS$ASSIGN from sshd fails with DEVALLOC, and
 * assigning earlier makes sshd the terminal's owner so that LOGINOUT cannot start. IO$_SETMODE on the control channel is accepted (probed on V7.3). */
static unsigned long term_efn(sshd_pty *pty) { return pty->ef_event ? pty->ef_event : 0; }

void sshd_pty_term_resize(sshd_pty *pty, unsigned long cols, unsigned long rows)
{
    if (cols) pty->treq_cols = cols;
    if (rows) pty->treq_rows = rows;
    pty->tpending = 1;
}

void sshd_pty_term_refresh(sshd_pty *pty) { pty->tread_pending = 1; }

int sshd_pty_term_poll(sshd_pty *pty, int *changed)
{
    struct term_buf *known = (struct term_buf *)pty->tbuf;
    struct term_buf *req = (struct term_buf *)pty->tscratch;
    unsigned short st;
    unsigned long cols, rows;
    int status;

    *changed = 0;
    if (!pty->tknown) return -1;
    check_idle(pty);
    if (pty->tstate) {
        st = (unsigned short)(pty->tiosb[0] & 0xFFFF);
        if (st == 0) {                                   /* still queued behind the terminal's read */
            if (pty->tstate == 1 && pty->tpending) SYS$CANCEL(pty->tchan);   /* a newer size replaces it */
            return 0;
        }
        if (st & 1) {
            cols = req->width;
            rows = (req->basic & SSHD_TTM_PAGE) >> SSHD_TT_PAGE_SHIFT;
            memcpy(pty->tbuf, req, sizeof(*req));
            if (cols != pty->tcols || rows != pty->trows) *changed = 1;
            pty->tcols = cols;
            pty->trows = rows;
        }
        if (!(st & 1) && st != 0x2C8 && pty->tbuflen == 16 && pty->tstate == 1) {
            pty->tbuflen = 12;                            /* older driver: no third word; retry */
            pty->tpending = 1;
        }
        pty->tstate = 0;                                  /* success, failure or cancelled */
    }
    if (pty->tpending) {
        unsigned long basic;
        memcpy(req, known, sizeof(*req));
        if (pty->treq_cols) req->width = (unsigned short)pty->treq_cols;
        basic = req->basic;
        if (pty->treq_rows) basic = (basic & ~SSHD_TTM_PAGE) | (pty->treq_rows << SSHD_TT_PAGE_SHIFT);
        req->basic = basic;
        pty->tpending = 0;
        pty->tiosb[0] = pty->tiosb[1] = 0;
        status = SYS$QIO(term_efn(pty), pty->tchan ? pty->tchan : pty->control, IO$_SETMODE, (void *)pty->tiosb, 0, 0,
                         req, pty->tbuflen, 0, 0, 0, 0);
        if (status & 1) pty->tstate = 1;
        else printf("terminal SETMODE not started: %08x\n", (unsigned)status);
        return 0;
    }
    if (pty->tread_pending) {
        pty->tread_pending = 0;
        memset(req, 0, sizeof(*req));
        pty->tiosb[0] = pty->tiosb[1] = 0;
        status = SYS$QIO(term_efn(pty), pty->tchan ? pty->tchan : pty->control, IO$_SENSEMODE, (void *)pty->tiosb, 0, 0,
                         req, pty->tbuflen, 0, 0, 0, 0);
        if (status & 1) pty->tstate = 2;
    }
    return 0;
}

int sshd_pty_start_shell(sshd_pty *pty, int loginout)
{
    return sshd_pty_start_shell_flags(pty, loginout, 0);
}

/* extra_flags are or-ed into the $CREPRC status flags (PRC$M_NOPASSWORD, PRC$M_INHERIT_PERSONA: the persona login probes, doc/x11.md section 6). */
int sshd_pty_start_shell_flags(sshd_pty *pty, int loginout, unsigned long extra_flags)
{
    static const char image_name[] = "SYS$SYSTEM:LOGINOUT.EXE";
    struct dsc$descriptor_s image, terminal;
    int status;
    if (!pty->control || pty->pid) return -1;
    image.dsc$w_length = sizeof(image_name) - 1;
    image.dsc$b_dtype = DSC$K_DTYPE_T;
    image.dsc$b_class = DSC$K_CLASS_S;
    image.dsc$a_pointer = (char *)image_name;
    terminal.dsc$w_length = (unsigned short)strlen(pty->device);
    terminal.dsc$b_dtype = DSC$K_DTYPE_T;
    terminal.dsc$b_class = DSC$K_CLASS_S;
    terminal.dsc$a_pointer = pty->device;
    pty->idle = 0;
    if (loginout && queue_read(pty)) return -1;
    status = SYS$CREPRC(&pty->pid, &image, &terminal, &terminal,
                        &terminal, 0, 0, 0, 4, 0, 0,
                        (loginout ? PRC$M_DETACH | PRC$M_INTER : PRC$M_INTER) | extra_flags,
                        0, 0);
    if (!(status & 1)) {
        printf("terminal process create failed: %d\n", status);
        pty->pid = 0;
        return -1;
    }
    printf("%s process %lu\n", loginout ? "LOGINOUT" : "anonymous test DCL",
           pty->pid);
    return loginout ? 0 : queue_read(pty);
}

int sshd_pty_poll(sshd_pty *pty, unsigned char *out, size_t cap,
                  size_t *count)
{
    struct ptd_buffer *buffer;
    *count = 0;
    if (!pty->read_pending) return 0;
    buffer = (struct ptd_buffer *)pty->pages;
    if (((volatile struct ptd_buffer *)buffer)->status == 0) return 0;
    pty->read_pending = 0;
    pty->read_collected++;
    if (!(buffer->status & 1)) return pty->idle ? 0 : -1;
    if (buffer->count > cap) return -1;
    if (buffer->count) {
        memcpy(out, buffer->data, buffer->count);
        *count = buffer->count;
    }
    if (!pty->idle && queue_read(pty)) return -1;
    return 0;
}

int sshd_pty_write(sshd_pty *pty, const unsigned char *data, size_t length)
{
    struct ptd_buffer *buffer;
    size_t offset = 0;
    if (!pty->pid) return -1;
    buffer = (struct ptd_buffer *)(pty->pages + 512);
    while (offset < length) {
        size_t segment = length - offset;
        float pause_seconds = 0.01f;
        float flow_pause_seconds = 0.05f;
        int status, tick;
        if (segment > 8) segment = 8;
        memset(buffer, 0, sizeof(*buffer));
        memcpy(buffer->data, data + offset, segment);
        pty->write_done = 0;
        if (pty->ef_write) SYS$CLREF(pty->ef_write);
        status = PTD$WRITE(pty->control, write_done, pty,
                           buffer, segment, 0, 0);
        if (!(status & 1)) {
            printf("PTD write start failed: %08x\n", (unsigned)status);
            return -1;
        }
        if (pty->ef_write && pty->ef_wtimer) {
            wait_write_done(pty);
        } else {
            for (tick = 0; tick < 500 && !pty->write_done; tick++)
                LIB$WAIT(&pause_seconds);
        }
        if (!pty->write_done ||
            (!(buffer->status & 1) && buffer->status != SS$_DATAOVERUN) ||
            !buffer->count || buffer->count > segment) {
            printf("PTD write completion: done %u status %04x count %u expected %u\n",
                   (unsigned)pty->write_done, (unsigned)buffer->status,
                   (unsigned)buffer->count, (unsigned)segment);
            return -1;
        }
        offset += buffer->count;
        /* DATAOVERUN reports the number accepted; give typeahead room
         * before submitting the remainder. DATALOST is not recoverable.
         */
        if (buffer->status == SS$_DATAOVERUN) LIB$WAIT(&flow_pause_seconds);
    }
    return 0;
}

void sshd_pty_close(sshd_pty *pty)
{
    unsigned long pages = 2;
    if (pty->pid) SYS$DELPRC(&pty->pid, 0);
    if (pty->tchan) SYS$DASSGN(pty->tchan);
    if (pty->control) {
        PTD$CANCEL(pty->control);
        PTD$DELETE(pty->control);
    }
    if (pty->pages) LIB$FREE_VM_PAGE(&pages, &pty->pages);
    memset(pty, 0, sizeof(*pty));
}

#else
int sshd_pty_open(sshd_pty *pty) { memset(pty, 0, sizeof(*pty)); return -1; }
void sshd_pty_set_efns(sshd_pty *pty, unsigned long ef_read,
                       unsigned long ef_write, unsigned long ef_event,
                       unsigned long ef_wtimer)
{ (void)pty; (void)ef_read; (void)ef_write; (void)ef_event; (void)ef_wtimer; }
int sshd_pty_start_shell(sshd_pty *pty, int loginout)
{ (void)pty; (void)loginout; return -1; }
int sshd_pty_start_shell_flags(sshd_pty *pty, int loginout, unsigned long f)
{ (void)pty; (void)loginout; (void)f; return -1; }
int sshd_pty_poll(sshd_pty *pty, unsigned char *out, size_t cap,
                  size_t *count)
{ (void)pty; (void)out; (void)cap; *count = 0; return -1; }
int sshd_pty_write(sshd_pty *pty, const unsigned char *data, size_t length)
{ (void)pty; (void)data; (void)length; return -1; }
int sshd_pty_window_size(unsigned short *size)
{ *size = 64; return 0; }
void sshd_pty_input_state(sshd_pty *pty, int *active, int *stopped,
                          unsigned long *epoch)
{ (void)pty; *active = *stopped = 0; *epoch = 0; }
void sshd_pty_close(sshd_pty *pty) { (void)pty; }
int sshd_pty_open_chars(sshd_pty *pty, const sshd_term_chars *c, int hold_channel)
{ (void)c; (void)hold_channel; return sshd_pty_open(pty); }
int sshd_pty_term_hold(sshd_pty *pty) { (void)pty; return 0; }
void sshd_pty_term_resize(sshd_pty *pty, unsigned long cols, unsigned long rows)
{ (void)pty; (void)cols; (void)rows; }
void sshd_pty_term_refresh(sshd_pty *pty) { (void)pty; }
int sshd_pty_term_poll(sshd_pty *pty, int *changed) { (void)pty; *changed = 0; return -1; }
#endif
