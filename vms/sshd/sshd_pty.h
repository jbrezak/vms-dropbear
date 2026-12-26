#ifndef SSHD_PTY_H
#define SSHD_PTY_H
#include <stddef.h>
#include "sshd_term.h"

typedef struct sshd_pty {
    unsigned short control;
    unsigned long pid;
    unsigned char *pages;
    char device[64];
    volatile int idle;
    volatile int write_done;
    volatile int read_active;
    volatile int input_stopped;
    volatile unsigned long input_epoch;
    int read_pending;
    /* Event flags for the event-driven session loop; 0 means unused, and
     * the polled behavior is kept (flow probe, SSHD_IO_MODEL=SELECT). */
    unsigned long ef_read;    /* PTD output read completed */
    unsigned long ef_write;   /* PTD input write completed */
    unsigned long ef_event;   /* idle, read start/end, XOFF/XON notification */
    unsigned long ef_wtimer;  /* timer flag for the bounded write wait */
    /* Terminal characteristics (vms/sshd/sshd_term.h). The type and size go in at
     * creation (sshd_pty_open_chars). A channel to the FTA device (never the control channel) is
     * assigned right after creation, before the user's process starts, and kept for the session:
     * once the process owns the terminal a new assign fails with SS$_DEVALLOC, and the manual
     * names this second channel as the way to alter characteristics. With it open the PTD no
     * longer calls terminal_idle at logout, so sshd_pty_term_poll detects the end of the session
     * from the device's reference count (tusers_seen: the user's process has been seen on the
     * terminal). chars_changed is set by the PTD$C_CHAR_CHANGED event. */
    unsigned char tusers_seen;
    unsigned short tchan;
    volatile int chars_changed;
    unsigned int tbuflen;     /* characteristics buffer length in use: 16, or 12 on fallback */
    /* Later changes are asynchronous: SETMODE and SENSEMODE queue behind the user's outstanding
     * read (terminal driver, full duplex: reads and all non-writes share one queue), so a
     * resize takes effect when the application's current read completes, and a blocking call
     * from the session loop would deadlock. tbuf is the last known characteristics, tscratch
     * the buffer of the request in flight. */
    unsigned long tbuf[5], tscratch[5];
    volatile unsigned long tiosb[2];
    unsigned char tstate;     /* 0 idle, 1 SETMODE queued, 2 SENSEMODE queued */
    unsigned char tknown, tpending, tread_pending;
    unsigned long treq_cols, treq_rows;   /* the newest requested size */
    unsigned long tcols, trows;           /* the size the terminal had when last known */
    /* Diagnostics: read-completion AST calls and polls that found data. */
    volatile unsigned long read_asts;
    unsigned long read_collected;
} sshd_pty;

int sshd_pty_open(sshd_pty *pty);
void sshd_pty_set_efns(sshd_pty *pty, unsigned long ef_read,
                       unsigned long ef_write, unsigned long ef_event,
                       unsigned long ef_wtimer);
int sshd_pty_start_shell(sshd_pty *pty, int loginout);
int sshd_pty_start_shell_flags(sshd_pty *pty, int loginout, unsigned long extra_flags);
int sshd_pty_poll(sshd_pty *pty, unsigned char *out, size_t cap,
                  size_t *count);
int sshd_pty_write(sshd_pty *pty, const unsigned char *data, size_t length);
int sshd_pty_window_size(unsigned short *size);
void sshd_pty_input_state(sshd_pty *pty, int *active, int *stopped,
                          unsigned long *epoch);
void sshd_pty_close(sshd_pty *pty);

/* Like sshd_pty_open, with the terminal's initial characteristics (type, extended words, bits,
 * width and page length; zero cols or rows keep the system defaults) in the PTD$CREATE buffer. */
int sshd_pty_open_chars(sshd_pty *pty, const sshd_term_chars *c, int hold_channel);
/* Assign the terminal channel now if it is not yet (LOGINOUT mode: after its first output, because
 * a channel held before LOGINOUT starts keeps it from prompting). Returns the SYS$ASSIGN status,
 * or 1 when already held. A refused assign (SS$_DEVALLOC) only means later resizes are not applied. */
int sshd_pty_term_hold(sshd_pty *pty);

/* Asynchronous changes while the session runs. Request, then call sshd_pty_term_poll from the
 * session loop (the PTD event flag wakes it when a request completes). A newer resize replaces
 * one that is still queued. *changed is set when the known size changed. */
void sshd_pty_term_resize(sshd_pty *pty, unsigned long cols, unsigned long rows);
void sshd_pty_term_refresh(sshd_pty *pty);          /* re-read after PTD$C_CHAR_CHANGED */
int sshd_pty_term_poll(sshd_pty *pty, int *changed);

#endif
