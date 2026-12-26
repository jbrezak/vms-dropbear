/* Hooks between the vendored Dropbear core and the VMS platform layer
 * (dropbear/vms). Declarations only: see vms_main.c, vms_session.c, vms_hostkey.c. */
#ifndef VMS_HOOKS_H
#define VMS_HOOKS_H
#include <stdio.h>
#include "buffer.h"
#ifdef __VMS
/* Socket I/O for the SSH connection: $QIO and event flags (vms/vms_io.c). */
#define VMS_IO_NEFN 8   /* flags 0..2: read, write, timer; 3..7: the session (PTD) */
int vms_io_init(int fd);
int vms_socket_nbio(int fd, int enabled);
void vms_trace(unsigned char tag);   /* latency trace tag (DBEAR_IO_TRACE) */
unsigned long vms_io_efn(int i);
void vms_io_set_poll(int secs);   /* wake the loop at least this often while a session runs */
int vms_sock_read(int fd, void *buf, unsigned int len);
int vms_sock_write(int fd, const void *buf, unsigned int len);
/* Wait until the write in flight completes (at most secs seconds): 1 if idle, 0 on timeout. */
int vms_io_drain(int secs);
/* Rekey thresholds from SSHD_REKEY_BYTES / SSHD_REKEY_SECONDS (test listeners); see localoptions.h. */
void vms_rekey_init(void);
/* Rekey throttling (vms_throttle.c): limits from SSHD_REKEY_BURST / SSHD_REKEY_WINDOW; the table swap is done on the first loop pass. */
void vms_throttle_init(void);
void vms_throttle_install(void);
/* select() replacement: waits on the socket's read/write completions, any session event
 * flags and the timeout in one SYS$WFLOR. */
int vms_select(int sock_in, int sock_out, fd_set *rd, fd_set *wr, struct timeval *tv);
/* X11 sockets, event driven (vms_io.c): register a connected data socket or a listening one; read/write have read()/write() semantics;
 * flush waits briefly for a write in flight (before shutdown), release forgets the socket (before close). */
int vms_xs_add(int fd);
int vms_xs_listener(int fd);
int vms_xs_is(int fd);
int vms_xs_read(int fd, void *buf, unsigned int len);
int vms_xs_write(int fd, const void *buf, unsigned int len);
void vms_xs_flush(int fd);
void vms_xs_release(int fd);
/* 44 fresh bytes from the entropy pool (sshd_pool_draw plus VMS state mixing). */
int vms_entropy_draw(unsigned char out[44]);
/* Virtual descriptors for the PTD-backed session channel (vms/vms_chansession.c).
 * The channel layer keeps using readfd/writefd; these numbers are never real. */
#define VMS_VFD_RD 200
#define VMS_VFD_WR 201
unsigned long vms_io_xefn(void);      /* the flag, and the AST that sets it, for I/O on things other than the SSH socket */
void vms_io_wake(int unused);

/* scp (vms/vms_scpsrv.c): the channel is connected to a helper image through two mailboxes */
void vms_mbx_priv(int on);             /* SYSPRV around an I/O on a user's mailbox */
int vms_scp_command(const char *cmd);
int vms_scp_start(const char *user, const char *cmd, char *line, size_t cap);
int vms_scp_active(void);
int vms_scp_readable(void);
int vms_scp_read(void *buf, unsigned int len);
int vms_scp_writeready(void);
int vms_scp_write(const void *buf, unsigned int len);
void vms_scp_eof(void);
void vms_scp_close(void);

int vms_vfd_is(int fd);
int vms_vfd_read(int fd, void *buf, unsigned int len);
int vms_vfd_write(int fd, const void *buf, unsigned int len);
void vms_vfd_close(int fd);
int vms_vfd_pending(int fd);
int vms_vfd_ready(int fd, int for_write);
/* Real authentication and the privilege window (vms/vms_auth.c, doc/x11.md sections 5 and 8). */
extern int vms_real_login;                  /* a password or key authenticated the user */
void vms_priv_init(void);                   /* drop IMPERSONATE and SYSPRV at start */
int vms_priv_enter(void);
void vms_priv_leave(void);
int vms_intr_blocked(const char *user);     /* failed-login counter: this address or user+address is locked out */
void vms_intr_report(const char *user, int user_exists);   /* a failed password, for VMS break-in detection only */
int vms_username_ok(const char *in, char *out, size_t cap);
FILE *vms_auth_open_keyfile(const char *user);
int vms_login_begin(const char *user);      /* window + persona assumed */
void vms_login_suspend(void);               /* persona reverted, window kept */
int vms_login_resume(const char *user);
void vms_login_end(void);
int vms_auth_install_keys(const char *user, char *text, char *msg, size_t cap);   /* ssh-copy-id */
/* X11 forwarding (vms/vms_x11.c, doc/x11.md). */
struct Channel;
int vms_x11_request(void);
void vms_x11_trace(const struct Channel *channel, int dir, const unsigned char *b, unsigned int want, int got, int err);   /* SSHD_X11_TRACE=1 */
struct Channel;
void vms_cli_x11_request(const struct Channel *channel);   /* client: send x11-req for the display in DECW$DISPLAY (vms_cli_x11.c) */
int vms_cli_exit_status(int code, int remote);   /* client: the DCL $STATUS for a remote exit code (remote=1) or a local failure (0) */
int vms_cli_input_keys(const char *path);      /* client: public keys as the command's standard input (SSH /COPY_ID) */
int vms_cli_input_active(void);
char *vms_ssh_file(const char *name);   /* client: per-user file under SYS$LOGIN:[.SSH] (or SSH_CONFIG), malloc'd */
void vms_x11_publish(const char *device, const char *user);
void vms_x11_cleanup(void);
int vms_cli_term_init(void);
int vms_cli_term_size(unsigned int *cols, unsigned int *rows);
const char *vms_cli_term_type(void);
void vms_cli_term_cleanup(void);
/* Nonzero when SSH "none" authentication is allowed (the anonymous/LOGINOUT modes). */
int vms_auth_none_allowed(void);
/* If buf holds a host seed (64 hex digits or 32 raw bytes), rewrite it as a
 * Dropbear Ed25519 private key blob; returns 1 if converted, 0 if left alone. */
int vms_seed_to_privkey(buffer *buf);
#endif
#endif
