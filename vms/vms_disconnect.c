/* SSH_MSG_DISCONNECT with a reason on protocol errors (backlog P1-7, RFC 4253 section 11.1).
 *
 * Upstream Dropbear closes the connection on a protocol error without telling the peer (it only
 * receives SSH_MSG_DISCONNECT). This is installed as the engine's exit handler in place of
 * svr_dropbear_exit (vms_main.c) and so patches no upstream file: it maps the exit message to a
 * reason code, queues one DISCONNECT packet through the normal encrypt path, writes it out
 * synchronously, then runs the unchanged svr_dropbear_exit (log line, cleanup, exit).
 *
 * Only errors the peer caused or can act on are announced. I/O errors, the peer closing,
 * timeouts and internal faults are not: there is nobody to tell, or nothing useful to say. The
 * text sent is a fixed phrase per reason, never the internal message. */
#include "../src/includes.h"
#include "../src/session.h"
#include "../src/packet.h"
#include "../src/ssh.h"
#include "../vms/include/vms_hooks.h"
#include <stdarg.h>

extern void svr_dropbear_exit(int exitcode, const char *format, va_list param);

struct reason_map { const char *prefix; unsigned int code; };

/* First match wins, so the specific "bad packet size" comes before the general "Integrity error".
 * "Error decrypting" is a failed Poly1305 tag in this build: chacha20-poly1305 is the only
 * cipher, and its length decryption cannot fail. */
static const struct reason_map reasons[] = {
    { "Integrity error (bad packet size",        SSH_DISCONNECT_PROTOCOL_ERROR },
    { "Error decrypting",                        SSH_DISCONNECT_MAC_ERROR },
    { "Integrity error",                         SSH_DISCONNECT_MAC_ERROR },
    { "Bad packet size",                         SSH_DISCONNECT_PROTOCOL_ERROR },
    { "Unexpected packet type",                  SSH_DISCONNECT_PROTOCOL_ERROR },
    { "Received message",                        SSH_DISCONNECT_PROTOCOL_ERROR },
    { "Unexpected newkeys message",              SSH_DISCONNECT_PROTOCOL_ERROR },
    { "Unexpected KEXINIT",                      SSH_DISCONNECT_PROTOCOL_ERROR },
    { "First packet wasn't kexinit",             SSH_DISCONNECT_PROTOCOL_ERROR },
    { "Premature kexdh_init message received",   SSH_DISCONNECT_PROTOCOL_ERROR },
    { "Bad kex value",                           SSH_DISCONNECT_KEY_EXCHANGE_FAILED },
    { "Bad curve25519",                          SSH_DISCONNECT_KEY_EXCHANGE_FAILED },
    { "Bad sntrup",                              SSH_DISCONNECT_KEY_EXCHANGE_FAILED },
    { "No matching algo",                        SSH_DISCONNECT_KEY_EXCHANGE_FAILED },
    { "Too many remote algorithms",              SSH_DISCONNECT_PROTOCOL_ERROR },
    { "Request for connection before auth",      SSH_DISCONNECT_PROTOCOL_ERROR },
    { "Unrecognised SSH_MSG_SERVICE_REQUEST",    SSH_DISCONNECT_SERVICE_NOT_AVAILABLE },
    { "unknown service in auth",                 SSH_DISCONNECT_SERVICE_NOT_AVAILABLE },
    { "Attempted username with a null byte",     SSH_DISCONNECT_PROTOCOL_ERROR },
    { "Client trying multiple usernames",        SSH_DISCONNECT_PROTOCOL_ERROR },
    { "Max auth tries reached",                  SSH_DISCONNECT_PROTOCOL_ERROR },
    { "Too many rekey requests",                 SSH_DISCONNECT_PROTOCOL_ERROR },
    { "Incompatible remote version",             SSH_DISCONNECT_PROTOCOL_VERSION_NOT_SUPPORTED },
    { 0, 0 }
};

static const char *reason_text(unsigned int code)
{
    switch (code) {
    case SSH_DISCONNECT_MAC_ERROR:                    return "MAC error";
    case SSH_DISCONNECT_KEY_EXCHANGE_FAILED:          return "key exchange failed";
    case SSH_DISCONNECT_SERVICE_NOT_AVAILABLE:        return "service not available";
    case SSH_DISCONNECT_PROTOCOL_VERSION_NOT_SUPPORTED: return "protocol version not supported";
    default:                                          return "protocol error";
    }
}

static unsigned int reason_for(const char *msg)
{
    const struct reason_map *r;
    for (r = reasons; r->prefix; r++)
        if (strncmp(msg, r->prefix, strlen(r->prefix)) == 0) return r->code;
    return 0;
}

/* Queue the packet and write the queue out, waiting for the socket; bounded, best effort. */
static void send_disconnect(unsigned int code)
{
    const char *text = reason_text(code);
    int rounds;

    if (!ses.writepayload || !ses.keys || ses.sock_out < 0) return;
    buf_setlen(ses.writepayload, 0);
    buf_setpos(ses.writepayload, 0);
    buf_putbyte(ses.writepayload, SSH_MSG_DISCONNECT);
    buf_putint(ses.writepayload, code);
    buf_putstring(ses.writepayload, text, strlen(text));
    buf_putstring(ses.writepayload, "", 0);          /* language tag */
    encrypt_packet();
    for (rounds = 0; rounds < 8 && !isempty(&ses.writequeue); rounds++) {
        write_packet();                              /* one write per call */
        if (!isempty(&ses.writequeue)) vms_io_drain(1);
    }
    vms_io_drain(2);                                 /* the last write must finish before exit */
}

/* svr_dropbear_exit takes a va_list: hand it the already rendered text as one argument. */
static void exit_text(int exitcode, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    svr_dropbear_exit(exitcode, fmt, ap);
    va_end(ap);
}

void vms_dropbear_exit(int exitcode, const char *format, va_list param)
{
    static int busy;
    char msg[150];
    unsigned int code;

    if (busy) {                                      /* an error while sending: just leave */
        svr_dropbear_exit(exitcode, format, param);
        return;                                      /* not reached */
    }
    busy = 1;
    vsnprintf(msg, sizeof(msg), format, param);
    code = reason_for(msg);
    if (code) send_disconnect(code);
    exit_text(exitcode, "%s", msg);                  /* busy stays set: cleanup errors just exit */
}
