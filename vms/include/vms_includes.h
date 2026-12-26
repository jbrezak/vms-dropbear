/* System headers for DEC C V6.4 / TCP/IP Services on VAX (VMS spike).
 * Replaces the Unix header block of upstream includes.h under __VMS. */
#ifndef VMS_INCLUDES_H
#define VMS_INCLUDES_H
#include <stdio.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <setjmp.h>
#include <assert.h>
#include <inttypes.h>
#include <unixio.h>

/* DEC C V7.3 has no strtok_r: vms/vms_cli_stubs.c provides it. */
char *strtok_r(char *str, const char *delim, char **saveptr);
#include <unistd.h>
#include <fcntl.h>
#include <types.h>
#include <stat.h>
#include <in.h>
#include <inet.h>
#include <socket.h>
#include <netdb.h>
#include <tcpip$inetdef.h>
#include <tcp.h>
typedef int socklen_t;
struct sockaddr_un { short sun_family; char sun_path[108]; };
#ifndef TCP_NODELAY
#define TCP_NODELAY 1
#endif
/* Items DEC C V6.4 / TCP/IP Services on VAX do not supply */
struct timespec { long tv_sec; long tv_nsec; };
typedef long suseconds_t;
struct termios { unsigned long c_iflag, c_oflag, c_cflag, c_lflag; unsigned char c_cc[32]; };
/* Unix account database: to be supplied by the VMS (SYSUAF) platform layer */
struct passwd { char *pw_name; char *pw_passwd; int pw_uid; int pw_gid; char *pw_gecos; char *pw_dir; char *pw_shell; };
struct passwd *getpwnam(const char *name);
struct passwd *getpwuid(int uid);
int getgroups(int n, int *list);
char *getpass(const char *prompt);
/* syslog priorities (no <syslog.h> on VMS) */
#define LOG_EMERG 0
#define LOG_ALERT 1
#define LOG_CRIT 2
#define LOG_ERR 3
#define LOG_WARNING 4
#define LOG_NOTICE 5
#define LOG_INFO 6
#define LOG_DEBUG 7
/* termios constants for termcodes.c (the PTD layer maps these to VMS terminal
 * characteristics; the values only need to be distinct) */
enum { VINTR, VQUIT, VERASE, VKILL, VEOF, VEOL, VEOL2, VSTART, VSTOP, VSUSP,
       VDSUSP, VREPRINT, VWERASE, VLNEXT, VFLUSH, VSWTCH, VSTATUS, VDISCARD };
#define IGNPAR 0x1
#define PARMRK 0x2
#define INPCK 0x4
#define ISTRIP 0x8
#define INLCR 0x10
#define IGNCR 0x20
#define ICRNL 0x40
#define IXON 0x80
#define IXANY 0x100
#define IXOFF 0x200
#define ISIG 0x400
#define ICANON 0x800
#define ECHO 0x1000
#define ECHOE 0x2000
#define ECHOK 0x4000
#define ECHONL 0x8000
#define NOFLSH 0x10000
#define TOSTOP 0x20000
#define IEXTEN 0x40000
#define OPOST 0x1
#define ONLCR 0x2
#define CS7 0x20
#define CS8 0x40
#define PARENB 0x100
#define PARODD 0x200
#define LOG_PID 1
#define LOG_AUTH 4
#define LOG_AUTHPRIV 10
void openlog(const char *ident, int option, int facility);
void syslog(int priority, const char *format, ...);
/* No core files, symlinks or rlimits on VMS: harmless stand-ins */
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
struct rlimit { unsigned long rlim_cur; unsigned long rlim_max; };
#define RLIMIT_CORE 4
int getrlimit(int resource, struct rlimit *rlim);
int setrlimit(int resource, const struct rlimit *rlim);
/* DEC C V6.4 on VAX declares neither: the VMS platform layer (vms_compat.c) supplies them */
int snprintf(char *str, size_t size, const char *format, ...);
int vsnprintf(char *str, size_t size, const char *format, va_list ap);
#ifndef MIN
#define MIN(a,b) (((a)<(b))?(a):(b))
#endif
#ifndef MAX
#define MAX(a,b) (((a)>(b))?(a):(b))
#endif
typedef unsigned char u_int8_t;
typedef unsigned short u_int16_t;
typedef unsigned int u_int32_t;
#endif
