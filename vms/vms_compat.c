/* C runtime gaps on DEC C V6.4 / OpenVMS VAX that Dropbear's core needs (VMS spike).
 *
 * DEC C on VAX declares neither snprintf nor vsnprintf, syslog, nanosleep,
 * initgroups or rlimit.  This file supplies them with 8/16/32-bit arithmetic
 * only.  The formatter handles the conversions Dropbear actually uses
 * (%s %d %i %u %x %X %c %p %%, flags "-" and "0", width, precision, "*",
 * length modifiers h l z) and never writes more than `size` bytes.
 *
 * Host check:  cc -std=c99 -DVMS_COMPAT_HOST_TEST vms/vms_compat.c \
 *                 vms/vms_compat_test.c -o /tmp/vms_compat_test
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#ifdef VMS_COMPAT_HOST_TEST
#define VMS_VSNPRINTF vms_vsnprintf
#define VMS_SNPRINTF vms_snprintf
#else
#define VMS_VSNPRINTF vms_vsnprintf
#define VMS_SNPRINTF vms_snprintf
#endif

struct out { char *buf; size_t size; size_t pos; };

static void put(struct out *o, char c) {
	if (o->size && o->pos < o->size - 1) o->buf[o->pos] = c;
	o->pos++;
}

static void pad(struct out *o, char c, int n) {
	while (n-- > 0) put(o, c);
}

static void emit(struct out *o, const char *s, int len, int width, int left, char padc) {
	int fill = width > len ? width - len : 0;
	if (!left) pad(o, padc, fill);
	while (len-- > 0) put(o, *s++);
	if (left) pad(o, ' ', fill);
}

int VMS_VSNPRINTF(char *buf, size_t size, const char *fmt, va_list ap) {
	struct out o;
	o.buf = buf; o.size = size; o.pos = 0;
	while (*fmt) {
		int left = 0, zero = 0, plus = 0, width = 0, prec = -1, lng = 0;
		char conv, tmp[40];
		unsigned long u;
		int neg = 0, n, base, upper;
		const char *s;
		if (*fmt != '%') { put(&o, *fmt++); continue; }
		fmt++;
		for (;; fmt++) {
			if (*fmt == '-') left = 1;
			else if (*fmt == '0') zero = 1;
			else if (*fmt == '+') plus = 1;
			else break;
		}
		if (*fmt == '*') { width = va_arg(ap, int); fmt++; if (width < 0) { left = 1; width = -width; } }
		else while (*fmt >= '0' && *fmt <= '9') width = width * 10 + (*fmt++ - '0');
		if (*fmt == '.') {
			fmt++; prec = 0;
			if (*fmt == '*') { prec = va_arg(ap, int); fmt++; }
			else while (*fmt >= '0' && *fmt <= '9') prec = prec * 10 + (*fmt++ - '0');
		}
		/* l, z, j, t and ll select long; h is promoted to int.  On the VAX
		 * int, long and size_t are all 32 bits, so there is no 64-bit case. */
		while (*fmt == 'h' || *fmt == 'l' || *fmt == 'z' || *fmt == 'j' || *fmt == 't') {
			if (*fmt != 'h') lng = 1;
			fmt++;
		}
		conv = *fmt;
		if (!conv) break;
		fmt++;
		switch (conv) {
		case '%': put(&o, '%'); break;
		case 'c': tmp[0] = (char)va_arg(ap, int); emit(&o, tmp, 1, width, left, ' '); break;
		case 's':
			s = va_arg(ap, const char *);
			if (!s) s = "(null)";
			n = 0;
			while (s[n] && (prec < 0 || n < prec)) n++;
			emit(&o, s, n, width, left, ' ');
			break;
		case 'd': case 'i': {
			long v = lng ? va_arg(ap, long) : (long)va_arg(ap, int);
			if (v < 0) { neg = 1; u = 0UL - (unsigned long)v; } else u = (unsigned long)v;
			goto number_u;
		}
		case 'u': case 'x': case 'X': case 'p': case 'o':
			if (conv == 'p') u = (unsigned long)va_arg(ap, void *);
			else u = lng ? va_arg(ap, unsigned long) : (unsigned long)va_arg(ap, unsigned int);
		number_u:
			base = (conv == 'x' || conv == 'X' || conv == 'p') ? 16 : (conv == 'o' ? 8 : 10);
			upper = (conv == 'X');
			n = 0;
			if (u == 0 && prec != 0) tmp[n++] = '0';
			while (u) { int d = (int)(u % base); tmp[n++] = (char)(d < 10 ? '0' + d : (upper ? 'A' : 'a') + d - 10); u /= base; }
			if (conv == 'p') { while (n < 8) tmp[n++] = '0'; }
			while (n < prec && n < (int)sizeof(tmp) - 1) tmp[n++] = '0';
			{
				char rev[44]; int k = 0, len = 0;
				if (neg) rev[k++] = '-';
				else if (plus && (conv == 'd' || conv == 'i')) rev[k++] = '+';
				if (conv == 'p') { rev[k++] = '0'; rev[k++] = 'x'; }
				len = k;
				{
					int i;
					for (i = 0; i < n; i++) rev[len + i] = tmp[n - 1 - i];
				}
				len += n;
				if (zero && !left && prec < 0 && width > len) {
					/* sign/prefix first, then zeros */
					int fill = width - len, i;
					for (i = 0; i < k; i++) put(&o, rev[i]);
					pad(&o, '0', fill);
					for (i = k; i < len; i++) put(&o, rev[i]);
				} else {
					emit(&o, rev, len, width, left, ' ');
				}
			}
			break;
		default:  /* unsupported conversion: copy it so the problem is visible */
			put(&o, '%'); put(&o, conv);
			break;
		}
	}
	if (size) o.buf[o.pos < size ? o.pos : size - 1] = '\0';
	return (int)o.pos;
}

int VMS_SNPRINTF(char *buf, size_t size, const char *fmt, ...) {
	va_list ap;
	int r;
	va_start(ap, fmt);
	r = VMS_VSNPRINTF(buf, size, fmt, ap);
	va_end(ap);
	return r;
}

#ifdef __VMS
/* ---- link-level names Dropbear calls ---- */
#include <lib$routines.h>
#include <starlet.h>

int vsnprintf(char *buf, size_t size, const char *fmt, va_list ap) { return vms_vsnprintf(buf, size, fmt, ap); }
int snprintf(char *buf, size_t size, const char *fmt, ...) {
	va_list ap; int r;
	va_start(ap, fmt);
	r = vms_vsnprintf(buf, size, fmt, ap);
	va_end(ap);
	return r;
}

/* There is no syslog on VMS: send messages to stderr (SYS$ERROR, normally the
 * service log).  The SYSUAF/OPCOM integration, if wanted, goes here. */
void openlog(const char *ident, int option, int facility) { (void)ident; (void)option; (void)facility; }
void syslog(int priority, const char *format, ...) {
	char line[512];
	va_list ap;
	va_start(ap, format);
	vms_vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	fprintf(stderr, "[%d] %s\n", priority, line);
}

struct vms_timespec { long tv_sec; long tv_nsec; };
int nanosleep(const struct vms_timespec *req, struct vms_timespec *rem) {
	float secs = (float)req->tv_sec + (float)req->tv_nsec / 1.0e9f;
	if (rem) { rem->tv_sec = 0; rem->tv_nsec = 0; }
	lib$wait(&secs);
	return 0;
}

struct vms_rlimit { unsigned long rlim_cur; unsigned long rlim_max; };
int getrlimit(int resource, struct vms_rlimit *rlim) { (void)resource; rlim->rlim_cur = rlim->rlim_max = 0; return 0; }
int setrlimit(int resource, const struct vms_rlimit *rlim) { (void)resource; (void)rlim; return 0; }

/* Account database: the SYSUAF layer (getpwnam/getpwuid/getgroups) is the
 * platform work still to be designed; initgroups has no VMS equivalent. */
int initgroups(const char *user, int group) { (void)user; (void)group; return 0; }
#endif
