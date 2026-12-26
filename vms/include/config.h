/* Hand-written replacement for the autoconf config.h (VMS spike).
 * Everything stays undefined except what the sources need. */
#ifndef VMS_CONFIG_H
#define VMS_CONFIG_H
#define DROPBEAR_VMS 1
#ifndef VMS_HOST_CHECK
/* TCP/IP Services provides these RFC 2553 items */
#define HAVE_STRUCT_IN6_ADDR 1
#define HAVE_STRUCT_SOCKADDR_IN6 1
#define HAVE_STRUCT_ADDRINFO 1
#define HAVE_GETADDRINFO 1
#define HAVE_GETNAMEINFO 1
#define HAVE_FREEADDRINFO 1
#define HAVE_GAI_STRERROR 1
#define HAVE_BASENAME 1
/* No fork/daemon/shell database on VMS: inetd-style service, SYSUAF auth.
 * htole64/le64toh need 64-bit integers (structs on DEC C VAX) and are unused. */
#define HAVE_DAEMON 1
#define HAVE_HTOLE64 1
/* integer typedefs come from vms_includes.h */
#define HAVE_U_INT8_T 1
#define HAVE_UINT8_T 1
#define HAVE_U_INT16_T 1
#define HAVE_UINT16_T 1
#define HAVE_U_INT32_T 1
#define HAVE_UINT32_T 1
#endif
#ifdef VMS_HOST_CHECK
#include <netinet/tcp.h>
/* Syntax-check on a Unix host: provide what configure would detect. */
#define HAVE_STRLCPY 1
#define HAVE_STRLCAT 1
#define HAVE_STRUCT_SOCKADDR_STORAGE 1
#define HAVE_STRUCT_IN6_ADDR 1
#define HAVE_STRUCT_SOCKADDR_IN6 1
#define HAVE_STRUCT_ADDRINFO 1
#define HAVE_GETADDRINFO 1
#define HAVE_GETNAMEINFO 1
#define HAVE_FREEADDRINFO 1
#define HAVE_GAI_STRERROR 1
#endif
#endif
