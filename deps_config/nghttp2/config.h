#ifndef NGHTTP2_CONFIG_H
#define NGHTTP2_CONFIG_H

#define HAVE_INTTYPES_H 1
#define HAVE_LIMITS_H 1
#define HAVE_MEMCHR 1
#define HAVE_MEMMOVE 1
#define HAVE_MEMSET 1
#define HAVE_PTRDIFF_T 1
#define HAVE_STDDEF_H 1
#define HAVE_STDINT_H 1
#define HAVE_STDIO_H 1
#define HAVE_DECL_INITGROUPS 0

#ifndef _WIN32
#  define HAVE_ARPA_INET_H 1
#  define HAVE_NETINET_IN_H 1
#  define HAVE_SYS_SOCKET_H 1
#  define HAVE_UNISTD_H 1
#  define HAVE_CLOCK_GETTIME 1
#  define HAVE_DECL_CLOCK_MONOTONIC 1
#else
#  ifndef _WIN32_WINNT
#    define _WIN32_WINNT 0x0601
#  endif
#  define HAVE_WINDOWS_H 1
#  define HAVE_GETTICKCOUNT64 1
#endif

#define NGHTTP2_STATICLIB 1

#endif /* NGHTTP2_CONFIG_H */
