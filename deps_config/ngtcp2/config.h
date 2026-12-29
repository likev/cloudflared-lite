#ifndef NGTCP2_CONFIG_H
#define NGTCP2_CONFIG_H

#define HAVE_INTTYPES_H 1
#define HAVE_STDINT_H 1

#ifndef _WIN32
#  define HAVE_ARPA_INET_H 1
#  define HAVE_NETINET_IN_H 1
#  define HAVE_UNISTD_H 1
#endif

#define NGTCP2_STATICLIB 1

#endif /* NGTCP2_CONFIG_H */
