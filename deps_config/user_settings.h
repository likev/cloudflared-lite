#ifndef CF_WOLFSSL_USER_SETTINGS_H
#define CF_WOLFSSL_USER_SETTINGS_H

/* Platform */
#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  ifndef _WIN32_WINNT
#    define _WIN32_WINNT 0x0601
#  endif
#  define WOLFSSL_SYS_CA_CERTS
#else
#  ifndef _GNU_SOURCE
#    define _GNU_SOURCE
#  endif
#  include <sys/time.h>
#  define WOLFSSL_SYS_CA_CERTS
#  define HAVE_PTHREAD
#endif

/* Core TLS 1.3 + QUIC client */
#define WOLFSSL_TLS13
#define WOLFSSL_QUIC
#define HAVE_TLS_EXTENSIONS
#define HAVE_SNI
#define HAVE_ALPN
#define HAVE_SUPPORTED_CURVES
#define HAVE_EXTENDED_MASTER
#define HAVE_ENCRYPT_THEN_MAC
#define HAVE_SESSION_TICKET
#define WOLFSSL_ALT_CERT_CHAINS
#define WOLFSSL_IGNORE_FILE_WARN
#define WOLFSSL_BASE64_ENCODE
#define NO_WOLFSSL_SERVER

/* Required by ngtcp2_crypto_wolfssl (EVP cipher/md helpers + ex_data for SSL_get_app_data) */
#define OPENSSL_EXTRA
#define HAVE_EX_DATA
#define NO_OLD_NAMES
#define HAVE_AES_ECB
#define WOLFSSL_AES_DIRECT

/* Side-channel hardening */
#define TFM_TIMING_RESISTANT
#define ECC_TIMING_RESISTANT
#define WC_RSA_BLINDING

/* Algorithms */
#define HAVE_HASHDRBG
#define HAVE_HKDF
#define HAVE_AESGCM
#define GCM_SMALL
#define HAVE_CHACHA
#define HAVE_POLY1305
#define HAVE_ONE_TIME_AUTH
#define HAVE_ECC
#define ECC_SHAMIR
#define HAVE_CURVE25519
#define CURVE25519_SMALL
#define HAVE_ED25519
#define ED25519_SMALL
#define WC_RSA_PSS
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512

/* Pure-C SP math (compact, portable across Linux & Windows gnu) */
#define WOLFSSL_SP_MATH_ALL
#define WOLFSSL_HAVE_SP_ECC
#define WOLFSSL_HAVE_SP_RSA
#define WOLFSSL_SP_SMALL
#define WOLFSSL_SMALL_STACK
#define NO_INLINE

/* Strip unused legacy protocols & ciphers */
#define NO_OLD_TLS
#define NO_DES3
#define NO_MD4
#define NO_MD5
#define NO_RC4
#define NO_DSA
#define NO_DH
#define NO_PSK
#define NO_PWDBASED
#define NO_RABBIT
#define NO_HC128
#define NO_FILESYSTEM_ERR_STRINGS
#define NO_ERROR_STRINGS_EXTRA
#define SMALL_SESSION_CACHE

#endif /* CF_WOLFSSL_USER_SETTINGS_H */
