#include "c_shim.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windns.h>
#else
#  include <sys/socket.h>
#  include <netinet/in.h>
#endif

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/quic.h>
#include <wolfssl/wolfcrypt/random.h>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_wolfssl.h>

#include <nghttp2/nghttp2.h>

/* ===== wolfSSL TLS ===== */

struct cf_tls_ctx {
    WOLFSSL_CTX *ctx;
    int is_quic;
};

struct cf_tls_conn {
    WOLFSSL *ssl;
};

int cf_tls_init(void) {
    return wolfSSL_Init() == WOLFSSL_SUCCESS ? 0 : -1;
}

void cf_tls_cleanup(void) {
    wolfSSL_Cleanup();
}

int cf_rand_bytes(uint8_t *buf, size_t len) {
    return wolfSSL_RAND_bytes(buf, (int)len) == WOLFSSL_SUCCESS ? 0 : -1;
}

static void configure_verify_and_ca(
    WOLFSSL_CTX *ctx,
    const uint8_t *extra_ca_pem, size_t extra_ca_len,
    int use_system_ca,
    int insecure_skip_verify) {
    if (insecure_skip_verify) {
        wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
        return;
    }
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    if (use_system_ca) {
        int ca_rc = wolfSSL_CTX_load_system_CA_certs(ctx);
#ifndef _WIN32
        if (ca_rc != WOLFSSL_SUCCESS) {
            (void)wolfSSL_CTX_load_verify_locations(ctx, "/etc/ssl/certs/ca-certificates.crt", NULL);
        }
#else
        (void)ca_rc;
#endif
    }
    if (extra_ca_pem && extra_ca_len > 0) {
        (void)wolfSSL_CTX_load_verify_buffer(ctx, extra_ca_pem, (long)extra_ca_len, WOLFSSL_FILETYPE_PEM);
    }
}

cf_tls_ctx *cf_tls_ctx_new_client(
    const uint8_t *extra_ca_pem, size_t extra_ca_len,
    int use_system_ca,
    int insecure_skip_verify,
    int tls13_only,
    const uint8_t *alpn_wire, size_t alpn_wire_len) {
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(tls13_only ? wolfTLSv1_3_client_method() : wolfSSLv23_client_method());
    if (!ctx) return NULL;
    configure_verify_and_ca(ctx, extra_ca_pem, extra_ca_len, use_system_ca, insecure_skip_verify);
    if (alpn_wire && alpn_wire_len > 0) {
        /* wolfSSL_CTX_set_alpn_protos expects comma-separated list OR wire?
           wolfSSL_set_alpn_protos takes wire format with openssl compat; use explicit API on SSL or CTX. */
        (void)wolfSSL_CTX_set_alpn_protos(ctx, (unsigned char *)alpn_wire, (unsigned int)alpn_wire_len);
    }
    cf_tls_ctx *out = (cf_tls_ctx *)calloc(1, sizeof(*out));
    if (!out) {
        wolfSSL_CTX_free(ctx);
        return NULL;
    }
    out->ctx = ctx;
    out->is_quic = 0;
    return out;
}

cf_tls_ctx *cf_tls_ctx_new_quic(
    const uint8_t *extra_ca_pem, size_t extra_ca_len,
    int use_system_ca,
    int insecure_skip_verify,
    const uint8_t *alpn_wire, size_t alpn_wire_len) {
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (!ctx) return NULL;
    if (ngtcp2_crypto_wolfssl_configure_client_context(ctx) != 0) {
        wolfSSL_CTX_free(ctx);
        return NULL;
    }
    configure_verify_and_ca(ctx, extra_ca_pem, extra_ca_len, use_system_ca, insecure_skip_verify);
    if (alpn_wire && alpn_wire_len > 0) {
        (void)wolfSSL_CTX_set_alpn_protos(ctx, (unsigned char *)alpn_wire, (unsigned int)alpn_wire_len);
    }
    cf_tls_ctx *out = (cf_tls_ctx *)calloc(1, sizeof(*out));
    if (!out) {
        wolfSSL_CTX_free(ctx);
        return NULL;
    }
    out->ctx = ctx;
    out->is_quic = 1;
    return out;
}

void cf_tls_ctx_free(cf_tls_ctx *ctx) {
    if (!ctx) return;
    if (ctx->ctx) wolfSSL_CTX_free(ctx->ctx);
    free(ctx);
}

cf_tls_conn *cf_tls_new(cf_tls_ctx *ctx, int fd, const char *sni) {
    if (!ctx || !ctx->ctx) return NULL;
    WOLFSSL *ssl = wolfSSL_new(ctx->ctx);
    if (!ssl) return NULL;
    if (sni && sni[0] != '\0') {
        (void)wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, sni, (word16)strlen(sni));
        (void)wolfSSL_check_domain_name(ssl, sni);
    }
    if (wolfSSL_set_fd(ssl, fd) != WOLFSSL_SUCCESS) {
        wolfSSL_free(ssl);
        return NULL;
    }
    cf_tls_conn *c = (cf_tls_conn *)calloc(1, sizeof(*c));
    if (!c) {
        wolfSSL_free(ssl);
        return NULL;
    }
    c->ssl = ssl;
    return c;
}

int cf_tls_handshake(cf_tls_conn *c, int *out_want) {
    if (out_want) *out_want = 0;
    int rc = wolfSSL_connect(c->ssl);
    if (rc == WOLFSSL_SUCCESS) return 1;
    int err = wolfSSL_get_error(c->ssl, rc);
    if (err == WOLFSSL_ERROR_WANT_READ) {
        if (out_want) *out_want = 1;
        return 0;
    }
    if (err == WOLFSSL_ERROR_WANT_WRITE) {
        if (out_want) *out_want = 2;
        return 0;
    }
    return -1;
}

int cf_tls_read(cf_tls_conn *c, uint8_t *buf, size_t len) {
    int rc = wolfSSL_read(c->ssl, buf, (int)len);
    if (rc > 0) return rc;
    int err = wolfSSL_get_error(c->ssl, rc);
    if (err == WOLFSSL_ERROR_WANT_READ) return -2;
    if (err == WOLFSSL_ERROR_WANT_WRITE) return -3;
    if (err == WOLFSSL_ERROR_ZERO_RETURN || rc == 0) return 0;
    return -1;
}

int cf_tls_write(cf_tls_conn *c, const uint8_t *buf, size_t len) {
    int rc = wolfSSL_write(c->ssl, buf, (int)len);
    if (rc > 0) return rc;
    int err = wolfSSL_get_error(c->ssl, rc);
    if (err == WOLFSSL_ERROR_WANT_READ) return -2;
    if (err == WOLFSSL_ERROR_WANT_WRITE) return -3;
    return -1;
}

int cf_tls_pending(cf_tls_conn *c) {
    return wolfSSL_pending(c->ssl);
}

int cf_tls_last_error(cf_tls_conn *c) {
    return wolfSSL_get_error(c->ssl, 0);
}

void cf_tls_error_string(int err, char *buf, size_t len) {
    if (!buf || len == 0) return;
    wolfSSL_ERR_error_string_n((unsigned long)err, buf, (unsigned long)len);
}

void cf_tls_shutdown(cf_tls_conn *c) {
    if (c && c->ssl) (void)wolfSSL_shutdown(c->ssl);
}

void cf_tls_free(cf_tls_conn *c) {
    if (!c) return;
    if (c->ssl) wolfSSL_free(c->ssl);
    free(c);
}

/* ===== ngtcp2 QUIC client ===== */

struct cf_quic {
    ngtcp2_conn *conn;
    WOLFSSL *ssl;
    ngtcp2_crypto_conn_ref conn_ref;
    cf_quic_callbacks cbs;
    void *user_data;
    ngtcp2_ccerr last_error;
};

static ngtcp2_conn *get_conn_cb(ngtcp2_crypto_conn_ref *ref) {
    cf_quic *q = (cf_quic *)ref->user_data;
    return q->conn;
}

static void quic_rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx) {
    (void)rand_ctx;
    (void)wolfSSL_RAND_bytes(dest, (int)destlen);
}

static int quic_get_new_cid_cb(ngtcp2_conn *conn, ngtcp2_cid *cid, uint8_t *token, size_t cidlen, void *user_data) {
    (void)conn;
    (void)user_data;
    if (wolfSSL_RAND_bytes(cid->data, (int)cidlen) != WOLFSSL_SUCCESS) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    cid->datalen = cidlen;
    if (wolfSSL_RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN) != WOLFSSL_SUCCESS) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int quic_recv_stream_data_cb(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
    uint64_t offset, const uint8_t *data, size_t datalen, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)offset;
    (void)stream_user_data;
    cf_quic *q = (cf_quic *)user_data;
    if (q->cbs.on_recv_stream_data) {
        q->cbs.on_recv_stream_data(q->user_data, stream_id, flags, data, datalen);
    }
    return 0;
}

static int quic_acked_stream_data_offset_cb(ngtcp2_conn *conn, int64_t stream_id,
    uint64_t offset, uint64_t datalen, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)stream_user_data;
    cf_quic *q = (cf_quic *)user_data;
    if (q->cbs.on_acked_stream_data_offset) {
        q->cbs.on_acked_stream_data_offset(q->user_data, stream_id, offset, datalen);
    }
    return 0;
}

static int quic_stream_open_cb(ngtcp2_conn *conn, int64_t stream_id, void *user_data) {
    (void)conn;
    cf_quic *q = (cf_quic *)user_data;
    if (q->cbs.on_stream_open) {
        q->cbs.on_stream_open(q->user_data, stream_id);
    }
    return 0;
}

static int quic_stream_close_cb(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
    uint64_t app_error_code, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)flags;
    (void)stream_user_data;
    cf_quic *q = (cf_quic *)user_data;
    if (q->cbs.on_stream_close) {
        q->cbs.on_stream_close(q->user_data, stream_id, app_error_code);
    }
    return 0;
}

static int quic_handshake_completed_cb(ngtcp2_conn *conn, void *user_data) {
    (void)conn;
    cf_quic *q = (cf_quic *)user_data;
    if (q->cbs.on_handshake_completed) {
        q->cbs.on_handshake_completed(q->user_data);
    }
    return 0;
}

static int quic_extend_max_local_streams_bidi_cb(ngtcp2_conn *conn, uint64_t max_streams, void *user_data) {
    (void)conn; (void)max_streams; (void)user_data;
    return 0;
}

cf_quic *cf_quic_client_new(
    cf_tls_ctx *ctx,
    const uint8_t *local_addr, uint32_t local_addr_len,
    const uint8_t *remote_addr, uint32_t remote_addr_len,
    const char *sni,
    const uint8_t *alpn_wire, size_t alpn_wire_len,
    uint64_t now_ns,
    const cf_quic_callbacks *cbs,
    void *user_data) {
    if (!ctx || !ctx->is_quic) return NULL;
    cf_quic *q = (cf_quic *)calloc(1, sizeof(*q));
    if (!q) return NULL;
    if (cbs) q->cbs = *cbs;
    q->user_data = user_data;
    q->conn_ref.get_conn = get_conn_cb;
    q->conn_ref.user_data = q;

    ngtcp2_ccerr_default(&q->last_error);

    ngtcp2_cid dcid, scid;
    dcid.datalen = 16;
    scid.datalen = 16;
    if (wolfSSL_RAND_bytes(dcid.data, 16) != WOLFSSL_SUCCESS ||
        wolfSSL_RAND_bytes(scid.data, 16) != WOLFSSL_SUCCESS) {
        free(q);
        return NULL;
    }

    ngtcp2_callbacks ncb;
    memset(&ncb, 0, sizeof(ncb));
    ncb.client_initial = ngtcp2_crypto_client_initial_cb;
    ncb.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    ncb.encrypt = ngtcp2_crypto_encrypt_cb;
    ncb.decrypt = ngtcp2_crypto_decrypt_cb;
    ncb.hp_mask = ngtcp2_crypto_hp_mask_cb;
    ncb.recv_retry = ngtcp2_crypto_recv_retry_cb;
    ncb.update_key = ngtcp2_crypto_update_key_cb;
    ncb.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    ncb.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    ncb.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
    ncb.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    ncb.rand = quic_rand_cb;
    ncb.get_new_connection_id = quic_get_new_cid_cb;
    ncb.recv_stream_data = quic_recv_stream_data_cb;
    ncb.acked_stream_data_offset = quic_acked_stream_data_offset_cb;
    ncb.stream_open = quic_stream_open_cb;
    ncb.stream_close = quic_stream_close_cb;
    ncb.handshake_completed = quic_handshake_completed_cb;
    ncb.extend_max_local_streams_bidi = quic_extend_max_local_streams_bidi_cb;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = now_ns;
    settings.cc_algo = NGTCP2_CC_ALGO_CUBIC;

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_streams_uni = 100;
    params.initial_max_streams_bidi = 1024;
    params.initial_max_stream_data_bidi_local = 4 * 1024 * 1024;
    params.initial_max_stream_data_bidi_remote = 4 * 1024 * 1024;
    params.initial_max_stream_data_uni = 1 * 1024 * 1024;
    params.initial_max_data = 16 * 1024 * 1024;
    params.max_idle_timeout = 30 * NGTCP2_SECONDS;

    ngtcp2_path path;
    path.local.addr = (ngtcp2_sockaddr *)local_addr;
    path.local.addrlen = local_addr_len;
    path.remote.addr = (ngtcp2_sockaddr *)remote_addr;
    path.remote.addrlen = remote_addr_len;
    path.user_data = NULL;

    int rc = ngtcp2_conn_client_new(&q->conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1,
                                    &ncb, &settings, &params, NULL, q);
    if (rc != 0) {
        free(q);
        return NULL;
    }

    q->ssl = wolfSSL_new(ctx->ctx);
    if (!q->ssl) {
        ngtcp2_conn_del(q->conn);
        free(q);
        return NULL;
    }
    wolfSSL_set_app_data(q->ssl, &q->conn_ref);
    wolfSSL_set_connect_state(q->ssl);
    if (sni && sni[0] != '\0') {
        (void)wolfSSL_UseSNI(q->ssl, WOLFSSL_SNI_HOST_NAME, sni, (word16)strlen(sni));
        (void)wolfSSL_check_domain_name(q->ssl, sni);
    }
    if (alpn_wire && alpn_wire_len > 0) {
        (void)wolfSSL_set_alpn_protos(q->ssl, (unsigned char *)alpn_wire, (unsigned int)alpn_wire_len);
    }
    wolfSSL_set_quic_use_legacy_codepoint(q->ssl, 0);
    ngtcp2_conn_set_tls_native_handle(q->conn, q->ssl);
    return q;
}

void cf_quic_free(cf_quic *q) {
    if (!q) return;
    if (q->ssl) wolfSSL_free(q->ssl);
    if (q->conn) ngtcp2_conn_del(q->conn);
    free(q);
}

int cf_quic_read_pkt(cf_quic *q,
    const uint8_t *local_addr, uint32_t local_addr_len,
    const uint8_t *remote_addr, uint32_t remote_addr_len,
    const uint8_t *pkt, size_t pkt_len, uint64_t now_ns) {
    ngtcp2_path path;
    path.local.addr = (ngtcp2_sockaddr *)local_addr;
    path.local.addrlen = local_addr_len;
    path.remote.addr = (ngtcp2_sockaddr *)remote_addr;
    path.remote.addrlen = remote_addr_len;
    path.user_data = NULL;
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    return ngtcp2_conn_read_pkt(q->conn, &path, &pi, pkt, pkt_len, now_ns);
}

int64_t cf_quic_write_pkt(cf_quic *q, uint8_t *out, size_t out_cap, uint64_t now_ns) {
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    ngtcp2_ssize n = ngtcp2_conn_write_pkt(q->conn, &ps.path, &pi, out, out_cap, now_ns);
    return (int64_t)n;
}

int64_t cf_quic_write_stream(cf_quic *q, int64_t stream_id, uint32_t flags,
    const uint8_t *data, size_t data_len, uint64_t *pconsumed,
    uint8_t *out, size_t out_cap, uint64_t now_ns) {
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    ngtcp2_vec vec;
    vec.base = (uint8_t *)data;
    vec.len = data_len;
    ngtcp2_ssize wdatalen = 0;
    ngtcp2_ssize n = ngtcp2_conn_writev_stream(
        q->conn, &ps.path, &pi, out, out_cap, &wdatalen, flags, stream_id,
        (data_len > 0 || (flags & NGTCP2_WRITE_STREAM_FLAG_FIN)) ? &vec : NULL,
        (data_len > 0 || (flags & NGTCP2_WRITE_STREAM_FLAG_FIN)) ? 1 : 0,
        now_ns);
    if (pconsumed) {
        *pconsumed = (wdatalen > 0) ? (uint64_t)wdatalen : 0;
    }
    return (int64_t)n;
}

int cf_quic_open_bidi_stream(cf_quic *q, int64_t *out_stream_id) {
    return ngtcp2_conn_open_bidi_stream(q->conn, out_stream_id, NULL);
}

int cf_quic_open_uni_stream(cf_quic *q, int64_t *out_stream_id) {
    return ngtcp2_conn_open_uni_stream(q->conn, out_stream_id, NULL);
}

void cf_quic_extend_stream_offset(cf_quic *q, int64_t stream_id, size_t count) {
    if (count > 0) {
        ngtcp2_conn_extend_max_stream_offset(q->conn, stream_id, count);
    }
}

void cf_quic_extend_conn_offset(cf_quic *q, size_t count) {
    if (count > 0) {
        ngtcp2_conn_extend_max_offset(q->conn, count);
    }
}

int cf_quic_shutdown_stream(cf_quic *q, int64_t stream_id, uint64_t app_error_code) {
    return ngtcp2_conn_shutdown_stream(q->conn, 0, stream_id, app_error_code);
}

int cf_quic_shutdown_stream_write(cf_quic *q, int64_t stream_id, uint64_t app_error_code) {
    return ngtcp2_conn_shutdown_stream_write(q->conn, 0, stream_id, app_error_code);
}

int cf_quic_shutdown_stream_read(cf_quic *q, int64_t stream_id, uint64_t app_error_code) {
    return ngtcp2_conn_shutdown_stream_read(q->conn, 0, stream_id, app_error_code);
}

int64_t cf_quic_write_close(cf_quic *q, uint64_t app_error_code, uint8_t *out, size_t out_cap, uint64_t now_ns) {
    ngtcp2_ccerr err;
    ngtcp2_ccerr_set_application_error(&err, app_error_code, NULL, 0);
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    return (int64_t)ngtcp2_conn_write_connection_close(q->conn, &ps.path, &pi, out, out_cap, &err, now_ns);
}

uint64_t cf_quic_get_expiry(cf_quic *q) {
    return (uint64_t)ngtcp2_conn_get_expiry(q->conn);
}

int cf_quic_handle_expiry(cf_quic *q, uint64_t now_ns) {
    return ngtcp2_conn_handle_expiry(q->conn, now_ns);
}

int cf_quic_is_handshake_completed(cf_quic *q) {
    return ngtcp2_conn_get_handshake_completed(q->conn);
}

uint64_t cf_quic_get_rtt_ns(cf_quic *q) {
    ngtcp2_conn_info ci;
    ngtcp2_conn_get_conn_info(q->conn, &ci);
    return (uint64_t)ci.smoothed_rtt;
}

uint64_t cf_quic_get_cwnd(cf_quic *q) {
    ngtcp2_conn_info ci;
    ngtcp2_conn_get_conn_info(q->conn, &ci);
    return (uint64_t)ci.cwnd;
}

int cf_quic_is_draining_or_closing(cf_quic *q) {
    return ngtcp2_conn_in_closing_period(q->conn) || ngtcp2_conn_in_draining_period(q->conn);
}

/* ===== nghttp2 ===== */

struct cf_h2 {
    nghttp2_session *session;
    cf_h2_callbacks cbs;
    void *user_data;
};

static int h2_on_begin_headers_cb(nghttp2_session *session, const nghttp2_frame *frame, void *user_data) {
    (void)session;
    cf_h2 *h = (cf_h2 *)user_data;
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    if (h->cbs.on_begin_headers) {
        return h->cbs.on_begin_headers(h->user_data, frame->hd.stream_id);
    }
    return 0;
}

static int h2_on_header_cb(nghttp2_session *session, const nghttp2_frame *frame,
    const uint8_t *name, size_t namelen, const uint8_t *value, size_t valuelen,
    uint8_t flags, void *user_data) {
    (void)session; (void)flags;
    cf_h2 *h = (cf_h2 *)user_data;
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    if (h->cbs.on_header) {
        return h->cbs.on_header(h->user_data, frame->hd.stream_id, name, namelen, value, valuelen);
    }
    return 0;
}

static int h2_on_frame_recv_cb(nghttp2_session *session, const nghttp2_frame *frame, void *user_data) {
    (void)session;
    cf_h2 *h = (cf_h2 *)user_data;
    if (frame->hd.type == NGHTTP2_HEADERS) {
        if (h->cbs.on_headers_done) {
            int rc = h->cbs.on_headers_done(h->user_data, frame->hd.stream_id, frame->hd.flags);
            if (rc != 0) return rc;
        }
    } else if (frame->hd.type == NGHTTP2_PING && (frame->hd.flags & NGHTTP2_FLAG_ACK)) {
        if (h->cbs.on_ping_ack) {
            int rc = h->cbs.on_ping_ack(h->user_data, frame->ping.opaque_data);
            if (rc != 0) return rc;
        }
    }
    if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) &&
        (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) &&
        h->cbs.on_end_stream) {
        return h->cbs.on_end_stream(h->user_data, frame->hd.stream_id);
    }
    return 0;
}

static int h2_on_data_chunk_recv_cb(nghttp2_session *session, uint8_t flags,
    int32_t stream_id, const uint8_t *data, size_t len, void *user_data) {
    (void)session; (void)flags;
    cf_h2 *h = (cf_h2 *)user_data;
    if (h->cbs.on_data_chunk) {
        return h->cbs.on_data_chunk(h->user_data, stream_id, data, len);
    }
    return 0;
}

static int h2_on_stream_close_cb(nghttp2_session *session, int32_t stream_id, uint32_t error_code, void *user_data) {
    (void)session;
    cf_h2 *h = (cf_h2 *)user_data;
    if (h->cbs.on_stream_close) {
        return h->cbs.on_stream_close(h->user_data, stream_id, error_code);
    }
    return 0;
}

static nghttp2_ssize h2_data_read_cb(nghttp2_session *session, int32_t stream_id,
    uint8_t *buf, size_t length, uint32_t *data_flags, nghttp2_data_source *source, void *user_data) {
    (void)session; (void)source;
    cf_h2 *h = (cf_h2 *)user_data;
    if (!h->cbs.on_read_response) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        return 0;
    }
    uint32_t is_eof = 0;
    int64_t n = h->cbs.on_read_response(h->user_data, stream_id, buf, length, &is_eof);
    if (n == -1) return NGHTTP2_ERR_DEFERRED;
    if (n < 0) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    if (is_eof) *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)n;
}

static nghttp2_session_callbacks *make_h2_callbacks(void) {
    nghttp2_session_callbacks *ncb = NULL;
    if (nghttp2_session_callbacks_new(&ncb) != 0) return NULL;
    nghttp2_session_callbacks_set_on_begin_headers_callback(ncb, h2_on_begin_headers_cb);
    nghttp2_session_callbacks_set_on_header_callback(ncb, h2_on_header_cb);
    nghttp2_session_callbacks_set_on_frame_recv_callback(ncb, h2_on_frame_recv_cb);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(ncb, h2_on_data_chunk_recv_cb);
    nghttp2_session_callbacks_set_on_stream_close_callback(ncb, h2_on_stream_close_cb);
    return ncb;
}

cf_h2 *cf_h2_server_new(const cf_h2_callbacks *cbs, void *user_data) {
    cf_h2 *h = (cf_h2 *)calloc(1, sizeof(*h));
    if (!h) return NULL;
    if (cbs) h->cbs = *cbs;
    h->user_data = user_data;
    nghttp2_session_callbacks *ncb = make_h2_callbacks();
    if (!ncb) {
        free(h);
        return NULL;
    }
    int rc = nghttp2_session_server_new(&h->session, ncb, h);
    nghttp2_session_callbacks_del(ncb);
    if (rc != 0) {
        free(h);
        return NULL;
    }
    return h;
}

cf_h2 *cf_h2_client_new(const cf_h2_callbacks *cbs, void *user_data) {
    cf_h2 *h = (cf_h2 *)calloc(1, sizeof(*h));
    if (!h) return NULL;
    if (cbs) h->cbs = *cbs;
    h->user_data = user_data;
    nghttp2_session_callbacks *ncb = make_h2_callbacks();
    if (!ncb) {
        free(h);
        return NULL;
    }
    int rc = nghttp2_session_client_new(&h->session, ncb, h);
    nghttp2_session_callbacks_del(ncb);
    if (rc != 0) {
        free(h);
        return NULL;
    }
    return h;
}

void cf_h2_free(cf_h2 *h) {
    if (!h) return;
    if (h->session) nghttp2_session_del(h->session);
    free(h);
}

int cf_h2_send_server_settings(cf_h2 *h, uint32_t max_concurrent_streams) {
    nghttp2_settings_entry iv[2] = {
        { NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, max_concurrent_streams },
        { NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 1024 * 1024 },
    };
    int rc = nghttp2_submit_settings(h->session, NGHTTP2_FLAG_NONE, iv, 2);
    if (rc != 0) return rc;
    return nghttp2_session_set_local_window_size(h->session, NGHTTP2_FLAG_NONE, 0, 8 * 1024 * 1024);
}

int cf_h2_send_client_settings(cf_h2 *h) {
    nghttp2_settings_entry iv[2] = {
        { NGHTTP2_SETTINGS_ENABLE_PUSH, 0 },
        { NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 4 * 1024 * 1024 },
    };
    int rc = nghttp2_submit_settings(h->session, NGHTTP2_FLAG_NONE, iv, 2);
    if (rc != 0) return rc;
    return nghttp2_session_set_local_window_size(h->session, NGHTTP2_FLAG_NONE, 0, 16 * 1024 * 1024);
}

int64_t cf_h2_mem_recv(cf_h2 *h, const uint8_t *data, size_t len) {
    return (int64_t)nghttp2_session_mem_recv2(h->session, data, len);
}

int64_t cf_h2_mem_send(cf_h2 *h, const uint8_t **out_ptr) {
    return (int64_t)nghttp2_session_mem_send2(h->session, out_ptr);
}

int cf_h2_submit_response(cf_h2 *h, int32_t stream_id, const cf_h2_nv *nva, size_t nvlen, int has_body) {
    nghttp2_nv *list = (nghttp2_nv *)calloc(nvlen > 0 ? nvlen : 1, sizeof(nghttp2_nv));
    if (!list) return -1;
    for (size_t i = 0; i < nvlen; i++) {
        list[i].name = (uint8_t *)nva[i].name;
        list[i].namelen = nva[i].namelen;
        list[i].value = (uint8_t *)nva[i].value;
        list[i].valuelen = nva[i].valuelen;
        list[i].flags = NGHTTP2_NV_FLAG_NONE;
    }
    int rc;
    if (has_body) {
        nghttp2_data_provider2 prd;
        prd.source.ptr = h;
        prd.read_callback = h2_data_read_cb;
        rc = nghttp2_submit_response2(h->session, stream_id, list, nvlen, &prd);
    } else {
        rc = nghttp2_submit_response2(h->session, stream_id, list, nvlen, NULL);
    }
    free(list);
    return rc;
}

int32_t cf_h2_submit_request(cf_h2 *h, const cf_h2_nv *nva, size_t nvlen) {
    nghttp2_nv *list = (nghttp2_nv *)calloc(nvlen > 0 ? nvlen : 1, sizeof(nghttp2_nv));
    if (!list) return -1;
    for (size_t i = 0; i < nvlen; i++) {
        list[i].name = (uint8_t *)nva[i].name;
        list[i].namelen = nva[i].namelen;
        list[i].value = (uint8_t *)nva[i].value;
        list[i].valuelen = nva[i].valuelen;
        list[i].flags = NGHTTP2_NV_FLAG_NONE;
    }
    int32_t id = nghttp2_submit_request2(h->session, NULL, list, nvlen, NULL, NULL);
    free(list);
    return id;
}

int cf_h2_submit_ping(cf_h2 *h, const uint8_t opaque[8]) {
    return nghttp2_submit_ping(h->session, NGHTTP2_FLAG_NONE, opaque);
}

int cf_h2_submit_rst_stream(cf_h2 *h, int32_t stream_id, uint32_t error_code) {
    return nghttp2_submit_rst_stream(h->session, NGHTTP2_FLAG_NONE, stream_id, error_code);
}

int cf_h2_resume_data(cf_h2 *h, int32_t stream_id) {
    return nghttp2_session_resume_data(h->session, stream_id);
}

int cf_h2_want_read(cf_h2 *h) {
    return nghttp2_session_want_read(h->session);
}

int cf_h2_want_write(cf_h2 *h) {
    return nghttp2_session_want_write(h->session);
}

int cf_h2_consume(cf_h2 *h, int32_t stream_id, size_t size) {
    return nghttp2_session_consume(h->session, stream_id, size);
}

int cf_h2_submit_goaway(cf_h2 *h) {
    return nghttp2_submit_goaway(h->session, NGHTTP2_FLAG_NONE,
                                 nghttp2_session_get_last_proc_stream_id(h->session),
                                 NGHTTP2_NO_ERROR, NULL, 0);
}

/* ===== Platform DNS SRV helper ===== */

int cf_win_query_srv(const char *qname, cf_srv_record *out, size_t max_out) {
#ifdef _WIN32
    if (!qname || !out || max_out == 0) return -1;
    PDNS_RECORDA recs = NULL;
    DNS_STATUS st = DnsQuery_A(qname, DNS_TYPE_SRV, DNS_QUERY_STANDARD, NULL, &recs, NULL);
    if (st != ERROR_SUCCESS || !recs) return -1;
    int count = 0;
    for (PDNS_RECORDA r = recs; r != NULL && (size_t)count < max_out; r = r->pNext) {
        if (r->wType != DNS_TYPE_SRV || !r->Data.SRV.pNameTarget) continue;
        const char *tgt = r->Data.SRV.pNameTarget;
        size_t len = strlen(tgt);
        while (len > 0 && tgt[len - 1] == '.') len--;
        if (len == 0) continue;
        if (len >= sizeof(out[count].target)) len = sizeof(out[count].target) - 1;
        out[count].priority = r->Data.SRV.wPriority;
        out[count].weight = r->Data.SRV.wWeight;
        out[count].port = r->Data.SRV.wPort;
        memcpy(out[count].target, tgt, len);
        out[count].target[len] = '\0';
        count++;
    }
    DnsRecordListFree(recs, DnsFreeRecordList);
    return count;
#else
    (void)qname;
    (void)out;
    (void)max_out;
    return -1;
#endif
}
