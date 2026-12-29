#ifndef CF_SHIM_H
#define CF_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ===== wolfSSL TLS ===== */
int cf_tls_init(void);
void cf_tls_cleanup(void);

typedef struct cf_tls_ctx cf_tls_ctx;
typedef struct cf_tls_conn cf_tls_conn;

/* alpn_wire: length-prefixed ALPN list, e.g. "\x02h2" or "\x0aargotunnel", or NULL. */
cf_tls_ctx *cf_tls_ctx_new_client(
    const uint8_t *extra_ca_pem, size_t extra_ca_len,
    int use_system_ca,
    int insecure_skip_verify,
    int tls13_only,
    const uint8_t *alpn_wire, size_t alpn_wire_len);

cf_tls_ctx *cf_tls_ctx_new_quic(
    const uint8_t *extra_ca_pem, size_t extra_ca_len,
    int use_system_ca,
    int insecure_skip_verify,
    const uint8_t *alpn_wire, size_t alpn_wire_len);

void cf_tls_ctx_free(cf_tls_ctx *ctx);

/* Connects blocking or non-blocking TCP fd; returns NULL on error. */
cf_tls_conn *cf_tls_new(cf_tls_ctx *ctx, int fd, const char *sni);
/* Returns 1 on success, 0 on want-read/want-write (out_want: 1=read, 2=write), <0 on error. */
int cf_tls_handshake(cf_tls_conn *c, int *out_want);
/* Returns >0 bytes read, 0 on EOF, -1 on error, -2 want_read, -3 want_write. */
int cf_tls_read(cf_tls_conn *c, uint8_t *buf, size_t len);
/* Returns >0 bytes written, -1 on error, -2 want_read, -3 want_write. */
int cf_tls_write(cf_tls_conn *c, const uint8_t *buf, size_t len);
int cf_tls_pending(cf_tls_conn *c);
int cf_tls_last_error(cf_tls_conn *c);
void cf_tls_error_string(int err, char *buf, size_t len);
void cf_tls_shutdown(cf_tls_conn *c);
void cf_tls_free(cf_tls_conn *c);

/* ===== Random bytes (via wolfSSL RNG) ===== */
int cf_rand_bytes(uint8_t *buf, size_t len);

/* ===== ngtcp2 QUIC client ===== */
typedef struct cf_quic cf_quic;

typedef struct {
    void (*on_recv_stream_data)(void *ud, int64_t stream_id, uint32_t flags, const uint8_t *data, size_t datalen);
    void (*on_stream_close)(void *ud, int64_t stream_id, uint64_t app_error_code);
    void (*on_stream_open)(void *ud, int64_t stream_id);
    void (*on_handshake_completed)(void *ud);
    void (*on_acked_stream_data_offset)(void *ud, int64_t stream_id, uint64_t offset, uint64_t datalen);
} cf_quic_callbacks;

cf_quic *cf_quic_client_new(
    cf_tls_ctx *ctx,
    const uint8_t *local_addr, uint32_t local_addr_len,
    const uint8_t *remote_addr, uint32_t remote_addr_len,
    const char *sni,
    const uint8_t *alpn_wire, size_t alpn_wire_len,
    uint64_t now_ns,
    const cf_quic_callbacks *cbs,
    void *user_data);

void cf_quic_free(cf_quic *q);
int cf_quic_read_pkt(cf_quic *q,
    const uint8_t *local_addr, uint32_t local_addr_len,
    const uint8_t *remote_addr, uint32_t remote_addr_len,
    const uint8_t *pkt, size_t pkt_len, uint64_t now_ns);
/* Returns >=0 packet size written to out, or <0 ngtcp2 error (0 means nothing to write). */
int64_t cf_quic_write_pkt(cf_quic *q, uint8_t *out, size_t out_cap, uint64_t now_ns);
/* Returns >=0 bytes written to out, or <0 ngtcp2 error; *pconsumed receives bytes accepted from data. */
int64_t cf_quic_write_stream(cf_quic *q, int64_t stream_id, uint32_t flags,
    const uint8_t *data, size_t data_len, uint64_t *pconsumed,
    uint8_t *out, size_t out_cap, uint64_t now_ns);
int cf_quic_open_bidi_stream(cf_quic *q, int64_t *out_stream_id);
int cf_quic_open_uni_stream(cf_quic *q, int64_t *out_stream_id);
void cf_quic_extend_stream_offset(cf_quic *q, int64_t stream_id, size_t count);
void cf_quic_extend_conn_offset(cf_quic *q, size_t count);
int cf_quic_shutdown_stream(cf_quic *q, int64_t stream_id, uint64_t app_error_code);
int cf_quic_shutdown_stream_write(cf_quic *q, int64_t stream_id, uint64_t app_error_code);
int cf_quic_shutdown_stream_read(cf_quic *q, int64_t stream_id, uint64_t app_error_code);
int64_t cf_quic_write_close(cf_quic *q, uint64_t app_error_code, uint8_t *out, size_t out_cap, uint64_t now_ns);
uint64_t cf_quic_get_expiry(cf_quic *q);
int cf_quic_handle_expiry(cf_quic *q, uint64_t now_ns);
int cf_quic_is_handshake_completed(cf_quic *q);
uint64_t cf_quic_get_rtt_ns(cf_quic *q);
uint64_t cf_quic_get_cwnd(cf_quic *q);
int cf_quic_is_draining_or_closing(cf_quic *q);

/* ===== nghttp2 (server for edge tunnel, client for benchmark) ===== */
typedef struct cf_h2 cf_h2;

typedef struct {
    int (*on_begin_headers)(void *ud, int32_t stream_id);
    int (*on_header)(void *ud, int32_t stream_id,
        const uint8_t *name, size_t namelen,
        const uint8_t *value, size_t valuelen);
    int (*on_headers_done)(void *ud, int32_t stream_id, uint8_t flags);
    int (*on_data_chunk)(void *ud, int32_t stream_id, const uint8_t *data, size_t len);
    int (*on_end_stream)(void *ud, int32_t stream_id);
    int (*on_stream_close)(void *ud, int32_t stream_id, uint32_t error_code);
    int (*on_ping_ack)(void *ud, const uint8_t opaque[8]);
    /* Returns bytes written, 0 for EOF, -1 for DEFERRED, -2 for error. */
    int64_t (*on_read_response)(void *ud, int32_t stream_id, uint8_t *buf, size_t cap, uint32_t *out_eof);
} cf_h2_callbacks;

typedef struct {
    const char *name;
    size_t namelen;
    const char *value;
    size_t valuelen;
} cf_h2_nv;

cf_h2 *cf_h2_server_new(const cf_h2_callbacks *cbs, void *user_data);
cf_h2 *cf_h2_client_new(const cf_h2_callbacks *cbs, void *user_data);
void cf_h2_free(cf_h2 *h);
int cf_h2_send_server_settings(cf_h2 *h, uint32_t max_concurrent_streams);
int cf_h2_send_client_settings(cf_h2 *h);
int64_t cf_h2_mem_recv(cf_h2 *h, const uint8_t *data, size_t len);
/* Returns slice pointer and length via *out_ptr; 0 if nothing pending, <0 on error. */
int64_t cf_h2_mem_send(cf_h2 *h, const uint8_t **out_ptr);
int cf_h2_submit_response(cf_h2 *h, int32_t stream_id, const cf_h2_nv *nva, size_t nvlen, int has_body);
int32_t cf_h2_submit_request(cf_h2 *h, const cf_h2_nv *nva, size_t nvlen);
int cf_h2_submit_ping(cf_h2 *h, const uint8_t opaque[8]);
int cf_h2_submit_rst_stream(cf_h2 *h, int32_t stream_id, uint32_t error_code);
int cf_h2_resume_data(cf_h2 *h, int32_t stream_id);
int cf_h2_want_read(cf_h2 *h);
int cf_h2_want_write(cf_h2 *h);
int cf_h2_consume(cf_h2 *h, int32_t stream_id, size_t size);
int cf_h2_submit_goaway(cf_h2 *h);

/* ===== Platform DNS SRV helper ===== */

typedef struct cf_srv_record {
    uint16_t priority;
    uint16_t weight;
    uint16_t port;
    char target[256];
} cf_srv_record;

int cf_win_query_srv(const char *qname, cf_srv_record *out, size_t max_out);

#ifdef __cplusplus
}
#endif

#endif /* CF_SHIM_H */
