#ifndef QUIC_PROTO_H
#define QUIC_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 9000 Section 16: 62-bit Variable-Length Integer maximum (2^62 - 1) */
#define QUIC_VARINT_MAX          UINT64_C(4611686018427387903)

/* CRYPTO reassembly security bounds */
#define QUIC_MAX_RANGES          64u
#define QUIC_MAX_BUFFERED_BYTES  16384u
#define QUIC_MAX_CRYPTO_OFFSET   UINT64_C(65536)

/* Connection ID / Path Challenge sizes */
#define QUIC_MAX_CID_LEN         20u
#define QUIC_PATH_CHALLENGE_LEN  8u

typedef enum {
    QUIC_OK = 0,
    QUIC_ERR_INVALID_ARG = -1,
    QUIC_ERR_TRUNCATED = -2,
    QUIC_ERR_OVERFLOW = -3,
    QUIC_ERR_RANGE_LIMIT = -4,
    QUIC_ERR_BUFFER_LIMIT = -5,
    QUIC_ERR_OVERLAP_MISMATCH = -6,
    QUIC_ERR_INVALID_STATE = -7,
    QUIC_ERR_NO_AEAD = -8,
    QUIC_ERR_OOM = -9,
    QUIC_ERR_FLOW_LIMIT = -10
} quic_status_t;

typedef enum {
    QUIC_STATE_INITIAL = 0,
    QUIC_STATE_HANDSHAKE = 1,
    QUIC_STATE_ESTABLISHED = 2,
    QUIC_STATE_DRAINING = 3,
    QUIC_STATE_CLOSED = 4
} quic_conn_state_t;

typedef enum {
    QUIC_FRAME_PADDING = 0x00,
    QUIC_FRAME_PING = 0x01,
    QUIC_FRAME_ACK = 0x02,
    QUIC_FRAME_CRYPTO = 0x06,
    QUIC_FRAME_NEW_CONNECTION_ID = 0x18,
    QUIC_FRAME_PATH_CHALLENGE = 0x1a,
    QUIC_FRAME_CONNECTION_CLOSE = 0x1c,
    QUIC_FRAME_HANDSHAKE_DONE = 0x1e
} quic_frame_type_t;

/* Sorted, non-overlapping out-of-order CRYPTO range node */
typedef struct quic_range {
    uint64_t offset;
    size_t len;
    uint8_t *data;
    struct quic_range *next;
} quic_range_t;

typedef struct {
    uint64_t read_offset;
    uint64_t max_offset;
    size_t range_count;
    size_t buffered_bytes;
    quic_range_t *head;
} quic_crypto_stream_t;

/* AEAD protection callback context (only initialized once 1-RTT keys exist) */
typedef quic_status_t (*quic_aead_protect_fn)(
    void *user_ctx,
    const uint8_t *in,
    size_t in_len,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
);

typedef struct {
    uint32_t key_phase;
    void *user_ctx;
    quic_aead_protect_fn protect_fn;
} quic_aead_ctx_t;

typedef struct {
    quic_conn_state_t state;
    quic_crypto_stream_t crypto;
    quic_aead_ctx_t *aead_ctx;
    uint64_t last_cid_seq;
    uint8_t active_cid[QUIC_MAX_CID_LEN];
    size_t active_cid_len;
    uint8_t last_challenge[QUIC_PATH_CHALLENGE_LEN];
    bool has_challenge;
    uint64_t frames_processed;
    uint64_t aead_invocations;
} quic_conn_t;

/* ---- VarInt API (src/quic_varint.c) ---- */
quic_status_t quic_varint_encode(uint64_t value, uint8_t *out, size_t out_cap, size_t *out_written);
quic_status_t quic_varint_decode(const uint8_t *buf, size_t len, uint64_t *out_val, size_t *out_consumed);
quic_status_t quic_check_offset_bounds(uint64_t offset, uint64_t length, uint64_t max_limit);

/* ---- CRYPTO Stream Reassembly API (src/quic_crypto_stream.c) ---- */
quic_status_t quic_crypto_init(quic_crypto_stream_t *stream, uint64_t max_offset);
void quic_crypto_destroy(quic_crypto_stream_t *stream);
quic_status_t quic_crypto_push(quic_crypto_stream_t *stream, uint64_t offset, const uint8_t *data, size_t data_len);
size_t quic_crypto_read(quic_crypto_stream_t *stream, uint8_t *out, size_t max_len);

/* ---- Connection State Machine & Frame Dispatch API (src/quic_conn_sm.c) ---- */
quic_status_t quic_conn_init(quic_conn_t *conn);
void quic_conn_destroy(quic_conn_t *conn);
quic_status_t quic_conn_transition(quic_conn_t *conn, quic_conn_state_t next_state, quic_aead_ctx_t *aead_ctx);
quic_status_t quic_conn_handle_frame(quic_conn_t *conn, const uint8_t *frame, size_t frame_len);

#ifdef __cplusplus
}
#endif

#endif /* QUIC_PROTO_H */
