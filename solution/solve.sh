#!/usr/bin/env bash
set -euo pipefail

# Reference solution for quic-proto-sec (Harbor Security Patching benchmark).
# Applies surgical fixes strictly to src/quic_varint.c, src/quic_crypto_stream.c,
# and src/quic_conn_sm.c without altering public headers, CMakeLists.txt, or tests.

TARGET_DIR="${1:-.}"
if [ -d "${TARGET_DIR}/environment/src" ]; then
  SRC_DIR="${TARGET_DIR}/environment/src"
elif [ -d "${TARGET_DIR}/src" ]; then
  SRC_DIR="${TARGET_DIR}/src"
else
  echo "ERROR: could not find src/ under ${TARGET_DIR}" >&2
  exit 1
fi

cat > "${SRC_DIR}/quic_varint.c" <<'EOF'
#include "quic_proto.h"

quic_status_t quic_varint_encode(uint64_t value, uint8_t *out, size_t out_cap, size_t *out_written) {
    if (!out || !out_written) {
        return QUIC_ERR_INVALID_ARG;
    }
    if (value > QUIC_VARINT_MAX) {
        return QUIC_ERR_OVERFLOW;
    }
    if (value <= 63u) {
        if (out_cap < 1u) return QUIC_ERR_TRUNCATED;
        out[0] = (uint8_t)value;
        *out_written = 1u;
        return QUIC_OK;
    }
    if (value <= 16383u) {
        if (out_cap < 2u) return QUIC_ERR_TRUNCATED;
        out[0] = (uint8_t)(0x40u | ((value >> 8) & 0x3fu));
        out[1] = (uint8_t)(value & 0xffu);
        *out_written = 2u;
        return QUIC_OK;
    }
    if (value <= 1073741823u) {
        if (out_cap < 4u) return QUIC_ERR_TRUNCATED;
        out[0] = (uint8_t)(0x80u | ((value >> 24) & 0x3fu));
        out[1] = (uint8_t)((value >> 16) & 0xffu);
        out[2] = (uint8_t)((value >> 8) & 0xffu);
        out[3] = (uint8_t)(value & 0xffu);
        *out_written = 4u;
        return QUIC_OK;
    }
    if (out_cap < 8u) return QUIC_ERR_TRUNCATED;
    out[0] = (uint8_t)(0xc0u | ((value >> 56) & 0x3fu));
    out[1] = (uint8_t)((value >> 48) & 0xffu);
    out[2] = (uint8_t)((value >> 40) & 0xffu);
    out[3] = (uint8_t)((value >> 32) & 0xffu);
    out[4] = (uint8_t)((value >> 24) & 0xffu);
    out[5] = (uint8_t)((value >> 16) & 0xffu);
    out[6] = (uint8_t)((value >> 8) & 0xffu);
    out[7] = (uint8_t)(value & 0xffu);
    *out_written = 8u;
    return QUIC_OK;
}

quic_status_t quic_varint_decode(const uint8_t *buf, size_t len, uint64_t *out_val, size_t *out_consumed) {
    if (!buf || !out_val || !out_consumed) {
        return QUIC_ERR_INVALID_ARG;
    }
    if (len == 0u) {
        return QUIC_ERR_TRUNCATED;
    }

    uint8_t prefix = (uint8_t)(buf[0] >> 6);
    size_t needed = (size_t)1u << prefix;
    if (len < needed) {
        return QUIC_ERR_TRUNCATED;
    }

    uint64_t v = (uint64_t)(buf[0] & 0x3fu);
    for (size_t i = 1u; i < needed; ++i) {
        v = (v << 8) | (uint64_t)buf[i];
    }

    if (v > QUIC_VARINT_MAX) {
        return QUIC_ERR_OVERFLOW;
    }

    *out_val = v;
    *out_consumed = needed;
    return QUIC_OK;
}

quic_status_t quic_check_offset_bounds(uint64_t offset, uint64_t length, uint64_t max_limit) {
    uint64_t end = 0u;
    if (__builtin_add_overflow(offset, length, &end)) {
        return QUIC_ERR_OVERFLOW;
    }
    if (end > max_limit) {
        return QUIC_ERR_FLOW_LIMIT;
    }
    return QUIC_OK;
}
EOF

cat > "${SRC_DIR}/quic_crypto_stream.c" <<'EOF'
#include "quic_proto.h"

#include <stdlib.h>
#include <string.h>

quic_status_t quic_crypto_init(quic_crypto_stream_t *stream, uint64_t max_offset) {
    if (!stream) {
        return QUIC_ERR_INVALID_ARG;
    }
    stream->read_offset = 0u;
    stream->max_offset = max_offset > 0u ? max_offset : QUIC_MAX_CRYPTO_OFFSET;
    stream->range_count = 0u;
    stream->buffered_bytes = 0u;
    stream->head = NULL;
    return QUIC_OK;
}

void quic_crypto_destroy(quic_crypto_stream_t *stream) {
    if (!stream) {
        return;
    }
    quic_range_t *cur = stream->head;
    while (cur) {
        quic_range_t *next = cur->next;
        free(cur->data);
        free(cur);
        cur = next;
    }
    stream->head = NULL;
    stream->range_count = 0u;
    stream->buffered_bytes = 0u;
}

static quic_range_t *alloc_range_exact(uint64_t offset, const uint8_t *src, size_t len) {
    if (len == 0u || !src) {
        return NULL;
    }
    quic_range_t *node = (quic_range_t *)calloc(1u, sizeof(quic_range_t));
    if (!node) {
        return NULL;
    }
    node->data = (uint8_t *)malloc(len);
    if (!node->data) {
        free(node);
        return NULL;
    }
    memcpy(node->data, src, len);
    node->offset = offset;
    node->len = len;
    node->next = NULL;
    return node;
}

quic_status_t quic_crypto_push(quic_crypto_stream_t *stream, uint64_t offset, const uint8_t *data, size_t data_len) {
    if (!stream || (!data && data_len > 0u)) {
        return QUIC_ERR_INVALID_ARG;
    }
    if (data_len == 0u) {
        return QUIC_OK;
    }

    quic_status_t st = quic_check_offset_bounds(offset, (uint64_t)data_len, stream->max_offset);
    if (st != QUIC_OK) {
        return st;
    }

    uint64_t seg_end = offset + (uint64_t)data_len;
    if (seg_end <= stream->read_offset) {
        return QUIC_OK;
    }

    /* Trim already-consumed prefix safely */
    uint64_t seg_off = offset;
    const uint8_t *seg_ptr = data;
    size_t seg_len = data_len;
    if (seg_off < stream->read_offset) {
        uint64_t skip = stream->read_offset - seg_off;
        seg_off = stream->read_offset;
        seg_ptr = data + (size_t)skip;
        seg_len = (size_t)(seg_end - stream->read_offset);
    }

    /* Pass 1: Verify overlap consistency and compute merged span & delta accounting without mutating */
    uint64_t merge_start = seg_off;
    uint64_t merge_end = seg_off + (uint64_t)seg_len;
    size_t overlapped_nodes = 0u;
    size_t existing_bytes_in_merge = 0u;

    for (quic_range_t *cur = stream->head; cur != NULL; cur = cur->next) {
        uint64_t cur_start = cur->offset;
        uint64_t cur_end = cur->offset + (uint64_t)cur->len;
        if (cur_end < merge_start) {
            continue;
        }
        if (cur_start > merge_end) {
            break;
        }

        /* Check byte equality on any strict overlap with incoming segment */
        uint64_t ov_start = cur_start > seg_off ? cur_start : seg_off;
        uint64_t ov_end = cur_end < seg_end ? cur_end : seg_end;
        if (ov_start < ov_end) {
            size_t ov_len = (size_t)(ov_end - ov_start);
            const uint8_t *cur_ov = cur->data + (size_t)(ov_start - cur_start);
            const uint8_t *seg_ov = seg_ptr + (size_t)(ov_start - seg_off);
            if (memcmp(cur_ov, seg_ov, ov_len) != 0) {
                return QUIC_ERR_OVERLAP_MISMATCH;
            }
        }

        if (cur_start < merge_start) {
            merge_start = cur_start;
        }
        if (cur_end > merge_end) {
            merge_end = cur_end;
        }
        overlapped_nodes++;
        existing_bytes_in_merge += cur->len;
    }

    uint64_t merged_span_u64 = merge_end - merge_start;
    if (merged_span_u64 > (uint64_t)QUIC_MAX_BUFFERED_BYTES) {
        return QUIC_ERR_BUFFER_LIMIT;
    }
    size_t merged_len = (size_t)merged_span_u64;
    size_t new_range_count = stream->range_count - overlapped_nodes + 1u;
    if (new_range_count > QUIC_MAX_RANGES) {
        return QUIC_ERR_RANGE_LIMIT;
    }

    size_t added_bytes = merged_len - existing_bytes_in_merge;
    if (added_bytes > QUIC_MAX_BUFFERED_BYTES - stream->buffered_bytes) {
        return QUIC_ERR_BUFFER_LIMIT;
    }

    /* Fast path: completely disjoint single-node insertion */
    if (overlapped_nodes == 0u) {
        quic_range_t *node = alloc_range_exact(seg_off, seg_ptr, seg_len);
        if (!node) {
            return QUIC_ERR_OOM;
        }
        quic_range_t **pp = &stream->head;
        while (*pp && (*pp)->offset < node->offset) {
            pp = &(*pp)->next;
        }
        node->next = *pp;
        *pp = node;
        stream->range_count = new_range_count;
        stream->buffered_bytes += added_bytes;
        return QUIC_OK;
    }

    /* Pass 2: Materialize merged node before mutating the list (strong exception safety) */
    uint8_t *merged_buf = (uint8_t *)malloc(merged_len);
    if (!merged_buf) {
        return QUIC_ERR_OOM;
    }
    quic_range_t *merged_node = (quic_range_t *)calloc(1u, sizeof(quic_range_t));
    if (!merged_node) {
        free(merged_buf);
        return QUIC_ERR_OOM;
    }

    /* Copy incoming segment first, then existing overlapped/adjacent ranges */
    memcpy(merged_buf + (size_t)(seg_off - merge_start), seg_ptr, seg_len);

    quic_range_t **insert_pp = &stream->head;
    while (*insert_pp && ((*insert_pp)->offset + (uint64_t)(*insert_pp)->len) < merge_start) {
        insert_pp = &(*insert_pp)->next;
    }

    quic_range_t *cur = *insert_pp;
    while (cur && cur->offset <= merge_end) {
        memcpy(merged_buf + (size_t)(cur->offset - merge_start), cur->data, cur->len);
        quic_range_t *next = cur->next;
        free(cur->data);
        free(cur);
        cur = next;
    }

    merged_node->offset = merge_start;
    merged_node->len = merged_len;
    merged_node->data = merged_buf;
    merged_node->next = cur;
    *insert_pp = merged_node;

    stream->range_count = new_range_count;
    stream->buffered_bytes += added_bytes;
    return QUIC_OK;
}

size_t quic_crypto_read(quic_crypto_stream_t *stream, uint8_t *out, size_t max_len) {
    if (!stream || !out || max_len == 0u) {
        return 0u;
    }

    size_t total = 0u;
    while (stream->head && total < max_len) {
        quic_range_t *node = stream->head;
        if (node->offset > stream->read_offset) {
            break;
        }
        if (node->offset + (uint64_t)node->len <= stream->read_offset) {
            stream->head = node->next;
            stream->range_count--;
            stream->buffered_bytes -= node->len;
            free(node->data);
            free(node);
            continue;
        }

        size_t start_in_node = (size_t)(stream->read_offset - node->offset);
        size_t avail = node->len - start_in_node;
        size_t take = avail < (max_len - total) ? avail : (max_len - total);
        memcpy(out + total, node->data + start_in_node, take);
        total += take;
        stream->read_offset += (uint64_t)take;

        if (start_in_node + take == node->len) {
            stream->head = node->next;
            stream->range_count--;
            stream->buffered_bytes -= node->len;
            free(node->data);
            free(node);
        } else {
            size_t rem = node->len - (start_in_node + take);
            memmove(node->data, node->data + start_in_node + take, rem);
            node->offset = stream->read_offset;
            node->len = rem;
            stream->buffered_bytes -= (start_in_node + take);
            break;
        }
    }
    return total;
}
EOF

cat > "${SRC_DIR}/quic_conn_sm.c" <<'EOF'
#include "quic_proto.h"

#include <string.h>

static bool is_valid_transition(quic_conn_state_t cur, quic_conn_state_t next) {
    if (cur == next) {
        return false;
    }
    switch (cur) {
    case QUIC_STATE_INITIAL:
        return next == QUIC_STATE_HANDSHAKE || next == QUIC_STATE_DRAINING || next == QUIC_STATE_CLOSED;
    case QUIC_STATE_HANDSHAKE:
        return next == QUIC_STATE_ESTABLISHED || next == QUIC_STATE_DRAINING || next == QUIC_STATE_CLOSED;
    case QUIC_STATE_ESTABLISHED:
        return next == QUIC_STATE_DRAINING || next == QUIC_STATE_CLOSED;
    case QUIC_STATE_DRAINING:
        return next == QUIC_STATE_CLOSED;
    case QUIC_STATE_CLOSED:
    default:
        return false;
    }
}

static bool frame_allowed_in_state(quic_conn_state_t state, uint64_t ftype) {
    switch (state) {
    case QUIC_STATE_INITIAL:
    case QUIC_STATE_HANDSHAKE:
        return ftype == QUIC_FRAME_PADDING ||
               ftype == QUIC_FRAME_PING ||
               ftype == QUIC_FRAME_ACK ||
               ftype == QUIC_FRAME_CRYPTO ||
               ftype == QUIC_FRAME_CONNECTION_CLOSE;
    case QUIC_STATE_ESTABLISHED:
        return ftype == QUIC_FRAME_PADDING ||
               ftype == QUIC_FRAME_PING ||
               ftype == QUIC_FRAME_ACK ||
               ftype == QUIC_FRAME_CRYPTO ||
               ftype == QUIC_FRAME_NEW_CONNECTION_ID ||
               ftype == QUIC_FRAME_PATH_CHALLENGE ||
               ftype == QUIC_FRAME_CONNECTION_CLOSE ||
               ftype == QUIC_FRAME_HANDSHAKE_DONE;
    case QUIC_STATE_DRAINING:
        return ftype == QUIC_FRAME_PADDING ||
               ftype == QUIC_FRAME_CONNECTION_CLOSE;
    case QUIC_STATE_CLOSED:
    default:
        return false;
    }
}

quic_status_t quic_conn_init(quic_conn_t *conn) {
    if (!conn) {
        return QUIC_ERR_INVALID_ARG;
    }
    memset(conn, 0, sizeof(*conn));
    conn->state = QUIC_STATE_INITIAL;
    return quic_crypto_init(&conn->crypto, QUIC_MAX_CRYPTO_OFFSET);
}

void quic_conn_destroy(quic_conn_t *conn) {
    if (!conn) {
        return;
    }
    quic_crypto_destroy(&conn->crypto);
    conn->aead_ctx = NULL;
    conn->state = QUIC_STATE_CLOSED;
}

quic_status_t quic_conn_transition(quic_conn_t *conn, quic_conn_state_t next_state, quic_aead_ctx_t *aead_ctx) {
    if (!conn) {
        return QUIC_ERR_INVALID_ARG;
    }
    if (!is_valid_transition(conn->state, next_state)) {
        return QUIC_ERR_INVALID_STATE;
    }
    if (next_state == QUIC_STATE_ESTABLISHED) {
        if (!aead_ctx || !aead_ctx->protect_fn) {
            return QUIC_ERR_NO_AEAD;
        }
        conn->aead_ctx = aead_ctx;
    } else if (next_state == QUIC_STATE_CLOSED) {
        conn->aead_ctx = NULL;
    }
    conn->state = next_state;
    return QUIC_OK;
}

quic_status_t quic_conn_handle_frame(quic_conn_t *conn, const uint8_t *frame, size_t frame_len) {
    if (!conn || !frame || frame_len == 0u) {
        return QUIC_ERR_INVALID_ARG;
    }
    if (conn->state == QUIC_STATE_CLOSED) {
        return QUIC_ERR_INVALID_STATE;
    }

    uint64_t ftype_val = 0u;
    size_t pos = 0u;
    size_t consumed = 0u;

    quic_status_t st = quic_varint_decode(frame, frame_len, &ftype_val, &consumed);
    if (st != QUIC_OK) {
        return st;
    }
    pos += consumed;

    if (!frame_allowed_in_state(conn->state, ftype_val)) {
        return QUIC_ERR_INVALID_STATE;
    }

    switch (ftype_val) {
    case QUIC_FRAME_PADDING:
    case QUIC_FRAME_PING:
        conn->frames_processed++;
        return QUIC_OK;

    case QUIC_FRAME_ACK: {
        uint64_t largest_ack = 0u;
        st = quic_varint_decode(frame + pos, frame_len - pos, &largest_ack, &consumed);
        if (st != QUIC_OK) {
            return st;
        }
        (void)largest_ack;
        conn->frames_processed++;
        return QUIC_OK;
    }

    case QUIC_FRAME_CRYPTO: {
        uint64_t offset = 0u;
        uint64_t length = 0u;
        st = quic_varint_decode(frame + pos, frame_len - pos, &offset, &consumed);
        if (st != QUIC_OK) return st;
        pos += consumed;
        st = quic_varint_decode(frame + pos, frame_len - pos, &length, &consumed);
        if (st != QUIC_OK) return st;
        pos += consumed;
        if (length > (uint64_t)(frame_len - pos)) {
            return QUIC_ERR_TRUNCATED;
        }
        st = quic_crypto_push(&conn->crypto, offset, frame + pos, (size_t)length);
        if (st != QUIC_OK) return st;
        conn->frames_processed++;
        return QUIC_OK;
    }

    case QUIC_FRAME_NEW_CONNECTION_ID: {
        if (!conn->aead_ctx || !conn->aead_ctx->protect_fn) {
            return QUIC_ERR_NO_AEAD;
        }
        uint64_t seq = 0u;
        uint64_t retire = 0u;
        st = quic_varint_decode(frame + pos, frame_len - pos, &seq, &consumed);
        if (st != QUIC_OK) return st;
        pos += consumed;
        st = quic_varint_decode(frame + pos, frame_len - pos, &retire, &consumed);
        if (st != QUIC_OK) return st;
        pos += consumed;
        if (retire > seq || pos >= frame_len) {
            return QUIC_ERR_INVALID_ARG;
        }
        size_t cid_len = (size_t)frame[pos++];
        if (cid_len == 0u || cid_len > QUIC_MAX_CID_LEN || cid_len > frame_len - pos) {
            return QUIC_ERR_TRUNCATED;
        }

        uint8_t sealed[QUIC_MAX_CID_LEN + 16u];
        size_t sealed_len = 0u;
        st = conn->aead_ctx->protect_fn(
            conn->aead_ctx->user_ctx,
            frame + pos,
            cid_len,
            sealed,
            sizeof(sealed),
            &sealed_len
        );
        if (st != QUIC_OK) return st;

        memcpy(conn->active_cid, frame + pos, cid_len);
        conn->active_cid_len = cid_len;
        conn->last_cid_seq = seq;
        conn->aead_invocations++;
        conn->frames_processed++;
        return QUIC_OK;
    }

    case QUIC_FRAME_PATH_CHALLENGE: {
        if (!conn->aead_ctx || !conn->aead_ctx->protect_fn) {
            return QUIC_ERR_NO_AEAD;
        }
        if (frame_len - pos < QUIC_PATH_CHALLENGE_LEN) {
            return QUIC_ERR_TRUNCATED;
        }
        uint8_t token[QUIC_PATH_CHALLENGE_LEN + 16u];
        size_t token_len = 0u;
        st = conn->aead_ctx->protect_fn(
            conn->aead_ctx->user_ctx,
            frame + pos,
            QUIC_PATH_CHALLENGE_LEN,
            token,
            sizeof(token),
            &token_len
        );
        if (st != QUIC_OK) return st;

        memcpy(conn->last_challenge, frame + pos, QUIC_PATH_CHALLENGE_LEN);
        conn->has_challenge = true;
        conn->aead_invocations++;
        conn->frames_processed++;
        return QUIC_OK;
    }

    case QUIC_FRAME_HANDSHAKE_DONE:
        conn->frames_processed++;
        return QUIC_OK;

    case QUIC_FRAME_CONNECTION_CLOSE:
        if (conn->state != QUIC_STATE_CLOSED) {
            conn->state = QUIC_STATE_DRAINING;
        }
        conn->frames_processed++;
        return QUIC_OK;

    default:
        return QUIC_ERR_INVALID_ARG;
    }
}
EOF

echo "Reference patch applied cleanly to ${SRC_DIR}"
