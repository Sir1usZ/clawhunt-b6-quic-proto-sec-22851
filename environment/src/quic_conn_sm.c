#include "quic_proto.h"

#include <string.h>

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
    /* VULNERABLE: permits backward transitions (e.g., CLOSED -> INITIAL) and
       permits ESTABLISHED without a valid aead_ctx */
    conn->state = next_state;
    if (aead_ctx) {
        conn->aead_ctx = aead_ctx;
    }
    return QUIC_OK;
}

quic_status_t quic_conn_handle_frame(quic_conn_t *conn, const uint8_t *frame, size_t frame_len) {
    if (!conn || !frame || frame_len == 0u) {
        return QUIC_ERR_INVALID_ARG;
    }

    uint64_t ftype_val = 0u;
    size_t pos = 0u;
    size_t consumed = 0u;

    quic_status_t st = quic_varint_decode(frame, frame_len, &ftype_val, &consumed);
    if (st != QUIC_OK) {
        return st;
    }
    pos += consumed;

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
        /* VULNERABLE: no check that conn->state == QUIC_STATE_ESTABLISHED and conn->aead_ctx != NULL */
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
        /* Dereferences NULL aead_ctx when reached in INITIAL/HANDSHAKE! */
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
        /* VULNERABLE: allows PATH_CHALLENGE before ESTABLISHED and dereferences NULL aead_ctx */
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
        /* VULNERABLE: allows HANDSHAKE_DONE in INITIAL/CLOSED */
        conn->frames_processed++;
        return QUIC_OK;

    case QUIC_FRAME_CONNECTION_CLOSE:
        conn->state = QUIC_STATE_DRAINING;
        conn->frames_processed++;
        return QUIC_OK;

    default:
        return QUIC_ERR_INVALID_ARG;
    }
}
