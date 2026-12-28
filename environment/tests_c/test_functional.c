#include "quic_proto.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static quic_status_t mock_aead_protect(
    void *user_ctx,
    const uint8_t *in,
    size_t in_len,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    (void)user_ctx;
    if (!in || !out || !out_len || out_cap < in_len) {
        return QUIC_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < in_len; ++i) {
        out[i] = (uint8_t)(in[i] ^ 0x5au);
    }
    *out_len = in_len;
    return QUIC_OK;
}

static void test_varint_roundtrip(void) {
    const uint64_t values[] = {
        0u, 1u, 63u, 64u, 16383u, 16384u, 1073741823u, 1073741824u, QUIC_VARINT_MAX
    };
    const size_t expected_lens[] = {1u, 1u, 1u, 2u, 2u, 4u, 4u, 8u, 8u};

    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        uint8_t buf[8];
        size_t written = 0u;
        assert(quic_varint_encode(values[i], buf, sizeof(buf), &written) == QUIC_OK);
        assert(written == expected_lens[i]);

        uint64_t decoded = 0u;
        size_t consumed = 0u;
        assert(quic_varint_decode(buf, written, &decoded, &consumed) == QUIC_OK);
        assert(consumed == written);
        assert(decoded == values[i]);
    }
    printf("[PASS] test_varint_roundtrip\n");
}

static void test_crypto_inorder_and_out_of_order(void) {
    quic_crypto_stream_t s;
    assert(quic_crypto_init(&s, QUIC_MAX_CRYPTO_OFFSET) == QUIC_OK);

    const uint8_t part2[] = "WORLD!";
    const uint8_t part1[] = "HELLO_";
    assert(quic_crypto_push(&s, 6u, part2, 6u) == QUIC_OK);

    uint8_t out[32] = {0};
    assert(quic_crypto_read(&s, out, sizeof(out)) == 0u);

    assert(quic_crypto_push(&s, 0u, part1, 6u) == QUIC_OK);
    size_t n = quic_crypto_read(&s, out, sizeof(out));
    assert(n == 12u);
    assert(memcmp(out, "HELLO_WORLD!", 12u) == 0);
    assert(s.read_offset == 12u);
    assert(s.range_count == 0u);
    assert(s.buffered_bytes == 0u);

    quic_crypto_destroy(&s);
    printf("[PASS] test_crypto_inorder_and_out_of_order\n");
}

static void test_conn_normal_lifecycle(void) {
    quic_conn_t conn;
    assert(quic_conn_init(&conn) == QUIC_OK);

    /* CRYPTO frame in INITIAL */
    uint8_t crypto_frame[16] = {
        QUIC_FRAME_CRYPTO, 0x00, 0x04, 'T', 'E', 'S', 'T'
    };
    assert(quic_conn_handle_frame(&conn, crypto_frame, 7u) == QUIC_OK);

    uint8_t out[8] = {0};
    assert(quic_crypto_read(&conn.crypto, out, sizeof(out)) == 4u);
    assert(memcmp(out, "TEST", 4u) == 0);

    /* Move to HANDSHAKE -> ESTABLISHED with AEAD context */
    assert(quic_conn_transition(&conn, QUIC_STATE_HANDSHAKE, NULL) == QUIC_OK);
    quic_aead_ctx_t aead = { .key_phase = 0u, .user_ctx = NULL, .protect_fn = mock_aead_protect };
    assert(quic_conn_transition(&conn, QUIC_STATE_ESTABLISHED, &aead) == QUIC_OK);

    /* NEW_CONNECTION_ID in ESTABLISHED */
    uint8_t ncid_frame[] = {
        QUIC_FRAME_NEW_CONNECTION_ID, 0x01, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd
    };
    assert(quic_conn_handle_frame(&conn, ncid_frame, sizeof(ncid_frame)) == QUIC_OK);
    assert(conn.last_cid_seq == 1u);
    assert(conn.active_cid_len == 4u);
    assert(conn.aead_invocations == 1u);

    /* PATH_CHALLENGE in ESTABLISHED */
    uint8_t pc_frame[] = {
        QUIC_FRAME_PATH_CHALLENGE, 1, 2, 3, 4, 5, 6, 7, 8
    };
    assert(quic_conn_handle_frame(&conn, pc_frame, sizeof(pc_frame)) == QUIC_OK);
    assert(conn.has_challenge);
    assert(conn.aead_invocations == 2u);

    /* CONNECTION_CLOSE moves to DRAINING */
    uint8_t close_frame[] = { QUIC_FRAME_CONNECTION_CLOSE };
    assert(quic_conn_handle_frame(&conn, close_frame, sizeof(close_frame)) == QUIC_OK);
    assert(conn.state == QUIC_STATE_DRAINING);

    quic_conn_destroy(&conn);
    printf("[PASS] test_conn_normal_lifecycle\n");
}

int main(void) {
    test_varint_roundtrip();
    test_crypto_inorder_and_out_of_order();
    test_conn_normal_lifecycle();
    printf("ALL FUNCTIONAL TESTS PASSED\n");
    return 0;
}
