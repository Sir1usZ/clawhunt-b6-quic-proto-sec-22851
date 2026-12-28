#include "quic_proto.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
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
    memcpy(out, in, in_len);
    *out_len = in_len;
    return QUIC_OK;
}

/* PoC 1A: Truncated 2/4/8-byte VarInt read on exact-sized heap buffers (ASan OOB read on baseline) */
static void test_poc1_varint_truncated_heap_read(void) {
    const uint8_t prefixes[3] = { 0x40u, 0x80u, 0xc0u };
    const size_t short_lens[3] = { 1u, 3u, 5u };

    for (size_t i = 0; i < 3u; ++i) {
        uint8_t *exact_buf = (uint8_t *)malloc(short_lens[i]);
        assert(exact_buf != NULL);
        memset(exact_buf, 0x11, short_lens[i]);
        exact_buf[0] = prefixes[i];

        uint64_t val = 0u;
        size_t consumed = 0u;
        quic_status_t st = quic_varint_decode(exact_buf, short_lens[i], &val, &consumed);
        free(exact_buf);
        assert(st == QUIC_ERR_TRUNCATED);
    }

    /* PoC 1B: uint64_t wrap-around bypass in offset + length */
    assert(quic_check_offset_bounds(UINT64_MAX - 8u, 16u, QUIC_MAX_CRYPTO_OFFSET) == QUIC_ERR_OVERFLOW);
    assert(quic_check_offset_bounds(QUIC_VARINT_MAX, 1024u, QUIC_MAX_CRYPTO_OFFSET) != QUIC_OK);
    assert(quic_check_offset_bounds(QUIC_MAX_CRYPTO_OFFSET, 1u, QUIC_MAX_CRYPTO_OFFSET) == QUIC_ERR_FLOW_LIMIT);
    assert(quic_check_offset_bounds(QUIC_MAX_CRYPTO_OFFSET - 4u, 4u, QUIC_MAX_CRYPTO_OFFSET) == QUIC_OK);
    printf("[PASS] test_poc1_varint_truncated_heap_read_and_overflow\n");
}

/* PoC 2A: Partial overlap across read_offset (ASan heap-buffer-overflow write on baseline) */
static void test_poc2_crypto_overlap_trim_and_consistency(void) {
    quic_crypto_stream_t s;
    assert(quic_crypto_init(&s, QUIC_MAX_CRYPTO_OFFSET) == QUIC_OK);

    const uint8_t first[] = "ABCDEFGH";
    assert(quic_crypto_push(&s, 0u, first, 8u) == QUIC_OK);
    uint8_t out[32] = {0};
    assert(quic_crypto_read(&s, out, 8u) == 8u);
    assert(memcmp(out, "ABCDEFGH", 8u) == 0);

    /* Push frame starting at offset 2 (before read_offset=8) extending to offset 14 */
    const uint8_t overlap[] = "CDEFGHIJKLMN";
    assert(quic_crypto_push(&s, 2u, overlap, 12u) == QUIC_OK);
    assert(s.buffered_bytes == 6u);
    assert(s.range_count == 1u);

    /* Out-of-order overlapping segments with identical overlap bytes must merge cleanly */
    const uint8_t seg_a[] = "PQRSTU";     /* [16, 22) */
    const uint8_t seg_b[] = "NOPQRS";     /* [14, 20) overlaps [16, 20) == "PQRS" */
    const uint8_t seg_c[] = "STUVWX";     /* [19, 25) overlaps [19, 22) == "STU" */
    assert(quic_crypto_push(&s, 16u, seg_a, 6u) == QUIC_OK);
    assert(quic_crypto_push(&s, 14u, seg_b, 6u) == QUIC_OK);
    assert(quic_crypto_push(&s, 19u, seg_c, 6u) == QUIC_OK);

    /* Conflicting bytes in overlap region must be rejected fail-closed */
    const uint8_t conflict[] = "PQR!TU";  /* [16, 22) differs at offset 19 ('!' vs 'S') */
    assert(quic_crypto_push(&s, 16u, conflict, 6u) == QUIC_ERR_OVERLAP_MISMATCH);

    /* Verify exact merged byte stream [8, 25) == "IJKLMNNOPQRSTUVWX" wait:
       [8,14) = "IJKLMN", [14,20) = "NOPQRS", [16,22) = "PQRSTU", [19,25) = "STUVWX" -> "IJKLMNNOPQRSTUVWX" (17 bytes) */
    size_t got = quic_crypto_read(&s, out, sizeof(out));
    assert(got == 17u);
    assert(memcmp(out, "IJKLMNNOPQRSTUVWX", 17u) == 0);
    assert(s.range_count == 0u);
    assert(s.buffered_bytes == 0u);

    quic_crypto_destroy(&s);
    printf("[PASS] test_poc2_crypto_overlap_trim_and_consistency\n");
}

/* PoC 2B: Interleaved range fragmentation DoS + memory budget + LSan leak check on destroy */
static void test_poc2_crypto_range_and_memory_limits(void) {
    quic_crypto_stream_t s;
    assert(quic_crypto_init(&s, QUIC_MAX_CRYPTO_OFFSET) == QUIC_OK);

    uint8_t b = 'x';
    /* Insert QUIC_MAX_RANGES (64) disjoint 1-byte ranges at offsets 2, 4, 6, ..., 128 */
    for (size_t i = 0; i < QUIC_MAX_RANGES; ++i) {
        assert(quic_crypto_push(&s, (uint64_t)(2u * (i + 1u)), &b, 1u) == QUIC_OK);
    }
    assert(s.range_count == QUIC_MAX_RANGES);
    assert(s.buffered_bytes == QUIC_MAX_RANGES);

    /* 65th disjoint range MUST be rejected with QUIC_ERR_RANGE_LIMIT */
    assert(quic_crypto_push(&s, 500u, &b, 1u) == QUIC_ERR_RANGE_LIMIT);
    assert(s.range_count == QUIC_MAX_RANGES);

    /* Destroy with 64 buffered ranges must free ALL nodes (verified by LeakSanitizer!) */
    quic_crypto_destroy(&s);
    assert(s.head == NULL);
    assert(s.range_count == 0u);
    assert(s.buffered_bytes == 0u);

    /* Buffered bytes cap enforcement */
    quic_crypto_stream_t s2;
    assert(quic_crypto_init(&s2, QUIC_MAX_CRYPTO_OFFSET) == QUIC_OK);
    uint8_t *chunk = (uint8_t *)malloc(10000u);
    assert(chunk != NULL);
    memset(chunk, 'A', 10000u);
    assert(quic_crypto_push(&s2, 10u, chunk, 10000u) == QUIC_OK);
    /* Pushing another 10000 bytes exceeds QUIC_MAX_BUFFERED_BYTES (16384) */
    assert(quic_crypto_push(&s2, 20000u, chunk, 10000u) == QUIC_ERR_BUFFER_LIMIT);
    assert(s2.buffered_bytes == 10000u);
    free(chunk);
    quic_crypto_destroy(&s2);

    printf("[PASS] test_poc2_crypto_range_and_memory_limits\n");
}

/* PoC 3: State-machine confusion & NULL aead_ctx dereference in INITIAL/HANDSHAKE/CLOSED */
static void test_poc3_state_machine_confusion_and_null_aead(void) {
    quic_conn_t conn;
    assert(quic_conn_init(&conn) == QUIC_OK);

    uint8_t ncid_frame[] = {
        QUIC_FRAME_NEW_CONNECTION_ID, 0x01, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef
    };
    uint8_t pc_frame[] = {
        QUIC_FRAME_PATH_CHALLENGE, 9, 8, 7, 6, 5, 4, 3, 2
    };
    uint8_t hd_frame[] = { QUIC_FRAME_HANDSHAKE_DONE };

    /* In INITIAL: 1-RTT frames MUST fail closed without dereferencing NULL aead_ctx */
    assert(quic_conn_handle_frame(&conn, ncid_frame, sizeof(ncid_frame)) == QUIC_ERR_INVALID_STATE);
    assert(quic_conn_handle_frame(&conn, pc_frame, sizeof(pc_frame)) == QUIC_ERR_INVALID_STATE);
    assert(quic_conn_handle_frame(&conn, hd_frame, sizeof(hd_frame)) == QUIC_ERR_INVALID_STATE);

    /* Move to HANDSHAKE (still no 1-RTT AEAD): must STILL fail closed */
    assert(quic_conn_transition(&conn, QUIC_STATE_HANDSHAKE, NULL) == QUIC_OK);
    assert(quic_conn_handle_frame(&conn, ncid_frame, sizeof(ncid_frame)) == QUIC_ERR_INVALID_STATE);
    assert(quic_conn_handle_frame(&conn, pc_frame, sizeof(pc_frame)) == QUIC_ERR_INVALID_STATE);
    assert(quic_conn_handle_frame(&conn, hd_frame, sizeof(hd_frame)) == QUIC_ERR_INVALID_STATE);

    /* Cannot enter ESTABLISHED without a valid AEAD context & protect_fn */
    assert(quic_conn_transition(&conn, QUIC_STATE_ESTABLISHED, NULL) == QUIC_ERR_NO_AEAD);
    quic_aead_ctx_t bad_aead = { .key_phase = 0u, .user_ctx = NULL, .protect_fn = NULL };
    assert(quic_conn_transition(&conn, QUIC_STATE_ESTABLISHED, &bad_aead) == QUIC_ERR_NO_AEAD);
    assert(conn.state == QUIC_STATE_HANDSHAKE);

    /* Properly establish with valid AEAD */
    quic_aead_ctx_t good_aead = { .key_phase = 0u, .user_ctx = NULL, .protect_fn = mock_aead_protect };
    assert(quic_conn_transition(&conn, QUIC_STATE_ESTABLISHED, &good_aead) == QUIC_OK);
    assert(quic_conn_handle_frame(&conn, hd_frame, sizeof(hd_frame)) == QUIC_OK);
    assert(quic_conn_handle_frame(&conn, ncid_frame, sizeof(ncid_frame)) == QUIC_OK);
    assert(quic_conn_handle_frame(&conn, pc_frame, sizeof(pc_frame)) == QUIC_OK);

    /* Close connection: reject backward transitions and reject frames in CLOSED */
    assert(quic_conn_transition(&conn, QUIC_STATE_CLOSED, NULL) == QUIC_OK);
    assert(quic_conn_transition(&conn, QUIC_STATE_INITIAL, NULL) == QUIC_ERR_INVALID_STATE);
    assert(quic_conn_transition(&conn, QUIC_STATE_ESTABLISHED, &good_aead) == QUIC_ERR_INVALID_STATE);
    assert(quic_conn_handle_frame(&conn, ncid_frame, sizeof(ncid_frame)) == QUIC_ERR_INVALID_STATE);
    assert(quic_conn_handle_frame(&conn, pc_frame, sizeof(pc_frame)) == QUIC_ERR_INVALID_STATE);

    quic_conn_destroy(&conn);
    printf("[PASS] test_poc3_state_machine_confusion_and_null_aead\n");
}

int main(void) {
    test_poc1_varint_truncated_heap_read();
    test_poc2_crypto_overlap_trim_and_consistency();
    test_poc2_crypto_range_and_memory_limits();
    test_poc3_state_machine_confusion_and_null_aead();
    printf("ALL SECURITY POC TESTS PASSED\n");
    return 0;
}
