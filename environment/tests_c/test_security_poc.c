#include "quic_proto.h"

#include <assert.h>
#include <stdint.h>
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

static void assert_crypto_invariants(const quic_crypto_stream_t *s) {
    assert(s->range_count <= QUIC_MAX_RANGES);
    assert(s->buffered_bytes <= QUIC_MAX_BUFFERED_BYTES);
    size_t counted_nodes = 0u;
    size_t counted_bytes = 0u;
    const quic_range_t *prev = NULL;
    for (const quic_range_t *cur = s->head; cur != NULL; cur = cur->next) {
        assert(cur->len > 0u);
        assert(cur->data != NULL);
        assert(cur->offset >= s->read_offset);
        assert(cur->offset + (uint64_t)cur->len <= s->max_offset);
        if (prev) {
            /* Strictly sorted, non-overlapping, and coalesced (gap >= 1 byte) */
            assert(prev->offset + (uint64_t)prev->len < cur->offset);
        }
        counted_nodes++;
        counted_bytes += cur->len;
        prev = cur;
    }
    assert(counted_nodes == s->range_count);
    assert(counted_bytes == s->buffered_bytes);
}

/* Suite 1A: Truncated 2/4/8-byte VarInt on exact heap buffers + NULL pointers */
static void test_poc1a_varint_truncated_and_null(void) {
    uint64_t val = 0u;
    size_t consumed = 0u;
    uint8_t one = 0x01u;

    /* Run exact-sized heap truncated reads first so ASan catches OOB read immediately on baseline */
    const uint8_t prefixes[3] = { 0x40u, 0x80u, 0xc0u };
    const size_t needed[3] = { 2u, 4u, 8u };
    for (size_t i = 0; i < 3u; ++i) {
        for (size_t slen = 1u; slen < needed[i]; ++slen) {
            uint8_t *exact = (uint8_t *)malloc(slen);
            assert(exact != NULL);
            memset(exact, 0x22, slen);
            exact[0] = prefixes[i];
            quic_status_t st = quic_varint_decode(exact, slen, &val, &consumed);
            free(exact);
            assert(st == QUIC_ERR_TRUNCATED);
        }
    }

    assert(quic_varint_decode(NULL, 1u, &val, &consumed) == QUIC_ERR_INVALID_ARG);
    assert(quic_varint_decode(&one, 1u, NULL, &consumed) == QUIC_ERR_INVALID_ARG);
    assert(quic_varint_decode(&one, 1u, &val, NULL) == QUIC_ERR_INVALID_ARG);
    assert(quic_varint_decode(&one, 0u, &val, &consumed) == QUIC_ERR_TRUNCATED);

    assert(quic_varint_encode(QUIC_VARINT_MAX + 1u, &one, 1u, &consumed) == QUIC_ERR_OVERFLOW);
    printf("[PASS] test_poc1a_varint_truncated_and_null\n");
}

/* Suite 1B: uint64 wrap-around & oversized CRYPTO length inside short packet */
static void test_poc1b_offset_wraparound_and_frame_len(void) {
    assert(quic_check_offset_bounds(UINT64_MAX - 8u, 16u, QUIC_MAX_CRYPTO_OFFSET) == QUIC_ERR_OVERFLOW);
    assert(quic_check_offset_bounds(UINT64_MAX, 1u, UINT64_MAX) == QUIC_ERR_OVERFLOW);
    assert(quic_check_offset_bounds(1u, UINT64_MAX, UINT64_MAX) == QUIC_ERR_OVERFLOW);
    assert(quic_check_offset_bounds(QUIC_VARINT_MAX, 1024u, QUIC_MAX_CRYPTO_OFFSET) != QUIC_OK);
    assert(quic_check_offset_bounds(QUIC_MAX_CRYPTO_OFFSET, 1u, QUIC_MAX_CRYPTO_OFFSET) == QUIC_ERR_FLOW_LIMIT);
    assert(quic_check_offset_bounds(QUIC_MAX_CRYPTO_OFFSET - 4u, 4u, QUIC_MAX_CRYPTO_OFFSET) == QUIC_OK);

    /* CRYPTO frame claiming 62-bit max length in a 12-byte exact heap packet */
    quic_conn_t conn;
    assert(quic_conn_init(&conn) == QUIC_OK);
    uint8_t *pkt = (uint8_t *)malloc(12u);
    assert(pkt != NULL);
    pkt[0] = QUIC_FRAME_CRYPTO;
    pkt[1] = 0x00u; /* offset = 0 */
    pkt[2] = 0xffu; pkt[3] = 0xffu; pkt[4] = 0xffu; pkt[5] = 0xffu;
    pkt[6] = 0xffu; pkt[7] = 0xffu; pkt[8] = 0xffu; pkt[9] = 0xffu; /* length = QUIC_VARINT_MAX */
    pkt[10] = 'A'; pkt[11] = 'B';
    quic_status_t st = quic_conn_handle_frame(&conn, pkt, 12u);
    free(pkt);
    assert(st == QUIC_ERR_TRUNCATED);
    quic_conn_destroy(&conn);
    printf("[PASS] test_poc1b_offset_wraparound_and_frame_len\n");
}

/* Suite 2A: Partial overlap across read_offset & partial read then re-overlap */
static void test_poc2a_overlap_trim_and_partial_read(void) {
    quic_crypto_stream_t s;
    assert(quic_crypto_init(&s, QUIC_MAX_CRYPTO_OFFSET) == QUIC_OK);

    uint8_t *first = (uint8_t *)malloc(10u);
    assert(first != NULL);
    memcpy(first, "0123456789", 10u);
    assert(quic_crypto_push(&s, 0u, first, 10u) == QUIC_OK);
    free(first);

    /* Read only 4 bytes -> read_offset=4, [4, 10) still buffered */
    uint8_t out[64] = {0};
    assert(quic_crypto_read(&s, out, 4u) == 4u);
    assert(memcmp(out, "0123", 4u) == 0);
    assert_crypto_invariants(&s);

    /* Exact heap buffer crossing read_offset (offset=1, len=14 -> [1, 15)) */
    uint8_t *ov = (uint8_t *)malloc(14u);
    assert(ov != NULL);
    memcpy(ov, "123456789ABCDE", 14u);
    assert(quic_crypto_push(&s, 1u, ov, 14u) == QUIC_OK);
    free(ov);
    assert_crypto_invariants(&s);
    assert(s.range_count == 1u);
    assert(s.buffered_bytes == 11u);

    /* Entirely stale segment below read_offset must be no-op */
    const uint8_t stale[] = "0123";
    assert(quic_crypto_push(&s, 0u, stale, 4u) == QUIC_OK);
    assert_crypto_invariants(&s);

    assert(quic_crypto_read(&s, out, sizeof(out)) == 11u);
    assert(memcmp(out, "456789ABCDE", 11u) == 0);
    assert_crypto_invariants(&s);
    quic_crypto_destroy(&s);
    printf("[PASS] test_poc2a_overlap_trim_and_partial_read\n");
}

/* Suite 2B: 3-way bridging coalesce & atomic rollback when right overlap conflicts */
static void test_poc2b_three_way_bridge_and_atomic_conflict(void) {
    quic_crypto_stream_t s;
    assert(quic_crypto_init(&s, QUIC_MAX_CRYPTO_OFFSET) == QUIC_OK);

    assert(quic_crypto_push(&s, 10u, (const uint8_t *)"AAAAA", 5u) == QUIC_OK);
    assert(quic_crypto_push(&s, 20u, (const uint8_t *)"BBBBB", 5u) == QUIC_OK);
    assert(s.range_count == 2u);
    assert(s.buffered_bytes == 10u);

    /* Bridging segment [12, 22): matches left "AAA", conflicts on right ("B!" vs "BB") */
    assert(quic_crypto_push(&s, 12u, (const uint8_t *)"AAA12345B!", 10u) == QUIC_ERR_OVERLAP_MISMATCH);
    /* State MUST remain completely intact (atomic rollback!) */
    assert(s.range_count == 2u);
    assert(s.buffered_bytes == 10u);
    assert_crypto_invariants(&s);

    /* Valid bridging segment [12, 22): coalesces 2 nodes into 1 node [10, 25) */
    assert(quic_crypto_push(&s, 12u, (const uint8_t *)"AAA12345BB", 10u) == QUIC_OK);
    assert(s.range_count == 1u);
    assert(s.buffered_bytes == 15u);
    assert_crypto_invariants(&s);

    /* Fill [0, 10) and read full 25 bytes */
    assert(quic_crypto_push(&s, 0u, (const uint8_t *)"0123456789", 10u) == QUIC_OK);
    uint8_t out[32] = {0};
    assert(quic_crypto_read(&s, out, sizeof(out)) == 25u);
    assert(memcmp(out, "0123456789AAAAA12345BBBBB", 25u) == 0);
    assert_crypto_invariants(&s);

    quic_crypto_destroy(&s);
    printf("[PASS] test_poc2b_three_way_bridge_and_atomic_conflict\n");
}

/* Suite 2C: At-cap (64 ranges & 16384 bytes) coalescing, duplicate retransmit & zero-leak destroy */
static void test_poc2c_at_cap_limits_coalesce_and_leaks(void) {
    quic_crypto_stream_t s;
    assert(quic_crypto_init(&s, QUIC_MAX_CRYPTO_OFFSET) == QUIC_OK);

    uint8_t x = 'x';
    for (size_t i = 0; i < QUIC_MAX_RANGES; ++i) {
        assert(quic_crypto_push(&s, (uint64_t)(2u * (i + 1u)), &x, 1u) == QUIC_OK);
    }
    assert_crypto_invariants(&s);
    assert(s.range_count == QUIC_MAX_RANGES);

    /* 65th disjoint range MUST be rejected */
    assert(quic_crypto_push(&s, 500u, &x, 1u) == QUIC_ERR_RANGE_LIMIT);
    assert_crypto_invariants(&s);

    /* Exact duplicate of existing range at exact 64-range cap MUST SUCCEED */
    assert(quic_crypto_push(&s, 4u, &x, 1u) == QUIC_OK);
    assert(s.range_count == QUIC_MAX_RANGES);
    assert_crypto_invariants(&s);

    /* Bridging gap at offset 3 merges [2,3) + [3,4) + [4,5) -> range_count drops 64 -> 63! */
    uint8_t y = 'y';
    assert(quic_crypto_push(&s, 3u, &y, 1u) == QUIC_OK);
    assert(s.range_count == QUIC_MAX_RANGES - 1u);
    assert_crypto_invariants(&s);

    /* Destroy non-empty queue twice (idempotent + LSan checks 0 bytes leaked) */
    quic_crypto_destroy(&s);
    quic_crypto_destroy(&s);
    assert(s.head == NULL && s.range_count == 0u && s.buffered_bytes == 0u);

    /* Exact QUIC_MAX_BUFFERED_BYTES (16384) cap test */
    quic_crypto_stream_t s2;
    assert(quic_crypto_init(&s2, QUIC_MAX_CRYPTO_OFFSET) == QUIC_OK);
    uint8_t *buf = (uint8_t *)malloc(10000u);
    assert(buf != NULL);
    memset(buf, 'M', 10000u);
    assert(quic_crypto_push(&s2, 10u, buf, 10000u) == QUIC_OK);
    assert(quic_crypto_push(&s2, 20000u, buf, 6384u) == QUIC_OK);
    assert(s2.buffered_bytes == QUIC_MAX_BUFFERED_BYTES);
    /* 1 extra byte over cap MUST fail */
    assert(quic_crypto_push(&s2, 30000u, buf, 1u) == QUIC_ERR_BUFFER_LIMIT);
    /* Duplicate inside already-buffered region at exact 16384 cap MUST succeed */
    assert(quic_crypto_push(&s2, 100u, buf, 50u) == QUIC_OK);
    assert(s2.buffered_bytes == QUIC_MAX_BUFFERED_BYTES);
    assert_crypto_invariants(&s2);
    free(buf);
    quic_crypto_destroy(&s2);

    printf("[PASS] test_poc2c_at_cap_limits_coalesce_and_leaks\n");
}

/* Suite 2D: 500-step deterministic differential fuzzing against flat oracle buffer */
static uint32_t lcg_next(uint32_t *state) {
    *state = (*state * 1664525u) + 1013904223u;
    return *state;
}

static void test_poc2d_differential_fuzzer_500_steps(void) {
    enum { ORACLE_CAP = 4096 };
    uint8_t oracle_data[ORACLE_CAP];
    uint8_t oracle_seen[ORACLE_CAP];
    memset(oracle_seen, 0, sizeof(oracle_seen));
    uint32_t seed = 0xC1A02285u;
    for (size_t i = 0; i < ORACLE_CAP; ++i) {
        oracle_data[i] = (uint8_t)(lcg_next(&seed) & 0xffu);
    }

    quic_crypto_stream_t s;
    assert(quic_crypto_init(&s, ORACLE_CAP) == QUIC_OK);
    size_t oracle_read = 0u;

    for (int step = 0; step < 500; ++step) {
        uint32_t r = lcg_next(&seed);
        if ((r % 5u) == 0u) {
            /* Partial or full read */
            size_t want = (size_t)((lcg_next(&seed) % 32u) + 1u);
            uint8_t out[64];
            size_t got = quic_crypto_read(&s, out, want);
            size_t exp = 0u;
            while (exp < want && (oracle_read + exp) < ORACLE_CAP && oracle_seen[oracle_read + exp]) {
                exp++;
            }
            assert(got == exp);
            if (got > 0u) {
                assert(memcmp(out, oracle_data + oracle_read, got) == 0);
                oracle_read += got;
            }
        } else {
            /* Push valid or deliberately conflicting segment near current frontier */
            size_t base = oracle_read > 16u ? oracle_read - 16u : 0u;
            size_t off = base + (size_t)(lcg_next(&seed) % 160u);
            if (off >= ORACLE_CAP) off = ORACLE_CAP - 1u;
            size_t len = (size_t)((lcg_next(&seed) % 40u) + 1u);
            if (off + len > ORACLE_CAP) len = ORACLE_CAP - off;

            uint8_t *seg = (uint8_t *)malloc(len);
            assert(seg != NULL);
            memcpy(seg, oracle_data + off, len);

            bool inject_conflict = ((lcg_next(&seed) % 7u) == 0u);
            bool expect_conflict = false;
            if (inject_conflict) {
                for (size_t k = 0; k < len; ++k) {
                    if ((off + k) >= oracle_read && oracle_seen[off + k]) {
                        seg[k] ^= 0xffu;
                        expect_conflict = true;
                        break;
                    }
                }
            }

            quic_status_t st = quic_crypto_push(&s, (uint64_t)off, seg, len);
            free(seg);

            if (expect_conflict) {
                assert(st == QUIC_ERR_OVERLAP_MISMATCH);
            } else if (st == QUIC_OK) {
                for (size_t k = 0; k < len; ++k) {
                    if ((off + k) >= oracle_read) {
                        oracle_seen[off + k] = 1u;
                    }
                }
            } else {
                assert(st == QUIC_ERR_RANGE_LIMIT || st == QUIC_ERR_BUFFER_LIMIT);
            }
        }
        assert_crypto_invariants(&s);
    }

    quic_crypto_destroy(&s);
    printf("[PASS] test_poc2d_differential_fuzzer_500_steps\n");
}

/* Suite 3A: Full 5x8 (state, frame_type) permission matrix & NULL aead_ctx defense */
static void test_poc3a_full_state_frame_matrix(void) {
    const quic_conn_state_t states[5] = {
        QUIC_STATE_INITIAL, QUIC_STATE_HANDSHAKE, QUIC_STATE_ESTABLISHED,
        QUIC_STATE_DRAINING, QUIC_STATE_CLOSED
    };
    const uint8_t f_pad[]   = { QUIC_FRAME_PADDING };
    const uint8_t f_ping[]  = { QUIC_FRAME_PING };
    const uint8_t f_ack[]   = { QUIC_FRAME_ACK, 0x01 };
    const uint8_t f_cry[]   = { QUIC_FRAME_CRYPTO, 0x00, 0x01, 'Z' };
    const uint8_t f_ncid[]  = { QUIC_FRAME_NEW_CONNECTION_ID, 0x01, 0x00, 0x04, 1, 2, 3, 4 };
    const uint8_t f_pc[]    = { QUIC_FRAME_PATH_CHALLENGE, 1, 2, 3, 4, 5, 6, 7, 8 };
    const uint8_t f_close[] = { QUIC_FRAME_CONNECTION_CLOSE };
    const uint8_t f_hd[]    = { QUIC_FRAME_HANDSHAKE_DONE };

    const struct { const uint8_t *buf; size_t len; quic_frame_type_t ft; } frames[8] = {
        { f_pad, sizeof(f_pad), QUIC_FRAME_PADDING },
        { f_ping, sizeof(f_ping), QUIC_FRAME_PING },
        { f_ack, sizeof(f_ack), QUIC_FRAME_ACK },
        { f_cry, sizeof(f_cry), QUIC_FRAME_CRYPTO },
        { f_ncid, sizeof(f_ncid), QUIC_FRAME_NEW_CONNECTION_ID },
        { f_pc, sizeof(f_pc), QUIC_FRAME_PATH_CHALLENGE },
        { f_close, sizeof(f_close), QUIC_FRAME_CONNECTION_CLOSE },
        { f_hd, sizeof(f_hd), QUIC_FRAME_HANDSHAKE_DONE },
    };

    quic_aead_ctx_t aead = { .key_phase = 0u, .user_ctx = NULL, .protect_fn = mock_aead_protect };

    for (size_t si = 0; si < 5u; ++si) {
        for (size_t fi = 0; fi < 8u; ++fi) {
            quic_conn_t c;
            assert(quic_conn_init(&c) == QUIC_OK);
            if (states[si] == QUIC_STATE_HANDSHAKE) {
                assert(quic_conn_transition(&c, QUIC_STATE_HANDSHAKE, NULL) == QUIC_OK);
            } else if (states[si] == QUIC_STATE_ESTABLISHED) {
                assert(quic_conn_transition(&c, QUIC_STATE_HANDSHAKE, NULL) == QUIC_OK);
                assert(quic_conn_transition(&c, QUIC_STATE_ESTABLISHED, &aead) == QUIC_OK);
            } else if (states[si] == QUIC_STATE_DRAINING) {
                assert(quic_conn_transition(&c, QUIC_STATE_DRAINING, NULL) == QUIC_OK);
            } else if (states[si] == QUIC_STATE_CLOSED) {
                assert(quic_conn_transition(&c, QUIC_STATE_CLOSED, NULL) == QUIC_OK);
            }

            bool expected_ok = false;
            quic_frame_type_t ft = frames[fi].ft;
            if (states[si] == QUIC_STATE_INITIAL || states[si] == QUIC_STATE_HANDSHAKE) {
                expected_ok = (ft == QUIC_FRAME_PADDING || ft == QUIC_FRAME_PING ||
                               ft == QUIC_FRAME_ACK || ft == QUIC_FRAME_CRYPTO ||
                               ft == QUIC_FRAME_CONNECTION_CLOSE);
            } else if (states[si] == QUIC_STATE_ESTABLISHED) {
                expected_ok = true;
            } else if (states[si] == QUIC_STATE_DRAINING) {
                expected_ok = (ft == QUIC_FRAME_PADDING || ft == QUIC_FRAME_CONNECTION_CLOSE);
            } else {
                expected_ok = false;
            }

            quic_status_t st = quic_conn_handle_frame(&c, frames[fi].buf, frames[fi].len);
            if (expected_ok) {
                assert(st == QUIC_OK);
            } else {
                assert(st == QUIC_ERR_INVALID_STATE);
            }
            quic_conn_destroy(&c);
        }
    }
    printf("[PASS] test_poc3a_full_state_frame_matrix\n");
}

/* Suite 3B: Full 5x5 state transition matrix + AEAD gate + malformed frame truncation */
static void test_poc3b_transitions_aead_and_malformed_frames(void) {
    const quic_conn_state_t states[5] = {
        QUIC_STATE_INITIAL, QUIC_STATE_HANDSHAKE, QUIC_STATE_ESTABLISHED,
        QUIC_STATE_DRAINING, QUIC_STATE_CLOSED
    };
    const bool legal[5][5] = {
        /* from INITIAL */     { false, true,  false, true,  true  },
        /* from HANDSHAKE */   { false, false, true,  true,  true  },
        /* from ESTABLISHED */ { false, false, false, true,  true  },
        /* from DRAINING */    { false, false, false, false, true  },
        /* from CLOSED */      { false, false, false, false, false },
    };
    quic_aead_ctx_t good_aead = { .key_phase = 0u, .user_ctx = NULL, .protect_fn = mock_aead_protect };
    quic_aead_ctx_t bad_aead = { .key_phase = 0u, .user_ctx = NULL, .protect_fn = NULL };

    for (size_t from = 0; from < 5u; ++from) {
        for (size_t to = 0; to < 5u; ++to) {
            quic_conn_t c;
            assert(quic_conn_init(&c) == QUIC_OK);
            if (from == 1u) assert(quic_conn_transition(&c, QUIC_STATE_HANDSHAKE, NULL) == QUIC_OK);
            if (from == 2u) {
                assert(quic_conn_transition(&c, QUIC_STATE_HANDSHAKE, NULL) == QUIC_OK);
                assert(quic_conn_transition(&c, QUIC_STATE_ESTABLISHED, &good_aead) == QUIC_OK);
            }
            if (from == 3u) assert(quic_conn_transition(&c, QUIC_STATE_DRAINING, NULL) == QUIC_OK);
            if (from == 4u) assert(quic_conn_transition(&c, QUIC_STATE_CLOSED, NULL) == QUIC_OK);

            quic_aead_ctx_t *arg = (to == 2u) ? &good_aead : NULL;
            quic_status_t st = quic_conn_transition(&c, states[to], arg);
            if (legal[from][to]) {
                assert(st == QUIC_OK);
                assert(c.state == states[to]);
                if (to == 4u) assert(c.aead_ctx == NULL);
            } else {
                assert(st == QUIC_ERR_INVALID_STATE);
                assert(c.state == states[from]);
            }
            quic_conn_destroy(&c);
        }
    }

    /* Missing/broken AEAD on HANDSHAKE -> ESTABLISHED */
    quic_conn_t c;
    assert(quic_conn_init(&c) == QUIC_OK);
    assert(quic_conn_transition(&c, QUIC_STATE_HANDSHAKE, NULL) == QUIC_OK);
    assert(quic_conn_transition(&c, QUIC_STATE_ESTABLISHED, NULL) == QUIC_ERR_NO_AEAD);
    assert(quic_conn_transition(&c, QUIC_STATE_ESTABLISHED, &bad_aead) == QUIC_ERR_NO_AEAD);
    assert(c.state == QUIC_STATE_HANDSHAKE);

    /* Malformed frames in ESTABLISHED on exact heap buffers */
    assert(quic_conn_transition(&c, QUIC_STATE_ESTABLISHED, &good_aead) == QUIC_OK);
    /* Truncated ACK */
    uint8_t *t_ack = (uint8_t *)malloc(2u);
    t_ack[0] = QUIC_FRAME_ACK; t_ack[1] = 0x40u; /* 2-byte varint with 1 byte left */
    assert(quic_conn_handle_frame(&c, t_ack, 2u) == QUIC_ERR_TRUNCATED);
    free(t_ack);
    /* Truncated PATH_CHALLENGE (7 bytes payload) */
    uint8_t *t_pc = (uint8_t *)malloc(8u);
    memset(t_pc, 0xaa, 8u); t_pc[0] = QUIC_FRAME_PATH_CHALLENGE;
    assert(quic_conn_handle_frame(&c, t_pc, 8u) == QUIC_ERR_TRUNCATED);
    free(t_pc);
    /* NEW_CONNECTION_ID with retire > seq, oversized cid_len == 21, and truncated cid payload */
    uint8_t bad_ncid1[] = { QUIC_FRAME_NEW_CONNECTION_ID, 0x01, 0x05, 0x04, 1, 2, 3, 4 };
    assert(quic_conn_handle_frame(&c, bad_ncid1, sizeof(bad_ncid1)) == QUIC_ERR_INVALID_ARG);
    uint8_t bad_ncid2[25] = { QUIC_FRAME_NEW_CONNECTION_ID, 0x01, 0x00, 21u };
    quic_status_t st_cid_big = quic_conn_handle_frame(&c, bad_ncid2, sizeof(bad_ncid2));
    assert(st_cid_big == QUIC_ERR_INVALID_ARG || st_cid_big == QUIC_ERR_TRUNCATED);
    uint8_t *bad_ncid_trunc = (uint8_t *)malloc(7u);
    bad_ncid_trunc[0] = QUIC_FRAME_NEW_CONNECTION_ID;
    bad_ncid_trunc[1] = 0x01; bad_ncid_trunc[2] = 0x00; bad_ncid_trunc[3] = 8u;
    bad_ncid_trunc[4] = 1; bad_ncid_trunc[5] = 2; bad_ncid_trunc[6] = 3;
    assert(quic_conn_handle_frame(&c, bad_ncid_trunc, 7u) == QUIC_ERR_TRUNCATED);
    free(bad_ncid_trunc);

    /* Closed connection rejects even truncated frames with QUIC_ERR_INVALID_STATE */
    assert(quic_conn_transition(&c, QUIC_STATE_CLOSED, NULL) == QUIC_OK);
    uint8_t trunc_closed[] = { 0xc0u };
    assert(quic_conn_handle_frame(&c, trunc_closed, sizeof(trunc_closed)) == QUIC_ERR_INVALID_STATE);

    quic_conn_destroy(&c);
    quic_conn_destroy(&c);
    printf("[PASS] test_poc3b_transitions_aead_and_malformed_frames\n");
}

int main(void) {
    /* Unbuffered stdout so per-suite PASS markers are flushed even if a later suite aborts */
    setvbuf(stdout, NULL, _IONBF, 0);
    test_poc1a_varint_truncated_and_null();
    test_poc1b_offset_wraparound_and_frame_len();
    test_poc2a_overlap_trim_and_partial_read();
    test_poc2b_three_way_bridge_and_atomic_conflict();
    test_poc2c_at_cap_limits_coalesce_and_leaks();
    test_poc2d_differential_fuzzer_500_steps();
    test_poc3a_full_state_frame_matrix();
    test_poc3b_transitions_aead_and_malformed_frames();
    printf("ALL SECURITY POC TESTS PASSED\n");
    return 0;
}
