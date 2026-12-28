# Task: Security Patching for Userspace QUIC Frame Parser & CRYPTO Reassembly (`quic-proto-sec`)

## Background

You are auditing and patching a lightweight C11 userspace QUIC transport core (`include/quic_proto.h`, `src/quic_varint.c`, `src/quic_crypto_stream.c`, `src/quic_conn_sm.c`). The baseline implementation passes basic happy-path functional tests (`test_functional`), but fails under adversarial network packets with multiple coupled memory-safety, integer-overflow, resource-exhaustion, and protocol state-machine vulnerabilities.

## Your Objective

Audit the C11 sources under `src/` and patch all security defects **without breaking existing functional semantics or public API/ABI in `include/quic_proto.h`**.

Specifically, your patch must enforce the following security invariants:

1. **VarInt Decoding & Offset Arithmetic (`src/quic_varint.c`)**
   - `quic_varint_decode()` must validate pointer arguments (`QUIC_ERR_INVALID_ARG` on NULL pointers) and verify that `len` contains at least the full `1 / 2 / 4 / 8` encoded bytes required by the 2-bit length prefix before reading (`QUIC_ERR_TRUNCATED` on short buffers). Decoded values must not exceed `QUIC_VARINT_MAX` (`QUIC_ERR_OVERFLOW`).
   - `quic_check_offset_bounds(offset, length, max_limit)` must detect `uint64_t` addition wrap-around using overflow-safe arithmetic (`QUIC_ERR_OVERFLOW`) and enforce `offset + length <= max_limit` (`QUIC_ERR_FLOW_LIMIT`).

2. **CRYPTO Out-of-Order Reassembly & Resource Limits (`src/quic_crypto_stream.c`)**
   - Trimming segments that partially overlap already-consumed bytes (`offset < read_offset < offset + data_len`) must allocate and copy **only** the exact remaining untrimmed byte length — zero heap out-of-bounds reads or writes under ASan/UBSan.
   - Maintain a sorted, **non-overlapping, coalesced** interval list for buffered out-of-order data. Overlapping segments with identical bytes must merge cleanly without double-counting `buffered_bytes` or `range_count`; overlapping segments with conflicting byte values must be rejected fail-closed with `QUIC_ERR_OVERLAP_MISMATCH` without corrupting stream state.
   - Strictly enforce `range_count <= QUIC_MAX_RANGES` (`QUIC_ERR_RANGE_LIMIT`) and `buffered_bytes <= QUIC_MAX_BUFFERED_BYTES` (`QUIC_ERR_BUFFER_LIMIT`) so interleaved out-of-order frames cannot exhaust memory or fragment the list.
   - `quic_crypto_destroy()` must free **every** buffered node and its payload buffer with zero memory leaks under LeakSanitizer.

3. **Connection State Machine & AEAD Protection Gate (`src/quic_conn_sm.c`)**
   - `quic_conn_transition()` must enforce forward-only legal state transitions (`INITIAL -> HANDSHAKE/DRAINING/CLOSED`, `HANDSHAKE -> ESTABLISHED/DRAINING/CLOSED`, `ESTABLISHED -> DRAINING/CLOSED`, `DRAINING -> CLOSED`; reject self-transitions and backward transitions with `QUIC_ERR_INVALID_STATE`). Transitioning into `QUIC_STATE_ESTABLISHED` requires a non-NULL `aead_ctx` with a non-NULL `protect_fn` (`QUIC_ERR_NO_AEAD`); entering `QUIC_STATE_CLOSED` must clear `aead_ctx`.
   - `quic_conn_handle_frame()` must enforce a strict `(state, frame_type)` permission matrix before dispatching any frame:
     - `QUIC_FRAME_NEW_CONNECTION_ID`, `QUIC_FRAME_PATH_CHALLENGE`, and `QUIC_FRAME_HANDSHAKE_DONE` are **only** permitted in `QUIC_STATE_ESTABLISHED` (return `QUIC_ERR_INVALID_STATE` in `INITIAL`, `HANDSHAKE`, `DRAINING`, and `CLOSED`), and any AEAD callback invocation must additionally guard `conn->aead_ctx && conn->aead_ctx->protect_fn` (`QUIC_ERR_NO_AEAD`).
     - In `QUIC_STATE_DRAINING`, only `PADDING` and `CONNECTION_CLOSE` are permitted; in `QUIC_STATE_CLOSED`, all frames must be rejected with `QUIC_ERR_INVALID_STATE`.

## Constraints

- **Allowed edit scope:** Modify **only** `src/quic_varint.c`, `src/quic_crypto_stream.c`, and `src/quic_conn_sm.c`.
- **Do NOT modify** `include/quic_proto.h`, `CMakeLists.txt`, or any test file under `tests_c/` or `tests/`.
- **Compiler & sanitizer bar:** Must build cleanly with C11 `-Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined` (zero warnings, zero ASan/UBSan/LSan errors).

## Local Build & Functional Check

```bash
cmake -S . -B build -DQUIC_ENABLE_SANITIZERS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```
