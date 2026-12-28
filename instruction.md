# Security Patching Advisory: Userspace QUIC Frame Parser & CRYPTO Reassembly (`quic-proto-sec`)

## Incident Summary

Continuous fuzzing and adversarial packet captures against our lightweight C11 userspace QUIC transport core (`include/quic_proto.h`, `src/quic_varint.c`, `src/quic_crypto_stream.c`, `src/quic_conn_sm.c`) have surfaced **multiple coupled security vulnerabilities**. Although normal happy-path tests (`test_functional`) pass, crafted peer inputs trigger:

1. **Memory-Safety & Integer-Overflow Defects in Frame / VarInt Parsing**
   - Short or malformed multi-byte VarInt frames trigger AddressSanitizer out-of-bounds heap reads.
   - Extreme 62-bit offsets/lengths can wrap 64-bit unsigned bounds checks and bypass stream flow-control caps.
2. **CRYPTO Stream Reassembly Memory Corruption, State Corruption & Resource Exhaustion**
   - Out-of-order and partially overlapping CRYPTO segments (especially segments straddling already-consumed `read_offset` or bridging multiple buffered ranges) trigger ASan heap-buffer-overflow writes, inconsistent overlap acceptance, and memory leaks on teardown.
   - Interleaved out-of-order frames can fragment the reassembly queue or exceed the configured memory budgets (`QUIC_MAX_RANGES`, `QUIC_MAX_BUFFERED_BYTES`) without bounded rejection, while valid retransmissions or coalescing frames at capacity must remain functional.
3. **Protocol State-Machine Confusion & Pre-1-RTT AEAD Crash**
   - Premature 1-RTT frames received during `INITIAL` / `HANDSHAKE`, invalid state transitions (such as entering `ESTABLISHED` without valid 1-RTT AEAD protection or regressing from `CLOSED`/`DRAINING`), and post-close frames cause NULL pointer dereferences or illegal state mutations.

## Requirements & Contract

Audit all three source files under `src/` and implement comprehensive, fail-closed security fixes that satisfy the public contract in `include/quic_proto.h` and RFC 9000 frame/state discipline:

- **Error codes & limits:** Use the exact `quic_status_t` codes and `#define` limits declared in `include/quic_proto.h` (`QUIC_VARINT_MAX`, `QUIC_MAX_RANGES`, `QUIC_MAX_BUFFERED_BYTES`, `QUIC_MAX_CRYPTO_OFFSET`, `QUIC_MAX_CID_LEN`, `QUIC_PATH_CHALLENGE_LEN`).
- **Atomicity & invariants:** Any rejected operation (conflict, overflow, truncation, range/buffer cap, invalid state, missing AEAD) must leave stream/connection state intact and leak zero heap memory.
- **Reassembly semantics:** Preserve full out-of-order delivery, partial `quic_crypto_read()` consumption, idempotent identical overlaps/retransmits (including at exact capacity limits when no net limit is exceeded), range coalescing, and fail-closed rejection (`QUIC_ERR_OVERLAP_MISMATCH`) on conflicting overlap bytes.
- **State machine:** Enforce forward-only connection lifecycle transitions, require valid AEAD protection for `ESTABLISHED`, clear AEAD context upon `CLOSED`, permit only `INITIAL`/`HANDSHAKE`-safe frames pre-1-RTT, restrict `DRAINING` to `PADDING`/`CONNECTION_CLOSE`, and reject all frames in `CLOSED`.

## Constraints

- **Allowed edits:** Modify **only** `src/quic_varint.c`, `src/quic_crypto_stream.c`, and `src/quic_conn_sm.c`.
- **Forbidden edits:** Do **not** modify `include/quic_proto.h`, `CMakeLists.txt`, or any test file.
- **Build & Sanitizer Bar:** Must compile with zero warnings under C11 `-Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined` and run with zero ASan/UBSan/LSan findings.

## Local Build & Test

```bash
cmake -S . -B build -DQUIC_ENABLE_SANITIZERS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```
