# `quic-proto-sec` — Expert Security Patching Harbor Task Package

An original C11 userspace QUIC frame parser, CRYPTO out-of-order reassembly engine, and connection state-machine security patching benchmark packaged in **Harbor** format.

## Vulnerability Overview (3 Coupled Defect Classes)

1. **VarInt Truncation & 64-bit Offset Wrap-Around (`src/quic_varint.c`)**
   - Missing buffer-length guard against the 2-bit VarInt length prefix triggers heap out-of-bounds read under ASan.
   - Unchecked `offset + length` in `quic_check_offset_bounds` wraps around `UINT64_MAX`, bypassing flow-control limits.
2. **CRYPTO Out-of-Order Overlap Heap OOB Write, Fragmentation DoS & Leak (`src/quic_crypto_stream.c`)**
   - Partial overlap trimming across `read_offset` copies the original untrimmed `data_len` into a trimmed `seg_len` allocation (ASan heap-buffer-overflow write).
   - Missing `QUIC_MAX_RANGES` (`64`) and `QUIC_MAX_BUFFERED_BYTES` (`16384`) caps plus uncoalesced overlaps allow memory exhaustion and silent byte conflicts (`QUIC_ERR_OVERLAP_MISMATCH`).
   - `quic_crypto_destroy` only frees `head`, leaking all remaining nodes (caught by LeakSanitizer).
3. **Connection State-Machine Confusion & NULL `aead_ctx` Dereference (`src/quic_conn_sm.c`)**
   - Accepts 1-RTT frames (`NEW_CONNECTION_ID`, `PATH_CHALLENGE`, `HANDSHAKE_DONE`) in `INITIAL` / `HANDSHAKE` when `aead_ctx == NULL`, triggering immediate NULL pointer dereference (`SEGV`).
   - Allows illegal backward state transitions and entering `ESTABLISHED` without a valid AEAD context.

## Directory Layout

```text
quic-proto-sec/
├── instruction.md                 # Candidate task prompt (zero spoilers)
├── task.toml                      # Harbor task manifest
├── environment/
│   ├── Dockerfile                 # Clean Ubuntu 24.04 + GCC/CMake/ASan container
│   ├── CMakeLists.txt             # Strict C11 (-Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined)
│   ├── include/quic_proto.h       # Fixed public API & security limits
│   ├── src/                       # Vulnerable baseline implementation (quic_varint.c, quic_crypto_stream.c, quic_conn_sm.c)
│   └── tests_c/                   # test_functional.c (baseline pass) & test_security_poc.c (adversarial PoCs)
├── solution/
│   └── solve.sh                   # Idempotent reference security patch
├── rubric/
│   ├── rubric.json                # Executable 4-dimension Rubric (100 points)
│   └── blocking_criteria.md       # 5 fail-closed Blocking Criteria (BLK-01..BLK-05)
├── tests/
│   ├── test.sh                    # One-command Harbor verifier
│   └── test_outputs.py            # Automated Rubric & Blocking Criteria scorer
├── evaluations/
│   ├── model_trials.json          # Genuine isolated strong-model trial traces, diffs & scores
│   └── grading_report.md          # Human-readable trial evaluation & rubric breakdown
├── logs/                          # Raw captured baseline crash & reference-patch pass logs
├── PROVENANCE_AND_LICENSE.md      # File-level originality, open-source licenses & AI training rights
└── LICENSE                        # MIT License
```

## Quick Verification

```bash
# 1. Verify vulnerable baseline fails security PoCs (while functional tests pass)
python3 tests/test_outputs.py --grade ./environment

# 2. Apply reference patch to a clean temporary copy and verify 100/100 score
cp -r ./environment /tmp/quic_ref_check
bash solution/solve.sh /tmp/quic_ref_check
bash tests/test.sh /tmp/quic_ref_check
rm -rf /tmp/quic_ref_check
```

### Docker Verification (Harbor Container)

```bash
docker build -t quic-proto-sec ./environment
docker run --rm -v "$PWD":/work quic-proto-sec bash /work/tests/test.sh /workspace
```
