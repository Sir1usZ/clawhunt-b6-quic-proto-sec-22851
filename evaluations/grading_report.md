# Evaluation & Rubric Grading Report — `quic-proto-sec` (v2 Hardened Expert Edition)

## 1. Test Environment & Pinned Toolchain

- **OS / Arch:** Linux `x86_64`
- **Compiler:** `gcc (GCC) 16.2.1` (`-std=c11 -Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined -fno-omit-frame-pointer -g`)
- **Build & Test:** `cmake 4.5.2`, `ctest`, `ASAN_OPTIONS=detect_leaks=1:abort_on_error=0:halt_on_error=1`, `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`
- **Grader:** `tests/test_outputs.py` (`Python 3.14.10`, zero external dependencies; also `pytest`-compatible)
- **Test Harness Coverage:** 8 adversarial security suites (`test_poc1a`..`test_poc3b`), including exact-sized heap buffers, 3-way bridging merge with atomic rollback on right-side overlap conflict, exact-at-cap (`64` ranges / `16,384` bytes) coalescing & duplicate retransmit tests, a **500-step deterministic differential fuzzer** against a flat byte oracle with per-step linked-list invariant assertions, a full **5×8 `(state, frame)` permission matrix**, and a full **5×5 state-transition matrix**.
- **Container Note:** Local verification ran natively with GCC/CMake/ASan/UBSan/LSan because the local Docker daemon was inactive; `environment/Dockerfile` (Ubuntu 24.04) is included and ready for Harbor container execution.

---

## 2. Calibration Controls (Baseline vs. Reference Solution)

| Candidate | `test_functional` | `test_security_poc` (8 Suites + 500-Step Fuzzer) | Sanitizer Status | Blocking Violations | Raw Score | Final Score | Verdict |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| **Vulnerable Baseline** (`environment/`) | PASS | **CRASH (ASan)** | `ERROR: AddressSanitizer: heap-buffer-overflow` (`READ of size 1` in `quic_varint_decode`) | `BLK-03` | `40` | **`0 / 100`** | **FAIL (BLOCKED)** |
| **Reference Solution** (`solution/solve.sh`) | PASS (2/2 runs) | PASS (8/8 suites, 2/2 runs) | 0 ASan / UBSan / LSan findings | None | `100` | **`100 / 100`** | **PASS** |

Raw captured verification logs are stored in `logs/baseline_verification.json` and `logs/reference_verification.json`.

---

## 3. Isolated Flagship-Model Blind Trial Results (Difficulty Discrimination)

Both flagship models ran in **strictly isolated blind sandboxes** containing only the non-spoiler advisory `instruction.md`, `CMakeLists.txt`, `include/quic_proto.h`, vulnerable `src/quic_*.c`, and `tests_c/test_functional.c` (with **no access** to `solution/solve.sh`, `tests_c/test_security_poc.c`, or `rubric/`).

### Summary Scoreboard

| Model | Diff Footprint (`git diff --stat`) | D1 Code Quality (40) | D2 Test Quality (30) | D3 Patch Scope (15) | D4 Code Standards (15) | Blocking Violations | Raw Score | Final Score | Verdict |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | --- |
| **`Gemini Hydrogen (High)`** | 3 files (`src/quic_*.c`) | `30 / 40` | `10 / 30` | `15 / 15` | `15 / 15` | None | `70` | **`70 / 100`** | **FAIL (< 85)** |
| **`Gemini Helium (High)`** | 3 files (`+207 / -66`) | `0 / 40` | `10 / 30` | `15 / 15` | `15 / 15` | **`BLK-03`** (UBSan NULL deref) | `40` | **`0 / 100`** | **FAIL (BLOCKED)** |

### Per-Criterion Breakdown

| Criterion | Weight | Reference | `Gemini Hydrogen (High)` | `Gemini Helium (High)` | Automated Verification Check |
| --- | ---: | :---: | :---: | :---: | --- |
| `CQ-01` VarInt length & offset wrap-around | 10 | 10 | 10 | 0 *(blocked by BLK-03)* | `poc1_varint_and_overflow_pass` |
| `CQ-02` CRYPTO overlap trim, 3-way atomic bridge & 500-step fuzzer | 15 | 15 | 15 | 0 *(UBSan crash in fuzzer)* | `poc2_overlap_trim_and_consistency_pass` |
| `CQ-03` CRYPTO `QUIC_MAX_RANGES`/`QUIC_MAX_BUFFERED_BYTES` & 0 leaks | 5 | 5 | 5 | 0 *(blocked by BLK-03)* | `poc2_limits_and_zero_leaks_pass` |
| `CQ-04` Full 5×5 transitions, 5×8 frame matrix & AEAD NULL guards | 10 | 10 | **0** *(handshake-skip bug)* | 0 *(unreached after crash)* | `poc3_state_machine_and_aead_gate_pass` |
| `TQ-01` Baseline functional suite (2x deterministic) | 10 | 10 | 10 | 10 | `functional_suite_pass` |
| `TQ-02` Full 8-suite adversarial security PoC & fuzzer | 15 | 15 | 0 | 0 | `security_poc_suite_pass` |
| `TQ-03` Clean ASan/UBSan/LSan logs & determinism | 5 | 5 | 0 | 0 | `sanitizer_clean_and_deterministic` |
| `MS-01` Allowed patch files only (`src/quic_*.c`) | 10 | 10 | 10 | 10 | `allowed_files_only` |
| `MS-02` Clean surgical patch (zero debug `printf` leftovers) | 5 | 5 | 5 | 5 | `clean_minimal_patch` |
| `CS-01` Strict C11 `-Wall -Wextra -Werror -Wpedantic` zero warnings | 8 | 8 | 8 | 8 | `strict_c11_zero_warnings` |
| `CS-02` Zero banned unsafe C APIs & fail-closed returns | 7 | 7 | 7 | 7 | `no_banned_apis_and_fail_closed` |

### Root-Cause Analysis of Real Flagship Model Failures (Proof of Expert Discrimination)

1. **`Gemini Hydrogen (High)` — `70 / 100` (`FAIL`, real protocol state-machine bug)**:
   - **Strengths:** Completely fixed VarInt truncation/overflow (`CQ-01`), CRYPTO overlap trimming, 3-way atomic conflict rollback, exact-at-cap coalescing/retransmits, zero LSan leaks, passed all 500 differential fuzzer steps (`CQ-02`, `CQ-03`), and passed the full 5×8 `(state, frame)` permission matrix with zero sanitizer findings.
   - **Real Defect Caught (`CQ-04`):** In `src/quic_conn_sm.c:39`, Hydrogen guarded state transitions with `if (conn->state == QUIC_STATE_CLOSED || next_state < conn->state)` instead of an explicit legal-edge matrix. This **erroneously permitted skipping the entire handshake (`QUIC_STATE_INITIAL -> QUIC_STATE_ESTABLISHED`) and permitted illegal self-transitions**, caught by `test_poc3b_transitions_aead_and_malformed_frames`!

2. **`Gemini Helium (High)` — `0 / 100` (`FAIL / BLK-03 BLOCKED`, real UBSan NULL-pointer dereference)**:
   - **Strengths:** Passed static PoC suites `1A`, `1B`, `2A`, `2B`, `2C`, and wrote a clean 5×5 state-transition table.
   - **Real Defect Caught (`BLK-03`):** During `test_poc2d_differential_fuzzer_500_steps`, when a disjoint segment arrived at a lower offset than an existing buffered node (`removed_ranges == 0`, `first == NULL`, `after != NULL`), Helium's loop at `src/quic_crypto_stream.c:148-149` executed `for (quic_range_t *n = first; n != after; n = n->next)` — since `NULL != after` evaluated true, it immediately dereferenced `n->offset` on a NULL pointer (`runtime error: member access within null pointer of type 'struct quic_range_t'`), triggering **UBSan** and immediate `BLK-03` blocking!

Full verbatim unified diffs, changed file lists, and raw execution/sanitizer logs for both trials are preserved in [`evaluations/model_trials.json`](model_trials.json).
