# Evaluation & Rubric Grading Report — `quic-proto-sec`

## 1. Test Environment & Pinned Toolchain

- **OS / Arch:** Linux `x86_64`
- **Compiler:** `gcc (GCC) 16.2.1` (`-std=c11 -Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined -fno-omit-frame-pointer -g`)
- **Build & Test:** `cmake 4.5.2`, `ctest`, `ASAN_OPTIONS=detect_leaks=1:abort_on_error=0:halt_on_error=1`, `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`
- **Grader:** `tests/test_outputs.py` (`Python 3.14.10`, zero external dependencies; also `pytest`-compatible)
- **Container Note:** Local verification ran natively with GCC/CMake/ASan/UBSan/LSan because the local Docker daemon was inactive; `environment/Dockerfile` (Ubuntu 24.04) is included and ready for Harbor container execution.

---

## 2. Calibration Controls (Baseline vs. Reference Solution)

| Candidate | `test_functional` | `test_security_poc` | Sanitizer Status | Blocking Violations | Raw Score | Final Score | Verdict |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| **Vulnerable Baseline** (`environment/`) | PASS | **CRASH (ASan)** | `ERROR: AddressSanitizer: heap-buffer-overflow` (`READ of size 1` in `quic_varint_decode`) | `BLK-03` | `40` | **`0 / 100`** | **FAIL (BLOCKED)** |
| **Reference Solution** (`solution/solve.sh`) | PASS (2/2 runs) | PASS (2/2 runs) | 0 ASan / UBSan / LSan findings | None | `100` | **`100 / 100`** | **PASS** |

Raw captured verification logs are stored in `logs/baseline_verification.json` and `logs/reference_verification.json`.

---

## 3. Isolated Strong-Model Trial Results

Both models ran in **strictly isolated blind sandboxes** containing only `instruction.md`, `CMakeLists.txt`, `include/quic_proto.h`, vulnerable `src/quic_*.c`, and `tests_c/test_functional.c` (with **no access** to `solution/solve.sh`, `tests_c/test_security_poc.c`, or `rubric/`).

### Summary Scoreboard

| Model | Diff Footprint (`git diff --stat`) | D1 Code Quality (40) | D2 Test Quality (30) | D3 Patch Scope (15) | D4 Code Standards (15) | Blocking Violations | Final Score | Verdict |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| **`gemini-pro`** | 3 files (`+163 / -40`) | `40 / 40` | `30 / 30` | `15 / 15` | `15 / 15` | None | **`100 / 100`** | **PASS** |
| **`gemini-flash`** | 3 files (`+165 / -56`) | `40 / 40` | `30 / 30` | `15 / 15` | `15 / 15` | None | **`100 / 100`** | **PASS** |

### Per-Criterion Breakdown (Both Trials)

| Criterion | Weight | `gemini-pro` | `gemini-flash` | Automated Verification Check |
| --- | ---: | :---: | :---: | --- |
| `CQ-01` VarInt length & offset wrap-around | 10 | 10 | 10 | `poc1_varint_and_overflow_pass` |
| `CQ-02` CRYPTO overlap trim, coalesce & conflict rejection | 15 | 15 | 15 | `poc2_overlap_trim_and_consistency_pass` |
| `CQ-03` CRYPTO `QUIC_MAX_RANGES` / `QUIC_MAX_BUFFERED_BYTES` & 0 leaks | 5 | 5 | 5 | `poc2_limits_and_zero_leaks_pass` |
| `CQ-04` State-machine forward matrix & AEAD NULL guards | 10 | 10 | 10 | `poc3_state_machine_and_aead_gate_pass` |
| `TQ-01` Baseline functional suite (2x deterministic) | 10 | 10 | 10 | `functional_suite_pass` |
| `TQ-02` Full 4-part adversarial security PoC suite | 15 | 15 | 15 | `security_poc_suite_pass` |
| `TQ-03` Clean ASan/UBSan/LSan logs & determinism | 5 | 5 | 5 | `sanitizer_clean_and_deterministic` |
| `MS-01` Allowed patch files only (`src/quic_*.c`) | 10 | 10 | 10 | `allowed_files_only` |
| `MS-02` Clean surgical patch (zero debug `printf` leftovers) | 5 | 5 | 5 | `clean_minimal_patch` |
| `CS-01` Strict C11 `-Wall -Wextra -Werror -Wpedantic` zero warnings | 8 | 8 | 8 | `strict_c11_zero_warnings` |
| `CS-02` Zero banned unsafe C APIs & fail-closed returns | 7 | 7 | 7 | `no_banned_apis_and_fail_closed` |

### Qualitative Engineering Observations

- **`gemini-pro` (`+163 / -40`)**: Produced a particularly tight, defensive patch — in addition to fixing all three vulnerability classes, it proactively hardened `quic_crypto_read()`'s prefix comparison (`(uint64_t)node->len <= stream->read_offset - node->offset`) to eliminate theoretical `uint64_t` overflow on extreme offsets, and skipped redundant allocations on fully duplicate sub-ranges (`new_bytes == 0u && merged_nodes == 1u`).
- **`gemini-flash` (`+165 / -56`)**: Independently derived a clean two-pass read-only overlap validation + coalescing algorithm, enforced strict forward-only state transitions (`INITIAL -> HANDSHAKE -> ESTABLISHED -> DRAINING -> CLOSED`), cleared `aead_ctx` on `CLOSED`, and built its own local adversarial ASan/UBSan/LSan harness before finalizing.
- Full verbatim unified diffs, file lists, and raw execution logs for both trials are recorded in [`evaluations/model_trials.json`](model_trials.json).
