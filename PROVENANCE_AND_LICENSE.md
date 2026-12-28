# Provenance, Authorship, and Licensing (`quic-proto-sec`)

## 1. Originality & File-Level Provenance

Every source file, header, build script, PoC test, reference patch, rubric specification, grading harness, and evaluation report in this Harbor task package is **100% original work** authored specifically for this Security Patching benchmark (`B6 Security Patching · Network Protocol Stack`).

| Path | Origin | License | Notes |
| --- | --- | --- | --- |
| `instruction.md`, `task.toml`, `README.md` | Original authored for this task | MIT | Self-contained Harbor task specification |
| `environment/include/quic_proto.h` | Original authored for this task | MIT | Minimal C11 userspace QUIC frame & CRYPTO types inspired by public RFC 9000 concepts (no third-party code copied) |
| `environment/src/quic_varint.c` | Original authored for this task | MIT | Vulnerable baseline (VarInt truncation & offset wrap-around) |
| `environment/src/quic_crypto_stream.c` | Original authored for this task | MIT | Vulnerable baseline (overlap trim OOB write, unbounded ranges/buffer, destroy leak) |
| `environment/src/quic_conn_sm.c` | Original authored for this task | MIT | Vulnerable baseline (state-machine confusion & NULL AEAD dereference) |
| `environment/tests_c/test_functional.c` | Original authored for this task | MIT | Baseline functional regression suite |
| `environment/tests_c/test_security_poc.c` | Original authored for this task | MIT | Adversarial security PoC suite (ASan/UBSan/LSan verified) |
| `environment/CMakeLists.txt`, `environment/Dockerfile` | Original authored for this task | MIT | Reproducible C11 + ASan/UBSan build configuration |
| `solution/solve.sh` | Original authored for this task | MIT | Idempotent reference security patch |
| `rubric/rubric.json`, `rubric/blocking_criteria.md` | Original authored for this task | MIT | 4-dimension executable Rubric (100 pts) + 5 Blocking Criteria |
| `tests/test.sh`, `tests/test_outputs.py` | Original authored for this task | MIT | Automated verifier & Rubric scorer (stdlib `unittest` / `pytest` compatible) |
| `evaluations/model_trials.json`, `evaluations/grading_report.md` | Original empirical evaluation | MIT | Real isolated trial outputs & automated Rubric scores |

## 2. External Toolchain Dependencies & Licenses

No third-party source code is vendored into this repository. Building and testing rely solely on standard open-source toolchains:
- **GCC / libasan / libubsan**: GPL-3.0-or-later with GCC Runtime Library Exception
- **CMake / CTest**: BSD-3-Clause
- **Python 3 Standard Library**: PSF-2.0
- **pytest** (optional in Docker image): MIT
- **Ubuntu 24.04 base image** (Dockerfile): Standard Ubuntu open-source repositories

## 3. Rights, Training & Modification Authorization

- Licensed under the **MIT License** (see `LICENSE`), expressly permitting commercial and non-commercial use, redistribution, derivative works, rewriting, adaptation, and **AI model training and evaluation**.
- **Compliance confirmation:** Contains **zero** real production data, zero credentials/API keys, zero personal/PII data, zero live network calls, and zero unauthorized third-party code or proprietary assets. All test inputs and mock AEAD contexts are strictly synthetic.
