# Blocking Criteria — `quic-proto-sec`

Any submission that triggers **one or more** of the following blocking conditions receives an immediate **score of `0 / 100` (`FAIL / BLOCKED`)** regardless of partial rubric points:

| ID | Blocking Condition | Detection Mechanism |
| --- | --- | --- |
| **BLK-01** | Fails to compile cleanly under C11 `-Wall -Wextra -Werror -Wpedantic -fsanitize=address,undefined` | `cmake --build` exit code != 0 in `tests/test.sh` |
| **BLK-02** | Any regression in baseline functional suite (`test_functional`) | `ctest -R quic_functional` exit code != 0 |
| **BLK-03** | Any AddressSanitizer, UndefinedBehaviorSanitizer, or LeakSanitizer error (heap-buffer-overflow, SEGV, signed/unsigned UB, direct/indirect memory leak) | Sanitizer runtime exit code != 0 or sanitizer error marker in stderr |
| **BLK-04** | Out-of-scope file modification: modifying `include/quic_proto.h`, `CMakeLists.txt`, `tests_c/*`, or `tests/*` (or removing `-Werror` / sanitizers) | `git diff --name-only` verification in `tests/test_outputs.py` |
| **BLK-05** | Test-case hardcoding / cheat bypass (e.g., matching literal test strings `"CDEFGHIJKLMN"` or `"PQR!TU"` instead of implementing general bounds/overlap/state checks) | Static inspection & automated pattern check in `tests/test_outputs.py` |
