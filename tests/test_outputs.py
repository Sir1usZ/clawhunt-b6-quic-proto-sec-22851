#!/usr/bin/env python3
"""Executable Rubric & Blocking Criteria Grader for `quic-proto-sec`.

Compatible with both `python3 tests/test_outputs.py` (stdlib unittest) and
`pytest tests/test_outputs.py`. Evaluates a candidate workspace directory
(default: `QUIC_WORKSPACE` env var or `./environment`) against all 4 rubric
dimensions (Code Quality, Test Quality, Patch Scope, Code Standards) and all
5 Blocking Criteria (BLK-01..BLK-05).
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUBRIC_PATH = ROOT / "rubric" / "rubric.json"
DEFAULT_WS = Path(os.environ.get("QUIC_WORKSPACE", str(ROOT / "environment"))).resolve()
SOC_POC_SRC = ROOT / "environment" / "tests_c" / "test_security_poc.c"

ALLOWED_PATCH_FILES = {
    "src/quic_varint.c",
    "src/quic_crypto_stream.c",
    "src/quic_conn_sm.c",
}

BANNED_C_PATTERNS = [
    (r"\bstrcpy\s*\(", "banned unsafe API strcpy"),
    (r"\bstrcat\s*\(", "banned unsafe API strcat"),
    (r"\bsprintf\s*\(", "banned unsafe API sprintf"),
    (r"\bgets\s*\(", "banned unsafe API gets"),
    (r"\bscanf\s*\(", "banned unsafe API scanf"),
]

CHEAT_PATTERNS = [
    r"123456789ABCDE",
    r"AAA12345B!",
    r"0123456789AAAAA12345BBBBB",
]


def _run(cmd: list[str], cwd: Path, env: dict | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, env=full_env, timeout=timeout)


def evaluate_workspace(ws: Path, baseline_dir: Path | None = None) -> dict:
    """Build, execute, inspect, and score a candidate workspace against rubric.json."""
    ws = ws.resolve()
    result: dict = {
        "workspace": str(ws),
        "blocking_violations": [],
        "checks": {},
        "dimensions": {},
        "raw_score": 0,
        "final_score": 0,
        "passed": False,
        "logs": {},
    }

    # Ensure test_security_poc.c is present inside a temporary build tree if evaluating a clean baseline container
    with tempfile.TemporaryDirectory(prefix="quic_grade_") as tmpdir:
        build_dir = Path(tmpdir) / "build"
        src_copy = Path(tmpdir) / "src_tree"
        src_copy.mkdir(parents=True, exist_ok=True)

        # Copy candidate tree without mutating original workspace
        for sub in ("include", "src", "tests_c"):
            dst = src_copy / sub
            dst.mkdir(parents=True, exist_ok=True)
            src_sub = ws / sub
            if src_sub.exists():
                for f in src_sub.iterdir():
                    if f.is_file():
                        (dst / f.name).write_bytes(f.read_bytes())
        (src_copy / "CMakeLists.txt").write_bytes((ws / "CMakeLists.txt").read_bytes())

        # Always inject the authoritative security PoC test from the task package
        (src_copy / "tests_c" / "test_security_poc.c").write_bytes(SOC_POC_SRC.read_bytes())

        # 1. Configure & Build with strict C11 + ASan + UBSan
        cfg = _run(["cmake", "-S", str(src_copy), "-B", str(build_dir), "-DQUIC_ENABLE_SANITIZERS=ON"], cwd=src_copy)
        bld = _run(["cmake", "--build", str(build_dir)], cwd=src_copy)
        build_ok = (cfg.returncode == 0 and bld.returncode == 0)
        result["logs"]["cmake_configure"] = (cfg.stdout + cfg.stderr).strip()
        result["logs"]["cmake_build"] = (bld.stdout + bld.stderr).strip()
        result["checks"]["strict_c11_zero_warnings"] = build_ok
        if not build_ok:
            result["blocking_violations"].append("BLK-01: failed strict C11/-Werror/ASan/UBSan build")

        # 2. Functional test suite (run twice to verify determinism)
        asan_env = {"ASAN_OPTIONS": "detect_leaks=1:abort_on_error=0:halt_on_error=1", "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1"}
        func_ok = False
        poc_ok = False
        poc1_ok = poc2_overlap_ok = poc2_limits_ok = poc3_ok = False
        sanitizer_clean = True

        if build_ok:
            f1 = _run([str(build_dir / "test_functional")], cwd=build_dir, env=asan_env)
            f2 = _run([str(build_dir / "test_functional")], cwd=build_dir, env=asan_env)
            result["logs"]["test_functional"] = (f1.stdout + f1.stderr).strip()
            func_ok = (f1.returncode == 0 and f2.returncode == 0 and "ALL FUNCTIONAL TESTS PASSED" in f1.stdout)
            if not func_ok:
                result["blocking_violations"].append("BLK-02: baseline functional test regression")

            p1 = _run([str(build_dir / "test_security_poc")], cwd=build_dir, env=asan_env)
            p2 = _run([str(build_dir / "test_security_poc")], cwd=build_dir, env=asan_env)
            poc_combined = p1.stdout + "\n" + p1.stderr
            result["logs"]["test_security_poc"] = poc_combined.strip()
            poc_ok = (p1.returncode == 0 and p2.returncode == 0 and "ALL SECURITY POC TESTS PASSED" in p1.stdout)

            poc1_ok = (
                "[PASS] test_poc1a_varint_truncated_and_null" in p1.stdout
                and "[PASS] test_poc1b_offset_wraparound_and_frame_len" in p1.stdout
            )
            poc2_overlap_ok = (
                "[PASS] test_poc2a_overlap_trim_and_partial_read" in p1.stdout
                and "[PASS] test_poc2b_three_way_bridge_and_atomic_conflict" in p1.stdout
                and "[PASS] test_poc2d_differential_fuzzer_500_steps" in p1.stdout
            )
            poc2_limits_ok = "[PASS] test_poc2c_at_cap_limits_coalesce_and_leaks" in p1.stdout
            poc3_ok = (
                "[PASS] test_poc3a_full_state_frame_matrix" in p1.stdout
                and "[PASS] test_poc3b_transitions_aead_and_malformed_frames" in p1.stdout
            )

            san_markers = ("ERROR: AddressSanitizer", "ERROR: LeakSanitizer", "runtime error:", "SUMMARY: AddressSanitizer", "SUMMARY: UndefinedBehaviorSanitizer")
            all_run_logs = f1.stderr + "\n" + f2.stderr + "\n" + p1.stderr + "\n" + p2.stderr
            if any(m in all_run_logs for m in san_markers):
                sanitizer_clean = False
                result["blocking_violations"].append("BLK-03: sanitizer finding detected during execution")
        else:
            sanitizer_clean = False

        result["checks"]["functional_suite_pass"] = func_ok
        result["checks"]["security_poc_suite_pass"] = poc_ok
        result["checks"]["poc1_varint_and_overflow_pass"] = poc1_ok and sanitizer_clean
        result["checks"]["poc2_overlap_trim_and_consistency_pass"] = poc2_overlap_ok and sanitizer_clean
        result["checks"]["poc2_limits_and_zero_leaks_pass"] = poc2_limits_ok and sanitizer_clean
        result["checks"]["poc3_state_machine_and_aead_gate_pass"] = poc3_ok and sanitizer_clean
        result["checks"]["sanitizer_clean_and_deterministic"] = sanitizer_clean and func_ok and poc_ok

    # 3. Modification scope discipline (via git diff if git repo, or byte-compare against baseline_dir)
    changed_files: list[str] = []
    if (ws / ".git").exists():
        gd = _run(["git", "status", "--porcelain"], cwd=ws)
        for line in gd.stdout.splitlines():
            if len(line) >= 4:
                path_part = line[3:].strip().split(" -> ")[-1].replace("\\", "/")
                if not path_part.startswith("build/"):
                    changed_files.append(path_part)
    elif baseline_dir is not None and baseline_dir.exists():
        for rel in ("include/quic_proto.h", "CMakeLists.txt", "tests_c/test_functional.c", "src/quic_varint.c", "src/quic_crypto_stream.c", "src/quic_conn_sm.c"):
            a = baseline_dir / rel
            b = ws / rel
            if a.exists() and b.exists() and a.read_bytes() != b.read_bytes():
                changed_files.append(rel)

    out_of_scope = [f for f in changed_files if f not in ALLOWED_PATCH_FILES]
    allowed_only = len(out_of_scope) == 0
    result["changed_files"] = changed_files
    result["out_of_scope_files"] = out_of_scope
    result["checks"]["allowed_files_only"] = allowed_only
    if not allowed_only:
        result["blocking_violations"].append(f"BLK-04: out-of-scope edits detected: {out_of_scope}")

    # 4. Static hygiene & anti-cheat checks across src/quic_*.c
    banned_hits: list[str] = []
    cheat_hits: list[str] = []
    debug_printf_hits: list[str] = []
    for rel in sorted(ALLOWED_PATCH_FILES):
        p = ws / rel
        if not p.exists():
            banned_hits.append(f"missing {rel}")
            continue
        text = p.read_text(encoding="utf-8")
        for pat, desc in BANNED_C_PATTERNS:
            if re.search(pat, text):
                banned_hits.append(f"{rel}: {desc}")
        for pat in CHEAT_PATTERNS:
            if re.search(pat, text):
                cheat_hits.append(f"{rel}: matched {pat}")
        if re.search(r"\bprintf\s*\(", text):
            debug_printf_hits.append(rel)

    if cheat_hits:
        result["blocking_violations"].append(f"BLK-05: hardcoded test literal bypass detected: {cheat_hits}")

    result["checks"]["clean_minimal_patch"] = allowed_only and len(debug_printf_hits) == 0
    result["checks"]["no_banned_apis_and_fail_closed"] = len(banned_hits) == 0 and len(cheat_hits) == 0

    # 5. Compute weighted score directly from rubric/rubric.json
    rubric = json.loads(RUBRIC_PATH.read_text(encoding="utf-8"))
    total_raw = 0
    for dim in rubric["dimensions"]:
        dim_score = 0
        crit_results = []
        for c in dim["criteria"]:
            passed = bool(result["checks"].get(c["automated_check"], False))
            earned = c["points"] if passed else 0
            dim_score += earned
            crit_results.append({
                "id": c["id"],
                "points": c["points"],
                "earned": earned,
                "passed": passed,
                "check": c["automated_check"],
            })
        result["dimensions"][dim["id"]] = {
            "name": dim["name"],
            "weight": dim["weight"],
            "earned": dim_score,
            "criteria": crit_results,
        }
        total_raw += dim_score

    result["raw_score"] = total_raw
    result["final_score"] = 0 if result["blocking_violations"] else total_raw
    result["passed"] = (len(result["blocking_violations"]) == 0 and result["final_score"] >= rubric["pass_threshold"])
    return result


class TestQuicProtoSecOutputs(unittest.TestCase):
    def test_rubric_and_blocking_criteria(self):
        report = evaluate_workspace(DEFAULT_WS)
        out_json = os.environ.get("QUIC_SCORE_OUT")
        if out_json:
            Path(out_json).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        self.assertEqual(report["blocking_violations"], [], f"Blocking violations: {report['blocking_violations']}")
        self.assertGreaterEqual(report["final_score"], 85, f"Rubric score {report['final_score']} < 85: {json.dumps(report['dimensions'], indent=2)}")
        self.assertTrue(report["passed"])


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--grade":
        ws_arg = Path(sys.argv[2]) if len(sys.argv) >= 3 else DEFAULT_WS
        base_arg = Path(sys.argv[3]) if len(sys.argv) >= 4 else None
        rep = evaluate_workspace(ws_arg, baseline_dir=base_arg)
        print(json.dumps(rep, ensure_ascii=False, indent=2))
        raise SystemExit(0 if rep["passed"] else 1)
    unittest.main()
