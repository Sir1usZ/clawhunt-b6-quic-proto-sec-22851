#!/usr/bin/env bash
set -euo pipefail

# Harbor-compatible verification entry point for quic-proto-sec.
# Usage:
#   bash tests/test.sh [candidate_workspace_dir]
# Defaults to ./environment when invoked from the repository root.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TASK_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WS_DIR="${1:-${TASK_ROOT}/environment}"

export QUIC_WORKSPACE="${WS_DIR}"
echo "[test.sh] Grading workspace: ${QUIC_WORKSPACE}"

if command -v pytest >/dev/null 2>&1; then
    pytest -v "${SCRIPT_DIR}/test_outputs.py"
else
    python3 -m unittest -v "${SCRIPT_DIR}/test_outputs.py"
fi
