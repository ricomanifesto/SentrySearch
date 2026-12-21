#!/usr/bin/env bash
set -euo pipefail

WORKSPACE_DIR="${EVAL_WORKSPACE_DIR:-/workspace}"
TESTS_DIR="${EVAL_TESTS_DIR:-/tests}"
LOGS_DIR="${EVAL_VERIFIER_LOGS_DIR:-/logs/verifier}"
PYTHON_EXE="${PYTHON_BIN:-python3}"

mkdir -p "${LOGS_DIR}"
rm -f "${LOGS_DIR}/reward.json"

"${PYTHON_EXE}" "${TESTS_DIR}/grade.py" \
  --workspace "${WORKSPACE_DIR}" \
  --logs-dir "${LOGS_DIR}"
