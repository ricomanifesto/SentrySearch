#!/usr/bin/env bash
set -euo pipefail

WORKSPACE_DIR="${EVAL_WORKSPACE_DIR:-/workspace}"
mkdir -p "${WORKSPACE_DIR}/output"
if [[ ! -f "${WORKSPACE_DIR}/output/diagnosis.json" ]]; then
  echo "Step 2 requires Step 1 diagnosis.json in workspace" >&2
  exit 1
fi
