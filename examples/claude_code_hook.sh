#!/usr/bin/env bash
# Claude Code / CLI agent PostToolUse verification hook example.
# Wire this script into `.claude/settings.json` (PostToolUse on Write/Edit)
# or invoke directly:
#   ./examples/claude_code_hook.sh examples/sample_draft_good.md examples/sample_source.txt
set -euo pipefail

DRAFT_FILE="${1:-examples/sample_draft_good.md}"
SOURCE_FILE="${2:-examples/sample_source.txt}"
REQUIRED_QUOTE="${AINATIVE_QUOTE:-Measured latency dropped by 34.2% to 12.5ms in offline deterministic checks.}"
REQUIRED_URL="${AINATIVE_URL:-https://arxiv.org/abs/2610.28982}"
FORBID_LITERAL="${AINATIVE_FORBID:-INTERNAL_SECRET_ALPHA}"
FORBID_REGEX="${AINATIVE_FORBID_REGEX:-\bdemo_tok_[A-Za-z0-9]{10,}\b}"

if command -v ainative-gate >/dev/null 2>&1; then
  GATE_CMD=(ainative-gate)
else
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  export PYTHONPATH="${SCRIPT_DIR}/src${PYTHONPATH:+:${PYTHONPATH}}"
  GATE_CMD=(python3 -m ainative_gate.cli)
fi

"${GATE_CMD[@]}" verify \
  --file "${DRAFT_FILE}" \
  --raw-source-file "${SOURCE_FILE}" \
  --quote "${REQUIRED_QUOTE}" \
  --url "${REQUIRED_URL}" \
  --require-preprint-caveat \
  --forbid "${FORBID_LITERAL}" \
  --forbid-regex "${FORBID_REGEX}"
