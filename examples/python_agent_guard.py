"""5-line Python agent output guard using ainative-gate (zero dependencies, <1ms)."""
from __future__ import annotations

import json
from pathlib import Path
import sys

from ainative_gate import verify_deliverable

EXAMPLES_DIR = Path(__file__).resolve().parent
RAW_SOURCE = (EXAMPLES_DIR / "sample_source.txt").read_text(encoding="utf-8")
QUOTE = "Measured latency dropped by 34.2% to 12.5ms in offline deterministic checks."
URL = "https://arxiv.org/abs/2610.28982"


def guard_agent_output(draft_markdown: str) -> dict:
    """Wrap any LLM/agent output with a deterministic verification gate."""
    return verify_deliverable(
        draft_markdown,
        raw_source_text=RAW_SOURCE,
        required_verbatim_quote=QUOTE,
        max_quote_words=25,
        required_source_url=URL,
        require_preprint_caveat=True,
        forbidden_private_values=["INTERNAL_SECRET_ALPHA"],
        forbidden_regexes=[r"\bdemo_tok_[A-Za-z0-9]{10,}\b"],
    )


def main() -> int:
    good = guard_agent_output((EXAMPLES_DIR / "sample_draft_good.md").read_text(encoding="utf-8"))
    bad = guard_agent_output((EXAMPLES_DIR / "sample_draft_bad.md").read_text(encoding="utf-8"))
    summary = {
        "good_ok": good["ok"],
        "good_elapsed_ms": good["elapsed_ms"],
        "bad_ok": bad["ok"],
        "bad_elapsed_ms": bad["elapsed_ms"],
        "bad_failed_checks": [c["check_id"] for c in bad["failed_checks"]],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if (good["ok"] and not bad["ok"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
