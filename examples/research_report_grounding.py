"""Vertical killer example: <1ms primary-source grounding for AI research & regulatory briefs.

Demonstrates catching an ungrounded quantitative claim, an unverified quoted citation,
and an unregistered URL in a synthetic research report draft—zero external dependencies.
"""
from __future__ import annotations

import json

from ainative_gate import verify_deliverable


PRIMARY_SOURCE_BRIEF = (
    "Phase II Open-Label Synthetic Study Brief (2026)\n"
    "Cohort size: 412 participants evaluated across 6 sites.\n"
    "Primary endpoint: Mean response time decreased by 18.6% to 14.2ms under deterministic gating.\n"
    "Verbatim finding: Deterministic pre-release gates eliminated unverified numerical drift in 412 trials.\n"
    "Primary URL: https://example.org/studies/2026-phase2-brief\n"
    "Status: Preprint technical brief; not yet peer-reviewed.\n"
)

REQUIRED_QUOTE = (
    "Deterministic pre-release gates eliminated unverified numerical drift in 412 trials."
)
ALLOWED_URL = "https://example.org/studies/2026-phase2-brief"

BAD_AGENT_DRAFT = f"""# Executive Research Brief

Source: {ALLOWED_URL}
Additional citation: https://unverified-press.example/miracle-claim

> "{REQUIRED_QUOTE}"

Key takeaway: Across 1,500 patients, the intervention achieved a 47.5% reduction down to 1.2ms.
Lead investigator quote: "Complete remission occurred in 99.4% of subjects across all sites."
Note: Preprint technical brief; not yet peer-reviewed.
"""

GOOD_AGENT_DRAFT = f"""# Executive Research Brief

Source: {ALLOWED_URL}

> "{REQUIRED_QUOTE}"

Key takeaway: Across 412 participants, mean response time decreased by 18.6% to 14.2ms.
Note: Preprint technical brief; not yet peer-reviewed.
Do not auto-publish this brief without human review.
"""


def run_demo() -> dict:
    common = {
        "raw_source_text": PRIMARY_SOURCE_BRIEF,
        "required_verbatim_quote": REQUIRED_QUOTE,
        "max_quote_words": 25,
        "required_source_url": ALLOWED_URL,
        "require_preprint_caveat": True,
    }
    bad_verdict = verify_deliverable(BAD_AGENT_DRAFT, **common)
    good_verdict = verify_deliverable(GOOD_AGENT_DRAFT, **common)
    return {
        "bad_ok": bad_verdict["ok"],
        "bad_elapsed_ms": bad_verdict["elapsed_ms"],
        "bad_failed_checks": [c["check_id"] for c in bad_verdict["failed_checks"]],
        "good_ok": good_verdict["ok"],
        "good_elapsed_ms": good_verdict["elapsed_ms"],
        "good_passed_count": good_verdict["passed_count"],
        "good_total_count": good_verdict["total_count"],
    }


def main() -> int:
    result = run_demo()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if (not result["bad_ok"] and result["good_ok"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
