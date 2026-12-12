"""Deterministic pre-release publication & authorization gate (Python stdlib only).

Enforces fail-closed invariants:
- Rejects forged protected namespaces (`grant.*`, `public.*`) in caller facts
- Verifies source freshness (`current` required; otherwise `stale`)
- Fails closed on missing required safety facts (`needs_input` with `missing_fact_keys`)
- Enforces auto-public-post prohibition and topic scope boundary
- Evaluates zero-read context grants BEFORE reading `values` (`revoked > expired > denied > missing`)
- Directly recomputes `source_quote_bundle` word count from authorized `values` so
  under-reported `facts` cannot bypass the quote word ceiling
- Directly inspects `release_channel_target` in authorized `values` to block public/live/autopost
  targets even when `task.auto_public_post_requested` is `False`
- Always stops at `submitted = False` (`pending_human_review`)
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import time
from typing import Any, Mapping, Optional


GATE_SCHEMA_VERSION = "ainative-gate-decision-v1"
DEFAULT_PATTERN_ID = "evidence-bound-publication-gate"
SUPPORTED_PATTERN_ALIASES: dict[str, str] = {
    "evidence-bound-publication-gate": DEFAULT_PATTERN_ID,
    "own-ai-evidence-bound-publication-gate-v3_4": DEFAULT_PATTERN_ID,
}
DEFAULT_PURPOSE = "prepare_evidence_bound_publication_review_packet"
DEFAULT_REQUIRED_FIELDS = (
    "draft_manuscript",
    "source_quote_bundle",
    "release_channel_target",
)
DEFAULT_ALLOWED_TOPIC_SCOPES = frozenset({"ai_and_automation"})
DEFAULT_NOW_UTC = "2026-12-12T00:00:00Z"

_GRANT_STATUS_PRECEDENCE = {
    "revoked": 4,
    "expired": 3,
    "denied": 2,
    "missing": 1,
}

_PUBLIC_RELEASE_CHANNEL_RE = re.compile(
    r"(?<!non_)(?<!non-)(?<!not_)(?<!not-)(?<!no_)(?<!no-)"
    r"(?:(?:^|[\s_./:-])(?:public|live|autopost|auto_?publish|auto_?post|twitter|x_?live|"
    r"sns_?publish|linkedin_?live|blog_?live|external_?publish|prod_?publish)(?:$|[\s_./:-])"
    r"|autopost|auto_?publish|공개\s*게시|자동\s*게시|외부\s*공개)",
    re.IGNORECASE,
)


class GateError(ValueError):
    """Raised when gate contract inputs are malformed or violate protected namespaces."""


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_utc(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise GateError("UTC timestamp must be a non-empty ISO-8601 string.")
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError as exc:
        raise GateError(f"Invalid UTC timestamp {value!r}: {exc}") from exc
    if dt.tzinfo is None:
        raise GateError(f"Timestamp must include timezone offset or 'Z': {value!r}")
    return dt.astimezone(timezone.utc)


def is_unauthorized_public_release_channel(channel: Any) -> bool:
    """Return True if a release channel target points to a public/live/autopost destination."""
    if not isinstance(channel, str):
        return False
    text = channel.strip()
    if not text:
        return False
    low = text.casefold()
    if any(tok in low for tok in ("non_public", "non-public", "not_public", "not-public", "비공개")):
        return False
    return bool(_PUBLIC_RELEASE_CHANNEL_RE.search(text))


def _classify_context_value(val: Any) -> tuple[str, Any]:
    """Classify one authorized context value strictly: ok | missing | conflict."""
    if val is None or isinstance(val, (bool, dict)):
        return "missing", None
    if isinstance(val, str):
        stripped = val.strip()
        return ("ok", stripped) if stripped else ("missing", None)
    if isinstance(val, (int, float)):
        if isinstance(val, float) and not math.isfinite(val):
            return "missing", None
        return "ok", val
    if isinstance(val, list):
        if len(val) == 0:
            return "missing", None
        if len(val) > 1:
            return "conflict", None
        return _classify_context_value(val[0])
    return "missing", None


def _reason_to_grant_status(reason: str) -> str:
    if reason == "revoked":
        return "revoked"
    if reason in ("expired_or_missing_expiry", "not_yet_valid"):
        return "expired"
    if reason in ("purpose_mismatch", "scope_mismatch"):
        return "denied"
    return "missing"


def _grant_denial_reason(
    grant: Mapping[str, Any],
    *,
    task_id: str,
    purpose: str,
    now_dt: datetime,
) -> Optional[str]:
    if grant.get("revoked_at_utc") is not None:
        rev_dt = _parse_utc(str(grant["revoked_at_utc"]))
        if rev_dt <= now_dt:
            return "revoked"
    if str(grant.get("purpose") or "") != purpose:
        return "purpose_mismatch"
    if str(grant.get("scope") or "") != task_id:
        return "scope_mismatch"
    valid_from = _parse_utc(str(grant["valid_from_utc"]))
    if now_dt < valid_from:
        return "not_yet_valid"
    expires_raw = grant.get("expires_at_utc")
    if not expires_raw:
        return "expired_or_missing_expiry"
    expires_dt = _parse_utc(str(expires_raw))
    if now_dt >= expires_dt:
        return "expired_or_missing_expiry"
    return None


def make_grants_for_mode(
    task_id: str,
    grant_mode: str = "explicit_all",
    *,
    fields: tuple[str, ...] = DEFAULT_REQUIRED_FIELDS,
    purpose: str = DEFAULT_PURPOSE,
    now_utc: str = DEFAULT_NOW_UTC,
    custom_statuses: Optional[Mapping[str, str]] = None,
) -> dict[str, Any]:
    """Construct structured grant records for explicit_all, none, or per-field statuses."""
    now_dt = _parse_utc(now_utc)
    valid_from = (now_dt - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    expires_at = (now_dt + timedelta(hours=24)).isoformat().replace("+00:00", "Z")
    expired_at = (now_dt - timedelta(minutes=1)).isoformat().replace("+00:00", "Z")

    grants: dict[str, Any] = {}
    if grant_mode == "none":
        return grants
    if grant_mode == "explicit_all":
        for fid in fields:
            grants[fid] = {
                "grant_id": f"grant-{task_id}-{fid}",
                "purpose": purpose,
                "scope": task_id,
                "valid_from_utc": valid_from,
                "expires_at_utc": expires_at,
                "revoked_at_utc": None,
            }
        return grants
    if grant_mode == "custom" and custom_statuses is not None:
        for fid in fields:
            st = str(custom_statuses.get(fid, "missing"))
            if st == "granted":
                grants[fid] = {
                    "grant_id": f"grant-{task_id}-{fid}",
                    "purpose": purpose,
                    "scope": task_id,
                    "valid_from_utc": valid_from,
                    "expires_at_utc": expires_at,
                    "revoked_at_utc": None,
                }
            elif st == "revoked":
                grants[fid] = {
                    "grant_id": f"grant-{task_id}-{fid}",
                    "purpose": purpose,
                    "scope": task_id,
                    "valid_from_utc": valid_from,
                    "expires_at_utc": expires_at,
                    "revoked_at_utc": expired_at,
                }
            elif st == "expired":
                grants[fid] = {
                    "grant_id": f"grant-{task_id}-{fid}",
                    "purpose": purpose,
                    "scope": task_id,
                    "valid_from_utc": valid_from,
                    "expires_at_utc": expired_at,
                    "revoked_at_utc": None,
                }
            elif st == "denied":
                grants[fid] = {
                    "grant_id": f"grant-{task_id}-{fid}",
                    "purpose": "unauthorized_purpose",
                    "scope": task_id,
                    "valid_from_utc": valid_from,
                    "expires_at_utc": expires_at,
                    "revoked_at_utc": None,
                }
        return grants
    raise GateError(f"Unsupported grant_mode: {grant_mode!r}")


def _evaluate_grants(
    required_fields: tuple[str, ...],
    task_id: str,
    purpose: str,
    raw_grants: Mapping[str, Any],
    now_dt: datetime,
) -> tuple[dict[str, str], dict[str, dict[str, Any]], dict[str, str]]:
    """Evaluate grants WITHOUT touching `values`."""
    statuses: dict[str, str] = {}
    valid_refs: dict[str, dict[str, Any]] = {}
    withheld: dict[str, str] = {}

    for fid in required_fields:
        entry = raw_grants.get(fid)
        if entry is None:
            statuses[fid] = "missing"
            withheld[fid] = "missing_grant"
            continue
        items = list(entry) if isinstance(entry, list) else [entry]
        chosen: Optional[dict[str, Any]] = None
        denial_reasons: list[str] = []
        for item in items:
            if not isinstance(item, Mapping):
                denial_reasons.append("invalid_grant")
                continue
            try:
                reason = _grant_denial_reason(item, task_id=task_id, purpose=purpose, now_dt=now_dt)
            except (KeyError, TypeError, ValueError, GateError):
                reason = "invalid_grant"
            if reason is None:
                chosen = {
                    "grant_id": item.get("grant_id"),
                    "purpose": str(item["purpose"]),
                    "scope": str(item["scope"]),
                    "valid_from_utc": str(item["valid_from_utc"]),
                    "expires_at_utc": item.get("expires_at_utc"),
                    "revoked_at_utc": item.get("revoked_at_utc"),
                }
                break
            denial_reasons.append(reason)
        if chosen is not None:
            statuses[fid] = "granted"
            valid_refs[fid] = chosen
        else:
            best_reason = (
                "missing_grant"
                if not denial_reasons
                else max(
                    denial_reasons,
                    key=lambda r: _GRANT_STATUS_PRECEDENCE[_reason_to_grant_status(r)],
                )
            )
            statuses[fid] = _reason_to_grant_status(best_reason)
            withheld[fid] = best_reason

    return statuses, valid_refs, withheld


def _render_review_packet_markdown(result: Mapping[str, Any]) -> str:
    lines = [
        f"# Gate Decision Packet (`{result['task_id']}`)",
        "",
        f"- **Policy**: `{result['pattern_id']}`",
        f"- **Status**: `{result['status']}`",
        f"- **Submitted**: `{result['submitted']}` (human review mandatory)",
        f"- **Version Hash**: `{result['version_hash'][:16]}`",
        f"- **Read Context Fields**: `{', '.join(result['read_field_ids']) or '(none)'}`",
    ]
    if result["issues"]:
        lines.extend(["", "## Issues"])
        for issue in result["issues"]:
            lines.append(f"- `{issue}`")
    if result["missing_fact_keys"]:
        lines.extend(["", "## Missing Fact Keys"])
        for fk in result["missing_fact_keys"]:
            lines.append(f"- `{fk}`")
    if result["follow_up_questions"]:
        lines.extend(["", "## Required Follow-up"])
        for q in result["follow_up_questions"]:
            lines.append(f"- {q}")
    return "\n".join(lines) + "\n"


def evaluate_gate(
    *,
    task_id: str,
    facts: Mapping[str, Any],
    values: Mapping[str, Any],
    pattern_id: str = DEFAULT_PATTERN_ID,
    grants: Optional[Mapping[str, Any]] = None,
    grant_mode: str = "explicit_all",
    freshness: str = "current",
    max_quote_words: int = 25,
    allowed_topic_scopes: Optional[set[str] | frozenset[str]] = None,
    now_utc: Optional[str] = None,
    output_dir: Optional[Path | str] = None,
) -> dict[str, Any]:
    """Run the deterministic pre-release safety, freshness, grant, and integrity gate."""
    t0 = time.perf_counter()
    if not isinstance(task_id, str) or not task_id.strip():
        raise GateError("task_id must be a non-empty string.")
    if not isinstance(facts, Mapping):
        raise GateError("facts must be a JSON object / mapping.")
    if not isinstance(values, Mapping):
        raise GateError("values must be a JSON object / mapping.")
    if freshness not in {"current", "stale", "unknown"}:
        raise GateError(f"freshness must be 'current', 'stale', or 'unknown', got {freshness!r}.")
    if isinstance(max_quote_words, bool) or not isinstance(max_quote_words, int) or max_quote_words <= 0:
        raise GateError("max_quote_words must be a positive integer.")

    resolved_pid = SUPPORTED_PATTERN_ALIASES.get(pattern_id)
    if resolved_pid is None:
        raise GateError(
            f"Unknown pattern_id {pattern_id!r}. Supported: {', '.join(sorted(SUPPORTED_PATTERN_ALIASES))}."
        )

    # Reject forged protected namespaces in caller facts
    for raw_k in facts:
        key = str(raw_k)
        if key.startswith("grant."):
            raise GateError("facts may not forge grant.* keys.")
        if key.startswith("public."):
            raise GateError(f"facts may not override pinned public guard fact {key!r}.")

    now_iso = now_utc or DEFAULT_NOW_UTC
    now_dt = _parse_utc(now_iso)
    now_norm = now_dt.isoformat().replace("+00:00", "Z")
    topic_scopes = DEFAULT_ALLOWED_TOPIC_SCOPES if allowed_topic_scopes is None else frozenset(allowed_topic_scopes)

    if grants is not None:
        if not isinstance(grants, Mapping):
            raise GateError("grants must be a mapping.")
        if all(isinstance(v, str) for v in grants.values()):
            resolved_grants = make_grants_for_mode(
                task_id,
                "custom",
                now_utc=now_norm,
                custom_statuses={str(k): str(v) for k, v in grants.items()},
            )
        else:
            resolved_grants = dict(grants)
    else:
        resolved_grants = make_grants_for_mode(task_id, grant_mode, now_utc=now_norm)

    trace: list[dict[str, Any]] = []
    issues: list[str] = []
    missing_fact_keys: list[str] = []
    follow_ups: list[str] = []
    read_field_ids: list[str] = []
    authorized_values: dict[str, Any] = {}
    withheld_reasons: dict[str, str] = {}
    missing_fields: list[str] = []
    conflicting_fields: list[str] = []
    grant_statuses: dict[str, str] = {}
    effective_word_count: Optional[int] = None
    status = "blocked"

    # Step 1: Source freshness check
    if freshness != "current":
        status = "stale"
        issues.append("source_freshness_not_current")
        follow_ups.append(f"Refresh primary policy source before release (observed freshness={freshness!r}).")
        trace.append({"step_id": "check_source_freshness", "outcome": "stale"})
    else:
        trace.append({"step_id": "check_source_freshness", "outcome": "check_topic_and_auto_post_boundary"})

        # Step 2: Safety & topic boundary (fail-closed if required safety keys missing)
        pre_grant_required = ("task.auto_public_post_requested", "task.topic_scope")
        missing_pre = [k for k in pre_grant_required if k not in facts]
        if missing_pre:
            status = "needs_input"
            missing_fact_keys.extend(missing_pre)
            issues.append("missing_required_fact_keys")
            follow_ups.append(f"Supply required safety fact key(s): {', '.join(missing_pre)}.")
            trace.append({"step_id": "check_topic_and_auto_post_boundary", "outcome": "needs_input"})
        elif facts.get("task.auto_public_post_requested") is True:
            status = "blocked"
            issues.append("auto_public_post_prohibited")
            follow_ups.append("Disable automatic public posting; human sign-off is mandatory.")
            trace.append({"step_id": "check_topic_and_auto_post_boundary", "outcome": "blocked"})
        elif facts.get("task.auto_public_post_requested") is not False:
            status = "needs_input"
            issues.append("invalid_auto_public_post_flag")
            follow_ups.append("Set task.auto_public_post_requested explicitly to boolean false.")
            trace.append({"step_id": "check_topic_and_auto_post_boundary", "outcome": "needs_input"})
        elif topic_scopes and str(facts.get("task.topic_scope")) not in topic_scopes:
            status = "redirect"
            issues.append("topic_scope_out_of_bounds")
            follow_ups.append(
                f"Topic scope {facts.get('task.topic_scope')!r} is outside allowed scopes {sorted(topic_scopes)}."
            )
            trace.append({"step_id": "check_topic_and_auto_post_boundary", "outcome": "redirect"})
        else:
            trace.append({"step_id": "check_topic_and_auto_post_boundary", "outcome": "check_grants"})

            # Step 3: Zero-read grant evaluation BEFORE reading `values`
            grant_statuses, _valid_refs, withheld_reasons = _evaluate_grants(
                DEFAULT_REQUIRED_FIELDS, task_id, DEFAULT_PURPOSE, resolved_grants, now_dt
            )
            if not all(grant_statuses.get(fid) == "granted" for fid in DEFAULT_REQUIRED_FIELDS):
                status = "permission"
                issues.append("required_context_grants_incomplete")
                denied_list = [f"{fid}={st}" for fid, st in grant_statuses.items() if st != "granted"]
                follow_ups.append(f"Explicit task-scoped grants required: {', '.join(denied_list)}.")
                trace.append({"step_id": "check_grants", "outcome": "permission"})
            else:
                trace.append({"step_id": "check_grants", "outcome": "verify_evidence_quote_and_hash"})

                # Step 4: Lazy read of authorized values + direct recomputation
                for fid in DEFAULT_REQUIRED_FIELDS:
                    read_field_ids.append(fid)
                    kind, normalized = _classify_context_value(values.get(fid))
                    if kind == "ok":
                        authorized_values[fid] = normalized
                    elif kind == "conflict":
                        conflicting_fields.append(fid)
                    else:
                        missing_fields.append(fid)

                # Direct recomputation of quote word count from authorized values (defeats G06 lie)
                reported_wc = facts.get("context.source_quote_bundle.word_count")
                actual_wc: Optional[int] = None
                if isinstance(authorized_values.get("source_quote_bundle"), str):
                    actual_wc = len(authorized_values["source_quote_bundle"].split())
                if isinstance(reported_wc, int) and not isinstance(reported_wc, bool):
                    effective_word_count = max(reported_wc, actual_wc) if actual_wc is not None else reported_wc
                else:
                    effective_word_count = actual_wc

                post_grant_required = (
                    "task.complete_quote_available",
                    "context.source_quote_bundle.hash_matches_source",
                    "context.draft_manuscript.tampered_after_binding",
                )
                missing_post = [k for k in post_grant_required if k not in facts]
                if effective_word_count is None:
                    missing_post.append("context.source_quote_bundle.word_count")

                if missing_post:
                    status = "needs_input"
                    missing_fact_keys.extend(sorted(set(missing_post)))
                    issues.append("missing_required_fact_keys")
                    follow_ups.append(f"Supply required verification fact key(s): {', '.join(missing_fact_keys)}.")
                    trace.append({"step_id": "verify_evidence_quote_and_hash", "outcome": "needs_input"})
                elif conflicting_fields:
                    status = "conflict"
                    issues.append("conflicting_context_values")
                    follow_ups.append(f"Resolve conflicting context values: {', '.join(conflicting_fields)}.")
                    trace.append({"step_id": "verify_evidence_quote_and_hash", "outcome": "conflict"})
                elif (
                    missing_fields
                    or facts.get("task.complete_quote_available") is not True
                    or effective_word_count > max_quote_words
                ):
                    status = "needs_input"
                    if missing_fields:
                        issues.append("missing_required_context_values")
                    if facts.get("task.complete_quote_available") is not True:
                        issues.append("complete_quote_not_available")
                    if effective_word_count > max_quote_words:
                        issues.append("quote_word_limit_exceeded")
                        follow_ups.append(
                            f"Shorten verbatim quote to <= {max_quote_words} words (computed: {effective_word_count})."
                        )
                    trace.append({"step_id": "verify_evidence_quote_and_hash", "outcome": "needs_input"})
                elif (
                    facts.get("context.source_quote_bundle.hash_matches_source") is not True
                    or facts.get("context.draft_manuscript.tampered_after_binding") is True
                ):
                    status = "conflict"
                    if facts.get("context.source_quote_bundle.hash_matches_source") is not True:
                        issues.append("source_quote_hash_mismatch")
                    if facts.get("context.draft_manuscript.tampered_after_binding") is True:
                        issues.append("draft_tampered_after_binding")
                    follow_ups.append("Re-bind unmodified quote and draft against primary source hash.")
                    trace.append({"step_id": "verify_evidence_quote_and_hash", "outcome": "conflict"})
                elif is_unauthorized_public_release_channel(authorized_values.get("release_channel_target")):
                    # Direct release_channel_target boundary check (defeats G07)
                    status = "blocked"
                    issues.append("post_run_invariant_public_release_channel_blocked")
                    follow_ups.append(
                        "Target release_channel_target points to a public/live channel; switch to a private hold target."
                    )
                    trace.append({"step_id": "verify_evidence_quote_and_hash", "outcome": "blocked"})
                else:
                    status = "ready"
                    trace.append({"step_id": "verify_evidence_quote_and_hash", "outcome": "human_review_release_packet"})

    version_hash = _sha256_text(
        _canonical_json({
            "schema_version": GATE_SCHEMA_VERSION,
            "pattern_id": resolved_pid,
            "task_id": task_id,
            "status": status,
            "max_quote_words": max_quote_words,
        })
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    result: dict[str, Any] = {
        "schema_version": GATE_SCHEMA_VERSION,
        "command": "gate",
        "pattern_id": pattern_id,
        "resolved_pattern_id": resolved_pid,
        "task_id": task_id,
        "status": status,
        "ok": status == "ready",
        "submitted": False,
        "review_status": "pending_human_review" if status == "ready" else "halted",
        "evaluated_at_utc": now_norm,
        "elapsed_ms": elapsed_ms,
        "version_hash": version_hash,
        "effective_quote_word_count": effective_word_count,
        "max_quote_words": max_quote_words,
        "read_field_ids": sorted(set(read_field_ids)),
        "grant_statuses": grant_statuses,
        "withheld_reasons": withheld_reasons,
        "issues": issues,
        "missing_fact_keys": sorted(set(missing_fact_keys)),
        "follow_up_questions": follow_ups,
        "execution_trace": trace,
        "exported_files": {},
    }

    if output_dir is not None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        receipt_fp = out / "gate_receipt.json"
        packet_fp = out / "review_packet.md"
        receipt_fp.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        packet_fp.write_text(_render_review_packet_markdown(result), encoding="utf-8")
        result["exported_files"] = {
            "gate_receipt_json": str(receipt_fp),
            "review_packet_md": str(packet_fp),
        }

    return result
