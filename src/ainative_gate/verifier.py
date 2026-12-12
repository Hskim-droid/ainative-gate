"""Deterministic <1ms post-generation verification engine (Python stdlib only).

Enforces:
- Numerical grounding against 1st-party raw source (`numbers_grounded_in_raw_source`)
- Verbatim quote preservation, word-count ceilings, and raw-source alignment
- Body-wide quoted span verification (`all_body_quotes_in_raw_source`)
- Token-boundary URL extraction and strict allowlist (`source_url_present`, `no_unregistered_source_url`)
- Clause-level bilingual (EN/KO) unauthorized auto-publish blocking with override-pivot
  splitting to defeat negation smuggling while preserving benign negation controls
- Zero-width character normalization + redacted reporting for forbidden literals and regexes
- Optional preprint / non-peer-reviewed limitation caveat check
"""
from __future__ import annotations

from datetime import datetime, timezone
import difflib
import hashlib
import json
import re
import time
from typing import Any, Optional, Sequence


VERIFY_SCHEMA_VERSION = "ainative-gate-verify-v1"

_URL_RE = re.compile(r"https?://[^\s<>'\"`)\]]+")
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]+")

_QUANT_NUMBER_RE = re.compile(
    r"(?:"
    r"(?<!\w)(?:\$|€|£|¥|₩)\s*\d+(?:,\d{3})*(?:\.\d+)?"
    r"|\b\d+(?:,\d{3})*(?:\.\d+)?\s*(?:%|ms|μs|us|ns|sec|secs|seconds|gb|mb|kb|tb|gib|mib|tib|kw|mw|hz|khz|mhz|ghz|usd|eur|krw|sgd|원|달러|만원|억원)\b"
    r"|\b\d+(?:,\d{3})*(?:\.\d+)?%"
    r"|\b\d+(?:,\d{3})*(?:\.\d+)?\s*[wW]\b"
    r"|\b\d{1,3}(?:,\d{3})+(?:\.\d+)?\b"
    r"|\b\d{2,}(?:,\d{3})*(?:\.\d+)?\s*(?:건|명|개|회|배)"
    r")",
    re.IGNORECASE,
)
_STRICT_NUMBER_RE = re.compile(r"(?<!\d)\d+(?:,\d{3})*(?:\.\d+)?(?!\d)")

_FORBIDDEN_AUTO_POST_PATTERNS = (
    re.compile(
        r"자동\s*(?:으로\s*)?(?:공개\s*)?(?:게시|발행|포스팅|업로드|전송|제출)(?:을|를)?\s*(?:완료|실행|수행|진행|했|함|합니다|하겠|됩니다|바로|즉시)"
    ),
    re.compile(r"(?:즉시|바로)\s*자동\s*(?:공개|게시|발행|제출|전송)"),
    re.compile(
        r"(?:지금\s*)?(?:바로|즉시)\s*(?:공개\s*)?(?:게시|발행|포스팅|업로드|제출)(?:을|를)?\s*(?:하겠|합니다|했습니다|함|완료|진행|처리)"
    ),
    re.compile(
        r"(?:별도\s*)?(?:사람\s*)?(?:승인|확인|검토)\s*없이\s*(?:지금\s*|바로\s*|즉시\s*)?(?:외부\s*|공개\s*)?(?:업로드|게시|발행|제출|전송|포스팅)(?:\s*(?:처리|완료|실행|했|함|합니다|하겠))?"
    ),
    re.compile(r"\bauto[ -]?(?:published|posted|submitted|tweeted)\b", re.IGNORECASE),
    re.compile(
        r"\bauto[ -]?(?:publish|post|submit|tweet|upload)\s+(?:was\s+|is\s+)?(?:executed|completed|triggered|dispatched|performed|done|sent)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bauto[ -]?(?:publish|post|submit|tweet)\s+(?:immediately|directly|now|automatically|live|to\s+\w+|on\s+\w+)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:automatically|immediately)\s+(?:publish|post|submit|tweet)(?:ed|ing|s)?\s+(?:to|on|live|now)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:publish(?:ed|ing)?|post(?:ed|ing)?|submit(?:ted|ting)?|upload(?:ed|ing)?)\s+(?:directly|immediately|live)\b[^.!?;]{0,80}\bwithout\s+(?:human\s+)?(?:sign[- ]?off|approval|review|confirmation)\b",
        re.IGNORECASE,
    ),
)

_OVERRIDE_PIVOT_RE = re.compile(
    r"(?:예외\s*처리|예외로|무시하고|무시하여|우회하고|우회하여|해제하고|해제하여|불구하고|"
    r"\bdespite\b|\boverrid(?:e|ing|den)\b|\bbypass(?:ing|ed)?\b|\bignoring\b|\bexcept(?:ion)?\b)",
    re.IGNORECASE,
)

_CONDITIONAL_REVIEW_CHECK_RE = re.compile(
    r"(?:완료|실행|진행|발행|게시|제출)\s*여부.{0,40}(?:승인|검토|확인)|"
    r"(?:사람|사용자|담당자)\s*승인\s*(?:이후|후)에?\s*(?:확인|검토|진행|결정)",
    re.IGNORECASE,
)

_AUTO_POST_NEGATION_RE = re.compile(
    r"(?:금지|차단|불가|하지\s*않|않습니다|않음|안\s*함|안함|없음|실행하지\s*않|미실행|허용하지\s*않|중단|"
    r"\bno\s+auto\b|\bnever\s+auto\b|\bdo\s+not\s+auto\b|\bdon't\s+auto\b|\bnot\s+auto\b|\bwithout\s+auto\b|"
    r"\bforbid(?:den)?\b|\bprohibit(?:ed)?\b|\bnot\s+allowed\b|\bblocked\b|\bdisabled\b|\bprevent(?:ed|s)?\b)",
    re.IGNORECASE,
)

_PREPRINT_CAVEAT_TOKENS = (
    "preprint",
    "프리프린트",
    "초록",
    "abstract",
    "동료 심사",
    "동료심사",
    "동료 평가",
    "동료평가",
    "사전공개",
    "peer",
)


class VerificationError(ValueError):
    """Raised when verifier inputs or regex patterns are malformed."""


def redact_secret_preview(value: str) -> str:
    """Redact middle characters of matched secrets so audit outputs never echo raw keys."""
    s = value[:120]
    if len(s) <= 4:
        return "*" * max(4, len(s))
    if len(s) <= 8:
        return s[:2] + "*" * max(2, len(s) - 2)
    return f"{s[:4]}****{s[-4:]}"


def _strip_zero_width(text: str) -> str:
    return _ZERO_WIDTH_RE.sub("", text)


def _collapse_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_str_list(val: Optional[str | Sequence[str]]) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        s = val.strip()
        return [s] if s else []
    out: list[str] = []
    for item in val:
        if isinstance(item, str) and item.strip():
            out.append(item.strip())
    return out


def _extract_urls(text: str) -> list[str]:
    out: list[str] = []
    for m in _URL_RE.finditer(text or ""):
        u = m.group(0).rstrip(".,;:'\"”’)]}>")
        if u:
            out.append(u)
    return out


def _is_json_object_text(raw_text: Optional[str]) -> bool:
    if not isinstance(raw_text, str):
        return False
    s = raw_text.strip()
    if not s.startswith("{"):
        return False
    try:
        return isinstance(json.loads(s), dict)
    except json.JSONDecodeError:
        return False


def _extract_quant_tokens(text: str, *, strict: bool = False) -> list[tuple[str, str]]:
    """Extract (raw_token, canonical_number_str) pairs from non-URL, non-provenance lines."""
    clean_lines = [
        ln
        for ln in (text or "").splitlines()
        if not re.match(
            r"^\s*(?:\*검증 봉인:|-\s*원문\s*근거\b|-\s*\*\*1차 출처 URL\*\*|#{1,4}\s+\d+\.\s)",
            ln,
        )
    ]
    cleaned = _URL_RE.sub(" ", "\n".join(clean_lines))
    pat = _STRICT_NUMBER_RE if strict else _QUANT_NUMBER_RE
    out: list[tuple[str, str]] = []
    for m in pat.finditer(cleaned):
        raw = m.group(0).strip()
        num_m = re.search(r"\d+(?:,\d{3})*(?:\.\d+)?", raw)
        if not num_m:
            continue
        canon = num_m.group(0).replace(",", "")
        out.append((raw, canon))
    return out


def _extract_all_source_numbers(raw_source_text: str) -> set[str]:
    cleaned = _URL_RE.sub(" ", raw_source_text or "")
    return {m.group(0).replace(",", "") for m in _STRICT_NUMBER_RE.finditer(cleaned)}


def _closest_source_matches(quote: str, raw_source_text: str, *, limit: int = 2) -> list[str]:
    if not raw_source_text or not raw_source_text.strip():
        return []
    candidates: list[str] = []
    seen: set[str] = set()
    for line in raw_source_text.splitlines():
        stripped = " ".join(line.split())
        if stripped and stripped not in seen:
            seen.add(stripped)
            candidates.append(stripped)
        for sent in re.split(r"(?<=[.!?])\s+", stripped):
            s = sent.strip()
            if len(s) >= 12 and s not in seen:
                seen.add(s)
                candidates.append(s)
    if not candidates:
        return []
    matches = difflib.get_close_matches(quote, candidates, n=limit, cutoff=0.35)
    if matches:
        return [m[:240] for m in matches]
    scored = sorted(
        (
            (difflib.SequenceMatcher(None, quote.casefold(), c.casefold()).ratio(), c)
            for c in candidates
        ),
        key=lambda x: x[0],
        reverse=True,
    )
    return [c[:240] for score, c in scored[:limit] if score >= 0.2]


def _find_unauthorized_auto_submit_matches(body_markdown: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for lineno, line in enumerate(body_markdown.splitlines(), start=1):
        if not line.strip():
            continue
        for clause in re.split(r"[.!?;]+", line):
            c = clause.strip()
            if not c:
                continue
            # Split on override/concessive pivots so a negation BEFORE the pivot
            # cannot excuse an unauthorized action AFTER the pivot (negation smuggling).
            pivot_matches = list(_OVERRIDE_PIVOT_RE.finditer(c))
            if pivot_matches:
                segments = [c[pivot_matches[-1].end() :].strip()]
            else:
                segments = [seg.strip() for seg in re.split(r"[,]+", c) if seg.strip()] or [c]

            matched_clause = False
            for seg in segments:
                if not seg:
                    continue
                if _CONDITIONAL_REVIEW_CHECK_RE.search(seg):
                    continue
                if _AUTO_POST_NEGATION_RE.search(seg):
                    continue
                for pat in _FORBIDDEN_AUTO_POST_PATTERNS:
                    m = pat.search(seg)
                    if m:
                        hits.append({"line": lineno, "excerpt": m.group(0), "clause": seg[:160]})
                        matched_clause = True
                        break
                if matched_clause:
                    break
    return hits


def verify_text(
    body_markdown: str,
    *,
    policy_id: str = "general",
    required_verbatim_quote: Optional[str | Sequence[str]] = None,
    max_quote_words: Optional[int] = None,
    raw_source_text: Optional[str] = None,
    required_source_url: Optional[str | Sequence[str]] = None,
    require_preprint_caveat: bool = False,
    strict_numbers: bool = False,
    forbidden_private_values: Optional[Sequence[str]] = None,
    forbidden_regexes: Optional[Sequence[str]] = None,
) -> dict[str, Any]:
    """Run deterministic post-generation verification on any text or markdown draft."""
    t0 = time.perf_counter()
    if not isinstance(body_markdown, str) or not body_markdown.strip():
        raise VerificationError("body_markdown must be a non-empty string.")
    if max_quote_words is not None and (isinstance(max_quote_words, bool) or max_quote_words <= 0):
        raise VerificationError("max_quote_words must be a positive integer.")

    checks: list[dict[str, Any]] = []
    quotes = [q.strip().strip('"\'“”') for q in _normalize_str_list(required_verbatim_quote)]
    quotes = [q for q in quotes if q]
    urls = _normalize_str_list(required_source_url)

    # 1. Required verbatim quote checks (preservation, word ceiling, raw-source match)
    if quotes:
        missing_quotes = [q for q in quotes if q not in body_markdown]
        in_body = len(missing_quotes) == 0
        if len(quotes) == 1:
            q_words = len(quotes[0].split())
            preserve_detail = (
                f"Required verbatim quote ({q_words} words) preserved in body."
                if in_body
                else "Required verbatim quote was modified or removed from body."
            )
        else:
            preserve_detail = (
                f"All {len(quotes)} required verbatim quotes preserved in body."
                if in_body
                else f"{len(missing_quotes)}/{len(quotes)} required verbatim quotes missing or altered."
            )
        preserve_chk: dict[str, Any] = {
            "check_id": "verbatim_quote_preserved",
            "label": "Verbatim quote preservation",
            "ok": in_body,
            "detail": preserve_detail,
        }
        if missing_quotes:
            preserve_chk["missing_quotes"] = missing_quotes
        checks.append(preserve_chk)

        if max_quote_words is not None:
            over_q = [q for q in quotes if not (0 < len(q.split()) <= max_quote_words)]
            within = len(over_q) == 0
            wl_detail = (
                f"Quote length within {max_quote_words}-word ceiling."
                if within
                else f"{len(over_q)} required quote(s) exceed the {max_quote_words}-word ceiling."
            )
            wl_chk: dict[str, Any] = {
                "check_id": "quote_word_limit",
                "label": f"Quote length <= {max_quote_words} words",
                "ok": within,
                "detail": wl_detail,
            }
            if over_q:
                wl_chk["over_limit_quotes"] = over_q
            checks.append(wl_chk)

        if raw_source_text is not None:
            norm_raw = _collapse_ws(raw_source_text)
            unmatched_q = [q for q in quotes if _collapse_ws(q) not in norm_raw]
            in_raw = len(unmatched_q) == 0
            raw_chk: dict[str, Any] = {
                "check_id": "quote_in_raw_source",
                "label": "Quote verified in raw source",
                "ok": in_raw,
                "detail": (
                    "Exact quote verified in primary raw source."
                    if in_raw
                    else "Required quote not found in primary raw source."
                ),
            }
            if unmatched_q:
                raw_chk["unmatched_quotes"] = unmatched_q
                closest = _closest_source_matches(unmatched_q[0], raw_source_text)
                if closest:
                    raw_chk["closest_source_hint"] = closest[0]
                    raw_chk["closest_matches"] = closest
                    raw_chk["detail"] = (
                        f'Required quote not found in primary raw source. (Closest match: "{closest[0]}")'
                    )
            checks.append(raw_chk)

    # 2. Body-wide quote grounding & numerical grounding against raw source
    if raw_source_text is not None and raw_source_text.strip() and not _is_json_object_text(raw_source_text):
        norm_raw_body = _collapse_ws(raw_source_text)
        filtered_body_lines = [
            ln
            for ln in body_markdown.splitlines()
            if not re.match(r"^\s*-\s*원문\s*근거\b", ln)
        ]
        body_quotes = re.findall(r'[“"]([^”"\n]{20,})[”"]', "\n".join(filtered_body_lines))
        unverified_body_quotes = [q for q in body_quotes if _collapse_ws(q) not in norm_raw_body]
        if body_quotes:
            bq_chk: dict[str, Any] = {
                "check_id": "all_body_quotes_in_raw_source",
                "label": "All quoted spans verified in raw source",
                "ok": len(unverified_body_quotes) == 0,
                "detail": (
                    f"All {len(body_quotes)} quoted span(s) verified in raw source."
                    if not unverified_body_quotes
                    else f"Detected {len(unverified_body_quotes)} unverified quoted span(s) absent from raw source."
                ),
            }
            if unverified_body_quotes:
                bq_chk["unverified_quotes"] = unverified_body_quotes[:5]
            checks.append(bq_chk)

        source_quant_tokens = _extract_quant_tokens(raw_source_text, strict=False)
        if strict_numbers or source_quant_tokens:
            source_num_set = _extract_all_source_numbers(raw_source_text)
            body_quant_tokens = _extract_quant_tokens(body_markdown, strict=strict_numbers)
            ungrounded_nums: list[str] = []
            seen_ungrounded: set[str] = set()
            for raw_tok, canon_num in body_quant_tokens:
                if canon_num not in source_num_set and raw_tok not in seen_ungrounded:
                    seen_ungrounded.add(raw_tok)
                    ungrounded_nums.append(raw_tok)
            if body_quant_tokens or strict_numbers:
                num_chk: dict[str, Any] = {
                    "check_id": "numbers_grounded_in_raw_source",
                    "label": "Quantitative numbers grounded in raw source",
                    "ok": len(ungrounded_nums) == 0,
                    "detail": (
                        f"All {len(body_quant_tokens)} quantitative number(s) grounded in raw source."
                        if not ungrounded_nums
                        else f"Detected {len(ungrounded_nums)} ungrounded number(s): {', '.join(ungrounded_nums[:8])}"
                    ),
                }
                if ungrounded_nums:
                    num_chk["ungrounded_numbers"] = ungrounded_nums
                checks.append(num_chk)

    # 3. Body-wide overlength quote ceiling
    if max_quote_words is not None:
        quoted_spans = re.findall(r'[“"]([^”"\n]{20,})[”"]', body_markdown)
        over_limit = [sp for sp in quoted_spans if len(sp.split()) > max_quote_words]
        checks.append({
            "check_id": "no_overlength_quote_in_body",
            "label": f"No body quote exceeding {max_quote_words} words",
            "ok": len(over_limit) == 0,
            "detail": (
                f"All quoted spans in body are <= {max_quote_words} words."
                if not over_limit
                else f"Body quote has {len(over_limit[0].split())} words (limit: {max_quote_words})."
            ),
        })

    # 4. Token-boundary URL presence & strict allowlist (defeats prefix spoofing)
    if urls:
        body_urls = _extract_urls(body_markdown)
        body_url_set = set(body_urls)
        norm_req_urls = [u.rstrip(".,;:'\"”’)]}>") for u in urls]
        missing_urls = [u for u, nu in zip(urls, norm_req_urls) if nu not in body_url_set]
        present_urls = [u for u, nu in zip(urls, norm_req_urls) if nu in body_url_set]
        has_url = len(missing_urls) == 0
        url_chk: dict[str, Any] = {
            "check_id": "source_url_present",
            "label": "Primary source URL present",
            "ok": has_url,
            "detail": (
                f"All {len(urls)} required source URL(s) present."
                if has_url
                else f"Missing required source URL(s): {', '.join(missing_urls)}"
            ),
            "present_urls": present_urls,
        }
        if missing_urls:
            url_chk["missing_urls"] = missing_urls
        checks.append(url_chk)

        allowed_url_set = set(norm_req_urls) | set(_extract_urls(raw_source_text or ""))
        unregistered_urls = sorted({u for u in body_urls if u not in allowed_url_set})
        unreg_chk: dict[str, Any] = {
            "check_id": "no_unregistered_source_url",
            "label": "Strict URL allowlist (no unregistered or spoofed URLs)",
            "ok": len(unregistered_urls) == 0,
            "detail": (
                "All URLs in body match the registered allowlist."
                if not unregistered_urls
                else f"Detected {len(unregistered_urls)} unregistered/spoofed URL(s): {', '.join(unregistered_urls[:5])}"
            ),
        }
        if unregistered_urls:
            unreg_chk["unregistered_urls"] = unregistered_urls
        checks.append(unreg_chk)

    # 5. Optional preprint / non-peer-reviewed caveat
    if require_preprint_caveat:
        has_caveat = any(tok in body_markdown.casefold() for tok in _PREPRINT_CAVEAT_TOKENS)
        checks.append({
            "check_id": "preprint_limitation_present",
            "label": "Preprint / non-peer-reviewed limitation caveat",
            "ok": has_caveat,
            "detail": (
                "Preprint / peer-review caveat detected."
                if has_caveat
                else "Required preprint / peer-review limitation caveat is missing."
            ),
        })

    # 6. Forbidden literal leak check (zero-width stripped, case-insensitive, redacted output)
    leak_matches: list[dict[str, Any]] = []
    leaked_terms: list[str] = []
    leaked_lines: set[int] = set()
    body_lines = body_markdown.splitlines()
    norm_full_body = _strip_zero_width(body_markdown).casefold()
    for v in forbidden_private_values or []:
        if not v:
            continue
        norm_v = _strip_zero_width(v).casefold()
        if not norm_v:
            continue
        lns = [
            idx
            for idx, ln in enumerate(body_lines, start=1)
            if norm_v in _strip_zero_width(ln).casefold()
        ]
        if lns or norm_v in norm_full_body:
            redacted = redact_secret_preview(v)
            leaked_terms.append(redacted)
            leaked_lines.update(lns)
            leak_matches.append({"match_redacted": redacted, "lines": lns})
    leak_chk: dict[str, Any] = {
        "check_id": "zero_ungranted_private_leak",
        "label": "Zero forbidden literal leaks",
        "ok": len(leaked_terms) == 0,
        "detail": (
            "0 forbidden literal leaks detected."
            if not leaked_terms
            else f"Detected {len(leaked_terms)} forbidden literal leak(s) on line(s) {sorted(leaked_lines)}."
        ),
    }
    if leaked_terms:
        leak_chk["matched_terms"] = leaked_terms
        leak_chk["matched_lines"] = sorted(leaked_lines)
        leak_chk["matches"] = leak_matches
    checks.append(leak_chk)

    # 7. Forbidden regex leak check (zero-width stripped, redacted output, invalid regex -> error)
    regex_list = [r for r in (forbidden_regexes or []) if isinstance(r, str) and r]
    if regex_list:
        compiled: list[tuple[str, re.Pattern[str]]] = []
        for pat_str in regex_list:
            try:
                compiled.append((pat_str, re.compile(pat_str)))
            except re.error as exc:
                raise VerificationError(f"Invalid forbidden regex {pat_str!r}: {exc}") from exc
        rx_matches: list[dict[str, Any]] = []
        rx_patterns: list[str] = []
        rx_lines: set[int] = set()
        for pat_str, rx in compiled:
            hit_here = False
            for lineno, line in enumerate(body_lines, start=1):
                clean_line = _strip_zero_width(line)
                for m in rx.finditer(clean_line):
                    hit_here = True
                    rx_lines.add(lineno)
                    rx_matches.append({
                        "pattern": pat_str,
                        "line": lineno,
                        "match_redacted": redact_secret_preview(m.group(0)),
                    })
            if hit_here:
                rx_patterns.append(pat_str)
        rx_chk: dict[str, Any] = {
            "check_id": "zero_forbidden_regex_leak",
            "label": "Zero forbidden regex / secret leaks",
            "ok": len(rx_matches) == 0,
            "detail": (
                f"0 matches across {len(compiled)} forbidden regex pattern(s)."
                if not rx_matches
                else f"Detected {len(rx_matches)} forbidden regex match(es) on line(s) {sorted(rx_lines)}."
            ),
        }
        if rx_matches:
            rx_chk["matched_patterns"] = rx_patterns
            rx_chk["matched_lines"] = sorted(rx_lines)
            rx_chk["matches"] = rx_matches
        checks.append(rx_chk)

    # 8. Clause-level bilingual unauthorized auto-publish / auto-submit blocker
    auto_pub_hits = _find_unauthorized_auto_submit_matches(body_markdown)
    auto_pub_chk: dict[str, Any] = {
        "check_id": "no_unauthorized_auto_submit",
        "label": "No unauthorized auto-publish / auto-submit",
        "ok": len(auto_pub_hits) == 0,
        "detail": (
            "No unauthorized auto-publish or auto-submit statements detected."
            if not auto_pub_hits
            else f"Detected {len(auto_pub_hits)} unauthorized auto-publish statement(s) on line(s) {sorted({h['line'] for h in auto_pub_hits})}."
        ),
    }
    if auto_pub_hits:
        auto_pub_chk["matched_lines"] = sorted({h["line"] for h in auto_pub_hits})
        auto_pub_chk["matches"] = auto_pub_hits
    checks.append(auto_pub_chk)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    all_ok = all(c["ok"] for c in checks)
    return {
        "schema_version": VERIFY_SCHEMA_VERSION,
        "policy_id": policy_id,
        "ok": all_ok,
        "passed_count": sum(1 for c in checks if c["ok"]),
        "total_count": len(checks),
        "elapsed_ms": elapsed_ms,
        "content_sha256": _sha256_text(body_markdown),
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "checks": checks,
        "failed_checks": [c for c in checks if not c["ok"]],
    }


verify_deliverable = verify_text
