"""Zero-dependency CLI (`ainative-gate`) exposing verify, gate, benchmark, and mcp subcommands.

Exit codes:
  0 = pass / ready / benchmark met all thresholds
  1 = deterministic policy, verification, or gate rejection
  2 = invalid CLI usage, malformed JSON, missing file, or invalid regex
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Mapping, Optional

from .benchmark import run_benchmark
from .gate import DEFAULT_NOW_UTC, DEFAULT_PATTERN_ID, GateError, evaluate_gate
from .mcp_server import MCPServer
from .verifier import VerificationError, verify_text


class CLIError(ValueError):
    """Raised on invalid CLI arguments or unreadable input files."""


def _read_text_arg(
    value: Optional[str],
    file_path: Optional[Path],
    *,
    label: str,
    required: bool = False,
    text_flag: Optional[str] = None,
    file_flag: Optional[str] = None,
) -> Optional[str]:
    tf = text_flag or f"--{label}"
    ff = file_flag or f"--{label}-file"
    if value is not None and file_path is not None:
        raise CLIError(f"Pass either {tf} or {ff}, not both.")
    if file_path is not None:
        p = Path(file_path)
        if not p.is_file():
            raise CLIError(f"File not found for {ff}: {p}")
        return p.read_text(encoding="utf-8")
    if value is not None:
        return value
    if required:
        raise CLIError(f"Either {tf} or {ff} is required.")
    return None


def _read_json_arg(
    raw: Optional[str],
    file_path: Optional[Path],
    *,
    label: str,
    default: Any = None,
) -> Any:
    text = _read_text_arg(raw, file_path, label=label, required=False)
    if text is None:
        return default
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise CLIError(f"Invalid JSON for --{label}: {exc}") from exc


def _collapse_optional_list(values: Optional[list[str]]) -> Optional[str | list[str]]:
    cleaned = [v for v in (values or []) if isinstance(v, str) and v.strip()]
    if not cleaned:
        return None
    return cleaned[0] if len(cleaned) == 1 else cleaned


def cmd_verify(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    body = _read_text_arg(
        args.text, args.file, label="text", required=True, text_flag="--text", file_flag="--file"
    )
    assert body is not None
    raw_src = _read_text_arg(args.raw_source, args.raw_source_file, label="raw-source", required=False)
    forbid = [x for x in (args.forbid or []) if x]
    forbid_rx = [x for x in (args.forbid_regex or []) if x]
    quotes = _collapse_optional_list(args.quote)
    resolved_max_words = (
        args.max_quote_words
        if args.max_quote_words is not None
        else (25 if quotes is not None else None)
    )
    res = verify_text(
        body,
        policy_id=args.pattern_id,
        required_verbatim_quote=quotes,
        max_quote_words=resolved_max_words,
        raw_source_text=raw_src,
        required_source_url=_collapse_optional_list(args.url),
        require_preprint_caveat=bool(args.require_preprint_caveat),
        strict_numbers=bool(args.strict_numbers),
        forbidden_private_values=forbid,
        forbidden_regexes=forbid_rx,
    )
    return (0 if res["ok"] else 1), res


def cmd_gate(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    facts = _read_json_arg(args.facts_json, args.facts_file, label="facts-json", default={})
    values = _read_json_arg(args.values_json, args.values_file, label="values-json", default={})
    custom_grants = _read_json_arg(args.grants_json, args.grants_file, label="grants-json", default=None)
    if not isinstance(facts, Mapping) or not isinstance(values, Mapping):
        raise CLIError("--facts-json and --values-json must be JSON objects.")
    if custom_grants is not None and not isinstance(custom_grants, Mapping):
        raise CLIError("--grants-json must be a JSON object.")

    allowed_scopes = set(args.allow_topic) if args.allow_topic else None
    res = evaluate_gate(
        task_id=args.task_id,
        facts=facts,
        values=values,
        pattern_id=args.pattern_id,
        grants=custom_grants,
        grant_mode=args.grant_mode,
        freshness=args.freshness,
        max_quote_words=args.max_quote_words,
        allowed_topic_scopes=allowed_scopes,
        now_utc=args.now_utc,
        output_dir=args.output_dir,
    )
    return (0 if res["status"] == "ready" else 1), res


def cmd_benchmark(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    rep = run_benchmark(include_cases=bool(args.verbose))
    return (0 if rep["ok"] else 1), rep


def cmd_mcp(_args: argparse.Namespace) -> int:
    server = MCPServer()
    server.serve_stdio()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ainative-gate",
        description="Zero-dependency deterministic verification & publication gate (CLI + MCP) for AI agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    vf = sub.add_parser("verify", help="Run <1ms deterministic verifier on any text or markdown draft")
    vf.add_argument("--file", type=Path, default=None, help="Path to draft file")
    vf.add_argument("--text", default=None, help="Inline draft text")
    vf.add_argument("--pattern-id", default="general", help="Optional policy/pattern label")
    vf.add_argument("--quote", action="append", default=None, help="Repeatable required verbatim quote")
    vf.add_argument("--max-quote-words", type=int, default=None, help="Maximum allowed words per quoted span")
    vf.add_argument("--raw-source", default=None, help="Inline 1st-party raw source text")
    vf.add_argument("--raw-source-file", type=Path, default=None, help="Path to 1st-party raw source file")
    vf.add_argument("--url", action="append", default=None, help="Repeatable required primary source URL")
    vf.add_argument("--require-preprint-caveat", action="store_true", help="Require preprint / non-peer-reviewed caveat")
    vf.add_argument("--strict-numbers", action="store_true", help="Ground ALL numeric tokens in raw source")
    vf.add_argument("--forbid", action="append", default=[], help="Repeatable forbidden literal (ZWSP + case-insensitive)")
    vf.add_argument("--forbid-regex", action="append", default=[], help="Repeatable forbidden regex (redacted output)")

    gt = sub.add_parser("gate", help="Run deterministic pre-release safety, freshness, grant & integrity gate")
    gt.add_argument("--pattern-id", default=DEFAULT_PATTERN_ID, help="Gate policy ID")
    gt.add_argument("--task-id", required=True, help="Task scope identifier")
    gt.add_argument("--facts-json", default=None, help="Structured safety/integrity facts JSON object")
    gt.add_argument("--facts-file", type=Path, default=None, help="Path to facts JSON file")
    gt.add_argument("--values-json", default=None, help="Authorized context values JSON object")
    gt.add_argument("--values-file", type=Path, default=None, help="Path to values JSON file")
    gt.add_argument("--grants-json", default=None, help="Optional per-field grants JSON object")
    gt.add_argument("--grants-file", type=Path, default=None, help="Path to grants JSON file")
    gt.add_argument("--grant-mode", choices=("explicit_all", "none"), default="explicit_all")
    gt.add_argument("--freshness", choices=("current", "stale", "unknown"), default="current")
    gt.add_argument("--max-quote-words", type=int, default=25)
    gt.add_argument("--allow-topic", action="append", default=None, help="Repeatable allowed topic scope")
    gt.add_argument("--now-utc", default=DEFAULT_NOW_UTC, help="Evaluation UTC timestamp")
    gt.add_argument("--output-dir", type=Path, default=None, help="Optional directory to write gate_receipt.json & review_packet.md")

    bm = sub.add_parser("benchmark", help="Run built-in 43-case adversarial benchmark (Recall / FPR / secret leaks)")
    bm.add_argument("--verbose", action="store_true", help="Include per-case pass/fail breakdown")

    sub.add_parser("mcp", help="Start zero-dependency stdio JSON-RPC 2.0 MCP server")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code

    if args.command == "mcp":
        return cmd_mcp(args)

    dispatch = {
        "verify": cmd_verify,
        "gate": cmd_gate,
        "benchmark": cmd_benchmark,
    }
    try:
        rc, payload = dispatch[args.command](args)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return rc
    except (CLIError, VerificationError, GateError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
