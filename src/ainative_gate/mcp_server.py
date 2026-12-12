"""Zero-dependency stdio JSON-RPC 2.0 MCP Server for ainative-gate.

Plug directly into Claude Code, Cursor, Codex, or any MCP host with zero external packages:
  - `ainative_verify`: <1ms deterministic verifier for numbers, quotes, URL allowlists,
    bilingual auto-publish blockers, preprint caveats, and secret/regex redaction.
  - `ainative_gate`: Fail-closed pre-release safety, freshness, grant, and direct-values gate.
  - `ainative_benchmark`: Reproducible 43-case adversarial self-audit (Recall / FPR / 0 leaks).

Supports both newline-delimited JSON-RPC (MCP stdio) and Content-Length framed messages.
Never prints debug logs or raw secrets to stdout.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Mapping, Optional, TextIO

from .benchmark import run_benchmark
from .gate import DEFAULT_PATTERN_ID, evaluate_gate
from .verifier import verify_text


MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {
    "name": "ainative-gate",
    "version": "0.1.0",
}

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "ainative_verify",
        "description": (
            "Run <1ms deterministic verification on any draft markdown/text: numerical grounding "
            "against raw source, verbatim quote preservation & word limits, strict token-boundary "
            "URL allowlist, bilingual (EN/KO) unauthorized auto-publish blocker with negation-smuggling "
            "defense, preprint caveat check, and zero-width normalized secret redaction."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["body_markdown"],
            "properties": {
                "body_markdown": {"type": "string", "description": "Draft markdown or text to verify"},
                "policy_id": {"type": "string", "description": "Optional policy label (default: general)"},
                "raw_source_text": {"type": "string", "description": "Optional 1st-party source text for quote & number grounding"},
                "required_verbatim_quote": {
                    "oneOf": [
                        {"type": "string"},
                        {"type": "array", "items": {"type": "string"}},
                    ],
                    "description": "Optional required verbatim quote(s)",
                },
                "max_quote_words": {"type": "integer", "minimum": 1, "description": "Optional max word count per quoted span"},
                "required_source_url": {
                    "oneOf": [
                        {"type": "string"},
                        {"type": "array", "items": {"type": "string"}},
                    ],
                    "description": "Optional required primary source URL(s) defining the strict allowlist",
                },
                "require_preprint_caveat": {"type": "boolean", "description": "Require preprint / non-peer-reviewed caveat"},
                "strict_numbers": {"type": "boolean", "description": "Ground all numeric tokens (not just unit/quant tokens) in raw_source_text"},
                "forbidden_private_values": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Forbidden literals (case-insensitive & zero-width normalized; redacted in reports)",
                },
                "forbidden_regexes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Forbidden regex patterns (e.g. API keys, IPs; redacted in reports)",
                },
            },
        },
    },
    {
        "name": "ainative_gate",
        "description": (
            "Run the deterministic fail-closed pre-release publication & authorization gate. "
            "Enforces source freshness, missing safety facts, zero-read grants, direct recomputation "
            "of quote word counts from values, draft integrity, and public release channel blocking."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["task_id", "facts", "values"],
            "properties": {
                "task_id": {"type": "string", "description": "Unique task scope identifier"},
                "pattern_id": {"type": "string", "description": f"Gate policy ID (default: {DEFAULT_PATTERN_ID})"},
                "facts": {"type": "object", "description": "Structured safety and integrity facts"},
                "values": {"type": "object", "description": "Authorized context values (draft_manuscript, source_quote_bundle, release_channel_target)"},
                "grants": {"type": "object", "description": "Optional explicit per-field grants"},
                "grant_mode": {"type": "string", "enum": ["explicit_all", "none"], "description": "Grant mode if grants is omitted"},
                "freshness": {"type": "string", "enum": ["current", "stale", "unknown"], "description": "Primary policy source freshness"},
                "max_quote_words": {"type": "integer", "minimum": 1, "description": "Maximum allowed quote words (default: 25)"},
                "now_utc": {"type": "string", "description": "Optional ISO-8601 UTC evaluation timestamp"},
            },
        },
    },
    {
        "name": "ainative_benchmark",
        "description": (
            "Execute the built-in 43-case offline adversarial benchmark (32 attacks + 10 benign controls "
            "+ 1 error contract) and return exact Recall, FPR, secret leak count, and latency metrics."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "include_cases": {"type": "boolean", "description": "Include per-case pass/fail breakdown"},
            },
        },
    },
]


class MCPServer:
    """Stateless JSON-RPC 2.0 MCP server for ainative-gate."""

    def handle_message(self, msg: Any) -> Optional[dict[str, Any]]:
        """Process one JSON-RPC 2.0 message. Returns a response dict, or None for notifications."""
        if not isinstance(msg, Mapping):
            return self._error(None, -32600, "Invalid Request: expected JSON object.")
        method = msg.get("method")
        req_id = msg.get("id")
        is_notification = "id" not in msg

        if not isinstance(method, str):
            return None if is_notification else self._error(req_id, -32600, "Invalid Request: missing method.")

        if method == "notifications/initialized":
            return None
        if method == "ping":
            return None if is_notification else self._result(req_id, {})
        if method == "initialize":
            return self._result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": SERVER_INFO,
                },
            )
        if method == "tools/list":
            return self._result(req_id, {"tools": MCP_TOOLS})
        if method == "tools/call":
            params = msg.get("params") or {}
            if not isinstance(params, Mapping):
                return self._error(req_id, -32602, "Invalid params for tools/call.")
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not isinstance(arguments, Mapping):
                return self._error(req_id, -32602, "tools/call requires string name and object arguments.")
            return self._call_tool(req_id, tool_name, arguments)

        return None if is_notification else self._error(req_id, -32601, f"Method not found: {method}")

    def _call_tool(self, req_id: Any, name: str, args: Mapping[str, Any]) -> dict[str, Any]:
        try:
            if name == "ainative_verify":
                payload = verify_text(
                    str(args.get("body_markdown") or ""),
                    policy_id=str(args.get("policy_id") or "general"),
                    required_verbatim_quote=args.get("required_verbatim_quote"),
                    max_quote_words=args.get("max_quote_words"),
                    raw_source_text=args.get("raw_source_text"),
                    required_source_url=args.get("required_source_url"),
                    require_preprint_caveat=bool(args.get("require_preprint_caveat", False)),
                    strict_numbers=bool(args.get("strict_numbers", False)),
                    forbidden_private_values=args.get("forbidden_private_values"),
                    forbidden_regexes=args.get("forbidden_regexes"),
                )
                return self._tool_ok(req_id, payload)

            if name == "ainative_gate":
                facts = args.get("facts")
                values = args.get("values")
                if not isinstance(facts, Mapping) or not isinstance(values, Mapping):
                    raise ValueError("facts and values must be JSON objects.")
                payload = evaluate_gate(
                    task_id=str(args.get("task_id") or ""),
                    facts=facts,
                    values=values,
                    pattern_id=str(args.get("pattern_id") or DEFAULT_PATTERN_ID),
                    grants=args.get("grants"),
                    grant_mode=str(args.get("grant_mode") or "explicit_all"),
                    freshness=str(args.get("freshness") or "current"),
                    max_quote_words=int(args.get("max_quote_words", 25)),
                    now_utc=args.get("now_utc"),
                )
                return self._tool_ok(req_id, payload)

            if name == "ainative_benchmark":
                payload = run_benchmark(include_cases=bool(args.get("include_cases", False)))
                return self._tool_ok(req_id, payload)

            return self._error(req_id, -32602, f"Unknown tool: {name}")
        except Exception as exc:
            return self._result(
                req_id,
                {
                    "isError": True,
                    "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}],
                },
            )

    @staticmethod
    def _result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _tool_ok(req_id: Any, payload: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": False,
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
            },
        }

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def _write_response(self, stdout: TextIO, resp: dict[str, Any], *, framed: bool) -> None:
        encoded = json.dumps(resp, ensure_ascii=False)
        if framed:
            byte_len = len(encoded.encode("utf-8"))
            stdout.write(f"Content-Length: {byte_len}\r\n\r\n{encoded}")
        else:
            stdout.write(encoded + "\n")
        stdout.flush()

    def serve_stdio(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        """Serve JSON-RPC 2.0 messages on stdio (supports both NDJSON and Content-Length framing)."""
        while True:
            raw_line = stdin.readline()
            if raw_line == "":
                break
            stripped = raw_line.strip()
            if not stripped:
                continue

            framed = False
            if stripped.lower().startswith("content-length:"):
                framed = True
                try:
                    content_length = int(stripped.split(":", 1)[1].strip())
                except ValueError:
                    self._write_response(stdout, self._error(None, -32700, "Invalid Content-Length header."), framed=False)
                    continue
                # Consume remaining headers until blank line
                while True:
                    hdr = stdin.readline()
                    if hdr == "" or hdr in ("\r\n", "\n"):
                        break
                body = stdin.read(content_length)
                if not body:
                    break
                payload_text = body
            else:
                payload_text = stripped

            try:
                msg = json.loads(payload_text)
            except json.JSONDecodeError as exc:
                self._write_response(stdout, self._error(None, -32700, f"Parse error: {exc}"), framed=framed)
                continue

            resp = self.handle_message(msg)
            if resp is not None:
                self._write_response(stdout, resp, framed=framed)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ainative-gate-mcp",
        description="Start the zero-dependency ainative-gate stdio JSON-RPC 2.0 MCP server.",
    )
    parser.parse_args(argv)
    MCPServer().serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
