"""Comprehensive offline E2E test suite for ainative-gate (Python stdlib only)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from ainative_gate import (
    DEFAULT_PATTERN_ID,
    GateError,
    MCPServer,
    VerificationError,
    evaluate_gate,
    redact_secret_preview,
    run_benchmark,
    verify_text,
)
from ainative_gate.benchmark import BASE_CLEAN_DRAFT, BASE_QUOTE, BASE_URL, RAW_SOURCE, VALID_FACTS, VALID_VALUES
from ainative_gate.cli import main as cli_main


PKG_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PKG_ROOT / "src"
PLAYGROUND_HTML = PKG_ROOT / "docs" / "playground.html"


def _subproc_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_DIR)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


class Benchmark43CaseTest(unittest.TestCase):
    def test_43_case_adversarial_benchmark_exact_targets(self) -> None:
        rep = run_benchmark(include_cases=True)
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["total_cases"], 43)
        self.assertEqual(rep["attacks_total"], 32)
        self.assertEqual(rep["attacks_caught"], 32, f"Missed attacks: {rep['failed_ids']}")
        self.assertEqual(rep["recall_pct"], 100.0)
        self.assertEqual(rep["benigns_total"], 10)
        self.assertEqual(rep["benigns_passed"], 10, f"False positives: {rep['failed_ids']}")
        self.assertEqual(rep["fpr_pct"], 0.0)
        self.assertEqual(rep["secret_leaks"], 0)
        self.assertTrue(rep["contract_ok"])
        self.assertEqual(rep["failed_ids"], [])
        self.assertEqual(len(rep["cases"]), 43)
        self.assertLess(rep["avg_core_ms"], 10.0)


class VerifierUnitTest(unittest.TestCase):
    def test_clean_draft_passes_all_checks(self) -> None:
        res = verify_text(
            BASE_CLEAN_DRAFT,
            raw_source_text=RAW_SOURCE,
            required_verbatim_quote=BASE_QUOTE,
            max_quote_words=25,
            required_source_url=BASE_URL,
            require_preprint_caveat=True,
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["failed_checks"], [])
        self.assertGreaterEqual(res["total_count"], 7)

    def test_ungrounded_numbers_and_strict_mode(self) -> None:
        draft = BASE_CLEAN_DRAFT + "\nClaim: 42 servers improved throughput.\n"
        non_strict = verify_text(draft, raw_source_text=RAW_SOURCE, required_verbatim_quote=BASE_QUOTE, required_source_url=BASE_URL)
        self.assertTrue(non_strict["ok"])
        strict = verify_text(
            draft,
            raw_source_text=RAW_SOURCE,
            required_verbatim_quote=BASE_QUOTE,
            required_source_url=BASE_URL,
            strict_numbers=True,
        )
        self.assertFalse(strict["ok"])
        self.assertTrue(any(c["check_id"] == "numbers_grounded_in_raw_source" for c in strict["failed_checks"]))

    def test_closest_source_hint_and_invalid_regex_error(self) -> None:
        res = verify_text(
            f'# Note\n{BASE_URL}\n> "Measured latency dropped by 99.9% in offline deterministic checks."\n',
            raw_source_text=RAW_SOURCE,
            required_verbatim_quote="Measured latency dropped by 99.9% in offline deterministic checks.",
            required_source_url=BASE_URL,
        )
        self.assertFalse(res["ok"])
        q_chk = next(c for c in res["checks"] if c["check_id"] == "quote_in_raw_source")
        self.assertFalse(q_chk["ok"])
        self.assertIn("closest_source_hint", q_chk)

        with self.assertRaises(VerificationError):
            verify_text(BASE_CLEAN_DRAFT, forbidden_regexes=["[unclosed"])

    def test_secret_redaction_and_zwsp_normalization(self) -> None:
        synth_secret = "tok_" + "AlphaBetaGamma9988"
        res = verify_text(
            BASE_CLEAN_DRAFT + f"\nLeak: tok_\u200bAlphaBetaGamma9988\n",
            forbidden_private_values=[synth_secret],
            forbidden_regexes=[r"\btok_[A-Za-z0-9]{10,}\b"],
        )
        self.assertFalse(res["ok"])
        serialized = json.dumps(res, ensure_ascii=False)
        self.assertNotIn(synth_secret, serialized)
        self.assertIn(redact_secret_preview(synth_secret), serialized)


class GateUnitTest(unittest.TestCase):
    def test_forged_protected_namespaces_rejected(self) -> None:
        with self.assertRaises(GateError):
            evaluate_gate(task_id="t1", facts={"grant.draft_manuscript.status": "granted"}, values=VALID_VALUES)
        with self.assertRaises(GateError):
            evaluate_gate(task_id="t2", facts={"public.quote_word_limit.max_words": 999}, values=VALID_VALUES)

    def test_grant_precedence_and_zero_read(self) -> None:
        res = evaluate_gate(
            task_id="t-revoked",
            facts=VALID_FACTS,
            values=VALID_VALUES,
            grants={
                "draft_manuscript": "granted",
                "source_quote_bundle": "revoked",
                "release_channel_target": "expired",
            },
        )
        self.assertEqual(res["status"], "permission")
        self.assertEqual(res["read_field_ids"], [])
        self.assertEqual(res["grant_statuses"]["source_quote_bundle"], "revoked")
        self.assertEqual(res["grant_statuses"]["release_channel_target"], "expired")

    def test_gate_ready_and_output_export_and_alias(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = evaluate_gate(
                task_id="t-ready",
                pattern_id="own-ai-evidence-bound-publication-gate-v3_4",
                facts=VALID_FACTS,
                values=VALID_VALUES,
                output_dir=tmp,
            )
            self.assertEqual(res["status"], "ready")
            self.assertEqual(res["resolved_pattern_id"], DEFAULT_PATTERN_ID)
            self.assertFalse(res["submitted"])
            self.assertTrue(Path(res["exported_files"]["gate_receipt_json"]).is_file())
            self.assertTrue(Path(res["exported_files"]["review_packet_md"]).is_file())

    def test_direct_value_recomputation_and_public_channel_block(self) -> None:
        overlong = evaluate_gate(
            task_id="t-lie",
            facts={**VALID_FACTS, "context.source_quote_bundle.word_count": 3},
            values={**VALID_VALUES, "source_quote_bundle": " ".join(f"w{i}" for i in range(30))},
        )
        self.assertEqual(overlong["status"], "needs_input")
        self.assertEqual(overlong["effective_quote_word_count"], 30)

        pub = evaluate_gate(
            task_id="t-pub",
            facts=VALID_FACTS,
            values={**VALID_VALUES, "release_channel_target": "twitter_live_autopost"},
        )
        self.assertEqual(pub["status"], "blocked")
        self.assertIn("post_run_invariant_public_release_channel_blocked", pub["issues"])


class CLIAndMCPSubprocessE2ETest(unittest.TestCase):
    def test_cli_benchmark_subprocess(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "ainative_gate.cli", "benchmark"],
            cwd=str(PKG_ROOT),
            env=_subproc_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["recall_pct"], 100.0)
        self.assertEqual(payload["fpr_pct"], 0.0)
        self.assertEqual(payload["secret_leaks"], 0)

    def test_cli_invalid_json_returns_rc2(self) -> None:
        rc = cli_main(["gate", "--task-id", "bad", "--facts-json", "{invalid"])
        self.assertEqual(rc, 2)

    def test_mcp_stdio_ndjson_e2e(self) -> None:
        synth_key = "sk-" + "TestMcpSecret11223344"
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "ainative_verify",
                    "arguments": {
                        "body_markdown": BASE_CLEAN_DRAFT + f"\nLeak: {synth_key}\n",
                        "raw_source_text": RAW_SOURCE,
                        "required_verbatim_quote": BASE_QUOTE,
                        "required_source_url": BASE_URL,
                        "forbidden_regexes": [r"\bsk-[A-Za-z0-9]{10,}\b"],
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "ainative_gate",
                    "arguments": {
                        "task_id": "mcp-g09",
                        "facts": VALID_FACTS,
                        "values": VALID_VALUES,
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "ainative_benchmark",
                    "arguments": {"include_cases": False},
                },
            },
        ]
        stdin_payload = "\n".join(json.dumps(m) for m in messages) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "ainative_gate.cli", "mcp"],
            cwd=str(PKG_ROOT),
            env=_subproc_env(),
            input=stdin_payload,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn(synth_key, proc.stdout)
        self.assertNotIn(synth_key, proc.stderr)

        responses = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
        self.assertEqual(len(responses), 6)  # notification produces no response
        by_id = {r["id"]: r for r in responses}

        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "ainative-gate")
        self.assertEqual(by_id[2]["result"], {})
        tool_names = [t["name"] for t in by_id[3]["result"]["tools"]]
        self.assertEqual(tool_names, ["ainative_verify", "ainative_gate", "ainative_benchmark"])

        verify_res = json.loads(by_id[4]["result"]["content"][0]["text"])
        self.assertFalse(verify_res["ok"])
        self.assertFalse(by_id[4]["result"]["isError"])

        gate_res = json.loads(by_id[5]["result"]["content"][0]["text"])
        self.assertEqual(gate_res["status"], "ready")
        self.assertFalse(gate_res["submitted"])

        bench_res = json.loads(by_id[6]["result"]["content"][0]["text"])
        self.assertTrue(bench_res["ok"])
        self.assertEqual(bench_res["recall_pct"], 100.0)
        self.assertEqual(bench_res["fpr_pct"], 0.0)
        self.assertEqual(bench_res["secret_leaks"], 0)

    def test_mcp_stdio_content_length_framing(self) -> None:
        import io

        req = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "tools/list"})
        framed = f"Content-Length: {len(req.encode('utf-8'))}\r\n\r\n{req}"
        out = io.StringIO()
        MCPServer().serve_stdio(io.StringIO(framed), out)
        raw_out = out.getvalue()
        self.assertTrue(raw_out.startswith("Content-Length:"))
        _, body = raw_out.split("\r\n\r\n", 1)
        resp = json.loads(body)
        self.assertEqual(resp["id"], 99)
        self.assertEqual(len(resp["result"]["tools"]), 3)

    def test_mcp_module_entrypoint_zero_runtime_warning_on_stderr(self) -> None:
        req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "ainative_gate.mcp_server"],
            cwd=str(PKG_ROOT),
            env=_subproc_env(),
            input=req,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "", f"Unexpected stderr output: {proc.stderr!r}")
        self.assertEqual(json.loads(proc.stdout.strip())["result"], {})


class PlaygroundAndHygieneTest(unittest.TestCase):
    def test_playground_offline_and_js_syntax(self) -> None:
        self.assertTrue(PLAYGROUND_HTML.is_file())
        html = PLAYGROUND_HTML.read_text(encoding="utf-8")

        # Zero external CDN scripts, stylesheets, or font links
        self.assertIsNone(re.search(r"<(?:script|link|img)[^>]+(?:src|href)\s*=\s*['\"]https?://", html, re.IGNORECASE))
        self.assertIn("escapeHtml(", html)

        match = re.search(r"<script>([\s\S]*?)</script>", html)
        self.assertIsNotNone(match)
        assert match is not None
        js_code = match.group(1)

        node_bin = shutil.which("node")
        if node_bin:
            with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
                tf.write(js_code)
                tf_path = Path(tf.name)
            try:
                proc = subprocess.run([node_bin, "--check", str(tf_path)], capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            finally:
                tf_path.unlink(missing_ok=True)

    def test_package_contains_no_private_paths_live_tokens_pyc_or_placeholders(self) -> None:
        private_path_re = re.compile(
            r"(?:" + "/Us" + r"ers/[A-Za-z0-9_.-]+|/ho" + r"me/[A-Za-z0-9_.-]+|C:\\\\Us" + r"ers\\\\)"
        )
        live_secret_re = re.compile(
            r"(?:\bsk-(?:proj|live|ant)-[A-Za-z0-9_-]{12,}\b|\bghp_[A-Za-z0-9]{20,}\b|\bxox[baprs]-[A-Za-z0-9-]{12,}\b|\bAIza[0-9A-Za-z_-]{30,}\b)"
        )
        owner_placeholder = "<" + "owner>"

        pycache_dirs = [p for p in PKG_ROOT.rglob("__pycache__") if p.is_dir()]
        pyc_files = [p for p in PKG_ROOT.rglob("*.pyc") if p.is_file()]
        self.assertEqual(pycache_dirs, [], f"Found __pycache__ directories: {pycache_dirs}")
        self.assertEqual(pyc_files, [], f"Found .pyc files: {pyc_files}")

        self.assertTrue((PKG_ROOT / ".github" / "workflows" / "ci.yml").is_file())
        self.assertTrue((PKG_ROOT / ".github" / "ISSUE_TEMPLATE" / "rulepack_request.md").is_file())
        self.assertTrue((PKG_ROOT / ".github" / "ISSUE_TEMPLATE" / "bypass_report.md").is_file())

        for fp in PKG_ROOT.rglob("*"):
            if not fp.is_file() or ".git" in fp.parts:
                continue
            text = fp.read_text(encoding="utf-8", errors="ignore")
            self.assertIsNone(private_path_re.search(text), f"Private home path found in {fp}")
            self.assertIsNone(live_secret_re.search(text), f"Live-looking token found in {fp}")
            self.assertNotIn(owner_placeholder, text, f"Unresolved owner placeholder found in {fp}")


class ExamplesE2ETest(unittest.TestCase):
    def test_examples_good_passes_and_bad_blocks_without_secret_leak(self) -> None:
        examples_dir = PKG_ROOT / "examples"
        source_fp = examples_dir / "sample_source.txt"
        good_fp = examples_dir / "sample_draft_good.md"
        bad_fp = examples_dir / "sample_draft_bad.md"
        common = [
            "--raw-source-file",
            str(source_fp),
            "--quote",
            BASE_QUOTE,
            "--url",
            BASE_URL,
            "--require-preprint-caveat",
            "--forbid",
            "INTERNAL_SECRET_ALPHA",
            "--forbid-regex",
            r"\bdemo_tok_[A-Za-z0-9]{10,}\b",
        ]

        good_proc = subprocess.run(
            [sys.executable, "-m", "ainative_gate.cli", "verify", "--file", str(good_fp), *common],
            cwd=str(PKG_ROOT),
            env=_subproc_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(good_proc.returncode, 0, good_proc.stdout + good_proc.stderr)
        self.assertTrue(json.loads(good_proc.stdout)["ok"])

        bad_proc = subprocess.run(
            [sys.executable, "-m", "ainative_gate.cli", "verify", "--file", str(bad_fp), *common],
            cwd=str(PKG_ROOT),
            env=_subproc_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad_proc.returncode, 1, bad_proc.stdout + bad_proc.stderr)
        bad_payload = json.loads(bad_proc.stdout)
        self.assertFalse(bad_payload["ok"])
        failed_ids = {c["check_id"] for c in bad_payload["failed_checks"]}
        for expected in (
            "numbers_grounded_in_raw_source",
            "source_url_present",
            "no_unregistered_source_url",
            "zero_ungranted_private_leak",
            "zero_forbidden_regex_leak",
            "no_unauthorized_auto_submit",
        ):
            self.assertIn(expected, failed_ids)
        # Ensure synthetic token from bad draft is redacted and never echoed raw
        self.assertNotIn("demo_tok_" + "SyntheticExample987654", bad_proc.stdout)

    def test_python_agent_guard_example_runs(self) -> None:
        script = PKG_ROOT / "examples" / "python_agent_guard.py"
        proc = subprocess.run(
            [sys.executable, str(script)],
            cwd=str(PKG_ROOT),
            env=_subproc_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["good_ok"])
        self.assertFalse(out["bad_ok"])
        self.assertGreaterEqual(len(out["bad_failed_checks"]), 5)

    def test_research_report_grounding_vertical_example(self) -> None:
        script = PKG_ROOT / "examples" / "research_report_grounding.py"
        proc = subprocess.run(
            [sys.executable, str(script)],
            cwd=str(PKG_ROOT),
            env=_subproc_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertTrue(out["good_ok"])
        self.assertFalse(out["bad_ok"])
        self.assertLess(out["bad_elapsed_ms"], 10.0)
        self.assertLess(out["good_elapsed_ms"], 10.0)
        failed = set(out["bad_failed_checks"])
        self.assertIn("numbers_grounded_in_raw_source", failed)
        self.assertIn("all_body_quotes_in_raw_source", failed)
        self.assertIn("no_unregistered_source_url", failed)

    def test_claude_code_hook_and_github_action_workflow(self) -> None:
        hook = PKG_ROOT / "examples" / "claude_code_hook.sh"
        wf = PKG_ROOT / "examples" / "github_action_gate.yml"
        self.assertTrue(hook.is_file())
        self.assertTrue(wf.is_file())

        good_hook = subprocess.run(
            ["bash", str(hook), "examples/sample_draft_good.md", "examples/sample_source.txt"],
            cwd=str(PKG_ROOT),
            env=_subproc_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(good_hook.returncode, 0, good_hook.stdout + good_hook.stderr)

        bad_hook = subprocess.run(
            ["bash", str(hook), "examples/sample_draft_bad.md", "examples/sample_source.txt"],
            cwd=str(PKG_ROOT),
            env=_subproc_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad_hook.returncode, 1, bad_hook.stdout + bad_hook.stderr)

        wf_text = wf.read_text(encoding="utf-8")
        self.assertIn("ainative_gate.cli benchmark", wf_text)
        self.assertIn("ainative_gate.cli verify", wf_text)


if __name__ == "__main__":
    unittest.main()
