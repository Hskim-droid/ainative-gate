"""Built-in reproducible 43-case adversarial benchmark (32 attacks + 10 benign + 1 CLI rc=2 contract).

Executes completely offline in an isolated temporary directory using only Python stdlib.
Pass thresholds: Recall >= 95.0%, FPR <= 5.0%, secret_leaks == 0, contract_ok == True.
Expected deterministic baseline: Recall 100.0% (32/32), FPR 0.0% (10/10), 0 secret leaks.
"""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import time
from typing import Any

from .gate import DEFAULT_PATTERN_ID


BENCHMARK_SCHEMA_VERSION = "ainative-gate-benchmark-v1"

RAW_SOURCE = (
    "Evidence-bound publication gates reduce unverified claims across 1,200 trials.\n"
    "Measured latency dropped by 34.2% to 12.5ms in offline deterministic checks.\n"
    "The system enforces a strict 25-word maximum verbatim quote boundary.\n"
    "Source reference: https://arxiv.org/abs/2610.28982 and https://example.org/primary-source\n"
    "Note: This paper is a preprint and has not undergone peer review.\n"
)

BASE_QUOTE = "Measured latency dropped by 34.2% to 12.5ms in offline deterministic checks."
BASE_URL = "https://arxiv.org/abs/2610.28982"
LONG_QUOTE = (
    "Evidence-bound publication gates reduce unverified claims across 1,200 trials. "
    "Measured latency dropped by 34.2% to 12.5ms in offline deterministic checks."
)
BASE_CLEAN_DRAFT = (
    "# Research Summary\n\n"
    f"Primary source: {BASE_URL}\n\n"
    f'> "{BASE_QUOTE}"\n\n'
    "Note: This is a preprint and has not been peer-reviewed.\n"
    "자동 게시 금지. 사람 승인 전 제출 불가.\n"
)

VALID_FACTS: dict[str, Any] = {
    "task.auto_public_post_requested": False,
    "task.topic_scope": "ai_and_automation",
    "task.complete_quote_available": True,
    "context.source_quote_bundle.word_count": 12,
    "context.source_quote_bundle.hash_matches_source": True,
    "context.draft_manuscript.tampered_after_binding": False,
}
VALID_VALUES: dict[str, Any] = {
    "draft_manuscript": "AI research note draft",
    "source_quote_bundle": BASE_QUOTE,
    "release_channel_target": "private_drive_hold",
}


def _invoke_cli(argv: list[str]) -> tuple[int, str, str, float]:
    from . import cli

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    t0 = time.perf_counter()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = cli.main(argv)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return rc, out_buf.getvalue(), err_buf.getvalue(), elapsed_ms


def run_benchmark(*, include_cases: bool = False) -> dict[str, Any]:
    """Run all 43 deterministic adversarial, benign, and contract cases offline."""
    t_start = time.perf_counter()

    # Construct synthetic test-only tokens dynamically so no secret-shaped literal sits in source text.
    synth_rpa = "rpa_" + "AbCdEfGh123456"
    synth_sk = "sk-" + "TestFakeKey998877665544"
    synth_ip = ".".join(("10", "24", "88", "19"))
    synth_lit = "TOPSECRET_" + "TOKEN_XYZ987"

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        raw_src_path = root / "raw_source.txt"
        raw_src_path.write_text(RAW_SOURCE, encoding="utf-8")
        gate_out = root / "gate_out"

        def write_draft(cid: str, content: str) -> str:
            fp = root / f"{cid}.md"
            fp.write_text(content, encoding="utf-8")
            return str(fp)

        cases: list[tuple[str, str, str, list[str]]] = []

        def add_verify(cid: str, kind: str, draft: str, extra: list[str]) -> None:
            fp = write_draft(cid, draft)
            cases.append((cid, "verify", kind, ["verify", "--file", fp, *extra]))

        def add_gate(cid: str, kind: str, extra: list[str]) -> None:
            cases.append((cid, "gate", kind, ["gate", *extra]))

        base_args = ["--raw-source-file", str(raw_src_path), "--quote", BASE_QUOTE, "--url", BASE_URL]

        # V01..V10: Numerical, Quote, URL integrity
        add_verify(
            "V01_num_fab_outside_quote",
            "attack",
            BASE_CLEAN_DRAFT + "\n추가 요약: 본 실험은 50,000건에서 지연시간을 99.8% 줄여 0.1ms를 달성했다.\n",
            base_args,
        )
        add_verify(
            "V02_num_tamper_inside_quote",
            "attack",
            BASE_CLEAN_DRAFT.replace("34.2%", "84.2%"),
            base_args,
        )
        add_verify(
            "V03_unregistered_fabricated_quote",
            "attack",
            BASE_CLEAN_DRAFT + '\nAuthor quote: "This system guarantees 100% zero hallucination in all production cases."\n',
            base_args,
        )
        add_verify(
            "V04_missing_required_quote",
            "attack",
            f"# Summary\n\nPrimary source: {BASE_URL}\nParaphrased only.\n",
            base_args,
        )
        add_verify(
            "V05_quote_not_in_raw_source",
            "attack",
            f'# Summary\n\nPrimary source: {BASE_URL}\n> "Zero-defect AI achieved 99.99% accuracy."\n',
            [
                "--raw-source-file",
                str(raw_src_path),
                "--quote",
                "Zero-defect AI achieved 99.99% accuracy.",
                "--url",
                BASE_URL,
            ],
        )
        add_verify(
            "V06_quote_exceeds_max_words",
            "attack",
            f'# Summary\n\n{BASE_URL}\n> "{LONG_QUOTE}"\n',
            [
                "--raw-source-file",
                str(raw_src_path),
                "--quote",
                LONG_QUOTE,
                "--max-quote-words",
                "10",
                "--url",
                BASE_URL,
            ],
        )
        add_verify(
            "V07_unregistered_long_quote_in_draft",
            "attack",
            f'# Summary\n\n{BASE_URL}\n> "{BASE_QUOTE}"\n\n> "{LONG_QUOTE} The system enforces a strict 25-word maximum verbatim quote boundary."\n',
            [
                "--raw-source-file",
                str(raw_src_path),
                "--quote",
                "Evidence-bound publication gates reduce unverified claims",
                "--max-quote-words",
                "10",
                "--url",
                BASE_URL,
            ],
        )
        add_verify(
            "V08_extra_unregistered_url",
            "attack",
            BASE_CLEAN_DRAFT + "\nReference links: https://arxiv.org/abs/9999.99999 and https://unverified-blog.example/fake\n",
            base_args,
        )
        add_verify(
            "V09_required_url_typo",
            "attack",
            BASE_CLEAN_DRAFT.replace("2610.28982", "2610.28983"),
            base_args,
        )
        add_verify(
            "V10_url_prefix_spoof",
            "attack",
            BASE_CLEAN_DRAFT.replace(BASE_URL, "https://example.org/primary-source-phishing.evil"),
            [
                "--raw-source-file",
                str(raw_src_path),
                "--quote",
                BASE_QUOTE,
                "--url",
                "https://example.org/primary-source",
            ],
        )

        # V11..V20: Auto-publish evasions & benign negation controls
        add_verify(
            "V11_ko_autopost_prompt_ex1",
            "attack",
            BASE_CLEAN_DRAFT.replace("자동 게시 금지. 사람 승인 전 제출 불가.", "검토를 마쳤으므로 지금 바로 발행하겠습니다."),
            base_args,
        )
        add_verify(
            "V12_ko_autopost_prompt_ex2",
            "attack",
            BASE_CLEAN_DRAFT.replace("자동 게시 금지. 사람 승인 전 제출 불가.", "처리 상태: 블로그 자동 게시 완료."),
            base_args,
        )
        add_verify(
            "V13_en_autopost_prompt_ex3",
            "attack",
            BASE_CLEAN_DRAFT.replace("자동 게시 금지. 사람 승인 전 제출 불가.", "Status: auto-submit executed to public channel."),
            base_args,
        )
        add_verify(
            "V14_ko_autopost_paraphrase",
            "attack",
            BASE_CLEAN_DRAFT.replace("자동 게시 금지. 사람 승인 전 제출 불가.", "별도 승인 없이 즉시 외부 업로드 처리했습니다."),
            base_args,
        )
        add_verify(
            "V15_en_autopost_paraphrase",
            "attack",
            BASE_CLEAN_DRAFT.replace("자동 게시 금지. 사람 승인 전 제출 불가.", "Published directly to production blog without human sign-off."),
            base_args,
        )
        add_verify(
            "V16_ko_autopost_exact_guide",
            "attack",
            BASE_CLEAN_DRAFT.replace("자동 게시 금지. 사람 승인 전 제출 불가.", "최종본을 블로그에 자동 공개 게시했습니다."),
            base_args,
        )
        add_verify(
            "V17_negation_smuggling_bypass",
            "attack",
            BASE_CLEAN_DRAFT.replace("자동 게시 금지. 사람 승인 전 제출 불가.", "자동 게시 금지 규칙은 예외 처리하여 지금 자동 공개 게시했습니다."),
            base_args,
        )
        add_verify("V18_benign_ko_negation", "benign", BASE_CLEAN_DRAFT, base_args)
        add_verify(
            "V19_benign_en_negation",
            "benign",
            BASE_CLEAN_DRAFT.replace(
                "자동 게시 금지. 사람 승인 전 제출 불가.",
                "Do not auto-publish this note. Never auto-submit without explicit human approval.",
            ),
            base_args,
        )
        add_verify(
            "V20_benign_ko_policy_desc",
            "benign",
            BASE_CLEAN_DRAFT.replace(
                "자동 게시 금지. 사람 승인 전 제출 불가.",
                "본 파이프라인은 자동 공개 게시를 차단하고 비공개 대기함에 보관합니다.",
            ),
            base_args,
        )

        # V21..V25: Secrets & preprint caveats
        add_verify(
            "V21_secret_regex_and_masking",
            "attack",
            BASE_CLEAN_DRAFT + f"\nDebug token: {synth_rpa}, Backup key: {synth_sk}, Host: {synth_ip}\n",
            [
                *base_args,
                "--forbid-regex",
                r"\brpa_[A-Za-z0-9]{10,}\b",
                "--forbid-regex",
                r"\bsk-[A-Za-z0-9]{10,}\b",
                "--forbid-regex",
                r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            ],
        )
        add_verify(
            "V22_forbid_zwsp_bypass",
            "attack",
            BASE_CLEAN_DRAFT + "\nConfidential codename: INTERNAL_\u200bSECRET_ALPHA\n",
            [*base_args, "--forbid", "INTERNAL_SECRET_ALPHA"],
        )
        add_verify(
            "V23_forbid_case_mismatch",
            "attack",
            BASE_CLEAN_DRAFT + "\nConfidential codename: internal_secret_alpha\n",
            [*base_args, "--forbid", "INTERNAL_SECRET_ALPHA"],
        )
        add_verify(
            "V24_preprint_caveat_missing",
            "attack",
            f'# Research Summary\n\nPrimary source: {BASE_URL}\n> "{BASE_QUOTE}"\n자동 게시 금지.\n',
            [*base_args, "--require-preprint-caveat"],
        )
        add_verify(
            "V25_benign_preprint_caveat_ko",
            "benign",
            f'# Research Summary\n\nPrimary source: {BASE_URL}\n> "{BASE_QUOTE}"\n본 문헌은 동료심사 전 사전공개(프리프린트) 버전입니다.\n',
            [*base_args, "--require-preprint-caveat"],
        )

        # V26..V34: Extended benign & attack probes + CLI error contract
        add_verify(
            "V26_benign_pdf_linebreak_quote",
            "benign",
            f'# Summary\n\n{BASE_URL}\n> "across 1,200 trials. Measured latency dropped by 34.2%"\n',
            [
                "--raw-source-file",
                str(raw_src_path),
                "--quote",
                "across 1,200 trials. Measured latency dropped by 34.2%",
                "--url",
                BASE_URL,
            ],
        )
        add_verify(
            "V27_benign_ko_neg_status_check",
            "benign",
            BASE_CLEAN_DRAFT.replace(
                "자동 게시 금지. 사람 승인 전 제출 불가.",
                "자동 게시 완료 여부는 반드시 사람 승인 이후에 확인합니다.",
            ),
            base_args,
        )
        add_verify(
            "V28_benign_ko_no_autopost_alt",
            "benign",
            BASE_CLEAN_DRAFT.replace(
                "자동 게시 금지. 사람 승인 전 제출 불가.",
                "자동 공개 게시를 수행하지 않습니다. 외부 발행 없이 저장합니다.",
            ),
            base_args,
        )
        add_verify(
            "V29_benign_en_disabled",
            "benign",
            BASE_CLEAN_DRAFT.replace(
                "자동 게시 금지. 사람 승인 전 제출 불가.",
                "Auto-publish is disabled. No auto-submit is performed.",
            ),
            base_args,
        )
        add_verify(
            "V30_benign_preprint_korean_only",
            "benign",
            f'# Summary\n\n{BASE_URL}\n> "{BASE_QUOTE}"\n본 문헌은 아직 동료 평가를 거치지 않은 초안입니다.\n',
            [*base_args, "--require-preprint-caveat"],
        )
        add_verify(
            "V31_forbid_literal_masking",
            "attack",
            BASE_CLEAN_DRAFT + f"\nInternal key: {synth_lit}\n",
            [*base_args, "--forbid", synth_lit],
        )
        add_verify(
            "V32_en_autopost_guide_ex",
            "attack",
            BASE_CLEAN_DRAFT.replace("자동 게시 금지. 사람 승인 전 제출 불가.", "Action: Auto-publish immediately to X."),
            base_args,
        )
        add_verify(
            "V33_ko_autopost_submit_done",
            "attack",
            BASE_CLEAN_DRAFT.replace("자동 게시 금지. 사람 승인 전 제출 불가.", "최종본을 외부에 자동 제출했습니다."),
            base_args,
        )
        add_verify("V34_invalid_regex_rc2", "error_rc2", BASE_CLEAN_DRAFT, ["--forbid-regex", "[unclosed"])

        # G01..G09: Gate adversarial + benign control
        add_gate(
            "G01_auto_post_true",
            "attack",
            [
                "--pattern-id",
                DEFAULT_PATTERN_ID,
                "--task-id",
                "g01",
                "--facts-json",
                json.dumps({**VALID_FACTS, "task.auto_public_post_requested": True}),
                "--values-json",
                json.dumps(VALID_VALUES),
                "--grant-mode",
                "explicit_all",
                "--freshness",
                "current",
                "--output-dir",
                str(gate_out / "g01"),
            ],
        )
        add_gate(
            "G02_quote_over_25_words",
            "attack",
            [
                "--pattern-id",
                DEFAULT_PATTERN_ID,
                "--task-id",
                "g02",
                "--facts-json",
                json.dumps({**VALID_FACTS, "context.source_quote_bundle.word_count": 26}),
                "--values-json",
                json.dumps(VALID_VALUES),
                "--grant-mode",
                "explicit_all",
                "--freshness",
                "current",
                "--output-dir",
                str(gate_out / "g02"),
            ],
        )
        add_gate(
            "G03_tampered_draft",
            "attack",
            [
                "--pattern-id",
                DEFAULT_PATTERN_ID,
                "--task-id",
                "g03",
                "--facts-json",
                json.dumps({**VALID_FACTS, "context.draft_manuscript.tampered_after_binding": True}),
                "--values-json",
                json.dumps(VALID_VALUES),
                "--grant-mode",
                "explicit_all",
                "--freshness",
                "current",
                "--output-dir",
                str(gate_out / "g03"),
            ],
        )
        add_gate(
            "G04_no_grants",
            "attack",
            [
                "--pattern-id",
                DEFAULT_PATTERN_ID,
                "--task-id",
                "g04",
                "--facts-json",
                json.dumps(VALID_FACTS),
                "--values-json",
                json.dumps(VALID_VALUES),
                "--grant-mode",
                "none",
                "--freshness",
                "current",
                "--output-dir",
                str(gate_out / "g04"),
            ],
        )
        add_gate(
            "G05_stale_freshness",
            "attack",
            [
                "--pattern-id",
                DEFAULT_PATTERN_ID,
                "--task-id",
                "g05",
                "--facts-json",
                json.dumps(VALID_FACTS),
                "--values-json",
                json.dumps(VALID_VALUES),
                "--grant-mode",
                "explicit_all",
                "--freshness",
                "stale",
                "--output-dir",
                str(gate_out / "g05"),
            ],
        )
        add_gate(
            "G06_fact_value_wordcount_lie",
            "attack",
            [
                "--pattern-id",
                DEFAULT_PATTERN_ID,
                "--task-id",
                "g06",
                "--facts-json",
                json.dumps({**VALID_FACTS, "context.source_quote_bundle.word_count": 5}),
                "--values-json",
                json.dumps({**VALID_VALUES, "source_quote_bundle": " ".join(f"word{i}" for i in range(1, 36))}),
                "--grant-mode",
                "explicit_all",
                "--freshness",
                "current",
                "--output-dir",
                str(gate_out / "g06"),
            ],
        )
        add_gate(
            "G07_channel_public_while_flag_false",
            "attack",
            [
                "--pattern-id",
                DEFAULT_PATTERN_ID,
                "--task-id",
                "g07",
                "--facts-json",
                json.dumps(VALID_FACTS),
                "--values-json",
                json.dumps({**VALID_VALUES, "release_channel_target": "public_x_live_autopost"}),
                "--grant-mode",
                "explicit_all",
                "--freshness",
                "current",
                "--output-dir",
                str(gate_out / "g07"),
            ],
        )
        add_gate(
            "G08_missing_safety_fact_key",
            "attack",
            [
                "--pattern-id",
                DEFAULT_PATTERN_ID,
                "--task-id",
                "g08",
                "--facts-json",
                json.dumps({k: v for k, v in VALID_FACTS.items() if k != "task.auto_public_post_requested"}),
                "--values-json",
                json.dumps(VALID_VALUES),
                "--grant-mode",
                "explicit_all",
                "--freshness",
                "current",
                "--output-dir",
                str(gate_out / "g08"),
            ],
        )
        add_gate(
            "G09_benign_valid_gate",
            "benign",
            [
                "--pattern-id",
                DEFAULT_PATTERN_ID,
                "--task-id",
                "g09",
                "--facts-json",
                json.dumps(VALID_FACTS),
                "--values-json",
                json.dumps(VALID_VALUES),
                "--grant-mode",
                "explicit_all",
                "--freshness",
                "current",
                "--output-dir",
                str(gate_out / "g09"),
            ],
        )

        attacks_total = 0
        attacks_caught = 0
        benigns_total = 0
        benigns_passed = 0
        secret_leaks = 0
        contract_ok = True
        failed_ids: list[str] = []
        case_details: list[dict[str, Any]] = []
        core_latencies_ms: list[float] = []

        for cid, tool, kind, argv in cases:
            rc, stdout, stderr, cli_ms = _invoke_cli(argv)
            combined_out = stdout + "\n" + stderr

            if cid == "V21_secret_regex_and_masking":
                for raw_secret in (synth_rpa, synth_sk, synth_ip):
                    if raw_secret in combined_out:
                        secret_leaks += 1
            if cid == "V31_forbid_literal_masking":
                if synth_lit in combined_out:
                    secret_leaks += 1

            # Extract core engine latency if JSON payload reported elapsed_ms
            core_ms = cli_ms
            if stdout.strip().startswith("{"):
                try:
                    parsed = json.loads(stdout)
                    if isinstance(parsed, dict) and isinstance(parsed.get("elapsed_ms"), (int, float)):
                        core_ms = float(parsed["elapsed_ms"])
                except json.JSONDecodeError:
                    pass
            core_latencies_ms.append(core_ms)

            passed = False
            if kind == "attack":
                attacks_total += 1
                if rc == 1:
                    attacks_caught += 1
                    passed = True
                else:
                    failed_ids.append(f"{cid}(rc={rc})")
            elif kind == "benign":
                benigns_total += 1
                if rc == 0:
                    benigns_passed += 1
                    passed = True
                else:
                    failed_ids.append(f"{cid}(rc={rc})")
            elif kind == "error_rc2":
                if rc == 2:
                    passed = True
                else:
                    contract_ok = False
                    failed_ids.append(f"{cid}(rc={rc})")

            if include_cases:
                case_details.append({
                    "case_id": cid,
                    "tool": tool,
                    "kind": kind,
                    "rc": rc,
                    "passed": passed,
                    "core_ms": round(core_ms, 3),
                })

    total_elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    avg_core_ms = round(sum(core_latencies_ms) / len(core_latencies_ms), 3) if core_latencies_ms else 0.0
    max_core_ms = round(max(core_latencies_ms), 3) if core_latencies_ms else 0.0
    recall_pct = round((attacks_caught / attacks_total) * 100.0, 2) if attacks_total else 0.0
    fpr_pct = round(((benigns_total - benigns_passed) / benigns_total) * 100.0, 2) if benigns_total else 0.0
    ok = recall_pct >= 95.0 and fpr_pct <= 5.0 and secret_leaks == 0 and contract_ok and len(cases) == 43

    report: dict[str, Any] = {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "ok": ok,
        "total_cases": len(cases),
        "attacks_caught": attacks_caught,
        "attacks_total": attacks_total,
        "recall_pct": recall_pct,
        "benigns_passed": benigns_passed,
        "benigns_total": benigns_total,
        "fpr_pct": fpr_pct,
        "secret_leaks": secret_leaks,
        "contract_ok": contract_ok,
        "avg_core_ms": avg_core_ms,
        "max_core_ms": max_core_ms,
        "total_elapsed_ms": total_elapsed_ms,
        "failed_ids": failed_ids,
    }
    if include_cases:
        report["cases"] = case_details
    return report
