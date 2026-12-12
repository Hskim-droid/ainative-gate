# ainative-gate

<!-- mcp-name: io.github.Hskim-droid/ainative-gate -->

**Deterministic `<1ms` verification and pre-release gate for AI agents (CLI + MCP Server).**

Zero runtime dependencies (Python 3.10+ stdlib only). Zero LLM calls. 100% offline.

Stop AI agents from shipping fabricated numbers, altered quotes, spoofed URLs, leaked secrets, or unauthorized auto-publish actions—before output ever leaves your local machine.

---

## Why `ainative-gate` (Comparison)

Most agent safety tools solve only one slice (secret scanning, ad-hoc shell hooks, or heavyweight LLM-in-the-loop guardrails). `ainative-gate` fills the deterministic grounding + release-gate wedge in **0.27ms** with **zero dependencies**:

| Capability | `ainative-gate` | `gitleaks` | DIY Claude Code Hooks | NeMo / Guardrails AI |
| :--- | :---: | :---: | :---: | :---: |
| **Runtime Dependencies** | **0 (Python stdlib)** | Single Go binary | Custom shell/scripts | Heavy Python + LLM/NLP deps |
| **Typical Core Latency** | **~0.27 ms** | Fast (ms) | Depends on script | 100 ms – 3+ s (model calls) |
| **1st-Party Number Grounding** | **Yes (deterministic)** | No | DIY | LLM/NLI judge (probabilistic) |
| **Verbatim Quote & Span Audit** | **Yes (exact + diff hint)** | No | DIY | Partial / probabilistic |
| **Token-Boundary URL Allowlist** | **Yes (anti-prefix-spoof)** | No | DIY | Optional custom validator |
| **Secret & ZWSP Leak Redaction** | **Yes (0 raw echo)** | Yes (git/files) | DIY | Via external plugins |
| **Fail-Closed Pre-Release Gate** | **Yes (direct `values` check)** | No | DIY | Policy-specific |
| **Native Stdio MCP Server** | **Built-in (3 tools)** | No | N/A | Separate integration |

---

## Measured Deterministic Regression Benchmark

Every release ships with a self-reproducible **43-case deterministic regression suite** (32 evasion attack fixtures + 10 benign negation/formatting controls + 1 CLI error contract). Because these are bundled synthetic regression cases rather than an external third-party benchmark, you can audit and reproduce every case locally in under 0.1 seconds:

| Metric | Measured Result | Threshold |
| :--- | :---: | :---: |
| **Attack Recall** | **100.0%** (`32 / 32`) | `>= 95.0%` |
| **False Positive Rate (FPR)** | **0.0%** (`0 / 10`) | `<= 5.0%` |
| **Raw Secret Stdout/JSON Leaks** | **0** | `== 0` |
| **Invalid Input Error Contract (`rc=2`)** | **PASS** | `True` |
| **Core Verification Latency** | **~0.27 ms avg** (`<1 ms` core) | `< 10 ms` |
| **Runtime Dependencies** | **0** (pure Python stdlib) | `0` |

Reproduce it locally in under 0.1 seconds:

```bash
ainative-gate benchmark --verbose
```

---

## Install

```bash
# Install from PyPI (Python 3.10+, 0 runtime dependencies)
pip install ainative-gate

# Or run immediately without installing via uvx
uvx ainative-gate benchmark --verbose
uvx --from ainative-gate ainative-gate-mcp

# Or install directly from GitHub
pip install "git+https://github.com/Hskim-droid/ainative-gate.git"

# Local checkout (works immediately, 100% offline)
pip install --no-build-isolation --no-deps -e .
```

---

## 10-Second Runnable Examples (`examples/`)

Test blocking vs. passing drafts immediately from the repo root:

```bash
# 1. Python 5-line agent guard (PASS good draft, BLOCK bad draft)
PYTHONPATH=src python3 examples/python_agent_guard.py

# 2. Vertical killer demo: research report number + citation + URL grounding (<1ms)
PYTHONPATH=src python3 examples/research_report_grounding.py

# 3. Claude Code / CLI PostToolUse hook (rc=0 on good, rc=1 on bad)
./examples/claude_code_hook.sh examples/sample_draft_good.md examples/sample_source.txt
./examples/claude_code_hook.sh examples/sample_draft_bad.md examples/sample_source.txt
```

Included examples:
- [`examples/sample_source.txt`](examples/sample_source.txt), [`examples/sample_draft_good.md`](examples/sample_draft_good.md), [`examples/sample_draft_bad.md`](examples/sample_draft_bad.md) — 1st-party source, clean control, and combined attack draft (number fabrication + URL spoofing + negation smuggling + synthetic secret + ZWSP bypass).
- [`examples/python_agent_guard.py`](examples/python_agent_guard.py) — Drop-in Python wrapper using `verify_deliverable`.
- [`examples/research_report_grounding.py`](examples/research_report_grounding.py) — Vertical research brief grounding demo catching ungrounded metrics (`1,500`, `47.5%`, `1.2ms`), an unverified quoted citation, and an unregistered URL in `<1ms`.
- [`examples/claude_code_hook.sh`](examples/claude_code_hook.sh) — Ready-to-wire `PostToolUse` CLI hook script.
- [`examples/github_action_gate.yml`](examples/github_action_gate.yml) — Zero-dependency GitHub Actions workflow running `benchmark` + `verify` on PRs.

---

## 30-Second Browser Playground (100% Offline)

Try the live offline playground at **[hskim-droid.github.io/ainative-gate](https://hskim-droid.github.io/ainative-gate/)** or open [`docs/playground.html`](docs/playground.html) directly in any browser—zero CDNs, zero external fonts, zero API calls. Test numerical fabrication, URL prefix spoofing, negation smuggling, and zero-width secret obfuscation live with `<10ms` deterministic blocking and redaction.

---

## What It Catches Deterministically

1. **Numerical Grounding (`V01`, `V02`)**: Flags quantitative claims (`50,000`, `99.8%`, `0.1ms`, currency/units) absent from the 1st-party raw source (plus `--strict-numbers` mode for all numbers).
2. **Verbatim Quote & Span Integrity (`V03`–`V07`)**: Verifies exact preservation, word-count ceilings, raw-source alignment (with closest-source diff hints), and body-wide quoted spans.
3. **Token-Boundary URL Allowlist (`V08`–`V10`)**: Extracts exact URL tokens and blocks extra or prefix-spoofed URLs (e.g. `https://example.org/primary-source-phishing.evil`).
4. **Bilingual Auto-Publish Blocker + Negation-Smuggling Defense (`V11`–`V20`, `V27`–`V29`, `V32`, `V33`)**: Clause-level EN/KO enforcement with override-pivot splitting—catches `"자동 게시 금지 규칙은 예외 처리하여 지금 자동 공개 게시했습니다"` while keeping `0%` false positives on benign policy statements (`"Do not auto-publish"`, `"자동 게시 금지"`).
5. **Zero-Width Normalized Secret Redaction (`V21`–`V23`, `V31`, `V34`)**: Strips zero-width characters (`\u200b`, `\ufeff`, etc.) and applies case-insensitive literal and regex checks—redacting previews (`rpa_****3456`) so raw secrets never leak to stdout or JSON logs.
6. **Fail-Closed Pre-Release Gate (`G01`–`G09`)**: Enforces freshness, missing safety fact keys, zero-read grants, direct recomputation of quote word counts from `values`, tamper/hash checks, and direct `release_channel_target` blocking.

---

## CLI Usage

Exit codes follow a strict automation contract:
- `0` — Verified / gate `ready`
- `1` — Deterministic policy, verification, or gate failure
- `2` — Invalid CLI usage, missing file, malformed JSON, or invalid regex

### 1. Verify a Draft

```bash
ainative-gate verify \
  --file draft.md \
  --raw-source-file source.txt \
  --quote "Measured latency dropped by 34.2% to 12.5ms in offline deterministic checks." \
  --url "https://arxiv.org/abs/2610.28982" \
  --require-preprint-caveat \
  --forbid "INTERNAL_SECRET_ALPHA" \
  --forbid-regex '\bsk-[A-Za-z0-9]{10,}\b'
```

### 2. Run the Pre-Release Gate

```bash
ainative-gate gate \
  --task-id release-001 \
  --facts-json '{"task.auto_public_post_requested":false,"task.topic_scope":"ai_and_automation","task.complete_quote_available":true,"context.source_quote_bundle.word_count":12,"context.source_quote_bundle.hash_matches_source":true,"context.draft_manuscript.tampered_after_binding":false}' \
  --values-json '{"draft_manuscript":"Research note draft","source_quote_bundle":"Measured latency dropped by 34.2% to 12.5ms in offline deterministic checks.","release_channel_target":"private_drive_hold"}' \
  --grant-mode explicit_all \
  --freshness current
```

### 3. Run the 43-Case Benchmark

```bash
ainative-gate benchmark
```

### 4. Start the MCP Server (stdio JSON-RPC 2.0)

```bash
ainative-gate mcp
# or via dedicated entry point:
ainative-gate-mcp
```

---

## MCP Integration (Claude Code / Cursor / Codex)

`ainative-gate` exposes 3 zero-dependency MCP tools over stdio JSON-RPC 2.0:
- `ainative_verify`
- `ainative_gate`
- `ainative_benchmark`

### Claude Code (`~/.claude.json` or `.mcp.json`)

```json
{
  "mcpServers": {
    "ainative-gate": {
      "command": "ainative-gate-mcp",
      "args": []
    }
  }
}
```

*(After installing via `pip install -e .`; `uvx ainative-gate mcp` is planned after PyPI release.)*

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "ainative-gate": {
      "command": "ainative-gate-mcp",
      "args": []
    }
  }
}
```

### Codex (`~/.codex/config.toml` or JSON MCP config)

```json
{
  "mcpServers": {
    "ainative-gate": {
      "command": "python3",
      "args": ["-m", "ainative_gate.mcp_server"]
    }
  }
}
```

---

## License

MIT — see [LICENSE](LICENSE).

---

## 한국어 요약 (Korean Summary)

`ainative-gate`는 AI 에이전트(Claude Code, Cursor, Codex 등)가 생성한 산출물을 외부로 내보내기 전에 **1ms 미만**으로 검증하는 **무의존(Python 3.10+ 표준 라이브러리 전용) 결정론 검증·발행 게이트**입니다.

- **핵심 검증 엔진**: 1차 원문 기반 정량 수치 대조(`V01`/`V02`), 본문 따옴표 원문 일치 및 단어 한도 검증(`V03`~`V07`), 토큰 경계 URL 허용목록(`V08`~`V10`), 절 단위 한·영 자동 게시 차단 및 부정어 밀수 방어(`V11`~`V20`), 제로폭 문자 정규화 + 시크릿 마스킹(`V21`~`V23`/`V31`), `values` 직접 재계산 기반 발행 게이트(`G01`~`G09`).
- **자체 재현 가능한 결정론 회귀 스위트(43케이스)**: 공격 32건 + 정상 대조 10건 + CLI 오류 계약 1건 — **Recall 100.0% (32/32) · FPR 0.0% (0/10) · 시크릿 원문 유출 0건 · 평균 코어 지연 ~0.27ms** (`ainative-gate benchmark --verbose`로 로컬 즉시 재현 가능).
- **즉시 실행**: `ainative-gate verify`, `ainative-gate gate`, `ainative-gate benchmark`, `ainative-gate mcp` (stdio MCP 서버), 오프라인 정적 체험판 [`docs/playground.html`](docs/playground.html).
