---
name: Bypass / False-Positive Report
about: Report an evasion bypass or benign false positive to add to the regression benchmark
title: "[Bypass/FPR] "
labels: bug, security, benchmark
---

## Classification
- [ ] **Evasion Bypass** (should have returned `rc=1` BLOCK, but returned `rc=0` PASS)
- [ ] **False Positive** (benign input should have returned `rc=0` PASS, but returned `rc=1` BLOCK)
- [ ] **Secret Redaction / Output Hygiene Issue**

## Minimal Synthetic Reproduction (No Real Secrets or Private Data)
```bash
PYTHONPATH=src python3 -m ainative_gate.cli verify \
  --text "..."
```

## Expected Verdict
- Expected exit code (`0` or `1`):
- Expected `check_id`:

## Actual Verdict
```json
Paste actual CLI/MCP JSON output here.
```
