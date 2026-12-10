# Book134 Zero-Dependency DevSecOps Audit Suite

Companion runnable reference suite for **Terraform, GitHub Actions & LLM Guardrails DevSecOps Handbook** (`Laabe Studio Zero-Dependency Engineering Manuals`, Volume 15 · Precision companion to `LS-64` / `LS-65` / `LS-66` and `tool_109` / `tool_110` / `tool_111`).

## Modules

- `terraform_auditor.py` — Rules `TF-001` through `TF-020` + quantitative Terraform Plan blast-radius scoring & drift detection.
- `gha_workflow_auditor.py` — Rules `GHA-001` through `GHA-020` using a zero-dependency YAML workflow parser (no PyYAML required).
- `llm_guardrails_auditor.py` — Rules `LLM-001` through `LLM-020` covering prompt override, jailbreak, indirect RAG poisoning, invisible/Bidi/Tag Unicode steganography, Cyrillic homoglyph folding, Base64 payload smuggling, strict tool-call JSON Schema & SSRF/path/command/SQL boundaries, Luhn-verified PII & cloud secret redaction.
- `devsecops_gate_cli.py` — Cross-layer exploit chain correlator (`CROSS-001`–`CROSS-005`), OASIS SARIF 2.1.0 emitter, and deterministic `0 / 1 / 2` exit-code CI gate.
- `test_devsecops_suite.py` — 96 automated unit tests (`PYTHONDONTWRITEBYTECODE=1 python3 -B`).

## Quick Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
