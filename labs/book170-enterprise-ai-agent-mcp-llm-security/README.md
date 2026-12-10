# Enterprise AI Agent, MCP & LLM Security Audit Suite (170th Edition)

Zero-dependency Python 3.11+ static policy auditor, prompt firewall validator, MCP tool boundary checker, RAG isolation verifier, cross-layer correlator, and OASIS SARIF 2.1.0 CI/CD gate.

## Components

- `llm_prompt_firewall_auditor.py`: 20 deterministic rules (`LLMFW-001`..`LLMFW-020`) aligned with **OWASP Top 10 for LLM Applications (2025)** (`LLM01`–`LLM10`).
- `mcp_rag_boundary_auditor.py`: 20 deterministic rules (`MCPRAG-001`..`MCPRAG-020`) covering Model Context Protocol (MCP) server/tool boundaries and RAG vector security.
- `ai_security_gate_cli.py`: Unified CLI + 5 cross-layer correlation rules (`AIMCP-X01`..`AIMCP-X05`) + OASIS SARIF 2.1.0 JSON export + Markdown PR summary + strict exit codes (`0` pass, `2` policy block, `1` input error).
- `test_ai_agent_mcp_llm_suite.py`: Comprehensive unit and integration test suite (`>= 140` deterministic test cases).

## Quick Start (Zero Bytecode)

Run the full unit test suite without generating `.pyc` or `__pycache__`:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_ai_agent_mcp_llm_suite.py
```

Run the CLI gate on a combined JSON manifest:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B ai_security_gate_cli.py \
  --bundle /path/to/enterprise_ai_policy.json \
  --fail-on high \
  --sarif-out /tmp/ai_security_gate.sarif.json \
  --markdown-out /tmp/ai_security_gate.md
```

## Ecosystem Alignment

- **Free Baseline (`tool_183`)**: Developer triage and instant local pre-commit sanity checks.
- **Production Engine (`LS-93` / `LLMPromptFirewallGuard Pro`)**: Full 45-rule deterministic policy pack, runtime firewall guards, and SARIF 2.1.0 CI/CD integration.
- **Enterprise Rollout (`LS-87`, $599)**: 100-Seat Enterprise Master Vault for organization-wide policies, compliance mappings, and engineering governance playbooks.
