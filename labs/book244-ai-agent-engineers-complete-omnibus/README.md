# Book244 Zero-Dependency Python 3.11+ Code Lab

Companion code laboratory for **The 2027 AI Agent Engineer's Complete Omnibus (3-in-1 Box Set)** by Laabe Studio (`QuanTong Master Inc. / Laabe Studio`).

All modules run strictly on the **Python 3.11+ standard library** with zero external packages, zero network calls during tests, and zero static secret literals.

## Module Architecture

| Module | Omnibus Volume | Core Capabilities |
| :--- | :--- | :--- |
| `mcp_zero_trust_verifier.py` | Volume I (Ch. 1-8) | Canonical SHA-256 tool pinning (`ToolPinRegistry`), invisible Unicode smuggling & tool poisoning detectors, closed-world JSON Schema validator (`ClosedWorldSchemaValidator`), SSRF egress firewall (`is_blocked_egress_target`), `MCPZeroTrustVerifier`, and OASIS SARIF 2.1.0 export. |
| `claude_pattern_policy_engine.py` | Volume II (Ch. 9-16) | Layered `CLAUDE.md` precedence & anti-bloat parser (`LayeredClaudeMdParser`), fail-closed `PreToolUse` / `PostToolUse` hook engine (`ClaudePatternPolicyEngine`), secret redaction (`SecretPatternDetector`), `SubagentIsolationController`, and HMAC-SHA256 hash-chained `TamperEvidentAuditLedger`. |
| `multi_llm_finops_governor.py` | Volume III (Ch. 17-24) | 2027 multi-vendor model catalog (`MODEL_CATALOG`), `PromptPrefixNormalizer`, `MultiLLMCapabilityRouter`, `RetryStormDetector`, `ContextCompactionPlanner`, `FinOpsCircuitBreaker`, and `FinOpsAttributionLedger` ROI reporting. |
| `test_ai_agent_omnibus_suite.py` | Volumes I-III | Comprehensive `unittest` verification suite (230+ independent unit tests, 100% stdlib, zero bytecode). |

## Quick Verification

Run the full test suite without creating `.pyc` or `__pycache__` artifacts:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Example CLI Invocations

```bash
# Volume I: Audit an MCP config and emit SARIF 2.1.0
PYTHONDONTWRITEBYTECODE=1 python3 -B mcp_zero_trust_verifier.py --config mcp.json --sarif-out mcp-audit.sarif

# Volume II: Evaluate a PreToolUse hook event fail-closed
PYTHONDONTWRITEBYTECODE=1 python3 -B claude_pattern_policy_engine.py --mode pre \
  --event-json '{"tool_name":"Bash","tool_input":{"command":"git status"}}'

# Volume III: Simulate multi-LLM routing and prompt-cache turn cost
PYTHONDONTWRITEBYTECODE=1 python3 -B multi_llm_finops_governor.py \
  --task-type code_edit --files 4 --input-tokens 4000 --cache-read-tokens 28000 --output-tokens 1100
```

## Companion Pro Kits & Repository

- GitHub Lab Repository: `laabe-studio-devsecops-book-labs`
- **LS-148 ($99):** *2027 AI Agent Engineering Pro Kit -- MCP Security, Claude Code Hooks & Multi-LLM FinOps Production Templates*
- **LS-150 ($129):** *2027 Enterprise AI Agent Platform & Governance Complete Suite*
