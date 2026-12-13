# Book 241 — Claude Code & MCP Engineering Cookbook (`code_samples/`)

Zero-dependency **Python 3.11+** security, sandboxing, and FinOps token-budget engineering lab accompanying ***Claude Code & MCP Engineering Cookbook: 40 Production Patterns for Autonomous AI Agents, Tool Security, and Token Cost Control*** (Laabe Studio).

## Quick Verification (Zero External Packages, Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Modules Included

1. **`claude_hooks_security_guard.py`** (Patterns 01–14):
   - Fail-closed `PreToolUse` / `PostToolUse` hook evaluator (`CC-001`..`CC-016`)
   - Sensitive path blocking (`.env`, `~/.ssh`, `~/.aws`, `~/.kube/config`, private keys)
   - Dangerous shell command, SSRF metadata, git force-push, and indirect prompt injection detection
   - `CLAUDE.md` & `.claude/settings.json` hygiene auditor + OASIS SARIF 2.1.0 exporter
2. **`mcp_tool_sandbox_auditor.py`** (Patterns 15–28):
   - `mcp.json` configuration security auditor (`MCP-001`..`MCP-016`)
   - SHA-256 canonical tool digest pinning against rug-pull schema mutations
   - Tool description poisoning & hidden Unicode smuggling detector
   - Strict JSON Schema validation (`additionalProperties: false`, `maxLength`, `enum`) & SSRF egress allowlist enforcement
3. **`token_budget_cache_controller.py`** (Patterns 29–40):
   - Deterministic prefix normalizer for 90% prompt cache input savings
   - Multi-tier model router (`haiku` / `sonnet` / `opus`)
   - Per-session USD circuit breaker, context compaction trigger, consecutive retry-loop detector, and SHA-256 signed run ledger
4. **`test_claude_mcp_cookbook_suite.py`**:
   - 196+ independent unit tests verifying all 30+ security rules, budget breakers, SARIF 2.1.0 schema compliance, and Push-Protection-safe runtime token synthesis.

## Companion Production Kits & Free Online Utilities

- **`LS-145 ($19)`** — *Claude Code Enterprise Hook & CLAUDE.md Hardening Kit*
- **`LS-146 ($29)`** — *MCP Zero-Trust Gateway & Token Budget FinOps Pro Suite*
- **`tool_325` (Free)** — *Interactive MCP Tool Schema Security Auditor*
- **`tool_326` (Free)** — *Claude Code Token & Prompt Cache Cost Simulator*
