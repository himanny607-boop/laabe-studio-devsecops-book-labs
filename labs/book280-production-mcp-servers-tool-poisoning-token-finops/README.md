# Book280 Companion Code Lab — 2027 Production MCP Servers: Tool-Poisoning Defense & AI Token FinOps

> **Book:** *2027 Production MCP Servers: Tool-Poisoning Defense & AI Token FinOps* (Laabe Studio / QuanTong Master Inc.)
> **Runtime:** Python 3.11+ (100% Standard Library · 0 Third-Party Dependencies · 0 Network Calls · 0 `.pyc` Artifacts)
> **Test Suite:** `270` Independent Unit Tests (`100% PASS`)
> **Turnkey Pro Upgrades:** **`LS-175 ($29)`** & **`LS-176 ($24)`** -> https://laabe-studio.pages.dev/

## Modules Included

1. **`mcp_server_security_auditor.py`** — 18-rule deterministic static MCP server & FinOps auditor (`MCP001`–`MCP018`) inspecting SHA-256 manifest pinning, tool-description poisoning & BiDi smuggling, wildcard filesystem/shell/SQL scopes, OAuth 2.1/mTLS remote auth, plaintext HTTP, Origin DNS-rebinding guard, cross-server tool shadowing, HITL destructive gates, SSRF/IMDS `169.254.169.254` blocks, response token caps, hardcoded keys, strict JSON Schema, per-tenant USD circuit breakers, prompt-cache prefix stability, agent loop caps, read-only rootfs sandboxing, output PII redaction, and tamper-evident audit logging. Exports JSON scorecards and OASIS **SARIF 2.1.0**.
2. **`mcp_tool_poisoning_defense_engine.py`** — Canonical SHA-256 tool-manifest locker & rug-pull drift detector, multi-signature BiDi/hidden-directive poisoning scanner, cross-server tool-shadowing namespace guard, IPv4/IPv6 SSRF + cloud IMDS egress filter, strict JSON Schema + HITL evaluator, output PII scrubber, and HMAC-SHA256 chained audit signer.
3. **`mcp_token_finops_governor.py`** — Byte-0 prompt-cache stability auditor & USD savings modeler, progressive lazy tool disclosure router (cutting 80-tool schema bloat), `AgentLoopGuard` recursion/duplicate-call circuit breaker, `TenantTokenCircuitBreaker` daily USD & session token enforcer, and deterministic FinOps model-tier router.
4. **`test_mcp_servers_finops_lab_suite.py`** — `270` zero-dependency `unittest` verification cases covering all 18 rules, SARIF 2.1.0 schema, rug-pull detection, BiDi poisoning, SSRF/IMDS blocks, HITL enforcement, prompt-cache math, loop guards, and USD circuit breakers.

## Quick Run (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
