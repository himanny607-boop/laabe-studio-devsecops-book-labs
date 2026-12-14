# Book 343 Companion Lab (Lab #124) -- Production AI Agent & MCP Security Architecture (2027 Edition)

Zero-dependency Python 3.11+ MIT-licensed security engineering lab accompanying **Book 343** (*Production AI Agent & MCP Security Architecture: Defending Tool-Use Pipelines, Prompt Firewalls & Zero-Trust Guardrails (2027 Edition)*).

## Modules Included

1. **`mcp_agent_security_auditor.py`** -- 18 deterministic audit rules (`AMCP001`-`AMCP018`) governing MCP TLS/stdio transport pinning, 64-hex SHA-256 tool manifest pinning, deny-by-default allowlists, HITL approvals (`<=300s`) for privileged tools, multi-layer prompt-injection firewalls, indirect injection quarantine, short-lived capability tokens (`<=900s`), seccomp/no-new-privs/readonly/network-none sandboxes, egress domain allowlists with RFC1918/IMDS SSRF blocking, cross-server tool-shadowing prevention, strict argument schemas (`<=65536` bytes), per-turn call and delegation depth ceilings, pre-context secret/PII redaction, multi-tenant memory isolation, plan-then-execute separation, tool description poisoning and invisible bidi Unicode screening, mTLS + SPIFFE workload identity, and tamper-evident HMAC-SHA256 audit telemetry with native **OASIS SARIF 2.1.0** export.
2. **`prompt_firewall_and_mcp_guard.py`** -- Pure stdlib `PromptInjectionFirewall` (direct/indirect injection, base64 hidden directives, Unicode bidi detection, secret/PII redaction), `MCPManifestVerifier` (SHA-256 rug-pull and cross-server shadowing defense), and `EgressSSRFGuard` (RFC1918, loopback, link-local, IMDS, and allowlist enforcement).
3. **`zero_trust_capability_and_audit_ledger.py`** -- Pure stdlib `CapabilityTokenBroker` (HMAC-SHA256 short-lived tokens, audience/session binding, single-use replay nonce protection, revocation), `AgentToolCircuitBreaker` (rate limits, recursion depth, HITL TTL enforcement), and `ZeroTrustAuditLedger` (append-only HMAC-SHA256 chain rejecting raw credential leakage).
4. **`test_ai_agent_mcp_security_lab_suite.py`** -- **501 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
