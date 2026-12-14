# Book311 Companion Lab (Lab #108) -- Enterprise AI Agent Security: Sandboxing, Tool Auth & Audit Firewalls

Zero-dependency Python 3.11+ companion laboratory for **Book311: 2027 Enterprise AI Agent Security: Sandboxing, Tool Auth & Audit Firewalls** (Laabe Studio Dark-Gold Double-Centennial Flagship, Companion to **`LS-200 ($29)`**).

## Modules

1. `ai_agent_security_firewall_auditor.py` -- 18 deterministic static audit rules (`AGF001`-`AGF018`), readiness scorecard, and OASIS SARIF 2.1.0 exporter.
2. `agent_sandbox_and_tool_auth_engine.py` -- MicroVM/gVisor/Kata sandbox profile validator, SHA-256 tool-manifest rug-pull locker, short-lived HMAC capability-token authorizer, dual-key signed HITL destructive gate, SSRF/IMDS (`169.254.169.254`) egress firewall, and loop/USD FinOps circuit breakers.
3. `prompt_egress_firewall_and_audit_ledger.py` -- Bidirectional ingress prompt-injection & BiDi/invisible-Unicode firewall, nonce-tagged untrusted tool-output data envelopes, egress PII/API-key/JWT/Luhn-PAN/markdown-image/canary exfiltration guard, multi-tenant RAG memory isolation, fail-closed circuit breaker, and tamper-evident HMAC-SHA256 hash-chained audit ledger.
4. `test_ai_agent_security_lab_suite.py` -- **335 independent zero-dependency unit tests (100% PASS)**.

## Run Tests (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Dark-Gold Flagship Pro Upgrade

Scale enterprise AI agent fleets with **`LS-200 ($29)`** (*Enterprise AI Agent Security, Sandboxing, Tool Auth & Audit Firewalls Dark-Gold Flagship Pro Kit*) at <https://laabe-studio.pages.dev/>.
