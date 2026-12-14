# Book291 Companion Lab — 2027 Multi-Agent Systems in Production: Guardrails & Loop Breakers

Zero-dependency Python 3.11+ laboratory accompanying **Book 291** (*2027 Multi-Agent Systems in Production: Guardrails & Loop Breakers*) by **Laabe Studio**.

## Modules

1. `multiagent_guardrail_auditor.py` — 18-rule static multi-agent manifest auditor (`MAG001`–`MAG018`), 0–100 readiness scorecard (A–F + CI release gate), and OASIS SARIF 2.1.0 exporter.
2. `agent_dag_and_loop_breaker_engine.py` — `AgentTopologyDAGValidator` (Kahn cycle check, max depth, fan-out caps), `LoopBreakerGovernor` (max turns, duplicate tool-call breaker, ping-pong oscillation detector, progress stagnation breaker, wall-clock deadline), `HandoffContractValidator` (strict typed schemas, transition ACLs, scope-escalation prevention), and `ConsensusQuorumEvaluator` (weighted multi-agent critic quorum with split-vote abstention).
3. `multiagent_sandbox_finops_engine.py` — `AgentTokenFinOpsBreaker` (workflow/agent USD & token soft/hard circuit breakers + 3-tier model router with prompt-cache pricing), `ToolPermissionSandbox` (role allowlists, signed HITL destructive gate, idempotency replay/HTTP 422 mismatch detection, IPv4/IPv6/IMDS SSRF firewall), `scrub_sensitive_output` (API keys/bearer/SSN/PAN/canary redaction), `SharedMemoryIsolationGuard` (tenant+session blackboard partitioning + indirect prompt-injection quarantine), and `MultiAgentAuditChain` (HMAC-SHA256 tamper-evident trace ledger).
4. `test_multiagent_production_lab_suite.py` — **305** independent zero-dependency `unittest` verification cases.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Upgrade

Upgrade to **`LS-184` ($29)** (*Multi-Agent Systems in Production: Guardrails & Loop Breakers Pro Kit*) for enterprise policy packs, multi-framework orchestrator adapters, and commercial team licensing: https://laabe-studio.pages.dev/
