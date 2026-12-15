# Book 447 — Lab #176: Enterprise AI Agent & MCP Tool Security (Sandboxing, RBAC & Prompt-Injection Defense)

Zero-dependency Python 3.11+ companion security lab featuring:
- `agent_mcp_policy_auditor.py` — 18-rule Enterprise AI Agent & MCP Tool Security static auditor (`AGMC001`–`AGMC018`) + OASIS SARIF 2.1.0 exporter.
- `mcp_sandbox_rbac_and_injection_engine.py` — `McpToolSandboxAndRbacEvaluator`, `PromptInjectionAndToolPoisoningFirewall`, and `AgentExecutionBudgetAndCostLedger` (exact micro-cent reconciliation).
- `agmc_attestation_ledger_and_gate.py` — `AgmcAttestationLedger` (HMAC-SHA256 hash chain + secret/exfil blocker), 7-signal `AgmcDriftMonitor`, and fail-closed `AgmcReleaseGate`.
- `test_agmc_suite.py` — **630** offline Python 3.11+ unit tests (`PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v`).
