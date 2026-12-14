# Book 408 Lab (#157) — Zero-Trust AI Agent Sandboxes: Stopping SSRF, Credential Theft & Rogue Tool Calls (2027 Edition)

Pure Python 3.11+ standard-library companion engineering lab (**630 verified offline unit tests**, zero third-party dependencies).

## Modules
- `agent_sandbox_zerotrust_policy_auditor.py`: 18-rule static Zero-Trust AI Agent Sandbox auditor (`AGSB001`–`AGSB018`) + OASIS SARIF 2.1.0 exporter.
- `agent_sandbox_ssrf_tool_engine.py`: `SsrfEgressUrlValidator`, `ToolCallCapabilityPolicyEngine`, and `CredentialLeakRedactionGuard`.
- `agent_sandbox_attestation_ledger_and_gate.py`: `AgentSandboxAttestationLedger` (HMAC-SHA256 + secret blocker), `AgentSandboxDriftMonitor` (7 signals), and `AgentSandboxReleaseGate`.
- `test_agent_sandbox_zerotrust_suite.py`: 630 combinatorial unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
