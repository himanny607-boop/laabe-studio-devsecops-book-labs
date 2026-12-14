# Book 372 Companion Lab (Lab #139) — Production AI Agent Evaluation, Regression Testing & Cost SLA Engineering

Zero-dependency Python 3.11+ companion engineering lab for **Book 372**:
*Production AI Agent Evaluation, Regression Testing & Cost SLA Engineering (2027 Centennial Edition)*.

## Modules
- `agent_eval_policy_auditor.py` — 18 deterministic AI Agent Eval & Cost SLA rules (`AGEV001`–`AGEV018`) with OASIS SARIF 2.1.0 export.
- `trajectory_replay_and_cost_sla_engine.py` — Tool-Call Trajectory Policy Verifier, Golden-Set Regression & Cohen's Kappa Judge Calibration Evaluator, and Token/Latency Cost SLA Calculator.
- `agent_eval_attestation_ledger_and_gate.py` — Append-only HMAC-SHA256 attestation ledger, raw LLM API key leak blocker, 7-signal runtime drift breaker, and CI/CD agent release gate.
- `test_agent_eval_regression_sla_suite.py` — 623 offline unit tests (MIT License, pure stdlib).

## Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
