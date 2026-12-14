# Book 360 Companion Lab (Lab #133) — Zero-Trust IAM, Terraform Drift & Kubernetes Blast-Radius Engineering

Zero-dependency Python 3.11+ companion engineering lab for **Book 360**:
*Zero-Trust IAM, Terraform Drift & Kubernetes Blast-Radius Engineering (2027 Edition)*.

## Modules
- `zt_iam_drift_policy_auditor.py` — 18 deterministic Zero-Trust IAM, Terraform Drift & Kubernetes Blast-Radius rules (`ZTIB001`–`ZTIB018`) with OASIS SARIF 2.1.0 export.
- `blast_radius_and_drift_simulator.py` — Cross-account IAM reachability & blast-radius scorer, Terraform state drift severity & auto-remediation classifier, and Kubernetes lateral-movement containment analyzer.
- `zt_blast_ledger_and_gate.py` — Append-only HMAC-SHA256 Zero-Trust evidence ledger, raw credential/private-key leak blocker, 7-signal IAM/Drift/K8s runtime breaker, and CI/CD release gate.
- `test_zerotrust_iam_drift_k8s_suite.py` — 565+ offline unit tests (MIT License, pure stdlib).

## Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
