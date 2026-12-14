# Book 399 Companion Lab (Lab #152) — Kubernetes Multi-Tenant Isolation, Noisy-Neighbor Control & GPU Fair-Share

Zero-dependency Python 3.11+ offline engineering lab for:
**Kubernetes Multi-Tenant Isolation, Noisy-Neighbor Control & GPU Fair-Share Engineering (2027 Edition)**

## Modules
- `k8s_multitenant_gpu_policy_auditor.py` — 18 deterministic rules (`KMGF001`–`KMGF018`) + OASIS SARIF 2.1.0 export
- `k8s_gpu_fairshare_isolation_engine.py` — DRF fair-share planner, MIG GPU partition allocator & noisy-neighbor containment simulator
- `k8s_isolation_attestation_ledger_and_gate.py` — HMAC-SHA256 attestation ledger, 7-signal drift monitor & fail-closed release gate
- `test_k8s_multitenant_gpu_suite.py` — 630 offline Python `unittest` cases

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
