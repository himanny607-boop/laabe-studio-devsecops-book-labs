# Book 424 Companion Lab (#165): Kubernetes GPU FinOps & High-Utilization AI Infrastructure Engineering Playbook

Zero-dependency Python 3.11+ engineering lab accompanying *2027 Kubernetes GPU FinOps & High-Utilization AI Infrastructure Engineering Playbook* (`Book424`).

## Modules
- `k8s_gpu_finops_policy_auditor.py` — 18-rule Kubernetes GPU FinOps & High-Utilization AI Infrastructure static auditor (`KGPU001`–`KGPU018`) + OASIS SARIF 2.1.0 exporter.
- `gpu_binpacking_mig_engine.py` — `MigSliceBinPackingPlanner`, `KarpenterGpuSpotArbitrageEngine`, and `GpuUtilizationChargebackLedger`.
- `kgpu_attestation_ledger_and_gate.py` — Tamper-evident HMAC-SHA256 Kubernetes GPU FinOps attestation ledger, secret-leak guard, 7-signal GPU utilization drift breaker, and fail-closed release gate.
- `test_k8s_gpu_finops_suite.py` — 630 offline stdlib unit tests.

## Quick Run
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
