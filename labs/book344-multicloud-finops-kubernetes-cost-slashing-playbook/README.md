# Book 344 Companion Lab (Lab #125) -- Multi-Cloud FinOps & Kubernetes Cost Slashing Playbook (2027 Edition)

Zero-dependency Python 3.11+ MIT-licensed FinOps engineering lab accompanying **Book 344** (*Multi-Cloud FinOps & Kubernetes Cost Slashing Playbook: Cutting AWS, GCP & Azure Cloud Waste by 40% (2027 Edition)*).

## Modules Included

1. **`multicloud_finops_k8s_auditor.py`** -- 18 deterministic multi-cloud FinOps & Kubernetes cost-governance rules (`MCFN001`-`MCFN018`) covering FOCUS mandatory cost-allocation tags, Pod requests/limits, CPU/memory over-provisioning ceilings, Spot/Preemptible adoption with PDB safety, Savings Plans/CUD commitment floors, zero orphaned volumes/IPs, non-prod auto-sleep scheduling, cross-AZ & NAT Gateway bypass via VPC endpoints, object-storage lifecycle tiering, GPU idle guardrails & MIG sharing, Karpenter/Cluster Autoscaler consolidation, ARM64/Graviton modernization, observability log/cardinality caps, idle LB/snapshot hygiene, anomaly alerting & budget circuit-breakers, DB rightsizing, namespace ResourceQuota/LimitRange, and FOCUS 1.0 HMAC-SHA256 chargeback ledgers with native **OASIS SARIF 2.1.0** export.
2. **`cloud_rightsizing_and_k8s_binpacking_engine.py`** -- Pure stdlib AWS/GCP/Azure pricing catalog (`x86_64` & `arm64`), P95+headroom `WorkloadRightsizingEngine`, First-Fit Decreasing `K8sNodeBinPacker`, and `CrossAZEgressEstimator`.
3. **`focus_allocation_and_anomaly_ledger.py`** -- Pure stdlib `FOCUSCostNormalizer` (AWS CUR / GCP Billing / Azure Cost -> FOCUS 1.0), `SpendAnomalyCircuitBreaker`, and tamper-evident HMAC-SHA256 `FinOpsChargebackLedger`.
4. **`test_multicloud_finops_k8s_lab_suite.py`** -- **484 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
