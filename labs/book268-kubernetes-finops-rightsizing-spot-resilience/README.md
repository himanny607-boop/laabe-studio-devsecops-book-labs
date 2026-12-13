# Book268 Companion Code Lab — 2027 Kubernetes FinOps, Right-Sizing & Spot Resilience Playbook

> **Book:** *2027 Kubernetes FinOps, Right-Sizing & Spot Resilience Playbook* (Laabe Studio / QuanTong Master Inc.)
> **Runtime:** Python 3.11+ (100% Standard Library · 0 Third-Party Dependencies · 0 Network Calls · 0 `.pyc` Artifacts)
> **Test Suite:** `246` Independent Unit Tests (`100% PASS`)
> **Turnkey Pro Upgrade:** **`LS-167 ($29)`** — *Kubernetes FinOps, Right-Sizing & Spot Resilience Production Kit* → https://laabe-studio.pages.dev/

## Modules Included

1. **`k8s_finops_manifest_auditor.py`** — 18-rule deterministic Kubernetes FinOps & Spot resilience auditor (`KFN001`–`KFN018`) inspecting resource requests/limits, CFS CPU throttling hazards, >3x over-provisioning waste, PDBs, single-replica Spot outage risks, `topologySpreadConstraints`, `preStop` drain hooks, `terminationGracePeriodSeconds`, mandatory FinOps labels, HPA/VPA CPU conflicts, stateful-on-Spot hazards, instance family diversification, Karpenter consolidation, orphan PVCs/gp2, idle LoadBalancers, off-hours dev shutdown, and readiness probes. Exports JSON scorecards and OASIS **SARIF 2.1.0**.
2. **`rightsizing_vpa_hpa_engine.py`** — 7-day telemetry P95/P99 right-sizing recommender with OOMKill safety bumps and Guaranteed memory QoS, HPA/VPA control-loop conflict guard, First-Fit-Decreasing (FFD) 2D Karpenter bin-packing simulator, and zombie workload / orphan PVC waste scanner.
3. **`spot_resilience_finops_simulator.py`** — 120-second Spot interruption graceful drain verifier, 3-tier Commitment (Savings Plan/CUD) + Spot + On-Demand optimizer, penny-exact namespace/team showback allocator (0.00 drift), and multi-pool Spot availability calculator.
4. **`test_k8s_finops_spot_suite.py`** — 246 zero-dependency `unittest` verification cases covering every rule, edge case, drain boundary, and FinOps invariant.

## Quick Run (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
