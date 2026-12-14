# Book 391 Companion Lab (Lab #148)

**Title:** *Cloud Network Egress & NAT Gateway FinOps: Cutting Data Transfer Bills by 70% (2027 Edition)*
**Tests:** `630` Offline Python 3.11+ Unit Tests (`0` third-party dependencies)

## Modules
- `egress_nat_policy_auditor.py` — 18 deterministic rules (`EGRESS001`–`EGRESS018`) + OASIS SARIF 2.1.0 export
- `egress_nat_optimizer_engine.py` — `NatGatewayOffloadAnalyzer`, `CrossAzAffinityPlanner` & `CdnOriginEgressReducer`
- `egress_attestation_ledger_and_gate.py` — `EgressAttestationLedger`, `EgressDriftMonitor` & `EgressFinOpsReleaseGate`
- `test_egress_nat_suite.py` — 630 unit tests covering policy mutations, pairwise rule conflicts, simulators & release gates

## Run Offline
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
