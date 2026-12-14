# Book 392 Companion Lab (Lab #149)

**Title:** *EU DORA, ISO 27001 & SOC2 Operational Resilience Engineering (2027 Edition)*
**Tests:** `630` Offline Python 3.11+ Unit Tests (`0` third-party dependencies)

## Modules
- `dora_iso_soc2_policy_auditor.py` — 18 deterministic rules (`RESIL001`–`RESIL018`) + OASIS SARIF 2.1.0 export
- `resilience_tlpt_compliance_engine.py` — `DoraIncidentSlaEvaluator`, `RtoRpoFailoverSimulator` & `CrossFrameworkEvidenceMapper`
- `resilience_attestation_ledger_and_gate.py` — `ResilienceAttestationLedger`, `ResilienceDriftMonitor` & `OperationalResilienceReleaseGate`
- `test_resilience_compliance_suite.py` — 630 unit tests covering policy mutations, pairwise rule conflicts, simulators & release gates

## Run Offline
```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
