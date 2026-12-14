# Book 356 Companion Lab (Lab #131) — CI/CD Supply Chain Security, SBOM & Zero-Trust Container Pipelines (2027 Edition)

Zero-dependency Python 3.11+ MIT-licensed CI/CD Supply Chain Security & Zero-Trust Container Pipeline lab accompanying **Book 356** (*CI/CD Supply Chain Security, SBOM & Zero-Trust Container Pipelines (2027 Edition)*).

## Modules Included

1. **`supply_chain_pipeline_auditor.py`** — 18 deterministic DevSecOps rules (`SCSC001`–`SCSC018`) with native **OASIS SARIF 2.1.0** export.
2. **`sbom_slsa_verifier_and_vex_engine.py`** — Pure stdlib `SbomDependencyGraphAnalyzer`, `SlsaProvenanceVerifier`, and `VexTriageScorer`.
3. **`pipeline_attestation_ledger_and_gate.py`** — Pure stdlib `SupplyChainAttestationLedger` (HMAC-SHA256 hash chain rejecting raw tokens/PEM keys), `PipelineThreatMonitor` (7-signal matrix), and `ZeroTrustArtifactReleaseGate`.
4. **`test_cicd_supply_chain_security_suite.py`** — **525+ independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
