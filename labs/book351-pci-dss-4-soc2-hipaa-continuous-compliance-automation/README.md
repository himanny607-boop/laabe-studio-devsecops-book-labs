# Book 351 Companion Lab (Lab #128) — PCI-DSS 4.0, SOC2 & HIPAA Continuous Compliance Automation (2027 Edition)

Zero-dependency Python 3.11+ MIT-licensed Evidence-as-Code compliance automation lab accompanying **Book 351** (*PCI-DSS 4.0, SOC2 & HIPAA Continuous Compliance Automation: Evidence-as-Code Playbook (2027 Edition)*).

## Modules Included

1. **`compliance_evidence_policy_auditor.py`** — 18 deterministic compliance-as-code rules (`CSHP001`–`CSHP018`) governing PCI-DSS 4.0.1 (Req 1–12 including CDE segmentation, zero SAD storage, TLS 1.2+/1.3, Req 6.4.3/11.6.1 payment-page script CSP/SRI integrity, phishing-resistant MFA, immutable audit logs `>=365d`/`>=90d` hot, quarterly ASV & annual pentest, TRA/TPSP governance), SOC2 TSC (`CC6` access & `<=4h` termination revocation, `CC7` SIEM `>=98%` & `<=15m` MTTA, `CC8` peer-reviewed signed CI/CD change gates, `A1` multi-AZ DR drills), HIPAA Security & Breach Rules (`§164.308` SRA/training/BAAs, `§164.310` 100% FDE & 6-year retention, `§164.312` ePHI encryption/unique IDs/break-glass, `§164.404` `<=60d` breach readiness), and Evidence-as-Code freshness (`>=85%` automated, `<=24h` age) & cryptographic provenance, with native **OASIS SARIF 2.1.0** export.
2. **`cross_framework_control_mapper.py`** — Pure stdlib `CrossFrameworkControlMapper` (10 unified controls mapping PCI-DSS 4.0 <-> SOC2 TSC <-> HIPAA with >75% evidence deduplication), `ScopeReductionAnalyzer` (CDE tokenization & ePHI isolation), Luhn PAN / SSN / secret leak detector, and `EvidenceArtifactValidator`.
3. **`evidence_ledger_and_release_gate.py`** — Pure stdlib `TamperEvidentEvidenceLedger` (append-only HMAC-SHA256 hash chain rejecting raw PAN/SSN/credentials and non-monotonic timestamps), `ContinuousDriftMonitor` (7-signal real-time cloud/compliance drift matrix), and `ComplianceReleaseGate` (CI/CD blocker enforcing warning-only non-expired waivers).
4. **`test_continuous_compliance_lab_suite.py`** — **556 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
