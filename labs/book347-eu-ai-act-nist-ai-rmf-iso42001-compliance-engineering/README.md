# Book 347 Companion Lab (Lab #126) -- EU AI Act, NIST AI RMF & ISO 42001 Compliance Engineering (2027 Edition)

Zero-dependency Python 3.11+ MIT-licensed compliance engineering lab accompanying **Book 347** (*EU AI Act, NIST AI RMF & ISO 42001 Compliance Engineering: Production Audit Playbook for 2027*).

## Modules Included

1. **`ai_compliance_policy_auditor.py`** -- 18 deterministic compliance-as-code rules (`AICP001`-`AICP018`) governing EU AI Act Art. 5 prohibited practice bans, Art. 6/Annex III high-risk classification and FRIA, Art. 9 continuous risk management (`<=90d` review), Art. 10 data lineage and bias disparity (`<=0.05`), Art. 11/Annex IV technical documentation & model card hashes, Art. 12 automatic tamper-evident logging (`>=180d`), Art. 13 deployer transparency, Art. 14 human oversight & kill-switch SLA (`<=60s`), Art. 15 accuracy/red-team/cybersecurity thresholds (`>=0.95`), Art. 50 C2PA synthetic watermarking, Art. 51/53/55 GPAI & systemic-risk (`>=1e25 FLOPs`) obligations, Art. 72/73 post-market monitoring & incident reporting SLAs (`<=15d` / `<=2d`), NIST AI RMF 1.0 four-function coverage, ISO/IEC 42001:2023 AIMS signed SoA (`A.2`-`A.10`), third-party AI-BOM supply-chain attestations, EU public database registration, cryptographic evidence integrity, and Art. 4 AI literacy (`>=95%`), with native **OASIS SARIF 2.1.0** export.
2. **`risk_classifier_and_framework_mapper.py`** -- Pure stdlib `EUAIActRiskClassifier`, `CrossFrameworkControlMapper` (EU AI Act <-> NIST AI RMF 1.0 <-> ISO/IEC 42001:2023 crosswalk & coverage gap analyzer), and `ModelCardValidator` (Annex IV / ISO 42001 A.6.2.4 schema validator).
3. **`conformity_evidence_ledger_and_gate.py`** -- Pure stdlib `ConformityEvidenceLedger` (append-only HMAC-SHA256 hash chain with raw secret/PII leakage rejection), `PostMarketDriftMonitor` (Art. 72/73 accuracy, fairness, latency, PSI drift & kill-switch evaluator), and `ReleaseComplianceGate` (CI/CD release blocker).
4. **`test_ai_compliance_engineering_lab_suite.py`** -- **528 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
