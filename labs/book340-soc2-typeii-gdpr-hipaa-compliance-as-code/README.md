# Book 340 (340th Milestone) Companion Lab (Lab #123) -- 2027 SOC2 Type II, GDPR & HIPAA Compliance-as-Code

Zero-dependency Python 3.11+ MIT-licensed compliance-engineering lab accompanying **Book 340** (*2027 340th Edition: SOC2 Type II, GDPR & HIPAA Compliance-as-Code*) and commercial pro kit **`LS-220 ($29)`** (220th Milestone Edition).

## Modules Included

1. **`compliance_as_code_auditor.py`** -- 18 unified audit rules (`COMP001`-`COMP018`) bridging SOC2 Type II (`CC6.1`, `CC6.2`, `CC7.1`, `CC7.2`, `CC8.1`, `A1.2`), GDPR (`Art. 5/6/7/17/28/30/32/33/44`), and HIPAA (`164.308(b)` BAAs, `164.312(a)/(b)` ePHI KMS envelope encryption, 15-min idle logoff, zero shared accounts, 6-year/2190-day WORM audit retention, and HMAC-SHA256 evidence chains) with native **OASIS SARIF 2.1.0** export.
2. **`control_mapping_and_dsar_engine.py`** -- Pure stdlib `CrossFrameworkControlMapper` (single-evidence-many-frameworks mapping across SOC2, GDPR, HIPAA, ISO 27001), `DsarErasureOrchestrator` (GDPR Art. 17 30-day statutory cascade erasure + legal-hold handling + SHA-256 subject hashing), and `BreachNotificationTimer` (GDPR 72h supervisory authority + HIPAA 60d / 500-individual HHS threshold).
3. **`compliance_evidence_chain_ledger.py`** -- Pure stdlib append-only HMAC-SHA256 `ComplianceEvidenceLedger` with fail-closed PII/ePHI leakage firewall (blocks SSN, MRN, credit card, raw email) and SOC2 Type II observation-window coverage scoring.
4. **`test_soc2_gdpr_hipaa_compliance_lab_suite.py`** -- **480 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Commercial Upgrade

Upgrade to **`LS-220 ($29)`** (*220th Milestone Edition: SOC2 Type II, GDPR & HIPAA Compliance Evidence Collector & Audit Firewall Kit*, 28-rule Py+TS CLI + offline HTML Compliance Gate Workbench) at https://laabe-studio.pages.dev/.
