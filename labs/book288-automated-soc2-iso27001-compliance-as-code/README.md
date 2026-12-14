# Book288 Companion Code Lab -- 2027 Automated SOC 2 & ISO 27001 Compliance-as-Code Engineering Handbook

> **Book:** *2027 Automated SOC 2 & ISO 27001 Compliance-as-Code Engineering Handbook* (Laabe Studio / QuanTong Master Inc.)
> **Runtime:** Python 3.11+ (100% Standard Library · 0 Third-Party Dependencies · 0 Network Calls · 0 `.pyc` Artifacts)
> **Test Suite:** `280` Independent Unit Tests (`100% PASS`)
> **Turnkey Pro Upgrade:** **`LS-182 ($29)`** -> https://laabe-studio.pages.dev/

> **Educational & Non-Attestation Disclaimer:** This open-source laboratory is provided strictly for compliance-as-code engineering education, automated control testing, and audit-readiness workflows. It does **not** constitute a formal AICPA SOC 2 Type I/II CPA attestation report, an accredited ISO/IEC 27001:2022 certification audit, or legal/regulatory advice. Always engage an independent licensed CPA firm for formal SOC 2 attestation and an accredited certification body for ISO/IEC 27001 certification.

## Modules Included

1. **`compliance_as_code_auditor.py`** -- 18-rule deterministic Compliance-as-Code auditor (`SOC001`–`SOC018`) mapped directly to **AICPA SOC 2 Trust Services Criteria** (`CC1.4`, `CC3.2`, `CC4.1`, `CC6.1`–`CC6.8`, `CC7.1`–`CC7.3`, `CC8.1`, `CC9.2`, `A1.2`, `C1.2`) and **ISO/IEC 27001:2022 Annex A** (`A.5.7`, `A.5.18`, `A.5.19`, `A.5.24`, `A.5.36`, `A.6.3`, `A.8.2`, `A.8.5`, `A.8.7`, `A.8.8`, `A.8.10`, `A.8.13`, `A.8.15`, `A.8.20`, `A.8.24`, `A.8.32`). Exports JSON readiness scorecards and OASIS **SARIF 2.1.0**.
2. **`control_crosswalk_and_evidence_vault.py`** -- "Collect once, satisfy many" `DualFrameworkCrosswalk` mapping 12 unified controls across SOC 2 and ISO 27001:2022, SHA-256 + HMAC-SHA256 hash-chained `TamperEvidentEvidenceVault`, and `ContinuousControlMonitor` for Type II freshness SLAs and time-bound exception waivers.
3. **`change_access_vendor_risk_engine.py`** -- `SDLCChangeControlGate` (CC8.1 / A.8.32 ticket link, signed commit, CI/SAST & Segregation-of-Duties verifier), `QuarterlyAccessReviewEngine` (CC6.2 / A.5.18 HRIS-to-entitlement ghost/terminated/SoD reconciler), and `VendorAndRiskRegisterEngine` (ISO 27001 Clause 6.1.2 / SOC 2 CC3.2 & CC9.2 quantitative residual risk & Tier 1/2/3 subprocessor evaluator).
4. **`test_compliance_as_code_lab_suite.py`** -- `280` zero-dependency `unittest` verification cases covering all 18 rules, SARIF 2.1.0 export, dual-framework crosswalks, tamper-evident evidence chains, Type II freshness & waivers, SDLC SoD gates, quarterly access reviews, and vendor/risk scoring.

## Quick Run (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
