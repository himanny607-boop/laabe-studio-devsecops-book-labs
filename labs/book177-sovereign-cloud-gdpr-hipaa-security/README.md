# Sovereign Cloud, GDPR & HIPAA Security Engineering — Zero-Dependency Audit Suite

This directory contains the complete, production-ready, zero-dependency Python 3.11+ static compliance audit suite accompanying **Book177_EN: _Sovereign Cloud, GDPR & HIPAA Security Engineering_**.

Every module uses strictly the Python standard library (`re`, `json`, `dataclasses`, `pathlib`, `argparse`, `hashlib`, `collections`, `unittest`) with zero third-party packages, making it immediately deployable in air-gapped sovereign enclaves, pre-commit hooks, and regulated healthcare/EU CI/CD pipelines.

## Architecture & Ecosystem Alignment

- **`sovereign_gdpr_auditor.py`** — 20 deterministic rules (`SCGDPR-001`..`SCGDPR-020`) covering EEA/Swiss data residency region locks, Schrems II SCC/TIA enforcement, GDPR Art. 48 non-EEA subpoena isolation, HYOK/BYOK FIPS 140-3 Level 3/4 HSM customer-held keys, AMD SEV-SNP / Intel TDX confidential compute attestation, TLS 1.3 sovereign cipher suites, Art. 17 per-tenant crypto-shredding DEKs, retention TTL ceilings, Art. 30 RoPA inventories, Art. 33 72-hour breach SLAs, PII-free telemetry redaction, sovereign VPC egress allowlists, Art. 28 subprocessors, Art. 35 DPIAs, Art. 7 consent granularity, provider support lockboxes, Art. 25 pseudonymization, encrypted EEA backups, and sovereign metadata tags. Aligned with **`LS-97` (`SovereignCloudGDPRGuard Pro`)** and starter CLI **`tool_197`**.
- **`hipaa_baa_auditor.py`** — 20 deterministic rules (`HIPAA-001`..`HIPAA-020`) covering executed BAA registries, zero non-BAA AI/LLM/SaaS ePHI leakage, AES-256-GCM at rest + KMS rotation, TLS 1.3 + mTLS in transit, minimum-necessary RBAC / SMART-on-FHIR scopes, phishing-resistant FIDO2/WebAuthn MFA, 18 HIPAA Safe Harbor identifiers scrubbing in FHIR R4 / HL7 v2 payloads, 6-year (2,190-day) WORM COMPLIANCE audit retention, Break-Glass emergency access real-time alerting, <= 15-minute session idle timeout, encrypted DR backups & restore drills, 60-day HIPAA Breach Notification SLA, annual workforce training, unique user IDs, NIST SP 800-88 media disposal, private authenticated FHIR/HL7 endpoints, ePHI integrity verification, PHI-free application logging, annual Security Risk Analysis (SRA), and HIPAA officer/policy governance. Aligned with **`LS-98` (`HIPAABAAHealthGuard Pro`)** and starter CLI **`tool_198`**.
- **`sovereign_health_gate_cli.py`** — Unified CLI adding 5 cross-layer compound regulatory breach correlation rules (`SCHP-X01`..`SCHP-X05`), deterministic 0–100 Compliance Score + letter grade (`A+` through `F`), OASIS SARIF 2.1.0 JSON export, executive DPO/CISO Markdown reporting, structured JSON output, and CI/CD exit code gating (`0` pass, `2` CRITICAL/HIGH policy violation, `1` usage/path error).
- **`test_sovereign_gdpr_hipaa_suite.py`** — Comprehensive deterministic unit and integration test suite (`>= 142` tests) verifying positive and negative cases for all 45 rules, boundary/malformed inputs, scoring/grading, SARIF 2.1.0 schema integrity, Markdown rendering, and end-to-end CLI workflows.

## Quick Start

Always run with bytecode generation disabled (`PYTHONDONTWRITEBYTECODE=1 python3 -B`) to keep working trees clean:

```bash
# List all 45 deterministic rules
PYTHONDONTWRITEBYTECODE=1 python3 -B sovereign_health_gate_cli.py --list-rules

# Audit a repository and emit SARIF 2.1.0 + Markdown executive report (exits 2 on CRITICAL/HIGH)
PYTHONDONTWRITEBYTECODE=1 python3 -B sovereign_health_gate_cli.py ./deploy \
  --fail-on high \
  --sarif-out ./reports/sovereign-health.sarif \
  --md-out ./reports/sovereign-health-report.md

# Execute the full unit & integration test suite
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_sovereign_gdpr_hipaa_suite.py
```

## Rule Catalog Summary

| Plane | Rule Range | Count | Primary Standards & Domains |
| --- | --- | ---: | --- |
| Sovereign Cloud & GDPR (`LS-97` / `tool_197`) | `SCGDPR-001` .. `SCGDPR-020` | 20 | GDPR Art. 5/7/17/25/28/30/32/33/35/44-48, HYOK HSM, SEV-SNP/TDX |
| HIPAA BAA & ePHI (`LS-98` / `tool_198`) | `HIPAA-001` .. `HIPAA-020` | 20 | 45 CFR 164.308/310/312/316/404/502/514, FHIR R4, HL7 v2, WORM |
| Cross-Layer Compound Correlator | `SCHP-X01` .. `SCHP-X05` | 5 | Dual EU Supervisory Authority + HHS OCR compound breach chains |
| **Total** | **All Rules** | **45** | **Full Sovereign Cloud GDPR + HIPAA Compliance Gate** |
