# SOC 2 Type II Continuous Compliance & Audit Automation Suite (178th Edition)

Zero-dependency Python 3.11+ continuous compliance auditor, AICPA Trust Services Criteria (TSC) control engine, cryptographic SHA-256 Merkle evidence ledger verifier, CPA stratified sampler, cross-layer qualified-opinion correlator, and OASIS SARIF 2.1.0 CI/CD gate.

## Components

- `soc2_tsc_control_auditor.py`: 20 deterministic AICPA Trust Services Criteria continuous control rules (`SOC2CC-001`..`SOC2CC-020`) covering CC1–CC9, Availability A1, Confidentiality C1, Processing Integrity PI1, and Privacy P1. Aligned with **`LS-99` (`SOC2Type2AutoEvidenceGuard Pro`)** and **`tool_199`**.
- `audit_evidence_collector.py`: 20 deterministic automated evidence integrity and Type II observation-window rules (`EVID-001`..`EVID-020`) plus a real domain-separated SHA-256 binary Merkle tree ledger (`compute_merkle_root`, `generate_merkle_proof`, `verify_merkle_proof`, `verify_merkle_bundle`), deterministic CPA stratified sampling (`stratified_cpa_sample`), and secret/PII leakage scanner. Aligned with **`LS-87 ($599)`** and **`tool_200`**.
- `soc2_evidence_gate_cli.py`: Unified CLI combining all 45 deterministic rules (`SOC2CC-001`..`020`, `EVID-001`..`020`, and 5 cross-layer qualified-opinion failure correlation rules `SOCE-X01`..`SOCE-X05`), 0–100 audit readiness scoring + CPA opinion risk tier, OASIS SARIF 2.1.0 JSON export, CPA Auditor Bundle Manifest JSON (with Merkle proofs), Markdown executive summary, and strict CI/CD exit gating (`0` pass, `2` policy block, `1` input error).
- `test_soc2_compliance_suite.py`: Comprehensive `unittest` suite with **150 deterministic test cases** covering positive, negative, boundary, cryptographic tamper, population reconciliation, SARIF 2.1.0, CPA manifest, and CLI workflows.

## Quick Start (Zero Bytecode)

Run the full 150-test unit suite without generating `.pyc` or `__pycache__`:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_soc2_compliance_suite.py
```

Run the unified CI/CD compliance gate on a combined control + evidence JSON bundle:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B soc2_evidence_gate_cli.py \
  --bundle /path/to/soc2_combined_bundle.json \
  --fail-on high \
  --sarif-out /tmp/soc2_gate.sarif.json \
  --cpa-manifest-out /tmp/cpa_auditor_manifest.json \
  --markdown-out /tmp/soc2_gate_summary.md
```

## Complete 45-Rule Reference Table

### Pillar I: AICPA Trust Services Criteria Continuous Controls (`SOC2CC-001`..`SOC2CC-020`)

| Rule ID | Severity | AICPA TSC | Control Objective |
| :--- | :--- | :--- | :--- |
| `SOC2CC-001` | CRITICAL | CC6.1 | 100% phishing-resistant MFA across IdP, cloud, and production |
| `SOC2CC-002` | MEDIUM | CC6.2, CC6.3 | Quarterly (<= 90d) user access reviews with reviewer sign-off |
| `SOC2CC-003` | CRITICAL | CC6.2, CC6.3 | Terminated user access revoked <= 24h, zero orphaned accounts |
| `SOC2CC-004` | CRITICAL | CC6.3 | Zero wildcard admin IAM policies (`*:*`) and zero direct root usage |
| `SOC2CC-005` | CRITICAL | CC8.1 | Branch protection, mandatory PR peer review, and Segregation of Duties |
| `SOC2CC-006` | HIGH | CC8.1 | Emergency hotfixes linked to tickets with <= 48h retro-approval |
| `SOC2CC-007` | HIGH | CC8.1, PI1.2 | Cryptographic CI/CD artifact signing and SLSA build provenance |
| `SOC2CC-008` | HIGH | CC7.1, CC7.2 | 100% SIEM/EDR fleet coverage with tamper-protected centralized logs |
| `SOC2CC-009` | HIGH | CC7.1 | Critical CVE remediation within 14-day SLA under continuous scanning |
| `SOC2CC-010` | HIGH | CC7.1, CC4.1 | Annual (<= 365d) independent pentest with all high/critical closed |
| `SOC2CC-011` | HIGH | A1.2 | Encrypted backups and quarterly (<= 90d) DR restore drills meeting RTO/RPO |
| `SOC2CC-012` | HIGH | C1.1, CC6.1 | KMS automatic annual key rotation and TLS 1.3 (min TLS 1.2) |
| `SOC2CC-013` | MEDIUM | C1.2 | Confidential data retention schedule and verified disposal certificates |
| `SOC2CC-014` | MEDIUM | CC9.2 | Annual critical vendor SOC 2 Type II, bridge letter, and CUEC review |
| `SOC2CC-015` | MEDIUM | CC7.3, CC7.4 | Approved Incident Response Plan and annual (<= 365d) tabletop drill |
| `SOC2CC-016` | MEDIUM | CC1.4, CC2.2 | 100% annual security awareness training and policy acknowledgement |
| `SOC2CC-017` | MEDIUM | CC1.4 | 100% pre-employment background checks and NDA execution |
| `SOC2CC-018` | MEDIUM | CC3.2, CC3.4 | Annual enterprise risk register refresh with fraud risk and executive sign-off |
| `SOC2CC-019` | HIGH | PI1.1, PI1.4 | Pipeline input schema validation and zero unreconciled batch errors |
| `SOC2CC-020` | MEDIUM | P1.1, P4.1, CC1.2 | Current privacy notice, <= 30d DSAR SLA, annual oversight charter review |

### Pillar II: Automated Evidence Integrity & Merkle Ledger (`EVID-001`..`EVID-020`)

| Rule ID | Severity | Audit Dimension | Integrity Objective |
| :--- | :--- | :--- | :--- |
| `EVID-001` | CRITICAL | Cryptographic Integrity | Valid 64-hex SHA-256 digest matching canonical payload on every artifact |
| `EVID-002` | CRITICAL | Cryptographic Integrity | Bundle Merkle root matches domain-separated binary SHA-256 tree |
| `EVID-003` | HIGH | Temporal Integrity | RFC 3161 TSA verification and strictly monotonic UTC ISO-8601 timestamps |
| `EVID-004` | HIGH | Type II Window | Full observation-window coverage with zero dark-period gaps > 30 days |
| `EVID-005` | HIGH | Freshness TTL | Every evidence artifact within its configured freshness TTL |
| `EVID-006` | HIGH | IPE Completeness | 100% population count & hash reconciliation (HR, Git PRs, change tickets) |
| `EVID-007` | MEDIUM | CPA Sampling | AICPA minimum sample size met across all observation-window quarters |
| `EVID-008` | CRITICAL | Data Sanitization | Zero plaintext secrets, private keys, tokens, or SSNs in exported bundles |
| `EVID-009` | HIGH | Immutability | WORM / S3 Object Lock (COMPLIANCE/GOVERNANCE) with >= 7-year retention |
| `EVID-010` | HIGH | Collector Security | Evidence collector credentials strictly read-only with zero write scopes |
| `EVID-011` | MEDIUM | Exception Governance | All control exceptions linked to remediation tickets and signed compensating controls |
| `EVID-012` | HIGH | Manifest Schema | Valid manifest schema version, entity ID, period bounds, scope, and counts |
| `EVID-013` | MEDIUM | Auditor Delivery | Signed CPA bundle delivered over read-only, time-bounded portal access |
| `EVID-014` | HIGH | IPE Provenance | Source system, extraction query, and collector identity recorded per artifact |
| `EVID-015` | HIGH | IPE Query Audit | Extraction query parameters logged and date-filtered to exact audit window |
| `EVID-016` | MEDIUM | Clock Sync | NTP/chrony UTC drift verified <= 1000 ms across collector infrastructure |
| `EVID-017` | MEDIUM | Deterministic Ordering | Unique, lexicographically sorted artifact IDs prior to Merkle sealing |
| `EVID-018` | HIGH | TSC Mapping | 100% of declared in-scope AICPA TSC criteria mapped to verified evidence |
| `EVID-019` | MEDIUM | Subservice Continuity | Zero coverage gap days across subservice vendor SOC 2 reports and bridge letters |
| `EVID-020` | LOW | Workpaper Hygiene | Normalized `control_id`, `environment`, and `description` on all artifacts |

### Cross-Layer Qualified-Opinion Failure Correlator (`SOCE-X01`..`SOCE-X05`)

| Rule ID | Severity | Correlated Compound Failure |
| :--- | :--- | :--- |
| `SOCE-X01` | CRITICAL | Bypassed PR review / emergency change gap + incomplete population/IPE proof |
| `SOCE-X02` | CRITICAL | Unprotected admin MFA / wildcard IAM + stale access review or window gap |
| `SOCE-X03` | CRITICAL | Untested DR backup + SHA-256 digest, Merkle root, or WORM integrity failure |
| `SOCE-X04` | CRITICAL | Overdue critical CVE / pentest finding + unlogged exception or missing mapping |
| `SOCE-X05` | CRITICAL | Plaintext secret/PII leak in evidence bundle + confidentiality/delivery gap |

## Ecosystem Alignment

- **Free Baseline Entry (`tool_199` & `tool_200`)**: Local zero-dependency triage utilities for control posture validation and SHA-256 Merkle evidence bundle verification.
- **Production Engine (`LS-99` — `SOC2Type2AutoEvidenceGuard Pro`)**: Full 45-rule deterministic SOC 2 Type II continuous compliance engine, automated collector blueprints, Merkle evidence ledger, and OASIS SARIF 2.1.0 CI/CD gate.
- **Enterprise Rollout (`LS-87`, $599 — Enterprise 100-Seat DevSecOps Ultimate Suite)**: 100-seat enterprise governance suite covering multi-team SOC 2 Type II automation, executive CPA playbooks, compliance mappings, and organization-wide continuous audit pipelines.
