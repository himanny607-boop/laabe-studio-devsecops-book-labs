# SOC 2 & ISO/IEC 27001:2022 Automated Compliance Engineering Suite

Zero-dependency pure Python 3.11+ standard-library compliance engine accompanying **Volume 20** of the *Laabe Studio Zero-Dependency Engineering Manuals* (`SOC 2 & ISO 27001 Automated Compliance Engineering Handbook`), paired with **LS-75** (`SOC2ISO27kEvidencePro` / `ComplianceEvidenceGate Pro`) and **tool_124** (`https://laabe-studio.pages.dev/tools/`).

## Components (60 Deterministic Compliance Rules)

| Module | Scope | Rules |
| --- | --- | --- |
| `soc2_control_auditor.py` | SOC 2 Type II Trust Services Criteria (`CC6`–`CC9`, `A1`, `C1`, `PI1`, `P1`/`P3`), JSON + built-in zero-dependency YAML parser | `SOC2-001`–`SOC2-020` (20) |
| `iso27001_annex_a_auditor.py` | ISO/IEC 27001:2022 Statement of Applicability (93 controls across `A.5`–`A.8`) & ISMS Clauses 6/9/10 | `ISO27K-001`–`ISO27K-020` (20) |
| `sarif_compliance_aggregator.py` | Multi-scanner OASIS SARIF 2.1.0 deduplication, severity normalization, SOC 2 <-> ISO 27001 crosswalk, SHA-256 & HMAC hash-chain tamper detection, TTL freshness & observation-window gap checks | `EVD-001`–`EVD-015` (15) |
| `compliance_evidence_gate_cli.py` | Unified CI/CD Gate CLI, Cross-Standard Cascading Audit Failure Correlator, Readiness Score (0–100 / Grade A–F), merged OASIS SARIF 2.1.0 export & Markdown/JSON Auditor Delivery Packages | `CMPCROSS-001`–`CMPCROSS-005` (5) |
| `test_soc2_iso27001_suite.py` | 102 independent unit tests covering all 60 rules, positive/negative paths, cryptographic chain tamper detection, SARIF schema validation, and CLI execution | 102 tests |

## Zero-Dependency Verification Commands

Run the full test suite without generating any `.pyc` bytecode artifacts:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_soc2_iso27001_suite.py
```

Verify zero `.pyc` / `__pycache__` files:

```bash
find . -name "*.pyc" -o -name "__pycache__"
```

Run the unified CLI compliance gate:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B compliance_evidence_gate_cli.py \
  --soc2 soc2_evidence.json \
  --iso27k iso27001_evidence.json \
  --sarif semgrep.sarif \
  --sarif trivy.sarif \
  --manifest evidence_manifest.json \
  --evidence-dir ./evidence_artifacts \
  --hmac-key "$CCM_HMAC_KEY" \
  --min-score 85 \
  --out-json audit_report.json \
  --out-md auditor_delivery_package.md \
  --out-sarif compliance_gate.sarif
```
