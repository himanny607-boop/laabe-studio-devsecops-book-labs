# Book210_EN — ClickHouse, Vector & OpenSearch High-Volume SIEM Security Code Suite

Zero-dependency Python 3.11+ three-plane static security auditing, cryptographic SHA-256 hash-chain & Merkle tree tamper verification, cross-plane kill-chain correlation (`COS-001..006`), and OASIS SARIF 2.1.0 fail-closed CI/CD merge-gate suite accompanying the monograph *ClickHouse, OpenSearch & High-Volume SIEM Security*.

## Architecture & Module Inventory

| Module | Pillar / Scope | Rules / Chains | Native Parsed Formats | Product Alignment |
|---|---|---|---|---|
| `clickhouse_vector_auditor.py` | Pillar I: ClickHouse Security & Vector Pipelines | `CHVC-001`..`CHVC-015` (15) | `.xml`, `.sql`, `.toml`, `.yaml`/`.yml`, `.json` | `LS-121`, `tool_261` |
| `opensearch_rbac_auditor.py` | Pillar II: OpenSearch Security & Elasticsearch X-Pack | `OSES-001`..`OSES-015` (15) | `.yml`/`.yaml`, `.json` (ISM/ILM, Snapshots, Templates) | `LS-123`, `tool_263` |
| `siem_pipeline_integrity_auditor.py` | Pillar III: SIEM Integrity, Sigma, Merkle & SOAR | `SIEM-001`..`SIEM-015` (15) + Merkle/Hash-Chain | Sigma `.yml`/`.yaml`, SIEM Pipeline `.json` | `LS-121`, `LS-123`, `LS-115 ($799)` |
| `unified_siem_sarif_gate.py` | Unified Three-Plane Correlation & SARIF 2.1.0 Gate | `COS-001`..`COS-006` (6 chains) + 45 rules | Recursive multi-format router + SARIF 2.1.0 | `LS-121`, `LS-123`, `LS-115 ($799)`, `tool_261`, `tool_263` |
| `test_clickhouse_opensearch_siem_suite.py` | Deterministic Verification Test Suite | 200+ independent `def test_*` methods | Python `unittest` (stdlib only) | Zero-Bytecode Verified (`PYC_COUNT = 0`) |

## Zero-Dependency & Zero-Bytecode Execution

All modules use **Python 3.11+ standard library only** (`argparse`, `dataclasses`, `hashlib`, `ipaddress`, `json`, `pathlib`, `re`, `sys`, `tomllib`, `unittest`, `urllib.parse`, `xml.etree.ElementTree`) with zero third-party `pip` packages. Always invoke with `PYTHONDONTWRITEBYTECODE=1 python3 -B` to guarantee `PYC_COUNT = 0`.

### 1. Run Full Deterministic Unit Test Suite

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_clickhouse_opensearch_siem_suite.py
```

### 2. Run Unified Three-Plane SARIF 2.1.0 CI/CD Gate

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_siem_sarif_gate.py \
  --target /path/to/siem-repo \
  --sarif siem_security_gate.sarif \
  --json siem_security_gate.json \
  --fail-on HIGH
```

- **Exit Code `0`**: Clean pass (zero findings at or above `--fail-on` and zero active `COS-001..006` kill-chains).
- **Exit Code `2`**: Fail-closed merge block (severity threshold breach, active cross-plane kill-chain, or invalid target path).

### 3. Run Individual Pillar Auditors

```bash
# Pillar I: ClickHouse & Vector Telemetry Pipeline Auditor (LS-121 / tool_261)
PYTHONDONTWRITEBYTECODE=1 python3 -B clickhouse_vector_auditor.py \
  --target ./clickhouse_vector_configs --json chvc_report.json

# Pillar II: OpenSearch & Elasticsearch RBAC/ISM Auditor (LS-123 / tool_263)
PYTHONDONTWRITEBYTECODE=1 python3 -B opensearch_rbac_auditor.py \
  --target ./opensearch_configs --json oses_report.json

# Pillar III: SIEM Pipeline Integrity, Sigma & Merkle Auditor (LS-115 ($799))
PYTHONDONTWRITEBYTECODE=1 python3 -B siem_pipeline_integrity_auditor.py \
  --target ./siem_detections --json siem_report.json
```

## Cross-Plane Compound SIEM Kill-Chains (`COS-001`..`COS-006`)

| Chain ID | Severity | Primary Trigger | Secondary Trigger | Compound Attack Path |
|---|---|---|---|---|
| `COS-001` | CRITICAL | `CHVC-001` / `CHVC-002` / `CHVC-010` | `CHVC-008` / `SIEM-002` / `SIEM-011` | Exposed ClickHouse / Plaintext Vector Edge -> Raw PII Leak & Backdated Log Forgery |
| `COS-002` | CRITICAL | `OSES-001` / `OSES-002` / `OSES-003` | `OSES-004` / `OSES-009` / `SIEM-003` | OpenSearch Anonymous/Wildcard Superadmin + No TLS -> Cross-Tenant Breach & Audit Blinding |
| `COS-003` | CRITICAL | `OSES-011` / `CHVC-013` | `SIEM-006` / `OSES-008` | Painless / ClickHouse URL-Function SSRF + Unverified SOAR Webhook -> Cloud Metadata Pivot |
| `COS-004` | CRITICAL | `OSES-007` / `CHVC-006` / `OSES-006` | `SIEM-005` / `SIEM-008` / `CHVC-012` | Mutable Retention & Non-WORM Snapshots + No Merkle Chain -> Forensic Evidence Destruction |
| `COS-005` | HIGH | `CHVC-009` / `CHVC-011` | `SIEM-001` / `SIEM-004` / `SIEM-015` | Vector Memory-Buffer Drop / No DLQ + Suppressed Sigma + No Canary -> Silent Evasion |
| `COS-006` | HIGH | `CHVC-007` / `OSES-013` / `OSES-015` | `SIEM-007` / `SIEM-009` | Uncapped Quotas & Mapping Explosion + No Hot-Tier Circuit Breakers -> SIEM EDoS Collapse |

## Compliance Framework Alignment

All findings and OASIS SARIF 2.1.0 outputs map deterministically to six enterprise compliance standards:
- **SOC 2** (`CC6.1`, `CC6.2`, `CC6.6`, `CC6.7`, `CC7.1`, `CC7.2`, `CC7.3`, `A1.2`)
- **ISO/IEC 27001:2022** (`A.5.7`, `A.5.26`, `A.8.2`, `A.8.3`, `A.8.5`, `A.8.6`, `A.8.9`, `A.8.11`, `A.8.15`, `A.8.16`, `A.8.17`, `A.8.20`, `A.8.22`, `A.8.24`)
- **PCI-DSS 4.0** (`Req 1.3`, `Req 2.2`, `Req 3.4`, `Req 3.5`, `Req 4.2`, `Req 7.2`, `Req 8.2`, `Req 8.4`, `Req 10.2`, `Req 10.3`, `Req 10.5`, `Req 10.6`)
- **HIPAA Security Rule** (`164.312(a)(1)`, `164.312(a)(2)(iv)`, `164.312(b)`, `164.312(c)(1)`, `164.312(e)`, `164.316(b)(2)`)
- **NIST SP 800-92** (Guide to Computer Security Log Management)
- **EU NIS2 Directive** (Article 21 Cybersecurity Risk-Management Measures)
