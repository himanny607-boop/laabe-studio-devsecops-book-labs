# Book206_EN — Multi-Cloud FinOps, GCP VPC Service Controls & Azure Entra ID Security Code Suite

Zero-dependency Python 3.11+ three-plane joint static security auditing, annualized FinOps savings quantification (`FinOpsSavingsLedger` + FOCUS 1.0 CSV/JSON), cross-plane kill-chain correlation (`MFS-001..006`), and OASIS SARIF 2.1.0 fail-closed CI/CD merge-gate suite accompanying the monograph *Multi-Cloud FinOps, GCP VPC Service Controls & Azure Entra ID Security*.

## Architecture & Module Inventory

| Module | Pillar / Scope | Rules / Chains | Native Formats | Product Alignment |
|---|---|---|---|---|
| `multicloud_finops_auditor.py` | Pillar I: Multi-Cloud FinOps & FOCUS 1.0 | `FINOPS-001`..`FINOPS-015` (15) + `FinOpsSavingsLedger` | `.json`, `.tf` (HCL), K8s `.yaml`/`.yml` | `LS-120 ($129)`, `tool_253` |
| `gcp_bigquery_vpcsc_auditor.py` | Pillar II: GCP BigQuery & VPC Service Controls | `GCPVSC-001`..`GCPVSC-015` (15) | `.json`, `.tf` (HCL), `.sql` (BigQuery DDL/DCL) | `LS-118`, `tool_254` |
| `azure_entra_aks_auditor.py` | Pillar III: Azure Entra ID & AKS RBAC | `AZENT-001`..`AZENT-015` (15) | `.json`, `.tf` (HCL), `.bicep`, K8s RBAC `.yaml`/`.yml` | `LS-119`, `tool_255` |
| `unified_finops_multicloud_sarif_gate.py` | Unified Three-Plane Correlation & SARIF Gate | `MFS-001`..`MFS-006` (6 chains) + 45 rules | Auto-discovers `.json`, `.tf`, `.bicep`, `.sql`, `.yaml`/`.yml` | `LS-118`, `LS-119`, `LS-120 ($129)`, `LS-115 ($799)` |
| `test_multicloud_finops_security_suite.py` | Deterministic Unit Test Suite | 200+ independent `def test_*` methods | Python `unittest` (stdlib only) | Zero-Bytecode Verified (`PYC_COUNT = 0`) |

## Zero-Dependency & Zero-Bytecode Execution

All modules use **Python 3.11+ standard library only** (`argparse`, `csv`, `dataclasses`, `io`, `json`, `pathlib`, `re`, `sys`, `unittest`) with zero `pip` packages. Always invoke with `PYTHONDONTWRITEBYTECODE=1 python3 -B` to guarantee `PYC_COUNT = 0`.

### 1. Run Full Deterministic Unit Test Suite

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_multicloud_finops_security_suite.py
```

### 2. Run Unified Three-Plane SARIF 2.1.0 & FinOps Savings Gate

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_finops_multicloud_sarif_gate.py \
  --target /path/to/cloud-repo \
  --sarif multicloud_security_finops.sarif \
  --json multicloud_security_finops.json \
  --focus-csv focus_1_0_savings.csv \
  --fail-on HIGH \
  --min-annual-savings-alert 50000
```

- **Exit Code `0`**: Clean pass (zero findings at or above `--fail-on`, zero active `MFS-001..006` kill-chains, and annualized waste below `--min-annual-savings-alert`).
- **Exit Code `2`**: Fail-closed merge block (severity threshold breach, correlated cross-plane kill-chain, FinOps waste threshold breach, or invalid target path).

### 3. Run Individual Pillar Auditors

```bash
# Pillar I: Multi-Cloud FinOps & FOCUS 1.0 Ledger (LS-120 ($129) / tool_253)
PYTHONDONTWRITEBYTECODE=1 python3 -B multicloud_finops_auditor.py \
  --target ./finops_inventory --focus-csv focus_1_0.csv --json finops_report.json

# Pillar II: GCP BigQuery & VPC Service Controls (LS-118 / tool_254)
PYTHONDONTWRITEBYTECODE=1 python3 -B gcp_bigquery_vpcsc_auditor.py \
  --target ./gcp_infra --json gcp_vpcsc_report.json

# Pillar III: Azure Entra ID & AKS RBAC (LS-119 / tool_255)
PYTHONDONTWRITEBYTECODE=1 python3 -B azure_entra_aks_auditor.py \
  --target ./azure_infra --json azure_entra_report.json
```

## Cross-Plane Kill-Chains & FinOps-Bleed Correlators (`MFS-001`..`MFS-006`)

| Chain ID | Severity | Primary Trigger | Secondary Trigger | Compound Risk |
|---|---|---|---|---|
| `MFS-001` | CRITICAL | `AZENT-003` / `AZENT-005` | `AZENT-007` / `FINOPS-002` / `FINOPS-015` | Entra OAuth/Standing Admin -> AKS Local Admin -> GPU/Egress FinOps Bleed |
| `MFS-002` | CRITICAL | `GCPVSC-013` | `GCPVSC-001`/`002`/`004` / `FINOPS-005` | GCP SA Key Leak + Missing/Dry-Run VPC-SC -> Uncapped BigQuery Exfiltration & `$6.25/TiB` Spike |
| `MFS-003` | CRITICAL | `AZENT-014` | `AZENT-011` / `AZENT-010` / `GCPVSC-003` | AKS Flat Pod/IMDS Pivot + Wildcard RBAC -> Federated Secret Pivot to GCP BigQuery |
| `MFS-004` | CRITICAL | `GCPVSC-009` / `GCPVSC-010` | `GCPVSC-003` / `GCPVSC-007` | Unmasked BigQuery PII / Missing RLS + Wildcard VPC-SC Ingress -> Regulatory Breach |
| `MFS-005` | HIGH | `FINOPS-008` / `FINOPS-014` | `FINOPS-011` / `FINOPS-015` | Untagged Shadow AI/GPU + Uncapped Logging + Missing Budgets -> Silent FinOps Runaway |
| `MFS-006` | HIGH | `AZENT-015` | `GCPVSC-015` | Missing Audit Logs Across Entra ID, AKS & GCP VPC-SC -> Blind Cross-Cloud Lateral Movement |

## Compliance Framework Alignment

All findings, `FinOpsSavingsLedger` records, and OASIS SARIF 2.1.0 outputs map deterministically to:
- **SOC 2** (`CC6.1`, `CC6.2`, `CC6.6`, `CC6.7`, `CC7.2`, `CC8.1`)
- **ISO/IEC 27001:2022** (`A.5.9`, `A.8.2`, `A.8.3`, `A.8.5`, `A.8.6`, `A.8.9`, `A.8.10`, `A.8.11`, `A.8.15`, `A.8.22`, `A.8.24`)
- **PCI-DSS 4.0** (`Req 1.3`, `Req 2.2`, `Req 3.4`, `Req 3.5`, `Req 7.2`, `Req 8.4`, `Req 8.6`, `Req 10.2`, `Req 10.5`)
- **HIPAA Security Rule** (`164.312(a)`, `164.312(a)(2)(iv)`, `164.312(b)`, `164.312(e)`)
- **NIST SP 800-207** (Zero Trust Architecture)
- **FinOps FOCUS 1.0** (FinOps Open Cost and Usage Specification)
