# Book202_EN — Databricks Unity Catalog, GitLab CI & ArgoCD Security Code Suite

Zero-dependency Python 3.11+ static security auditing, cross-plane kill-chain correlation, and OASIS SARIF 2.1.0 CI/CD merge-gate suite accompanying the monograph *Databricks Unity Catalog, GitLab CI & ArgoCD Security*.

## Architecture & Module Inventory

| Module | Pillar / Scope | Rules / Chains | Native Formats | Product Alignment |
|---|---|---|---|---|
| `databricks_unity_catalog_auditor.py` | Pillar I: Databricks Unity Catalog | `DBUC-001`..`DBUC-015` (15) | `.json`, `.tf` (HCL), `.sql` (Unity DDL/DCL) | `LS-116`, `tool_245` |
| `gitlab_ci_runner_auditor.py` | Pillar II: GitLab CI & Runners | `GLCI-001`..`GLCI-015` (15) | `.json`, `.gitlab-ci.yml`, `config.toml` | `LS-117`, `tool_246` |
| `argocd_gitops_auditor.py` | Pillar III: ArgoCD GitOps | `ARGO-001`..`ARGO-015` (15) | `.json`, K8s YAML (`AppProject`, `Application`, `ConfigMap`, `Secret`) | `LS-117`, `tool_246` |
| `unified_lakehouse_gitops_sarif_gate.py` | Unified Cross-Plane Engine | `LGA-001`..`LGA-006` (6 chains) + 45 rules | Auto-discovers `.tf`, `.sql`, `.yml`/`.yaml`, `.toml`, `.json` | `LS-116`, `LS-117`, `LS-115 ($799)` |
| `test_lakehouse_gitops_security_suite.py` | Deterministic Unit Test Suite | 206 independent `def test_*` methods | Python `unittest` (stdlib only) | Zero-Bytecode Verified |

## Zero-Dependency & Zero-Bytecode Execution

All commands strictly require **Python 3.11+ standard library only** (`tomllib`, `json`, `re`, `pathlib`, `dataclasses`, `argparse`, `unittest`) and use `PYTHONDONTWRITEBYTECODE=1 python3 -B` to guarantee zero `.pyc` or `__pycache__` artifacts.

### 1. Run Full Unit Test Suite

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_lakehouse_gitops_security_suite.py
```

### 2. Run Unified Cross-Plane SARIF 2.1.0 Gate

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_lakehouse_gitops_sarif_gate.py \
  --target /path/to/your/repo \
  --sarif lakehouse_gitops_report.sarif \
  --json lakehouse_gitops_report.json \
  --fail-on HIGH
```

- **Exit Code `0`**: Clean pass (no findings at or above `--fail-on` threshold and zero active cross-plane kill-chains).
- **Exit Code `2`**: Fail-closed gate block (one or more findings meet/exceed `--fail-on`, an active `LGA-001..006` cross-plane kill-chain was correlated, or target path is invalid).

### 3. Run Individual Pillar Auditors

```bash
# Pillar I: Databricks Unity Catalog (.tf, .sql, .json)
PYTHONDONTWRITEBYTECODE=1 python3 -B databricks_unity_catalog_auditor.py --target ./lakehouse_infra

# Pillar II: GitLab CI & Runners (.gitlab-ci.yml, config.toml, .json)
PYTHONDONTWRITEBYTECODE=1 python3 -B gitlab_ci_runner_auditor.py --target ./ci_configs

# Pillar III: ArgoCD GitOps (AppProject, Application, argocd-rbac-cm, argocd-cm)
PYTHONDONTWRITEBYTECODE=1 python3 -B argocd_gitops_auditor.py --target ./gitops_manifests
```

## Cross-Plane Kill-Chains (`LGA-001`..`LGA-006`)

| Chain ID | Severity | Trigger Correlation | Compound Threat |
|---|---|---|---|
| `LGA-001` | CRITICAL | `GLCI-001` + `ARGO-001`/`003`/`004` | Privileged DinD Runner breakout -> ArgoCD Cluster Admin takeover |
| `LGA-002` | CRITICAL | `GLCI-005` + `DBUC-001`/`002` | Mutable GitLab CI `include:` hijack -> Unity Catalog `ALL PRIVILEGES` |
| `LGA-003` | CRITICAL | `GLCI-003` + `DBUC-005`/`009` | Static CI PAT/Secret leak -> Unmasked Unity Catalog PII exfiltration |
| `LGA-004` | HIGH | `ARGO-006` + `DBUC-008` | Unsigned GitOps commit -> Unpinned Databricks cluster init-script RCE |
| `LGA-005` | HIGH | `ARGO-009` + `DBUC-011` | Unguarded automated `prune: true` sync -> Eternal Delta Sharing leak |
| `LGA-006` | HIGH | `DBUC-003` + `ARGO-004` | Legacy DBFS/Hive lineage bypass + Unscoped ArgoCD RBAC persistence |

## Compliance Framework Alignment

Findings and SARIF 2.1.0 rule descriptors map natively to:
- **SOC 2** (`CC6.1`, `CC6.6`, `CC6.7`, `CC7.2`, `CC8.1`)
- **ISO/IEC 27001:2022** (`A.8.2`, `A.8.3`, `A.8.5`, `A.8.9`, `A.8.15`, `A.8.22`, `A.8.24`, `A.8.32`)
- **SLSA Build Level 3**
- **NIST SP 800-204D** (Strategies for the Integration of Software Supply Chain Security in DevSecOps CI/CD Pipelines)
- **PCI-DSS 4.0** (`Req 3.5`, `Req 4.2`, `Req 6.3`, `Req 6.5`, `Req 7.2`, `Req 10.2`)
