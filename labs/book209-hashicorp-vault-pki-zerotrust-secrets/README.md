# Book209_EN — HashiCorp Vault, Dynamic PKI & Zero-Trust Secrets Engineering Code Suite

Zero-dependency Python 3.11+ three-plane deterministic static security auditing, cross-plane Vault-PKI-Kubernetes kill-chain correlation (`VPZ-001`..`VPZ-006`), six-framework compliance mapping, and OASIS SARIF 2.1.0 fail-closed CI/CD merge-gate suite accompanying the monograph *HashiCorp Vault, Dynamic PKI & Zero-Trust Secrets Engineering*.

## Architecture & Module Inventory

| Module | Pillar / Scope | Rules / Chains | Native Formats | Product Alignment |
|---|---|---|---|---|
| `vault_hcl_policy_auditor.py` | Pillar I: Vault HCL Policies, Auth & Cluster Hardening | `VHCL-001`..`VHCL-015` (15) | `.hcl`, `.tf`, `.json` | `LS-122 ($129)` / `tool_262` |
| `vault_pki_chain_auditor.py` | Pillar II: Dynamic PKI, CA Isolation & X.509 Lifecycle | `VPKI-001`..`VPKI-015` (15) | `.tf`, `.hcl`, `.json` | `LS-122 ($129)` / `tool_262` |
| `vault_k8s_secrets_auditor.py` | Pillar III: Kubernetes Auth, Agent tmpfs, CSI, VSO & SPIFFE | `VK8S-001`..`VK8S-015` (15) | `.yaml`/`.yml`, `.tf`, `.hcl`, `.json` | `LS-122 ($129)` / `tool_262` |
| `unified_vault_pki_sarif_gate.py` | Unified Cross-Plane Correlation & SARIF 2.1.0 Gate | `VPZ-001`..`VPZ-006` (6 chains) + 45 rules | Recursive multi-format router + SARIF 2.1.0 | `LS-122 ($129)`, `LS-115 ($799)`, `tool_262` |
| `test_vault_pki_zerotrust_suite.py` | Deterministic Unit Test Suite | 225 independent `def test_*` methods | Python `unittest` (stdlib only) | Zero-Bytecode Verified (`PYC_COUNT = 0`) |

## Zero-Dependency & Zero-Bytecode Execution

All modules use **Python 3.11+ standard library only** (`argparse`, `dataclasses`, `json`, `pathlib`, `re`, `sys`, `tempfile`, `unittest`) with zero `pip` packages. Always invoke with `PYTHONDONTWRITEBYTECODE=1 python3 -B` to guarantee `PYC_COUNT = 0`.

### 1. Run Full Deterministic Unit Test Suite

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_vault_pki_zerotrust_suite.py
```

### 2. Run Unified Three-Plane SARIF 2.1.0 CI/CD Gate

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_vault_pki_sarif_gate.py \
  --target /path/to/vault-k8s-repo \
  --sarif vault_pki_zerotrust.sarif \
  --json vault_pki_zerotrust.json \
  --fail-on HIGH
```

- **Exit Code `0`**: Clean pass (zero findings at or above `--fail-on` and zero active `VPZ-001..006` cross-plane kill-chains).
- **Exit Code `2`**: Fail-closed merge block (severity threshold breach, correlated cross-plane kill-chain, or invalid target path).

### 3. Run Individual Pillar Auditors

```bash
# Pillar I: Vault HCL Policy, Auth & Cluster Hardening (LS-122 ($129) / tool_262)
PYTHONDONTWRITEBYTECODE=1 python3 -B vault_hcl_policy_auditor.py \
  --target ./vault_policies --json vault_hcl_report.json

# Pillar II: Vault Dynamic PKI & X.509 Chain Lifecycle (LS-122 ($129) / tool_262)
PYTHONDONTWRITEBYTECODE=1 python3 -B vault_pki_chain_auditor.py \
  --target ./vault_pki --json vault_pki_report.json

# Pillar III: Kubernetes Auth, Agent tmpfs, CSI & VSO (LS-122 ($129) / tool_262)
PYTHONDONTWRITEBYTECODE=1 python3 -B vault_k8s_secrets_auditor.py \
  --target ./k8s_manifests --json vault_k8s_report.json
```

## Cross-Plane Kill-Chain Correlators (`VPZ-001`..`VPZ-006`)

| Chain ID | Severity | Primary Trigger | Secondary Trigger | Compound Risk |
|---|---|---|---|---|
| `VPZ-001` | CRITICAL | `VK8S-001` / `VK8S-002` | `VHCL-001`..`VHCL-004` | Wildcard K8s Auth Pivot -> Vault Wildcard HCL / Sudo Control-Plane Takeover |
| `VPZ-002` | CRITICAL | `VPKI-001`..`VPKI-003` | `VPKI-015` / `VHCL-001` / `VHCL-004` / `VPKI-004` | Unconstrained PKI Role / Online Root + Permissive ACL -> Arbitrary Rogue X.509 mTLS Forgery |
| `VPZ-003` | CRITICAL | `VK8S-006` / `VK8S-004` / `VK8S-005` | `VHCL-008` / `VHCL-010` / `VK8S-012` / `VK8S-015` | Static K8s Secret / Disk-Backed Leak + Unbounded TTL/AppRole -> Persistent Offline Exfiltration |
| `VPZ-004` | CRITICAL | `VK8S-011` / `VK8S-010` | `VHCL-012` / `VK8S-014` / `VK8S-003` / `VK8S-009` | Flat K8s Pod Network / Privileged Pod + Weak Vault TLS / Exposed UI -> Lateral Interception & IMDS Pivot |
| `VPZ-005` | HIGH | `VPKI-014` / `VPKI-010` / `VPKI-011` | `VPKI-004` / `VPKI-005` / `VPKI-013` / `VPKI-009` | Exported CA Key / Missing Auto-Tidy / Disabled CRL + Long-Lived Leaf Certs -> Unrevocable PKI Compromise & Raft OOM |
| `VPZ-006` | HIGH | `VHCL-011` / `VHCL-015` | `VHCL-013` / `VHCL-003` / `VHCL-014` / `VK8S-013` | Missing Dual Audit Sinks / Raw Secret Logging + Standing Root Token -> Blind Control-Plane Persistence |

## Compliance Framework Alignment

All 45 static rules, 6 cross-plane kill-chains, and OASIS SARIF 2.1.0 outputs map deterministically to:
- **NIST SP 800-207** (Zero Trust Architecture)
- **SOC 2** (`CC6.1`, `CC6.2`, `CC6.6`, `CC6.7`, `CC7.2`, `CC8.1`)
- **ISO/IEC 27001:2022** (`A.8.2`, `A.8.3`, `A.8.5`, `A.8.6`, `A.8.9`, `A.8.10`, `A.8.12`, `A.8.15`, `A.8.22`, `A.8.24`)
- **PCI-DSS 4.0** (`Req 1.3`, `Req 2.2`, `Req 3.5`, `Req 3.6`, `Req 4.2`, `Req 7.2`, `Req 8.4`, `Req 8.6`, `Req 10.2`)
- **HIPAA Security Rule** (`164.312(a)`, `164.312(b)`, `164.312(e)`)
- **FedRAMP** (`AC-6`, `AC-12`, `AU-2`, `CM-3`, `CM-5`, `CM-6`, `CM-7`, `IA-2`, `IA-3`, `IA-5`, `SC-5`, `SC-7`, `SC-8`, `SC-12`, `SC-13`, `SC-17`, `SC-28`)
