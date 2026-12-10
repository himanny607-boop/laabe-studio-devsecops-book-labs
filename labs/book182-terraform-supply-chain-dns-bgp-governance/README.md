# Book182 Zero-Dependency Auditing Suite (`code_samples/`)

**Companion Production Code for *Terraform Supply Chain, Zero-Trust DNS/BGP & Enterprise Governance* (Book182)**

Zero third-party dependencies — Python 3.11+ standard library only. Designed for air-gapped CI/CD runners, zero-bytecode execution (`PYTHONDONTWRITEBYTECODE=1 python3 -B`), deterministic SHA-256 evidence digests, and native OASIS SARIF 2.1.0 GitHub Code Scanning / GitLab SAST integration.

## Ecosystem Alignment
- **Pillar 1 (`terraform_supply_chain_auditor.py`, `TFSC-001`..`TFSC-020`):** Aligned with **`LS-101` (`TerraformModuleRegistryGuard Pro`)** and offline browser auditor **`tool_205`**.
- **Pillar 2 (`zerotrust_dns_bgp_auditor.py`, `ZDNS-001`..`ZDNS-020`):** Aligned with **`LS-102` (`ZeroTrustDNSBGPGuard Pro`)** and offline browser auditor **`tool_206`**.
- **Pillar 3 (`enterprise_governance_auditor.py`, `EGOV-001`..`EGOV-020`):** Aligned with **`LS-100` (`$699` 100th Centennial / 800-SKU Enterprise 200-Seat DevSecOps Crown Suite — `crown100_enterprise_cli.py`)** and offline browser auditor **`tool_207`**.
- **Unified Gate (`crown_governance_gate_cli.py`, `TDE-X01`..`TDE-X05`):** Evaluates all 65 deterministic rules, synthesizes 5 cross-pillar compound risk chains, and outputs JSON, OASIS SARIF 2.1.0, or Markdown PR summaries.

## Quick Start

```bash
# Run the hardened reference baseline (expect exit code 0, score 100/100)
PYTHONDONTWRITEBYTECODE=1 python3 -B crown_governance_gate_cli.py \
  --demo-hardened --format markdown --fail-on high

# Run the vulnerable demo posture and emit OASIS SARIF 2.1.0 (expect exit code 2)
PYTHONDONTWRITEBYTECODE=1 python3 -B crown_governance_gate_cli.py \
  --demo-vulnerable --format sarif --fail-on high --output crown_results.sarif

# Audit your own unified JSON bundle
PYTHONDONTWRITEBYTECODE=1 python3 -B crown_governance_gate_cli.py \
  --input ./posture_bundle.json --format json --fail-on critical
```

## Running the Unit Test Suite

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_crown_governance_suite.py
```

All tests execute strictly with Python's standard library and write zero `.pyc` or `__pycache__` artifacts.
