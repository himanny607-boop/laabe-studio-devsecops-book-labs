# Book174 Zero-Dependency Supply-Chain, FinOps & PCI-DSS 4.0 Audit Suite

Companion production code for **Book174: Container SBOM, Cloud FinOps & PCI-DSS 4.0 Engineering** (Python 3.11+ standard library only, zero external packages, zero bytecode pollution).

## Modules & Companion Tools

| Module | Companion SKU / Product | Tool ID | Rules | Scope |
| :--- | :--- | :--- | :--- | :--- |
| `container_sbom_auditor.py` | **LS-94** (`ContainerImageSBOMGuard Pro`) | `tool_189` | `SBOM-001`..`SBOM-020` | OCI Image Spec v1.1, Dockerfiles, CycloneDX 1.5, SPDX 2.3, OpenVEX, SLSA v1.0 Provenance, Sigstore Cosign, Distroless/Chainguard |
| `cloud_finops_auditor.py` | **LS-95** (`CloudFinOpsWasteGuard Pro`) | `tool_190` | `FINOPS-001`..`FINOPS-020` | FinOps FOCUS 1.0 schema, mandatory tags, idle GPU/compute, orphaned volumes/EIPs/NAT, K8s VPA/HPA/Karpenter, tiering, CUD/SP coverage |
| `pci_dss_4_0_auditor.py` | **LS-96** (`PCI-DSS 4.0 ComplianceGuard Pro`) | `tool_191` | `PCI4-001`..`PCI4-020` | PCI-DSS v4.0 / v4.0.1 all 12 requirements & 2025-03-31 mandates (Req 1 CDE, Req 3 PAN/SAD, Req 4 TLS, Req 6.4.3 SRI/CSP, Req 8.3.6/8.4.2, Req 10.4.1.1, Req 11.6.1, Req 12.3.1 TRA) |
| `sbom_finops_pcidss_gate_cli.py` | Unified 65-Rule CI/CD Gate | `tool_189`..`191` | 60 + `SFP-X01`..`X05` | Cross-layer risk correlation, deterministic SHA-256 digests, JSON, text summary, and OASIS SARIF 2.1.0 export |
| `test_sbom_finops_pcidss_suite.py` | Automated Verification Suite | `unittest` | 172 unit tests | Positive/negative verification for all 60 single-layer rules, 5 cross-layer chains, SARIF 2.1.0 schema, and CLI exit codes |

## Quick Start (Zero Bytecode)

Always run with `PYTHONDONTWRITEBYTECODE=1 python3 -B` so no `__pycache__` or `.pyc` artifacts are created:

```bash
# Run the full unit test suite (145+ tests)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_sbom_finops_pcidss_suite.py

# Run individual pillar auditors
PYTHONDONTWRITEBYTECODE=1 python3 -B container_sbom_auditor.py ./containers/ --fail-on HIGH
PYTHONDONTWRITEBYTECODE=1 python3 -B cloud_finops_auditor.py ./finops/ --fail-on HIGH
PYTHONDONTWRITEBYTECODE=1 python3 -B pci_dss_4_0_auditor.py ./pci_cde/ --fail-on HIGH

# Run the unified 65-rule CI/CD gate with JSON + OASIS SARIF 2.1.0 export
PYTHONDONTWRITEBYTECODE=1 python3 -B sbom_finops_pcidss_gate_cli.py \
  --sbom ./containers/ \
  --finops ./finops/ \
  --pci ./pci_cde/ \
  --fail-on HIGH \
  --json-out report.json \
  --sarif-out results.sarif
```

## Exit Codes

- `0`: Gate passed (no findings at or above `--fail-on` severity threshold)
- `1`: Gate failed (one or more findings met or exceeded `--fail-on`)
- `2`: CLI usage or missing input path error
