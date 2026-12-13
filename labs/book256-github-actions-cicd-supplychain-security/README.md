# Book256 Zero-Dependency Python Lab — GitHub Actions CI/CD & Supply-Chain Security (2027)

Companion zero-dependency Python 3.11+ laboratory for ***GitHub Actions CI/CD & Supply-Chain Security Handbook 2027: Zero-Trust Workflows, SLSA Provenance, OIDC Federation & Runner Defense*** by **Laabe Studio**.

## Modules Included

1. **`gha_workflow_security_auditor.py`** — 18-rule (`GHA001`–`GHA018`) static GitHub Actions workflow security auditor (40-char SHA pinning, `pull_request_target` pwn-request guard, shell expression injection, least-privilege `permissions`, `persist-credentials: false`, secret leakage, self-hosted runner exposure, OIDC scoping, SBOM/provenance checks) with blast-radius grading and OASIS SARIF 2.1.0 & JSON CLI export.
2. **`slsa_provenance_sbom_verifier.py`** — Pure-Python SLSA v1.0 / in-toto DSSE attestation builder & constant-time HMAC-SHA256 verifier, CycloneDX 1.5 & SPDX 2.3 SBOM generators, PURL parser, vulnerability/license policy evaluator, and dependency lockfile drift auditor.
3. **`oidc_runner_governance_engine.py`** — GitHub OIDC JWT claims & cloud trust-policy wildcard/branch auditor (AWS/GCP/Azure), zero-trust runner egress allowlist & metadata IP blocker, raw/base64/double-base64/hex secret exfiltration detector, and CI/CD FinOps budget circuit breaker (`NORMAL` / `THROTTLE` / `CIRCUIT_OPEN`).
4. **`test_gha_supplychain_security_suite.py`** — Complete stdlib-only unit test suite (`230` independent tests, zero hardcoded secrets).

## Quick Run (Zero External Dependencies, Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
PYTHONDONTWRITEBYTECODE=1 python3 -B gha_workflow_security_auditor.py --list-rules
```

## Production Upgrade Path

Need turnkey hardened GitHub Actions reusable workflows, automated Renovate/Dependabot SHA-pinning configs, AWS/GCP/Azure Terraform OIDC trust modules, SLSA v1.0 attestation templates, egress firewall policies, and SARIF Code Scanning gates?
- Upgrade to **`LS-157` ($19)** — *GitHub Actions CI/CD & Supply-Chain Security Production Hardening Kit* at https://laabe-studio.pages.dev/
