# Book161 Zero-Dependency Terraform State Drift & SLSA v1.0 Supply Chain Security Suite

Companion pure Python 3.11+ standard-library auditing toolkit for **`Terraform State Drift & SLSA Supply Chain Security`** (*Laabe Studio Zero-Dependency Engineering Manuals — Book161*).

## Companion Ecosystem Alignment

- **`LS-85` (`TerraformDriftGuard Pro`) / `tool_165`** — Terraform State Forensics, Remote Backend Encryption/Locking, Plan/Live Drift Detection & IAM Privilege Guardrails (`terraform_state_drift_auditor.py`, `TFDRIFT-001`–`TFDRIFT-020`)
- **`LS-86` (`SupplyChainSLAGuard Pro`) / `tool_166`** — SLSA v1.0 Provenance & in-toto DSSE Verification, Sigstore Fulcio/Rekor Transparency Logs, CycloneDX/SPDX SBOM, OpenVEX & CVE SLA Governance (`slsa_supply_chain_auditor.py`, `SLSA-001`–`SLSA-020`)
- **Unified Cross-Layer CI/CD Gate** — `iac_slsa_sarif_gate_cli.py` (45 deterministic rules including compound correlation rules `TFSLSA-X01`–`TFSLSA-X05`, OASIS SARIF 2.1.0, JSON with SHA-256 integrity digest, and Markdown executive summaries)
- **Online Suite & Reference Hub:** `https://laabe-studio.pages.dev/tools/`

## Zero-Dependency Architecture

Zero `pip install`, zero third-party packages, air-gapped CI/CD ready, deterministic SHA-256 report digests, and zero bytecode pollution under `PYTHONDONTWRITEBYTECODE=1 python3 -B`.

| Module | Rules | Scope |
| :--- | :--- | :--- |
| `terraform_state_drift_auditor.py` | 20 (`TFDRIFT-001`–`TFDRIFT-020`) | Plaintext credentials in `.tfstate`, unencrypted remote S3/GCS/AzureRM backends, missing DynamoDB/lockfile state locking, IAM wildcard `Action: "*"` / `Resource: "*"` drift, out-of-band console mutation vs `.tfstate` / `terraform show -json` plan, public S3 ACL / disabled Public Access Block, `0.0.0.0/0` sensitive ingress drift, unpinned providers & Git module SHAs, unmasked sensitive outputs, KMS rotation, state lineage/serial regression, destructive Tier-0 replace plans, local backend/workspace `.tfstate`, state bucket versioning & MFA Delete, orphaned shadow resources, encryption-at-rest flags, `required_version` pinning, cross-account IAM trust guards, `prevent_destroy`, and drift SLA staleness |
| `slsa_supply_chain_auditor.py` | 20 (`SLSA-001`–`SLSA-020`) | in-toto Statement v1 & signed DSSE envelope verification, SLSA v1.0 provenance predicate schema, deterministic SLSA Build Level `0`–`3` classification, GitHub Actions 40-char SHA pinning, immutable container `@sha256` digests, Sigstore Fulcio OIDC issuer & SAN allowlisting, Rekor transparency log inclusion proofs, build hermeticity & `curl \| sh` blocking, `pull_request_target` / untrusted ref external parameter checks, least-privilege `GITHUB_TOKEN` permissions, ephemeral isolated runners, CycloneDX/SPDX SBOM completeness, SPDX license policy, CVE SLA window enforcement, OpenVEX justification & expiration validation, reproducible build digest comparison, lockfile/resolvedDependencies pinning, provenance timestamp/freshness/byproducts, deployment digest matching, and 365-day SLA governance retention |
| `iac_slsa_sarif_gate_cli.py` | 5 (`TFSLSA-X01`–`TFSLSA-X05`) | Unified 45-rule orchestrator, 5 compound cross-layer attack correlation chains, **OASIS SARIF 2.1.0** exporter, JSON + deterministic SHA-256 digest, Markdown executive summary, and strict CI/CD exit codes (`0` pass, `2` policy fail, `1` input error) |
| `test_terraform_slsa_suite.py` | 181 unit tests | Positive & negative coverage for all 40 single-pillar rules and 5 compound rules, malformed JSON handling, SLSA Build L0–L3 transitions, CVE SLA & OpenVEX math edge cases, OASIS SARIF 2.1.0 schema checks, CLI exit codes (`0`/`1`/`2`), and multi-fixture end-to-end pipelines |

## CLI Reference & Exit Codes

- `0` — Policy check passed (no findings at or above `--fail-on`)
- `1` — Invalid arguments or missing target path
- `2` — Policy gate failed (one or more findings at or above `--fail-on`)

```bash
# 1. Run the full zero-dependency unit test suite (ZERO .pyc files)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -v

# 2. Confirm zero Python bytecode artifacts
find . -name "*.pyc" -o -name "__pycache__"

# 3. Run the unified 45-rule CI/CD SARIF gate
PYTHONDONTWRITEBYTECODE=1 python3 -B iac_slsa_sarif_gate_cli.py \
  --target /path/to/platform-repo \
  --fail-on HIGH \
  --min-slsa-level 2 \
  --sarif-out iac_slsa_gate.sarif \
  --json-out iac_slsa_gate.json \
  --md-out iac_slsa_gate.md

# 4. Run standalone pillar auditors
PYTHONDONTWRITEBYTECODE=1 python3 -B terraform_state_drift_auditor.py /path/to/terraform/ --json --fail-on HIGH
PYTHONDONTWRITEBYTECODE=1 python3 -B slsa_supply_chain_auditor.py /path/to/attestations/ --min-slsa-level 3 --json
```
