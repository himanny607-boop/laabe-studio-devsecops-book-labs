# Book185_EN Code Samples — Zero-Dependency Post-Quantum Cryptography & CBOM Audit Suite

**Book**: *Post-Quantum Cryptography Migration & CBOM Engineering* (`Book185_EN`, \$9.99 USD)  
**Runtime**: Pure Python 3.11+ Standard Library (zero third-party dependencies, zero network calls, zero bytecode when invoked with `-B`)  
**Ecosystem Mapping**:
- **Engine Identifier**: `tool_213`
- **Commercial Pro License (`LS-103`)**: `PostQuantumPQCReadinessGuard Pro` — enterprise CI/CD policy packs, continuous cloud KMS/HSM/Ingress connectors, and executive compliance packs.
- **Enterprise Bundle (`LS-100`)**: `\$699` 200-Seat Crown Suite — organization-wide multi-pillar security governance covering PQC/CBOM alongside AI/Cloud/Kubernetes/Zero-Trust guardrails.

---

## Quick Start

```bash
# 1. Run built-in clean PQC baseline (expected exit code: 0)
PYTHONDONTWRITEBYTECODE=1 python3 -B pqc_readiness_gate_cli.py \
  --demo-clean \
  --json-out /tmp/pqc_clean.json \
  --md-out /tmp/pqc_clean.md \
  --sarif-out /tmp/pqc_clean.sarif \
  --cbom-out /tmp/pqc_clean.cbom.json

# 2. Run built-in vulnerable baseline (expected exit code: 2 — policy block)
PYTHONDONTWRITEBYTECODE=1 python3 -B pqc_readiness_gate_cli.py \
  --demo-vulnerable \
  --min-score 80 \
  --fail-on CRITICAL \
  --sarif-out /tmp/pqc_vuln.sarif

# 3. Audit production JSON files
PYTHONDONTWRITEBYTECODE=1 python3 -B pqc_readiness_gate_cli.py \
  --tls-input ./tls_endpoints.json \
  --cbom-input ./cyclonedx_16_cbom.json \
  --min-score 85 \
  --fail-on HIGH \
  --sarif-out ./pqc_gate.sarif \
  --md-out ./pqc_executive_brief.md

# 4. Run full verification suite (>= 150 unit tests, 0 .pyc files)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_pqc_cbom_suite.py
```

### Deterministic Exit Codes
| Code | Meaning | CI/CD Behavior |
| :--- | :--- | :--- |
| `0` | Policy Gate **PASS** | Score `>= --min-score` and zero findings at/above `--fail-on` |
| `2` | Policy Gate **BLOCKED** | Merge/deploy blocked; inspect SARIF 2.1.0 & Markdown brief |
| `1` | CLI / Input Error | Missing file, malformed JSON, or mutually exclusive flags |

---

## Architecture & Module Layout

| File | Responsibility | Rules |
| :--- | :--- | :--- |
| `pqc_tls_cert_auditor.py` | TLS 1.3 protocol, FIPS 203 ML-KEM hybrid KEX, cert lifecycle, OCSP/CT, PKI composite readiness, MTU fragmentation | `PQCTLS-001`..`PQCTLS-020` (20) |
| `cbom_inventory_auditor.py` | CycloneDX 1.6 CBOM validation, NIST FIPS 203/204/205 OIDs, Mosca HNDL (`X + Y > Z`), CNSA 2.0, HSM/KMS/JWT/SSH/S3 | `CBOM-001`..`CBOM-020` (20) |
| `pqc_readiness_gate_cli.py` | Unified gate CLI, cross-pillar correlation, JSON/Markdown/CBOM/OASIS SARIF 2.1.0 exporters | `PQCX-001`..`PQCX-005` (5) |
| `test_pqc_cbom_suite.py` | Comprehensive `unittest` verification covering all 45 rules, schemas, math, and exit codes | `>= 150` tests |

---

## 45-Rule Deterministic Catalog Summary

### Pillar 1 — Post-Quantum TLS 1.3 & Certificate Rules (`PQCTLS-001`..`PQCTLS-020`)
- **PQCTLS-001** (CRITICAL): Legacy SSLv3 / TLS 1.0 / TLS 1.1 protocol enabled.
- **PQCTLS-002** (HIGH): TLS 1.3 not enforced as minimum protocol (downgrade exposure).
- **PQCTLS-003** (CRITICAL): Missing standardized NIST FIPS 203 ML-KEM hybrid group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768/1024`).
- **PQCTLS-004** (HIGH): Classical KEX group prioritized ahead of hybrid ML-KEM group.
- **PQCTLS-005** (MEDIUM): Deprecated pre-standard Kyber draft group (`X25519Kyber768Draft00`) configured.
- **PQCTLS-006** (HIGH): Weak or non-AEAD cipher suite (CBC, RC4, 3DES, NULL, EXPORT, RSA key transport).
- **PQCTLS-007** (HIGH): RSA leaf key `< 3072` bits or unplanned RSA-2048 sunset exposure.
- **PQCTLS-008** (MEDIUM): Classical-only leaf certificate without dual-cert or composite PQC readiness.
- **PQCTLS-009** (CRITICAL): Weak certificate signature hash (`MD5`, `SHA-1`).
- **PQCTLS-010** (HIGH): Leaf certificate validity exceeds 90 days.
- **PQCTLS-011** (MEDIUM): OCSP stapling disabled on public TLS listener.
- **PQCTLS-012** (MEDIUM): Certificate Transparency (SCT) missing on public leaf certificate.
- **PQCTLS-013** (MEDIUM): Root/Intermediate PKI lacks composite ML-DSA / SLH-DSA readiness.
- **PQCTLS-014** (HIGH): Hybrid ClientHello (`> 1400B`) MTU / KeyShare fragmentation unvalidated.
- **PQCTLS-015** (MEDIUM): TLS session ticket key rotation `> 24h` or disabled.
- **PQCTLS-016** (HIGH): TLS 1.3 0-RTT early data enabled without replay protection.
- **PQCTLS-017** (LOW): Missing or weak HSTS header (`max-age < 31536000`).
- **PQCTLS-018** (MEDIUM): Wildcard certificate deployed on high/critical sensitivity PQC boundary.
- **PQCTLS-019** (MEDIUM): Unpinned classical root CA trust store (`> 50` CAs).
- **PQCTLS-020** (HIGH): Automated ACME / PKI certificate renewal pipeline disabled.

### Pillar 2 — CycloneDX 1.6 CBOM & PQC Inventory Rules (`CBOM-001`..`CBOM-020`)
- **CBOM-001** (CRITICAL): Invalid or non-1.6 CycloneDX header (`bomFormat`/`specVersion`).
- **CBOM-002** (CRITICAL): Zero `cryptographic-asset` components inventoried.
- **CBOM-003** (MEDIUM): Missing `owner_team` or `criticality` governance metadata.
- **CBOM-004** (HIGH): Invalid or mismatched official NIST FIPS 203/204/205 CSOR OID.
- **CBOM-005** (HIGH): Insufficient NIST PQC security level for asset criticality / CNSA 2.0 scope.
- **CBOM-006** (CRITICAL): Mosca's Theorem HNDL breach (`X + Y > Z`) on quantum-vulnerable asset.
- **CBOM-007** (HIGH): CNSA 2.0 2027 milestone violation on firmware/software signing or network gear.
- **CBOM-008** (HIGH): CNSA 2.0 2030/2033 legacy asymmetric sunset deadline unscheduled.
- **CBOM-009** (CRITICAL): FIPS 140-3 Level 3/4 HSM lacks PQC firmware support or upgrade roadmap.
- **CBOM-010** (HIGH): Symmetric encryption key size `< 256` bits (AES-128 / 3DES Grover exposure).
- **CBOM-011** (MEDIUM): Hash function below 384-bit assurance margin (MD5/SHA-1 or CNSA SHA-256).
- **CBOM-012** (HIGH): KMS envelope DEK wrapping relies solely on classical RSA-OAEP/ECDH.
- **CBOM-013** (MEDIUM): Quantum-vulnerable JWT/OIDC signing (`RS256`/`ES256`) without dual-JWKS agility.
- **CBOM-014** (HIGH): SSH infrastructure lacks hybrid PQC KEX (`mlkem768x25519-sha256` / `sntrup761x25519-sha512`).
- **CBOM-015** (HIGH): Long-retention S3/backup archive (`>= 7y`) protected only by classical KEK.
- **CBOM-016** (MEDIUM): Hardcoded cryptographic primitive (`crypto_agility_tier < 2`).
- **CBOM-017** (MEDIUM): Missing or excessive key rotation policy (`> 365 days`).
- **CBOM-018** (MEDIUM): PQC implementation lacks constant-time / side-channel verification.
- **CBOM-019** (LOW): Third-party / SaaS cryptographic dependency missing vendor PQC attestation.
- **CBOM-020** (MEDIUM): Stale CBOM manifest (`> 30 days`) or manual non-CI discovery.

### Pillar 3 — Cross-Pillar Correlation Rules (`PQCX-001`..`PQCX-005`)
- **PQCX-001** (CRITICAL): Active Mosca HNDL breach (`CBOM-006`) exposed over classical-only / downgradable TLS (`PQCTLS-001/002/003`).
- **PQCX-002** (HIGH): Unpinned classical root CA trust store (`PQCTLS-019`) combined with unowned CBOM assets (`CBOM-003`).
- **PQCX-003** (CRITICAL): Non-PQC HSM (`CBOM-009`) backing legacy or long-lived TLS certificates (`PQCTLS-007/010`).
- **PQCX-004** (HIGH): Hybrid ML-KEM enabled without MTU guard (`PQCTLS-014`) AND without automated renewal (`PQCTLS-020`).
- **PQCX-005** (HIGH): CNSA 2.0 timeline gap (`CBOM-007/008`) compounded by legacy TLS / draft Kyber (`PQCTLS-002/005`) and hardcoded crypto (`CBOM-016`).

---

## CI/CD SARIF 2.1.0 Gating Example (GitHub Actions)

```yaml
name: PQC & CBOM Readiness Gate (tool_213)
on: [pull_request, push]

jobs:
  pqc-gate:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Run PostQuantumPQCReadinessGuard (LS-103)
        env:
          PYTHONDONTWRITEBYTECODE: "1"
        run: |
          python3 -B code_samples/pqc_readiness_gate_cli.py \
            --tls-input configs/tls_endpoints.json \
            --cbom-input artifacts/cbom-1.6.json \
            --min-score 85 \
            --fail-on CRITICAL \
            --sarif-out pqc-readiness.sarif \
            --md-out pqc-brief.md
      - name: Upload SARIF 2.1.0 to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: pqc-readiness.sarif
```
