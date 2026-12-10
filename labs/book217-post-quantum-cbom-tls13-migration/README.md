# Post-Quantum Cryptography, CBOM & TLS 1.3 Migration Engineering (`code_samples/`)

Zero-dependency Python 3.11+ production post-quantum cryptography auditing suite, CycloneDX 1.6 CBOM synthesizer, Mosca Inequality HNDL risk calculator, and OASIS SARIF 2.1.0 fail-closed CI/CD gate accompanying **Book217_EN**: *Post-Quantum Cryptography, CBOM & TLS 1.3 Migration Engineering*.

- **Zero Third-Party Dependencies:** Executes strictly on the Python 3.11+ standard library (verified via AST import inspection in `test_pqc_cbom_tls13_suite.py`).
- **45 Deterministic Single-Plane Rules + 6 Cross-Plane HNDL Kill-Chain Correlators = 51 OASIS SARIF 2.1.0 Rule IDs.**
- **6 Enterprise Compliance Frameworks:** NIST FIPS 203/204/205 & IR 8547 (`NIST_FIPS_203_204_205`), NSA CNSA 2.0 (`NSA_CNSA_2_0`), OWASP CycloneDX 1.6 CBOM (`CYCLONEDX_1_6_CBOM`), NIST SP 800-52 / IETF Hybrid TLS 1.3 (`NIST_SP_800_52_TLS13`), ISO/IEC 27001:2022 Annex A.8.24 & PCI-DSS 4.0 (`ISO_27001_2022_A8_24`), and EU DORA / NIS2 / BSI TR-02102 / ANSSI (`EU_DORA_NIS2_BSI`).
- **Ecosystem Alignment:**
  - **`LS-128 ($129)`**: Post-Quantum Cryptography, CycloneDX CBOM & Hybrid TLS 1.3 Migration Guard Pro (Zero-Dep Enterprise Audit CLI)
  - **`LS-115 ($799)`**: 900th Empire 300-Seat Enterprise Complete DevSecOps Master Suite
  - **`tool_278`**: AutoFactory Zero-Dependency Post-Quantum CBOM & Hybrid TLS 1.3 Compliance Gate

---

## Module Inventory

| Module | Pillar / Scope | Rules / Correlators | Alignment |
| --- | --- | --- | --- |
| `pqc_cbom_inventory_auditor.py` | Pillar I: CycloneDX 1.6 CBOM & Cryptographic Asset Inventory Auditor (+ shared YAML/JSON parser) | `CBOM-001`..`CBOM-015` (15 rules) | `LS-128 ($129)` / `tool_278` |
| `tls13_hybrid_pqc_auditor.py` | Pillar II: Hybrid TLS 1.3 (`X25519MLKEM768` / `0x11EC`), Edge Proxy & X.509/PKI Auditor | `TLSQ-001`..`TLSQ-015` (15 rules) | `LS-128 ($129)` / `tool_278` |
| `hndl_risk_and_nist_pqc_auditor.py` | Pillar III: Mosca Inequality (`x + y > z`) HNDL Risk Scorer & NIST FIPS 203/204/205 Auditor | `HNDL-001`..`HNDL-015` (15 rules) | `LS-128 ($129)` / `tool_278` |
| `unified_pqc_cbom_sarif_gate.py` | Pillar IV: Cross-Plane HNDL Correlator, CycloneDX 1.6 CBOM Synthesizer & SARIF 2.1.0 Gate | `PQC-KC01`..`PQC-KC06` (6 chains) + 45 rules | `LS-128 ($129)` / `LS-115 ($799)` / `tool_278` |
| `test_pqc_cbom_tls13_suite.py` | Deterministic Zero-Bytecode Unit Test Suite | `220+` independent `test_*` tests | Full Suite + AST + Zero-Bytecode |

---

## Cross-Plane HNDL & Downgrade Kill-Chain Correlators (`PQC-KC01`..`PQC-KC06`)

| Chain ID | Severity | Title | Boolean Trigger Condition |
| --- | --- | --- | --- |
| `PQC-KC01` | CRITICAL | Active HNDL Passive Collection Kill-Chain | `(CBOM-001 \| CBOM-002 \| CBOM-012)` AND `(TLSQ-001 \| TLSQ-002)` AND `(HNDL-001 \| HNDL-002)` |
| `PQC-KC02` | CRITICAL | Silent Hybrid TLS Downgrade & Middlebox Stripping Kill-Chain | `(TLSQ-003 \| TLSQ-005 \| TLSQ-011)` AND `(TLSQ-015 \| TLSQ-006)` AND `(CBOM-008 \| HNDL-014)` |
| `PQC-KC03` | CRITICAL | Backend Plaintext / Unverified Upstream & Session Ticket Replay Decryption Chain | `(TLSQ-012 \| TLSQ-013 \| TLSQ-009)` AND `(CBOM-004 \| CBOM-010 \| CBOM-014)` AND `(HNDL-009 \| HNDL-013)` |
| `PQC-KC04` | CRITICAL | Supply-Chain & Root-of-Trust Quantum Forgery Kill-Chain | `(TLSQ-007 \| TLSQ-010)` AND `(HNDL-004 \| HNDL-005 \| HNDL-011)` AND `(CBOM-001 \| CBOM-009 \| HNDL-006)` |
| `PQC-KC05` | HIGH | KMS/HSM Hardware Bottleneck & Broken-Entropy Key-Generation Compromise | `(CBOM-010 \| CBOM-014 \| CBOM-015)` AND `(HNDL-007 \| HNDL-008)` AND `(HNDL-003 \| CBOM-006)` |
| `PQC-KC06` | HIGH | Shadow Cryptography Blindness & Unmonitored Admin/Token Lateral Exposure | `(CBOM-006 \| CBOM-007 \| CBOM-013)` AND `(HNDL-010 \| HNDL-012)` AND `(HNDL-015 \| TLSQ-014)` |

---

## Quick Start (Zero-Bytecode Execution Contract)

Always execute with `PYTHONDONTWRITEBYTECODE=1 python3 -B` to guarantee zero `__pycache__` directories and `PYC_COUNT = 0`:

```bash
# Pillar I: CycloneDX 1.6 CBOM Inventory Auditor
PYTHONDONTWRITEBYTECODE=1 python3 -B pqc_cbom_inventory_auditor.py \
  --target ./cbom_inventory --json cbom_report.json --fail-on HIGH

# Pillar II: Hybrid TLS 1.3 (X25519MLKEM768) & PKI Auditor
PYTHONDONTWRITEBYTECODE=1 python3 -B tls13_hybrid_pqc_auditor.py \
  --target ./edge_tls_configs --json tlsq_report.json --fail-on HIGH

# Pillar III: HNDL Mosca Risk & NIST FIPS 203/204/205 Auditor
PYTHONDONTWRITEBYTECODE=1 python3 -B hndl_risk_and_nist_pqc_auditor.py \
  --target ./workload_profiles --json hndl_report.json --fail-on HIGH

# Pillar IV: Unified Fail-Closed SARIF 2.1.0 Gate + CycloneDX 1.6 CBOM Export
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_pqc_cbom_sarif_gate.py \
  --target ./enterprise_crypto_repo \
  --sarif pqc_cbom_gate.sarif \
  --json pqc_cbom_gate.json \
  --cbom-out baseline_cbom_1_6.json \
  --fail-on HIGH
```

### Fail-Closed CI/CD Exit Code Contract

| Exit Code | Decision | Condition |
| --- | --- | --- |
| `0` | `PASSED` | Zero findings at or above `--fail-on` severity AND zero active `PQC-KC01`..`PQC-KC06` kill-chains. |
| `2` | `BLOCKED` | One or more findings at or above `--fail-on`, OR any active `PQC-KC01`..`PQC-KC06` kill-chain (unless `--allow-kill-chains`), OR invalid/missing `--target`. |

---

## Running the Deterministic Verification Suite

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_pqc_cbom_tls13_suite.py
find . -name '*.pyc' -o -name '__pycache__' | wc -l
```
