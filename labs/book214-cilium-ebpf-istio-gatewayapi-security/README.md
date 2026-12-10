# Cilium eBPF, Istio Service Mesh & Kubernetes Gateway API Security (`code_samples/`)

Zero-dependency Python 3.11+ production security auditing suite and OASIS SARIF 2.1.0 fail-closed CI/CD gate accompanying **Book214_EN**: *Cilium eBPF, Istio Service Mesh & Kubernetes Gateway API Security*.

- **Zero Third-Party Dependencies:** Runs exclusively on the Python 3.11+ standard library (includes a built-in multi-document YAML & JSON parser for Kubernetes CRDs, Helm values, ConfigMaps, Tetragon `TracingPolicy`, and Falco rules).
- **45 Single-Plane Rules + 6 Cross-Plane Kill-Chain Correlators = 51 SARIF 2.1.0 Rules.**
- **6 Enterprise Compliance Frameworks:** CIS Kubernetes, NSA/CISA Kubernetes Hardening, NIST SP 800-204, SOC 2, ISO 27001:2022, and PCI-DSS 4.0.
- **Ecosystem Alignment:** `LS-124` (Cilium eBPF & Falco Runtime Guard), `LS-125 ($129)` (125th Edition Istio Ambient/Sidecar mTLS & SPIFFE Zero-Trust Guard), `LS-126` (Kubernetes Gateway API & Envoy Edge Security Guard), `LS-115 ($799)` (Enterprise DevSecOps Master Suite), plus free evaluators `tool_269`, `tool_270`, and `tool_271`.

---

## Module Inventory

| Module | Pillar / Scope | Rules / Correlators | Product Alignment |
| --- | --- | --- | --- |
| `cilium_ebpf_falco_auditor.py` | Pillar I: Cilium eBPF, Tetragon & Falco Runtime Security (+ shared YAML/JSON parser) | `CEBF-001`..`CEBF-015` (15 rules) | `LS-124` / `tool_269` |
| `istio_mesh_mtls_auditor.py` | Pillar II: Istio Ambient/Sidecar mTLS & Service Mesh Governance | `ISTM-001`..`ISTM-015` (15 rules) | `LS-125 ($129)` / `tool_270` |
| `gateway_api_edge_auditor.py` | Pillar III: Kubernetes Gateway API & Edge Security | `GWAP-001`..`GWAP-015` (15 rules) | `LS-126` / `tool_271` |
| `unified_mesh_ebpf_sarif_gate.py` | Pillar IV: 3-Plane Router + Kill-Chain Correlator + OASIS SARIF 2.1.0 Fail-Closed Gate | `CIG-001`..`CIG-006` (6 chains) | `LS-124` / `LS-125 ($129)` / `LS-126` / `LS-115 ($799)` |
| `test_cilium_istio_gateway_suite.py` | Deterministic Zero-Bytecode Unit Test Suite | 244 `def test_*` methods | All 3 Planes + SARIF + Gate |

---

## Cross-Plane Kill-Chain Correlators (`CIG-001`..`CIG-006`)

| Chain ID | Severity | Title | Boolean Trigger Condition |
| --- | --- | --- | --- |
| `CIG-001` | CRITICAL | Edge-to-Kernel Breakout & Metadata Takeover | `(GWAP-003 \| GWAP-004 \| GWAP-006)` AND `(CEBF-001 \| CEBF-010)` AND `(CEBF-008 \| CEBF-009)` |
| `CIG-002` | CRITICAL | Cleartext Edge-to-Mesh Downgrade & East-West Credential Interception | `(GWAP-001 \| GWAP-002 \| GWAP-005)` AND `(ISTM-001 \| ISTM-004 \| ISTM-006)` AND `(CEBF-005 \| ISTM-008)` |
| `CIG-003` | CRITICAL | Cross-Namespace Route Hijack to Wildcard Mesh Lateral Pivoting | `(GWAP-003 \| GWAP-004 \| GWAP-007)` AND `(ISTM-002 \| ISTM-003 \| ISTM-012)` |
| `CIG-004` | CRITICAL | Unauthenticated API Bypass & Blind DNS/Egress Data Exfiltration | `(GWAP-009 \| GWAP-010 \| ISTM-007)` AND `(ISTM-010 \| CEBF-002 \| CEBF-003)` |
| `CIG-005` | HIGH | Runtime Detection Blinding & Privileged Container Escape | `(CEBF-011 \| CEBF-012 \| CEBF-013)` AND `(ISTM-011 \| CEBF-015)` AND `(CEBF-007 \| ISTM-014)` |
| `CIG-006` | HIGH | L7 Gateway EDoS Storm Cascading Into Mesh Control-Plane Collapse | `(GWAP-008 \| GWAP-012)` AND `(ISTM-012 \| ISTM-013)` AND `(CEBF-006 \| CEBF-014)` |

---

## Quick Start (Zero-Bytecode Execution)

Always invoke with `PYTHONDONTWRITEBYTECODE=1 python3 -B` to keep repositories completely free of `__pycache__` and `.pyc` artifacts.

### 1. Run Individual Pillar Auditors

```bash
# Pillar I: Cilium eBPF, Tetragon & Falco (LS-124 / tool_269)
PYTHONDONTWRITEBYTECODE=1 python3 -B cilium_ebpf_falco_auditor.py \
  --target ./manifests/ebpf --json cebf_report.json --fail-on HIGH

# Pillar II: Istio Ambient & Sidecar mTLS (LS-125 ($129) / tool_270)
PYTHONDONTWRITEBYTECODE=1 python3 -B istio_mesh_mtls_auditor.py \
  --target ./manifests/mesh --json istm_report.json --fail-on HIGH

# Pillar III: Kubernetes Gateway API & Edge (LS-126 / tool_271)
PYTHONDONTWRITEBYTECODE=1 python3 -B gateway_api_edge_auditor.py \
  --target ./manifests/gateway --json gwap_report.json --fail-on HIGH
```

### 2. Run the Unified Three-Plane SARIF 2.1.0 Fail-Closed Gate

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_mesh_ebpf_sarif_gate.py \
  --target ./k8s_manifests \
  --sarif mesh_ebpf_gate.sarif \
  --json mesh_ebpf_gate.json \
  --fail-on HIGH
```

#### Fail-Closed Exit Code Contract

| Exit Code | Gate Decision | Condition |
| --- | --- | --- |
| `0` | `PASSED` | Zero findings at or above `--fail-on` severity AND zero active `CIG-001`..`CIG-006` kill-chains. |
| `2` | `BLOCKED` | One or more findings at or above `--fail-on`, OR any active `CIG-001`..`CIG-006` kill-chain (unless `--allow-kill-chains` is passed), OR invalid/missing `--target` path. |

---

## GitHub Actions CI/CD Integration (Code Scanning SARIF Upload)

```yaml
name: Cloud-Native Three-Plane Security Gate
on:
  pull_request:
    paths:
      - "k8s/**"
      - "manifests/**"

jobs:
  mesh-ebpf-gateway-gate:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Run Fail-Closed 3-Plane Auditor
        id: gate
        continue-on-error: true
        run: |
          PYTHONDONTWRITEBYTECODE=1 python3 -B code_samples/unified_mesh_ebpf_sarif_gate.py \
            --target ./manifests \
            --sarif mesh_ebpf_gate.sarif \
            --json mesh_ebpf_gate.json \
            --fail-on HIGH
      - name: Upload OASIS SARIF 2.1.0 to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: mesh_ebpf_gate.sarif
      - name: Enforce Fail-Closed Gate Result
        if: steps.gate.outcome != 'success'
        run: exit 2
```

---

## Deterministic Verification Suite

Run the full zero-bytecode unit test suite and verify `PYC_COUNT = 0`:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_cilium_istio_gateway_suite.py
find . -name '*.pyc' -o -name '__pycache__' | wc -l
```
