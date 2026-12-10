# Book162 Zero-Dependency Enterprise Zero-Trust & Compliance Suite

Companion pure Python 3.11+ standard-library auditing and governance toolkit for **`Zero-Trust Cloud-Native Enterprise Security Architecture`** (*Laabe Studio Zero-Dependency Engineering Manuals — Book162_EN*).

## Companion Enterprise Ecosystem Alignment

- **`LS-87` (`$599` 700-SKU 100-Seat Enterprise Master Vault Flagship)** — Full 700-SKU, 100-seat enterprise security, policy-as-code, architecture blueprint, and compliance automation master vault unifying all Laabe Studio cloud-native engineering modules across platform, SecOps, identity, and GRC teams.
- **`tool_167`** — Zero-Trust Identity, SPIFFE/SPIRE & ABAC Posture Workbench (aligned with `zt_identity_workload_auditor.py`, `ZTID-001`–`ZTID-020`)
- **`tool_170`** — Cloud-Native Service Mesh mTLS, NetworkPolicy & Egress Auditor (aligned with `zt_network_mesh_auditor.py`, `ZTNET-001`–`ZTNET-020`)
- **`tool_172`** — Enterprise Multi-Framework Zero-Trust Maturity & SARIF 2.1.0 Boardroom Scorer (aligned with `enterprise_compliance_sarif_gate_cli.py`, `ZTE-X01`–`ZTE-X05`, 5-pillar maturity model, and 4-framework compliance crosswalk)
- **Online Suite & Reference Hub:** `https://laabe-studio.pages.dev/tools/`

## Zero-Dependency Architecture

Zero `pip install`, zero third-party packages (AST-enforced in unit tests), air-gapped CI/CD ready, deterministic SHA-256 report digests, and zero bytecode artifacts under `PYTHONDONTWRITEBYTECODE=1 python3 -B`.

| Module | Rules / Scope | Enterprise Coverage |
| :--- | :--- | :--- |
| `zt_identity_workload_auditor.py` | 20 (`ZTID-001`–`ZTID-020`) | NIST SP 800-207 PDP enforce/fail-closed checks, SPIFFE ID & trust-domain validation, SPIRE X.509-SVID (`<=3600s`) & JWT-SVID (`<=300s`) TTLs, legacy ServiceAccount token detection, Kubernetes OIDC projected-token audience/TTL, static cloud credentials (`AKIA`/`aws_iam_access_key`), IAM/ABAC/RBAC wildcard & cross-account trust policies, break-glass FIDO2 MFA & session TTL (`<=3600s`), NHI sprawl, TPM/cloud IID hardware attestation, continuous posture, OIDC `sub` scoping, JIT dual-control approval, CA rotation (`<=90d`), image digest selectors, immutable PDP audit telemetry (`>=365d`) |
| `zt_network_mesh_auditor.py` | 20 (`ZTNET-001`–`ZTNET-020`) | Default-deny Ingress & Egress Kubernetes `NetworkPolicy`, Istio `PeerAuthentication` `STRICT` mTLS, TLS 1.3 minimum & AEAD-only cipher suites, `AuthorizationPolicy` wildcard principal/namespace & method/path blocking, `REGISTRY_ONLY` L7 egress gateway allowlist, DNS exfiltration & FQDN controls, deterministic BFS east-west lateral movement graph analysis, shadow ingress & unauthenticated admin port exposure (`15000`/`2379`/`22`), multi-cluster trust-bundle federation hygiene, L7 `RequestAuthentication` JWT binding, internal cleartext detection, edge WAF/rate-limit/HTTPS redirect, `hostNetwork`/`NET_ADMIN` mesh bypass, eBPF L7 verification, IMDSv2/`169.254.169.254` blocking, Envoy/Hubble flow telemetry, KMS private endpoints & confidential compute |
| `enterprise_compliance_sarif_gate_cli.py` | 5 (`ZTE-X01`–`ZTE-X05`) + 45-Rule Orchestrator | Cross-pillar compound risk correlation, automated 4-framework mapping (**NIST SP 800-207**, **SOC 2 Type II**, **ISO/IEC 27001:2022**, **CIS Cloud-Native Benchmarks**), Five-Pillar Enterprise Zero-Trust Maturity Score (`0–100` across Identity, Workloads, Network, Data, Telemetry), **OASIS SARIF 2.1.0**, Executive Board Markdown & JSON reports, deterministic SHA-256 digest, and fail-closed exit codes (`0` pass, `2` policy/maturity fail, `1` error) |
| `test_zerotrust_enterprise_suite.py` | 157 unit tests | Positive triggers for all 40 single-pillar rules, hardened zero-false-positive baselines, all 5 compound risk correlation chains, 4-framework control matrices, 5-pillar maturity scoring math, BFS lateral movement graphs, OASIS SARIF 2.1.0 schema checks, CLI exit codes & subprocess execution, malformed-input resilience, and AST verification of zero third-party imports |

## Cross-Pillar Compound Risk Catalog (`ZTE-X01`–`ZTE-X05`)

| Rule ID | Severity | Pillar | Trigger Correlation |
| :--- | :--- | :--- | :--- |
| `ZTE-X01` | `CRITICAL` | Network | Permissive/cleartext mesh (`ZTNET-003/006/014`) + wildcard SPIFFE/IAM/OIDC identity (`ZTID-002/008/016`) |
| `ZTE-X02` | `CRITICAL` | Identity | Unrestricted egress/DNS/IMDS (`ZTNET-002/008/009/018`) + static credentials / legacy tokens (`ZTID-005/007/009`) |
| `ZTE-X03` | `CRITICAL` | Telemetry | Disabled PDP/mesh audit logs (`ZTID-020/ZTNET-019`) + bad federation / weak attestation / unrotated CA (`ZTNET-012/ZTID-014/018`) |
| `ZTE-X04` | `CRITICAL` | Identity | East-west Tier-0 path / shadow admin / hostNetwork (`ZTNET-010/011/016`) + fail-open PDP or weak break-glass (`ZTID-001/011/012/017`) |
| `ZTE-X05` | `HIGH` | Data | Weak TLS / edge / public data plane (`ZTNET-004/005/013/015/020`) + long SVIDs / missing posture or digest (`ZTID-003/004/006/010/015/019`) |

## Quickstart Verification

```bash
# 1. Execute the full 157-test zero-dependency suite (zero .pyc files)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s code_samples -v

# 2. Confirm zero Python bytecode artifacts
find . -name "*.pyc" -o -name "__pycache__"

# 3. Run the unified 45-rule enterprise compliance & maturity gate
PYTHONDONTWRITEBYTECODE=1 python3 -B code_samples/enterprise_compliance_sarif_gate_cli.py \
  --target /path/to/enterprise-platform-repo \
  --fail-on HIGH \
  --min-maturity 85 \
  --sarif-out zerotrust_enterprise.sarif \
  --json-out zerotrust_enterprise.json \
  --md-out zerotrust_board_report.md

# 4. Run standalone pillar auditors
PYTHONDONTWRITEBYTECODE=1 python3 -B code_samples/zt_identity_workload_auditor.py /path/to/identity/ --json
PYTHONDONTWRITEBYTECODE=1 python3 -B code_samples/zt_network_mesh_auditor.py /path/to/mesh/ --json
```

## CLI Flags (`enterprise_compliance_sarif_gate_cli.py`)

- `--target <path>`: Required path to a manifest file or multi-domain enterprise repository (`.yaml`, `.yml`, `.json`, `.tf`).
- `--fail-on {LOW,MEDIUM,HIGH,CRITICAL,NONE}`: Fail-closed severity gate threshold (default: `HIGH`). Exits `2` when breached.
- `--min-maturity <0-100>`: Minimum overall Five-Pillar Zero-Trust Maturity Score required to pass (default: `0`). Exits `2` when below threshold.
- `--sarif-out <file>`: Write OASIS SARIF 2.1.0 artifact for GitHub Code Scanning / GitLab SAST / SIEM ingestion.
- `--json-out <file>`: Write machine-readable report with deterministic SHA-256 digest and 4-framework compliance matrices.
- `--md-out <file>`: Write executive CISO boardroom Markdown scorecard mapped to `LS-87`, `tool_167`, `tool_170`, and `tool_172`.
