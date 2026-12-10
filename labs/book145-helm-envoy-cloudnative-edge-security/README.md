# Book145 Zero-Dependency Helm, Envoy & Cloud-Native Edge Security Suite

Companion pure Python 3.11+ standard-library auditing toolkit for **《Helm, Envoy & Cloud-Native Edge Security Playbook》** (*Laabe Studio Zero-Dependency Engineering Manuals, Volume 19*), aligned with **LS-73 (`HelmChartSecGuard Pro`)** and **LS-74 (`EnvoyEdgeZeroTrust Pro`)** (`https://laabe-studio.pages.dev/tools/`).

## Zero-Dependency Architecture

No `pip install`, no `PyYAML`, no third-party wheels, and no runtime bytecode pollution (`PYTHONDONTWRITEBYTECODE=1 python3 -B`).

| Module | Rules | Scope |
| :--- | :--- | :--- |
| `helm_chart_auditor.py` | 20 (`HELM-001`–`HELM-020`) | `Chart.yaml`, `values.yaml`, Helm Go templates, Kubernetes workloads, RBAC, secrets, supply chain |
| `envoy_edge_auditor.py` | 20 (`ENVOY-001`–`ENVOY-020`) | Envoy YAML/JSON bootstrap, listeners, TLS/mTLS, admin socket, HTTP RBAC, rate limits, XFF, path normalization, CORS, Wasm/Lua, JWT, SSRF, timeouts |
| `k8s_gateway_mtls_auditor.py` | 15 (`EDGE-001`–`EDGE-015`) | Kubernetes Gateway API (`Gateway`, `HTTPRoute`, `ReferenceGrant`, `BackendTLSPolicy`), Mesh (`PeerAuthentication`, `AuthorizationPolicy`, `DestinationRule`, `EnvoyFilter`), `NetworkPolicy`, `Ingress`, Admission Webhooks |
| `cloudnative_edge_gate_cli.py` | 5 (`EDGECROSS-001`–`EDGECROSS-005`) | Unified multi-layer CLI orchestrator, cross-layer compound risk correlation, native OASIS SARIF 2.1.0, JSON & Markdown reports, CI exit-code gating |
| `test_helm_envoy_edge_suite.py` | 108 unit tests | Positive detection, negative zero-false-positive baselines, cross-layer correlation, SARIF 2.1.0 schema compliance, CLI flags & exit codes |

## Quickstart Verification

```bash
# 1. Run the full 108-test zero-dependency verification suite (zero .pyc files)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_helm_envoy_edge_suite.py

# 2. Verify zero bytecode artifacts
find . -name "*.pyc" -o -name "__pycache__"

# 3. Run the unified 60-rule CI gate against a repository directory
PYTHONDONTWRITEBYTECODE=1 python3 -B cloudnative_edge_gate_cli.py \
  --scan-dir /path/to/infra-repo \
  --fail-on HIGH \
  --sarif-out edge-security.sarif \
  --json-out edge-security.json \
  --md-out edge-security.md

# 4. Run individual standalone auditors
PYTHONDONTWRITEBYTECODE=1 python3 -B helm_chart_auditor.py /path/to/chart --json
PYTHONDONTWRITEBYTECODE=1 python3 -B envoy_edge_auditor.py /path/to/envoy.yaml --json
PYTHONDONTWRITEBYTECODE=1 python3 -B k8s_gateway_mtls_auditor.py /path/to/gateway-manifests/ --json
```
