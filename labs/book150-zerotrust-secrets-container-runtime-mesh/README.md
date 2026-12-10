# Book150 Zero-Dependency Zero-Trust Secrets, Container Runtime & Service Mesh Security Suite (150th Flagship Edition)

Companion pure Python 3.11+ standard-library auditing toolkit for **`Zero-Trust Secrets, Container Runtime & Service Mesh Security (150th Edition)`** (*Laabe Studio Zero-Dependency Engineering Manuals — Milestone 150th Flagship Volume*).

## Companion Ecosystem Alignment

- **LS-76 / `tool_141`** — Zero-Trust Vault HCL Policy, Dynamic Lease/PKI, KMS & High-Entropy Secret Auditing (`vault_secrets_auditor.py`)
- **LS-77 / `tool_142`** — Container Supply-Chain Dockerfile, OCI & Kubernetes Pod Runtime Isolation Hardening (`container_runtime_auditor.py`)
- **LS-78 / `tool_143`** — SPIFFE/SPIRE Workload Identity & Istio/Envoy STRICT mTLS Service Mesh Governance (`spiffe_mesh_auditor.py`)
- **Online Suite & Reference Hub:** `https://laabe-studio.pages.dev/tools/`

## Zero-Dependency Architecture

Zero `pip install`, zero external wheels, air-gapped ready, and zero bytecode pollution when run with `PYTHONDONTWRITEBYTECODE=1 python3 -B`.

| Module | Rules | Scope |
| :--- | :--- | :--- |
| `vault_secrets_auditor.py` | 20 (`VAULT-001`–`VAULT-020`) | HashiCorp Vault HCL policies, `sudo`/wildcard privilege escalation, dynamic lease/PKI TTLs, server TLS/mlock, AWS/GitHub/Vault/PEM/JWT secrets, Shannon entropy scanner, Kubernetes `Secret`/`ExternalSecret`/`SecretStore`/`EncryptionConfiguration` |
| `container_runtime_auditor.py` | 20 (`RUNTIME-001`–`RUNTIME-020`) | Multi-stage Dockerfile auditing (root `USER`, `@sha256` digest pinning, `ADD`, plaintext `ENV`/`ARG`, `curl\|sh`/`sudo`, toolchain bleed, `chmod 777`/SUID) + OCI/K8s Pod runtime securityContext (`privileged`, `allowPrivilegeEscalation`, `readOnlyRootFilesystem`, `drop: ["ALL"]`, host namespaces, `hostPath`, Seccomp-BPF, AppArmor/SELinux, `runAsNonRoot`, token automount & limits) |
| `spiffe_mesh_auditor.py` | 20 (`MESH-001`–`MESH-020`) | SPIRE Server/Agent/Registration entries (Trust Domain FQDN, X.509/JWT SVID & CA TTLs, Node/Workload Attestors, selectors, `admin`/`downstream`, CSI socket) + Istio/Envoy policies (`PeerAuthentication` STRICT mTLS, `AuthorizationPolicy` least privilege, `DestinationRule`, `Sidecar`, `ServiceEntry`, `RequestAuthentication`, `EnvoyFilter`) |
| `zerotrust_150_gate_cli.py` | 5 (`ZT150-X01`–`ZT150-X05`) | Unified 65-rule CLI orchestrator, cross-layer compound risk correlation, native **OASIS SARIF 2.1.0**, JSON & Markdown reporting, deterministic CI exit codes (`0` pass, `2` policy fail, `1` arg/path error) |
| `test_zerotrust_150_suite.py` | 120 unit tests | Comprehensive positive detection, zero-false-positive hardened baselines, Shannon entropy math, cross-layer correlation, SARIF 2.1.0 schema verification, and CLI exit-code integration |

## Quickstart Verification

```bash
# 1. Run the full 120-test zero-dependency verification suite (zero .pyc files)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_zerotrust_150_suite.py

# 2. Verify zero bytecode artifacts
find . -name "*.pyc" -o -name "__pycache__"

# 3. Run the unified 65-rule CI gate against an infrastructure repository
PYTHONDONTWRITEBYTECODE=1 python3 -B zerotrust_150_gate_cli.py \
  --target /path/to/infra-repo \
  --fail-on HIGH \
  --sarif-out zerotrust150.sarif \
  --json-out zerotrust150.json \
  --md-out zerotrust150.md

# 4. Run individual standalone pillar auditors
PYTHONDONTWRITEBYTECODE=1 python3 -B vault_secrets_auditor.py /path/to/vault-policies/ --json
PYTHONDONTWRITEBYTECODE=1 python3 -B container_runtime_auditor.py /path/to/Dockerfile --json
PYTHONDONTWRITEBYTECODE=1 python3 -B spiffe_mesh_auditor.py /path/to/mesh-manifests/ --json
```
