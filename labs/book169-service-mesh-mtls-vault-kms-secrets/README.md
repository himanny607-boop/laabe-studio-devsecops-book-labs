# Service Mesh mTLS & Vault/KMS Secrets Architecture — Zero-Dependency Audit Suite

This directory contains the complete, production-ready, zero-dependency Python 3.11+ static security audit suite accompanying **Book169_EN: _Service Mesh mTLS & Vault/KMS Secrets Architecture_**.

Every module uses strictly the Python standard library (`re`, `json`, `dataclasses`, `pathlib`, `argparse`, `hashlib`, `unittest`) with zero third-party packages, making it safe for air-gapped environments, pre-commit hooks, and regulated CI/CD pipelines.

## Architecture & Ecosystem Alignment

- **`service_mesh_mtls_auditor.py`** — 20 deterministic rules (`SMMTLS-001`..`SMMTLS-020`) covering Istio `PeerAuthentication`, `DestinationRule`, `AuthorizationPolicy`, `Gateway`, `Sidecar`, `ServiceEntry`, Envoy TLS/ciphers/admin, SPIFFE/SPIRE trust domains & SVID TTLs, Linkerd, Cilium, and Cert-Manager PKI lifecycle. Aligned with **`LS-91` (`ServiceMeshMTLSGuard Pro`)** and free starter CLI **`tool_181`**.
- **`vault_kms_secrets_auditor.py`** — 20 deterministic rules (`VKMS-001`..`VKMS-020`) covering HashiCorp Vault HCL policies, root token/policy hygiene, AppRole/Kubernetes/JWT auth binding, lease TTLs, Transit engine governance, Vault server TLS/audit, AWS/GCP/Azure KMS hardening, Auto-Unseal identity, ExternalSecrets Operator, hardcoded credentials, and Kubernetes etcd `EncryptionConfiguration`. Aligned with **`LS-92` (`VaultSecretsLifecycleGuard Pro`)** and free starter CLI **`tool_182`**.
- **`mesh_vault_gate_cli.py`** — Unified CLI adding 5 cross-layer attack chain correlation rules (`SMVK-X01`..`SMVK-X05`), OASIS SARIF 2.1.0 JSON export, executive Markdown reporting, and strict CI/CD exit codes (`0` pass, `1` policy violation, `2` usage/path error).
- **`test_mesh_vault_security_suite.py`** — Comprehensive deterministic unit and integration test suite (`>= 140` tests) verifying positive/negative cases for all 45 rules, boundary/malformed inputs, SARIF 2.1.0 schema integrity, and end-to-end CLI workflows.

## Quick Start

Always run with bytecode generation disabled (`PYTHONDONTWRITEBYTECODE=1 python3 -B`) to keep working trees clean:

```bash
# List all 45 deterministic rules
PYTHONDONTWRITEBYTECODE=1 python3 -B mesh_vault_gate_cli.py --list-rules

# Audit a repository and emit SARIF 2.1.0 + Markdown report
PYTHONDONTWRITEBYTECODE=1 python3 -B mesh_vault_gate_cli.py ./deploy \
  --fail-on high \
  --sarif-out ./reports/mesh-vault.sarif \
  --md-out ./reports/mesh-vault-report.md

# Execute the full unit & integration test suite
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_mesh_vault_security_suite.py
```

## Rule Catalog Summary

| Plane | Rule Range | Count | Primary Domains |
| --- | --- | ---: | --- |
| Service Mesh mTLS & SPIFFE | `SMMTLS-001` .. `SMMTLS-020` | 20 | Istio, Envoy, SPIRE, Linkerd, Cilium, Cert-Manager |
| Vault & Multi-Cloud KMS | `VKMS-001` .. `VKMS-020` | 20 | Vault HCL/Auth/Transit/Server, AWS/GCP/Azure KMS, ESO, etcd |
| Cross-Layer Blast Radius | `SMVK-X01` .. `SMVK-X05` | 5 | Mesh lateral movement -> Vault/KMS takeover & exfiltration |
| **Total** | **All Rules** | **45** | **Full Zero-Trust Transport + Secrets Gate** |
