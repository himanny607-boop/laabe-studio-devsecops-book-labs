# Book158 Zero-Dependency Kubernetes Admission, OAuth 2.1 & Multi-Region DR Security Suite

Companion pure Python 3.11+ standard-library auditing toolkit for **`Kubernetes Admission, OAuth 2.1 & Multi-Region DR Security Handbook`** (*Laabe Studio Zero-Dependency Engineering Manuals — Book158*).

## Companion Ecosystem Alignment

- **LS-82 / `tool_157`** — Kubernetes Admission Control, Kyverno, ValidatingAdmissionPolicy (CEL), PSA & Image Verification Auditor (`k8s_admission_auditor.py`)
- **LS-83 / `tool_158`** — OAuth 2.1, OIDC Session Hardening, PKCE S256 & Sender-Constrained Token (DPoP/mTLS) Auditor (`oauth21_session_auditor.py`)
- **LS-84 / `tool_159`** — Multi-Region Immutable Disaster Recovery, S3 Object Lock COMPLIANCE, KMS MRK & Backup Vault Lock Auditor (`multiregion_dr_auditor.py`)
- **Online Suite & Reference Hub:** `https://laabe-studio.pages.dev/tools/`

## Zero-Dependency Architecture

Zero `pip install`, zero external packages, air-gapped CI/CD ready, and zero bytecode artifacts under `PYTHONDONTWRITEBYTECODE=1 python3 -B`.

| Module | Rules | Scope |
| :--- | :--- | :--- |
| `k8s_admission_auditor.py` | 20 (`ADMIT-001`–`ADMIT-020`) | Kyverno `ClusterPolicy`/`Policy` (`Enforce`, `background`, exclusions, `verifyImages`, Rekor, `mutate`/`generate`), Kubernetes `ValidatingAdmissionPolicy` (CEL) & bindings, `ValidatingWebhookConfiguration`/`MutatingWebhookConfiguration` (`failurePolicy`, `timeoutSeconds`, `namespaceSelector`, TLS `caBundle`, `sideEffects`), Namespace Pod Security Admission (PSA), admission RBAC & controller HA |
| `oauth21_session_auditor.py` | 20 (`OAUTH-001`–`OAUTH-020`) | OAuth 2.1 grant deprecation (Implicit/ROPC), mandatory PKCE `S256`, exact HTTPS `redirect_uri`, sender-constrained DPoP (RFC 9449) & mTLS (RFC 8705), Refresh Token Rotation & Reuse Detection, short Access Token TTL, asymmetric JWT signing (`ES256`/`RS256`/`EdDSA`), strict `iss`/`aud`/`exp` validation, hardened `HttpOnly`/`Secure`/`__Host-`/`SameSite` cookies, OIDC Discovery/JWKS HTTPS, `private_key_jwt`, RFC 9207 `iss`, Back-Channel Logout & PAR (RFC 9126) |
| `multiregion_dr_auditor.py` | 20 (`MRDR-001`–`MRDR-020`) | S3 Object Lock `COMPLIANCE` mode & >=30d retention, `BypassGovernanceRetention` IAM guardrails, Versioning & MFA Delete, Cross-Region & Cross-Account Replication (CRR), AWS KMS Multi-Region Keys (`multi_region = true`) + rotation + key policies, AWS Backup Vault Lock, RDS/Aurora Global Clusters & DynamoDB Global Tables PITR, RPO/RTO SLA compliance, quarterly Failover GameDay drills, S3 Public Access Block/SSE-KMS, and DR Terraform state locking/quorum |
| `k8s_oauth_dr_gate_cli.py` | 5 (`K8SODR-X01`–`K8SODR-X05`) | Unified 65-rule CI/CD orchestrator, cross-layer compound risk correlation, **OASIS SARIF 2.1.0**, JSON & Markdown reports, deterministic SHA-256 digest, and `--fail-on` exit codes (`0` pass, `2` fail, `1` arg/path error) |
| `test_k8s_oauth_dr_suite.py` | 125 unit tests | Positive trigger verification for all 60 rules, zero-false-positive hardened baselines, 5 cross-layer correlation chains, OASIS SARIF 2.1.0 schema checks, CLI exit codes/reports, malformed-input resilience, and deterministic digest stability |

## Quickstart Verification

```bash
# 1. Execute the full 125-test zero-dependency suite (zero .pyc files)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_k8s_oauth_dr_suite.py

# 2. Confirm zero Python bytecode artifacts
find . -name "*.pyc" -o -name "__pycache__"

# 3. Run the unified 65-rule CI/CD security gate
PYTHONDONTWRITEBYTECODE=1 python3 -B k8s_oauth_dr_gate_cli.py \
  --target /path/to/platform-repo \
  --fail-on HIGH \
  --sarif-out k8s_oauth_dr.sarif \
  --json-out k8s_oauth_dr.json \
  --md-out k8s_oauth_dr.md

# 4. Run standalone pillar auditors
PYTHONDONTWRITEBYTECODE=1 python3 -B k8s_admission_auditor.py /path/to/k8s-policies/ --json
PYTHONDONTWRITEBYTECODE=1 python3 -B oauth21_session_auditor.py /path/to/oauth-config.json --json
PYTHONDONTWRITEBYTECODE=1 python3 -B multiregion_dr_auditor.py /path/to/terraform-dr/ --json
```
