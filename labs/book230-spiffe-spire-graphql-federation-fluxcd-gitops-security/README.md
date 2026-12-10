# SPIFFE/SPIRE, GraphQL Federation & FluxCD GitOps Security — Zero-Dependency Python 3 Companion Suite

This directory contains the complete, zero-dependency Python 3 standard-library static auditing, SPIFFE/SVID structural verification, GraphQL query complexity cost estimation, FluxCD/Helm/Kustomize YAML analysis, cross-plane kill-chain correlation, and OASIS SARIF 2.1.0 CI/CD merge gate suite accompanying ***SPIFFE/SPIRE, GraphQL Federation & FluxCD GitOps Security*** (`Book230_EN`).

- **Runtime Purity**: 100% Python 3 standard library (`pip` not required, air-gapped CI ready).
- **Zero Bytecode Footprint**: Designed to execute cleanly under `PYTHONDONTWRITEBYTECODE=1 python3 -B` (`PYC_COUNT = 0`).
- **Rule Coverage**: **51 OASIS SARIF 2.1.0 Deterministic Rules** (45 single-plane rules + 6 cross-plane tri-plane kill-chain correlators).
- **Ecosystem Alignment**:
  - **`LS-136`** — GraphQL Federation & Apollo Router Guard Pro (Zero-Dep Schema, Subgraph AuthZ & Query-Plan Audit CLI) & free browser-native evaluator **`tool_302`**
  - **`LS-137 ($129)`** — SPIFFE/SPIRE Zero-Trust Workload Identity & SVID Federation Guard Pro (Zero-Dep Audit CLI, `$129`) & free browser-native evaluator **`tool_301`**
  - **`LS-138`** — Helm, Kustomize & FluxCD GitOps Supply-Chain Guard Pro (Zero-Dep Reconciliation & OCI Cosign Audit CLI) & free browser-native evaluator **`tool_303`**
  - **`LS-130 ($999)`** — 1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault (`$999`)

---

## Module Architecture

| Module | Pillar | Rules | Capabilities | Alignment |
|---|---|---|---|---|
| `spiffe_spire_identity_auditor.py` | Pillar I: SPIFFE/SPIRE Identity | `SPF-001`..`SPF-015` (15) | SPIRE HCL/K8s/Config auditor + RFC-compliant `parse_spiffe_id()`, `verify_x509_svid_claims()`, `verify_jwt_svid_claims()`, and `validate_trust_bundle_federation()` | `LS-137 ($129)` / `tool_301` |
| `graphql_federation_apollo_auditor.py` | Pillar II: GraphQL Federation v2 | `GQL-001`..`GQL-015` (15) | Apollo Router YAML, Federation v2 SDL & resolver auditor + zero-dep `parse_graphql_sdl()` and deterministic `analyze_graphql_query()` depth/alias/cost calculator | `LS-136` / `tool_302` |
| `fluxcd_helm_kustomize_gitops_auditor.py` | Pillar III: FluxCD GitOps Supply Chain | `FLX-001`..`FLX-015` (15) | Multi-document YAML subset parser (`parse_multi_yaml()`) + FluxCD `Kustomization`/`HelmRelease`/`OCIRepository`/`Receiver`/`ImageUpdateAutomation` auditor | `LS-138` / `tool_303` |
| `unified_triplane_sarif_gate.py` | Pillar IV: Cross-Plane Correlator & Gate | `TRI-KC01`..`TRI-KC06` (6) + 45 = **51 SARIF IDs** | Multi-plane boolean kill-chain correlation, OASIS SARIF 2.1.0 emission, fail-closed CI/CD gate (`exit 0` / `exit 2`) | `LS-130 ($999)` |
| `test_triplane_security_suite.py` | Verification Suite | **324 independent unit tests** | Positive & negative tests for all 45 rules, SPIFFE/SVID verifiers, GraphQL complexity engine, YAML parser, all 6 kill-chains, SARIF 2.1.0 schema, CLI exit codes, AST stdlib purity & zero-bytecode checks | Full Suite |

---

## Quickstart CLI Commands

### 1. Run the Full Deterministic Verification Suite (`PYC_COUNT = 0`)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_triplane_security_suite.py
```

### 2. Run the Unified Fail-Closed CI/CD SARIF 2.1.0 Gate

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B unified_triplane_sarif_gate.py \
  /path/to/cloud-native-platform \
  --fail-on HIGH \
  --sarif-out reports/triplane-zero-trust.sarif
```

- **Exit Code `0` (`PASSED`)**: Zero single-plane findings `>= --fail-on` AND zero active `TRI-KC01..TRI-KC06` cross-plane kill-chains.
- **Exit Code `2` (`BLOCKED`)**: Any blocking finding, any active cross-plane kill-chain (unless `--allow-kill-chains` is set), or invalid target path.

### 3. Run Individual Pillar Auditors

```bash
# Pillar I: SPIFFE/SPIRE Workload Identity (LS-137 ($129) / tool_301)
PYTHONDONTWRITEBYTECODE=1 python3 -B spiffe_spire_identity_auditor.py ./platform/spire --fail-on HIGH --json

# Pillar II: GraphQL Federation & Apollo Router (LS-136 / tool_302)
PYTHONDONTWRITEBYTECODE=1 python3 -B graphql_federation_apollo_auditor.py ./services/supergraph --fail-on HIGH --json

# Pillar III: Helm, Kustomize & FluxCD GitOps (LS-138 / tool_303)
PYTHONDONTWRITEBYTECODE=1 python3 -B fluxcd_helm_kustomize_gitops_auditor.py ./clusters/prod --fail-on HIGH --json
```

### 4. Use Built-In Zero-Dependency Verifiers & Cost Estimators

```python
from spiffe_spire_identity_auditor import parse_spiffe_id, verify_x509_svid_claims
from graphql_federation_apollo_auditor import analyze_graphql_query
from fluxcd_helm_kustomize_gitops_auditor import parse_multi_yaml

sid = parse_spiffe_id("spiffe://prod.acme.internal/ns/payments/sa/apollo-router")
svid_check = verify_x509_svid_claims(
    uri=sid.raw,
    not_before=1_700_000_000,
    not_after=1_700_003_600,
    now=1_700_001_000,
    expected_trust_domain="prod.acme.internal",
    key_type="ec-p256",
)
metrics = analyze_graphql_query("{ user { id orders { id total } } }", max_depth=8, max_aliases=10, max_complexity=200)
docs = parse_multi_yaml(open("clusters/prod/kustomization.yaml").read())
```

---

## Complete 51-Rule Catalog & Compliance Matrix

### Pillar I — SPIFFE/SPIRE Workload Identity Rules (`SPF-001`..`SPF-015`)

| Rule ID | Severity | CWE | NIST SP 800-207 / SLSA | SOC 2 / DORA | Summary |
|---|---|---|---|---|---|
| `SPF-001` | HIGH | CWE-613 | NIST 800-207 / SPIFFE | CC6.1 / Art.9 | X.509-SVID TTL `> 3600s` (1h) or JWT-SVID TTL `> 300s` (5m) |
| `SPF-002` | CRITICAL | CWE-285 | NIST 800-207 | CC6.1 | Wildcard workload selectors (`k8s:ns:*`) or missing `k8s:sa` + `k8s:pod-image-digest` |
| `SPF-003` | CRITICAL | CWE-287 | NIST 800-207 / SLSA v1.0 | CC6.1 | Static `join_token` node attestation instead of `k8s_psat`/`aws_iid`/`gcp_iit`/`tpm_devid` |
| `SPF-004` | HIGH | CWE-345 | NIST 800-207 / CIS K8s | Art.9 | Disabled `k8s_psat` kubelet verification, missing audience, or wildcard `service_account_allow_list` |
| `SPF-005` | MEDIUM | CWE-326 | NIST 800-207 / 800-57 | Art.9 | Weak CA/SVID key type (`rsa-2048`/`rsa-1024`) instead of `ec-p256`/`ec-p384` |
| `SPF-006` | CRITICAL | CWE-319 | NIST 800-207 | Art.9 | Plaintext `http://` federation bundle endpoint or `insecure_skip_verify = true` |
| `SPF-007` | HIGH | CWE-284 | NIST 800-207 | CC6.6 | Missing or wildcard `federates_with` trust-domain allowlist scoping |
| `SPF-008` | CRITICAL | CWE-269 | NIST 800-207 | CC6.3 / Art.9 | SPIRE workload entry granted `admin = true` or `downstream = true` unnecessarily |
| `SPF-009` | CRITICAL | CWE-732 | NIST 800-207 / CIS K8s | CC6.1 | Writable `hostPath` `/run/spire/sockets` mount instead of read-only `csi.spiffe.io` CSI driver |
| `SPF-010` | HIGH | CWE-311 | NIST 800-207 | CC6.7 / Art.9 | Unencrypted `sqlite3` datastore or SQL `sslmode=disable` / `tls=false` |
| `SPF-011` | MEDIUM | CWE-299 | NIST 800-207 | CC6.1 / Art.11 | Static disk `UpstreamAuthority` or disabled CRL/revocation checks |
| `SPF-012` | HIGH | CWE-290 | NIST 800-207 / OWASP API2 | CC6.1 | JWT-SVID verifier omits strict `aud` validation or accepts wildcard audience |
| `SPF-013` | HIGH | CWE-613 | NIST 800-207 / 800-57 | CC6.1 | `ca_ttl > 72h` or `ca_ttl <= 2 * default_x509_svid_ttl` |
| `SPF-014` | HIGH | CWE-20 | SPIFFE-STD / NIST 800-207 | CC6.1 | Insecure `trust_domain` placeholder (`example.org`/`localhost`), wildcard, or bad syntax |
| `SPF-015` | MEDIUM | CWE-778 | NIST 800-207 | CC7.2 / Art.10 | Disabled or missing SPIRE Server/Agent audit logging (`audit_log_enabled = false`) |

### Pillar II — GraphQL Federation v2 & Apollo Router Rules (`GQL-001`..`GQL-015`)

| Rule ID | Severity | CWE | OWASP API Top 10 | SOC 2 / DORA | Summary |
|---|---|---|---|---|---|
| `GQL-001` | HIGH | CWE-200 | API9 / API8 | CC6.1 | Production GraphQL introspection enabled (`introspection: true`) |
| `GQL-002` | HIGH | CWE-674 | API4 | A1.2 / Art.11 | Missing or excessive query depth limit (`max_depth > 10` or `0`) |
| `GQL-003` | HIGH | CWE-770 | API4 | Art.11 | Missing complexity budget, `max_aliases > 15`, or uncapped query batching |
| `GQL-004` | CRITICAL | CWE-306 | API2 / API8 | CC6.1 | Subgraph disables Router mTLS or router-secret check (direct subgraph bypass) |
| `GQL-005` | CRITICAL | CWE-862 | API1 / API5 | CC6.1 | Sensitive federated entity missing `@authenticated`, `@requiresScopes`, or `@policy` |
| `GQL-006` | HIGH | CWE-863 | API5 / API3 | CC6.3 | Privileged field uses `@shareable` or `@override` enabling cross-subgraph shadowing |
| `GQL-007` | CRITICAL | CWE-639 | API1 / API5 | CC6.1 | Unrestricted `__resolveReference` / `_entities` lookup lacking tenant/owner authZ (IDOR) |
| `GQL-008` | CRITICAL | CWE-200 | API2 / API8 | CC6.1 | Blind propagation of all headers (`matching: ".*"`) or raw `Authorization`/`Cookie` globally |
| `GQL-009` | MEDIUM | CWE-284 | API4 / API8 | CC6.6 | Disabled Persisted Queries safelist (`require_id: false` / `allow_arbitrary_queries: true`) |
| `GQL-010` | MEDIUM | CWE-209 | API8 | CC6.1 | Verbose subgraph errors or stacktrace propagation (`include_subgraph_errors.all: true`) |
| `GQL-011` | HIGH | CWE-319 | API8 | Art.9 | Plaintext `http://` subgraph `routing_url` or `@join__graph` URL |
| `GQL-012` | MEDIUM | CWE-200 | API3 | CC6.7 | Internal foreign key or PII/secret field exposed in SDL without `@inaccessible` |
| `GQL-013` | HIGH | CWE-835 | API4 | Art.11 | Circular federated entity list reference cycle enabling query-plan explosion |
| `GQL-014` | HIGH | CWE-942 | API8 | CC6.6 | Wildcard CORS (`allow_any_origin: true` / `"*"`) combined with `allow_credentials: true` |
| `GQL-015` | MEDIUM | CWE-400 | API4 / API2 | A1.2 | GraphQL WebSocket subscriptions omit `connection_init_timeout` or disable auth |

### Pillar III — Helm, Kustomize & FluxCD GitOps Rules (`FLX-001`..`FLX-015`)

| Rule ID | Severity | CWE | SLSA v1.0 / CIS K8s | SOC 2 / DORA | Summary |
|---|---|---|---|---|---|
| `FLX-001` | CRITICAL | CWE-250 | SLSA v1.0 / CIS K8s | CC6.3 | Flux `Kustomization` or `HelmRelease` missing `spec.serviceAccountName` |
| `FLX-002` | CRITICAL | CWE-345 | SLSA v1.0 | Art.9 | `OCIRepository` or `GitRepository` missing cryptographic `spec.verify` (Cosign/PGP) |
| `FLX-003` | HIGH | CWE-829 | SLSA v1.0 / CIS K8s | CC8.1 | Mutable image/OCI tag (`:latest`/`:main`/`:dev`) without `@sha256:` digest pinning |
| `FLX-004` | HIGH | CWE-319 | SLSA v1.0 / NIST 800-207 | Art.9 | Plaintext `http://` or `insecure: true` in Helm/OCI/Git repository source |
| `FLX-005` | MEDIUM | CWE-668 | GitOps Ops | CC8.1 / Art.11 | Flux `Kustomization` sets `spec.force: true` or `spec.prune: false` |
| `FLX-006` | HIGH | CWE-829 | SLSA v1.0 | CC8.1 | Kustomize remote base references mutable `?ref=main`/`master` instead of commit SHA |
| `FLX-007` | HIGH | CWE-250 | CIS K8s / NIST 800-207 | CC6.1 | Container `securityContext` allows privileged/root/escalation/writable rootfs |
| `FLX-008` | CRITICAL | CWE-798 | NIST 800-207 | CC6.7 / Art.9 | Plaintext secrets in `values.yaml`, `Secret`, or `secretGenerator` without SOPS/SealedSecrets |
| `FLX-009` | CRITICAL | CWE-284 | CIS K8s / NIST 800-207 | CC6.3 | Cross-namespace `spec.sourceRef.namespace` referencing another tenant namespace |
| `FLX-010` | MEDIUM | CWE-754 | GitOps Reliability | CC8.1 / Art.11 | `HelmRelease` missing rollback `remediation.retries` or disabling OpenAPI/CRD checks |
| `FLX-011` | CRITICAL | CWE-94 | SLSA v1.0 / CIS K8s | CC6.1 | Kustomize alpha/exec plugins (`--enable-alpha-plugins`/`--enable-exec`) enabled |
| `FLX-012` | CRITICAL | CWE-269 | CIS K8s / NIST 800-207 | CC6.3 | `ClusterRoleBinding` binds `cluster-admin` or RBAC grants wildcard `*` verbs/resources |
| `FLX-013` | MEDIUM | CWE-284 | CIS K8s / NIST 800-207 | Art.9 | Flux controllers lack default-deny `NetworkPolicy` or permit `0.0.0.0/0` egress |
| `FLX-014` | HIGH | CWE-345 | SLSA v1.0 / OWASP API2 | Art.9 | Flux webhook `Receiver` omits `spec.secretRef` HMAC token or uses `http://` |
| `FLX-015` | HIGH | CWE-345 | SLSA v1.0 | CC8.1 / Art.9 | `ImageUpdateAutomation` omits `signingKey` or `ImagePolicy` uses wildcard range |

### Pillar IV — Cross-Plane Kill-Chain Correlators (`TRI-KC01`..`TRI-KC06`)

| Chain ID | Severity | Correlated Clauses | Attack Path Stopped |
|---|---|---|---|
| `TRI-KC01` | CRITICAL | (`FLX-001/009/012`) AND (`SPF-002/008/009`) | GitOps Multi-Tenant Impersonation → SPIRE Socket/Selector Hijack & SVID Minting |
| `TRI-KC02` | CRITICAL | (`FLX-002/003/006`) AND (`GQL-004/006/011`) | Unsigned OCI/Git Artifact → Trojanized Subgraph Bypass & `@shareable`/`@override` Shadowing |
| `TRI-KC03` | CRITICAL | (`SPF-001/003/012`) AND (`GQL-005/007/008`) | Replayed Long-Lived SVID / Missing `aud` → Blind Header Forwarding & `_entities` IDOR Exfiltration |
| `TRI-KC04` | CRITICAL | (`FLX-008/004`) AND (`SPF-006/010`) AND (`GQL-008/012/004`) | Plaintext GitOps Secrets + Unencrypted SPIRE Store + Exposed GraphQL Headers/PII Collapse |
| `TRI-KC05` | CRITICAL | (`GQL-001/002/003/013`) AND (`SPF-004/007/014`) | GraphQL Introspection/DoS Recon + Weak `k8s_psat`/Federation Lateral Pivot |
| `TRI-KC06` | HIGH | (`FLX-005/011/014/015`) AND (`GQL-009/010/014/SPF-015`) | Unverified GitOps Automation & Exec Plugins → Stealth Supergraph Drift & Disabled Audit Logs |

---

## GitHub Actions Fail-Closed CI/CD Snippet

```yaml
name: Tri-Plane Zero-Trust SARIF Gate
on: [pull_request, push]

jobs:
  triplane-zero-trust-gate:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Run Unified Tri-Plane SARIF 2.1.0 Gate (LS-136 / LS-137 / LS-138 / LS-130)
        env:
          PYTHONDONTWRITEBYTECODE: "1"
        run: |
          python3 -B code_samples/unified_triplane_sarif_gate.py . \
            --fail-on HIGH \
            --sarif-out triplane-zero-trust.sarif
      - name: Upload SARIF 2.1.0 Results
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: triplane-zero-trust.sarif
```
