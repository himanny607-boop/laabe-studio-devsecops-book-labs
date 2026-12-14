# Book 335 Companion Lab (Lab #120) -- 2027 Zero-Trust Service Mesh, mTLS & SPIFFE/SPIRE Identity Engineering

Zero-dependency Python 3.11+ MIT-licensed security engineering lab accompanying **Book 335** (*2027 Zero-Trust Service Mesh, mTLS & SPIFFE/SPIRE Identity Engineering*) and commercial pro kit **`LS-216 ($29)`**.

## Modules Included

1. **`spiffe_mesh_mtls_auditor.py`** -- 18 deterministic audit rules (`ZSM001`-`ZSM018`) covering strict mTLS enforcement, canonical SPIFFE ID grammar, short-lived X.509-SVID (`<=3600s`) and JWT-SVID (`<=300s` + pinned non-wildcard audiences) TTLs, TLS 1.3 / strong ECDSA-Ed25519 crypto floors, upstream KMS/Vault CA intermediate rotation (`<=168h`), cryptographic node/workload attestation (`k8s_psat`, `aws_iid`, `gcp_iit`, `azure_msi`, `tpm_devid`), default-deny L7 `AuthorizationPolicy`, HTTPS trust-domain federation hygiene, `REGISTRY_ONLY` egress isolation, `csi.spiffe.io` read-only Workload API UDS hardening, emergency bundle push readiness, multi-cluster east-west `AUTO_PASSTHROUGH` SNI mTLS, Envoy admin `127.0.0.1` + control-plane RBAC lockdown, zero-disk `tmpfs_sds` SVID key hygiene, dual-root rotation overlap & NTP clock-skew ceilings, zero-leakage structured telemetry, and tamper-evident HMAC-SHA256 audit ledger verification with native **OASIS SARIF 2.1.0** export.
2. **`spiffe_svid_and_trust_bundle_engine.py`** -- Pure stdlib `SpiffeId` strict parser, `X509SvidIssuer` (HMAC-signed SVID envelope issuance, 50% TTL rotation triggers, dual-key overlap, serial revocation), `JwtSvidValidator` (audience pinning, clock-skew guard, `jti` replay cache, `alg:none` defense), and `TrustBundleFederationManager`.
3. **`mesh_authz_policy_and_identity_ledger.py`** -- Pure stdlib default-deny `MeshAuthzPolicyEngine` (explicit DENY precedence, cross-trust-domain federation enforcement, `REGISTRY_ONLY` egress verification) and tamper-evident HMAC-SHA256 `MeshIdentityAuditLedger` with secret/JWT leakage detection.
4. **`test_zerotrust_servicemesh_spiffe_lab_suite.py`** -- **470 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Commercial Upgrade

Upgrade to **`LS-216 ($29)`** (*Zero-Trust Service Mesh, mTLS & SPIFFE/SPIRE Identity Engineering Kit*) at https://laabe-studio.pages.dev/ for extended production CLI rule packs, Istio/Ambient/SPIRE CI admission starters, an interactive offline HTML workbench, and multi-seat commercial licensing.
