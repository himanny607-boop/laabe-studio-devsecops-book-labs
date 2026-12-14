# Book300 Companion Lab — 🏆 300th Edition Commemorative: 2027 Zero-Trust Kubernetes Security: mTLS & Pod Admission

🏆 **300th KDP Catalog Title Milestone & Lab #103** (`laabe-studio-devsecops-book-labs` `v2.20.0`)

Zero-dependency Python 3.11+ laboratory accompanying **Book 300 (300th Dark-Gold Commemorative Edition)** (*2027 Zero-Trust Kubernetes Security: mTLS & Pod Admission*) by **Laabe Studio**.

## Modules

1. `zero_trust_k8s_security_auditor.py` — 18-rule static Zero-Trust Kubernetes security auditor (`K8S001`–`K8S018`), 0–100 readiness scorecard (A–F + CI release gate), and OASIS SARIF 2.1.0 exporter.
2. `spiffe_mtls_and_network_policy_engine.py` — `SPIFFEWorkloadIdentityVerifier` (SPIFFE X.509 SVID issuance, revocation, TLS 1.3 verification & STRICT L7 mTLS authorization), `MTLSCertificateRotationEngine` (proactive zero-downtime SVID rotation scheduler), `ZeroTrustNetworkPolicySimulator` (default-deny Ingress/Egress flow simulator), and `EgressDNSPolicyFirewall` (IMDS `169.254.169.254` SSRF blocker & TLS FQDN allowlist).
3. `pod_admission_and_rbac_governance_engine.py` — `PodSecurityAdmissionEngine` (Kubernetes Pod Security Standards Baseline & Restricted evaluator), `ValidatingAdmissionPolicyEvaluator` (CEL-style `@sha256` digest, registry, Cosign verification & resource-limit gate), `RBACLeastPrivilegeAnalyzer` (cluster-admin, wildcard, `escalate`/`bind`/`impersonate`, `secrets`, `pods/exec`, and `nodes/proxy` attack-path detector), and `K8sSecurityAuditChain` (HMAC-SHA256 tamper-evident governance ledger).
4. `test_zero_trust_k8s_300th_lab_suite.py` — **314** independent zero-dependency `unittest` verification cases.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Upgrades

- **`LS-190` ($29)** — *Zero-Trust Kubernetes Security: mTLS & Pod Admission Pro Kit* (production SPIRE/Istio STRICT mTLS packs, PSA Restricted templates, CEL ValidatingAdmissionPolicies & CI SARIF gates)
- **`HT01` ($79)** — *Laabe Studio Complete Enterprise DevSecOps & Zero-Trust Architecture Master Bundle*
- Catalog hub: https://laabe-studio.pages.dev/
