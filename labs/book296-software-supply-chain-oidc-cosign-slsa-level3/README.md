# Book296 Companion Lab — 2027 Software Supply-Chain Security: OIDC, Cosign & SLSA Level 3

🏆 **101st Open-Source Engineering Book Lab** (`laabe-studio-devsecops-book-labs` `v2.19.0`)

Zero-dependency Python 3.11+ laboratory accompanying **Book 296** (*2027 Software Supply-Chain Security: OIDC, Cosign & SLSA Level 3*) by **Laabe Studio**.

## Modules

1. `supply_chain_slsa_auditor.py` — 18-rule static CI/CD supply-chain, OIDC, Cosign & SLSA Level 3 auditor (`SLS001`–`SLS018`), 0–100 readiness scorecard (A–F + CI release gate), and OASIS SARIF 2.1.0 exporter.
2. `oidc_cosign_slsa_verifier_engine.py` — `OIDCWorkloadIdentityVerifier` (short-lived HS256 JWT verifier with issuer/aud/sub/`job_workflow_ref` policy & `jti` anti-replay), `KeylessCosignAndRekorLedger` (Fulcio ephemeral certificate issuance, standard DSSE PAE signing, append-only Rekor Merkle transparency log & full bundle verification), and `SLSALevel3ProvenanceEngine` (`in-toto` Statement v1 / `https://slsa.dev/provenance/v1` builder & SLSA Level 0–3 compliance scorer).
3. `sbom_vex_admission_policy_engine.py` — `SBOMDependencyAndDriftEngine` (CycloneDX/SPDX PURL validation, copyleft license policy, lockfile SHA-256 drift & dependency-confusion guard), `CVEVEXRiskGate` (CVSS/CISA KEV/EPSS + OpenVEX justifications + `<= 30d` time-bound waivers), `AdmissionControllerPolicyEngine` (fail-closed Kubernetes-style digest + Cosign + SLSA L3 + SBOM + CVE/VEX gate), and `SupplyChainAuditChain` (HMAC-SHA256 tamper-evident ledger).
4. `test_supply_chain_slsa3_lab_suite.py` — **310** independent zero-dependency `unittest` verification cases.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Upgrade

Upgrade to **`LS-187` ($24)** (*Software Supply-Chain Security: OIDC, Cosign & SLSA Level 3 Pro Kit*) for turnkey GitHub Actions reusable SLSA3 workflows, Kyverno/Sigstore admission policies, and commercial team licensing: https://laabe-studio.pages.dev/
