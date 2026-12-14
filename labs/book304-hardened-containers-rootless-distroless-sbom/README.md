# Book304 Companion Lab -- 2027 Hardened Container Engineering: Rootless, Distroless & SBOM

Zero-dependency Python 3.11+ laboratory accompanying **Book 304** (*2027 Hardened Container Engineering: Rootless, Distroless & SBOM*) by **Laabe Studio** (Lab #105 in `laabe-studio-devsecops-book-labs` `v2.21.0`).

## Modules

1. `hardened_container_sbom_auditor.py` -- 18-rule static Dockerfile, OCI runtime, rootless daemon, and supply-chain security auditor (`CTR001`--`CTR018`), 0--100 readiness scorecard (A--F + CI release gate), and OASIS SARIF 2.1.0 report exporter.
2. `rootless_runtime_and_distroless_engine.py` -- `RootlessUserNamespaceValidator` (`subuid`/`subgid` non-privileged host mapping & Docker socket rejection), `DistrolessImageSurfaceAnalyzer` (shell/package-manager/SUID/world-writable surface inspection & size/layer budget enforcement), `SeccompAndCapabilityEnforcer` (`drop=["ALL"]`, syscall deny enforcement, read-only rootfs & `noexec,nosuid,nodev` tmpfs verification), and `OCIImageDigestPinVerifier` (`@sha256:` digest & private registry allowlist verification).
3. `sbom_provenance_and_vex_gate_engine.py` -- `SBOMInventoryEngine` (CycloneDX 1.5 & SPDX 2.3 inventory builder/validator, PURL validation, SHA-256 component hashes & license policy gate), `SLSAProvenanceAndSignatureVerifier` (Cosign/Sigstore OIDC issuer/identity & SLSA v1.0 digest-bound attestation verifier), `VulnerabilityAndVEXPolicyGate` (CVSS/KEV + VEX `not_affected`/`fixed`/`affected` SLA gate), and `ContainerSupplyChainLedger` (HMAC-SHA256 tamper-evident release ledger).
4. `test_hardened_container_sbom_lab_suite.py` -- **326** independent zero-dependency `unittest` verification cases.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Upgrade

Upgrade to **`LS-193` ($24)** (*Hardened Container Engineering: Rootless, Distroless & SBOM Pro Kit*) for hardened multi-stage distroless Dockerfiles, rootless Podman/containerd configs, Cosign + Syft + Grype CI workflows, and commercial team licensing: https://laabe-studio.pages.dev/
