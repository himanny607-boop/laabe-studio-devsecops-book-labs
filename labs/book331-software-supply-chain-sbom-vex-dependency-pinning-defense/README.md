# Book 331 Companion Lab (Lab #118) -- 2027 Software Supply Chain SBOM, VEX & Dependency Pinning Defense

Zero-dependency Python 3.11+ MIT-licensed security engineering lab accompanying **Book 331** (*2027 Software Supply Chain SBOM, VEX & Dependency Pinning Defense*) and commercial pro kit **`LS-213 ($29)`**.

## Modules Included

1. **`sbom_vex_supply_chain_auditor.py`** -- 18 deterministic audit rules (`SSC001`-`SSC018`) covering CycloneDX >= 1.5 / SPDX >= 2.3 SBOM schema integrity, exact dependency pinning (blocking `^`, `~`, `*`, `>=`, `latest`, mutable branches), SHA-256/SHA-512 component digests, container `@sha256:` pinning, GitHub Actions 40-char commit SHA pinning, SLSA v1.0 Build Level 3 provenance, Sigstore/Cosign Rekor transparency log verification, High/Critical CVE gating with OpenVEX `not_affected` justification and 30-day freshness enforcement, Levenshtein typosquatting & dependency confusion defense, SPDX license allowlist enforcement, transitive dependency depth & phantom runtime import checks, lockfile-to-SBOM digest & trusted-registry parity, hermetic build/lifecycle-script isolation, EOL runtime detection, build metadata secret scanning, reproducible build bitwise parity, and HMAC-SHA256 audit ledger verification with native **OASIS SARIF 2.1.0** export.
2. **`sbom_vex_graph_and_pinning_engine.py`** -- Pure stdlib `SbomDependencyGraphEngine` (BFS depth, DFS cycle detection, reverse blast radius, phantom import detection, lockfile parity), `OpenVexEvaluator` (deterministic CVSS + VEX justification + freshness gate), `PinningAndLicenseGuard`, and canonical PURL helpers.
3. **`slsa_provenance_verifier_and_ledger.py`** -- Offline `SlsaProvenanceVerifier` (HMAC-SHA256 in-toto envelope signing/verification, trusted builder allowlist, Level 3 + hermetic enforcement, multi-builder reproducible parity) and tamper-evident HMAC-SHA256 `SupplyChainAuditLedger`.
4. **`test_supply_chain_sbom_vex_lab_suite.py`** -- **420 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Commercial Upgrade

Upgrade to **`LS-213 ($29)`** (*Software Supply Chain SBOM, VEX & Dependency Pinning Defense Kit*) at https://laabe-studio.pages.dev/ for extended production CLI rule packs, TypeScript/Python CI admission starters, an interactive offline HTML workbench, and multi-seat commercial licensing.
