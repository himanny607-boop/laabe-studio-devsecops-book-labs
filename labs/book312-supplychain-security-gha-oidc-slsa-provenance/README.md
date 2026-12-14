# Book312 Companion Lab (Lab #109) -- Supply-Chain Security: GitHub Actions, OIDC & SLSA Provenance

Zero-dependency Python 3.11+ companion laboratory for **Book312: 2027 Supply-Chain Security: GitHub Actions, OIDC & SLSA Provenance** (Laabe Studio, Companion to **`LS-198 ($24)`**).

## Modules

1. `gha_supplychain_slsa_auditor.py` -- 18 deterministic static audit rules (`GSL001`-`GSL018`), readiness scorecard, and OASIS SARIF 2.1.0 exporter.
2. `gha_oidc_federation_and_policy_engine.py` -- GitHub Actions OIDC JWT claim & signature verifier, `jti` anti-replay cache, exact `sub`/`aud`/`job_workflow_ref` trust policy evaluator, ephemeral cloud STS broker, and runner egress firewall.
3. `slsa_provenance_dsse_and_sbom_verifier.py` -- `in-toto` v1 / SLSA Provenance v1.0 Level 0-3 verifier, DSSE PAE signer/verifier, append-only Rekor transparency-log chain, CycloneDX/SPDX SBOM + lockfile hash + CISA KEV/OpenVEX gate, and tamper-evident HMAC-SHA256 supply-chain audit ledger.
4. `test_supplychain_gha_slsa_lab_suite.py` -- **330 independent zero-dependency unit tests (100% PASS)**.

## Run Tests (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Upgrade

Scale CI/CD supply-chain governance with **`LS-198 ($24)`** (*Supply-Chain Security: GitHub Actions, OIDC & SLSA Provenance Pro Kit*) at <https://laabe-studio.pages.dev/>.
