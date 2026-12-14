# Book299 Companion Lab — 2027 Infrastructure-as-Code Security: OpenTofu, Drift & OPA Policies

Zero-dependency Python 3.11+ laboratory accompanying **Book 299** (*2027 Infrastructure-as-Code Security: OpenTofu, Drift & OPA Policies*) by **Laabe Studio** (Lab #102 in `laabe-studio-devsecops-book-labs` `v2.20.0`).

## Modules

1. `iac_security_opentofu_auditor.py` — 18-rule static OpenTofu/Terraform & OPA security auditor (`IAC001`–`IAC018`), 0–100 readiness scorecard (A–F + CI release gate), and OASIS SARIF 2.1.0 exporter.
2. `opentofu_state_drift_engine.py` — `OpenTofuStateEncryptorVerifier` (OpenTofu client-side state/plan encryption envelope sealing, MAC integrity & plaintext secret scanner), `PlanBlastRadiusAnalyzer` (stateful destroy protection, monthly USD delta & CAB approval tiers), `LiveDriftReconciliationEngine` (`tofu plan -detailed-exitcode` security vs configuration drift classifier), and `ProviderLockAndRegistryPinVerifier` (`.terraform.lock.hcl` `h1:` hash & 40-char Git SHA module pinning).
3. `opa_rego_policy_and_governance_engine.py` — `OPAPolicyDecisionEngine` (fail-closed OPA/Rego-style OpenTofu plan evaluator across regions, FinOps tags, S3, Security Groups, IAM, RDS & IMDSv2), `IaCWaiverAndBreakGlassGovernor` (non-waivable CRITICAL policy guard + ticketed `<= 30`-day TTL waivers), `MultiAccountGuardrailEvaluator` (workspace/OU/OIDC-branch/SCP isolation), and `IaCAuditChain` (HMAC-SHA256 tamper-evident governance ledger).
4. `test_iac_security_opentofu_lab_suite.py` — **312** independent zero-dependency `unittest` verification cases.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Upgrade

Upgrade to **`LS-189` ($24)** (*Infrastructure-as-Code Security: OpenTofu, Drift & OPA Policies Pro Kit*) for production OpenTofu state-encryption modules, Rego/Conftest policy packs, GitHub Actions drift workflows, and commercial team licensing: https://laabe-studio.pages.dev/
