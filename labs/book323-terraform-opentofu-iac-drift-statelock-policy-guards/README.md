# Book 323 Companion Lab (Lab #114) -- 2027 Terraform & OpenTofu IaC Drift, State Locking & Policy Guards

Zero-dependency Python 3.11+ MIT-licensed security engineering lab accompanying **Book 323** (*2027 Terraform & OpenTofu IaC Drift, State Locking & Policy Guards*) and commercial kit **`LS-207 ($29)`**.

## Modules Included

1. **`iac_drift_statelock_policy_auditor.py`** -- 18 deterministic audit rules (`IAC001`-`IAC018`) covering remote state enforcement, KMS / OpenTofu client-side state encryption, distributed state locking and `-lock=false` bans, state bucket versioning/WORM retention, plaintext secret & `sensitive = true` enforcement, exact provider/module pinning and `.terraform.lock.hcl` SHA-256 verification, destructive plan blast-radius guards, continuous drift detection SLAs, SHA-256 plan-to-apply cryptographic binding, separate read-only OIDC plan vs. protected apply roles, fail-closed Policy-as-Code admission, `prevent_destroy` lifecycle guards, environment state isolation, arbitrary shell provisioner bans, FinOps monthly cost-delta ceilings, state storage least-privilege/VPC restrictions, ephemeral/write-only secrets, and HMAC-chained governance ledgers, with native **OASIS SARIF 2.1.0** output.
2. **`iac_plan_drift_and_statelock_engine.py`** -- Deterministic `StateLockCoordinator` (monotonic fencing tokens, lease renewal, stale-lease reaping, dual-approver ticketed `force_unlock`), `PlanBlastRadiusAnalyzer` (Tier-0 stateful destruction gating, secret-leak scanning, FinOps cost-delta enforcement), and `DriftReconciliationEngine` (attribute drift, out-of-band deletions, shadow unmanaged resources, deterministic remediation directives).
3. **`iac_policy_gate_and_audit_ledger.py`** -- Fail-closed `IacPolicyAsCodeEngine` (`PAC001`-`PAC006` module allowlists, mandatory governance tags, world-open ingress bans, KMS encryption-at-rest, public DB/S3 bans, backup retention warnings), `PlanArtifactSigner` (HMAC-SHA256 plan-to-workspace cryptographic attestation), and tamper-evident HMAC-SHA256 `IacGovernanceAuditLedger`.
4. **`test_iac_drift_statelock_lab_suite.py`** -- **403 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Commercial Upgrade

Upgrade to **`LS-207 ($29)`** (*Terraform & OpenTofu IaC Drift, StateLock & Policy Guard Pro Kit*) at https://laabe-studio.pages.dev/ for 26-rule production CLI packs, TypeScript/Python CI starters, interactive SARIF workbench, and multi-seat commercial licensing.
