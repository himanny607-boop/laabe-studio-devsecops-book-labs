# Book284 Companion Code Lab -- 2027 Multi-Cloud IAM: Least-Privilege, Policy-as-Code & Drift Detection

> **Book:** *2027 Multi-Cloud IAM: Least-Privilege, Policy-as-Code & Drift Detection* (Laabe Studio / QuanTong Master Inc.)
> **Runtime:** Python 3.11+ (100% Standard Library · 0 Third-Party Dependencies · 0 Network Calls · 0 `.pyc` Artifacts)
> **Test Suite:** `275` Independent Unit Tests (`100% PASS`)
> **Turnkey Pro Upgrade:** **`LS-180 ($29)`** -> https://laabe-studio.pages.dev/

## Modules Included

1. **`multicloud_iam_policy_auditor.py`** -- 18-rule deterministic static multi-cloud IAM auditor (`IAM001`–`IAM018`) inspecting wildcard admin policies (`Action:*` / `roles/owner`), privilege escalation (`iam:PassRole` / `CreatePolicyVersion`), static access keys vs OIDC, MFA on privileged human roles, cross-account `sts:ExternalId`, scoped GitHub OIDC `sub` claims, permission boundaries & SCPs, zero standing admin (JIT elevation), public resource policies (`Principal:*` / `allUsers`), `NotAction` implicit allows, CloudTrail/audit-log explicit Deny SCPs, 90-day stale principal hygiene, isolated break-glass alerting, unmanaged inline policies, continuous drift detection, cross-cloud SA impersonation, hardcoded `AKIA`/PEM credentials, and tamper-evident recertification logs. Exports JSON scorecards and OASIS **SARIF 2.1.0**.
2. **`iam_policy_evaluator_engine.py`** -- Multi-cloud policy evaluator implementing `Explicit Deny > Org SCP > Permission Boundary > Identity Allow > Implicit Deny`, privilege-escalation graph detector across AWS/GCP/Azure, OIDC trust claim validator, and CloudTrail/Audit-log least-privilege policy rightsizer.
3. **`iam_drift_jit_governance_engine.py`** -- Canonical SHA-256 policy baseline snapshotter & ClickOps IAM drift classifier, `JITElevationManager` enforcing ticket validation, dual peer approval, TTL caps, and HMAC-SHA256 chained audit trails, plus stale principal hygiene scanner.
4. **`test_multicloud_iam_lab_suite.py`** -- `275` zero-dependency `unittest` verification cases covering all 18 rules, SARIF 2.1.0 schema, explicit-deny/boundary/SCP intersection, escalation vectors, OIDC claims, rightsizing, drift classification, and JIT leases.

## Quick Run (Zero Bytecode)

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```
