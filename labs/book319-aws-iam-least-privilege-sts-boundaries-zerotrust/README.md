# Book 319 Companion Lab (Lab #112) -- 2027 AWS IAM Least-Privilege, STS Boundaries & Zero-Trust Cloud Identity

Zero-dependency Python 3.11+ MIT-licensed security engineering lab accompanying **Book 319** (*2027 AWS IAM Least-Privilege, STS Boundaries & Zero-Trust Cloud Identity*) and commercial kit **`LS-204 ($29)`**.

## Modules Included

1. **`aws_iam_least_privilege_auditor.py`** -- 18 deterministic audit rules (`IAM001`-`IAM018`) covering wildcard admin bans, IAM Permissions Boundaries, AWS Organizations SCPs, zero static keys, bounded STS TTLs, confused-deputy ExternalId/SourceAccount guards, strict OIDC federation claims, scoped `iam:PassRole`, ABAC tenant isolation, hardware FIDO2 MFA, IMDSv2 hop-limit 1, AWS Data Perimeter, CloudTrail WORM, Access Analyzer pruning, hardcoded secret detection, KMS separation of duties, and fail-closed HMAC governance, with native **OASIS SARIF 2.1.0** output.
2. **`iam_policy_evaluator_and_boundary_engine.py`** -- Deterministic `AwsIamPolicyEvaluator` (Explicit Deny, SCP, Identity/Resource, Permissions Boundary, and STS Session Policy intersections + ABAC `${aws:PrincipalTag/...}` substitution), `PrivilegeEscalationGraphDetector` (`ESC01`-`ESC10`), and `LeastPrivilegeAccessAnalyzer`.
3. **`sts_federation_abac_and_iam_ledger.py`** -- `StsTokenBrokerAndSessionGuard` (OIDC `iss`/`aud`/`sub` + `jti` anti-replay + cross-account ExternalId guard), `DataPerimeterEvaluator`, and tamper-evident HMAC-SHA256 `IamDecisionAuditLedger`.
4. **`test_aws_iam_least_privilege_lab_suite.py`** -- **365 independent offline unit tests (100% PASS)**.

## Quick Run

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
```

## Pro Commercial Upgrade

Upgrade to **`LS-204 ($29)`** (*AWS IAM Least-Privilege, STS Boundaries & Zero-Trust Cloud Identity Pro Kit*) at https://laabe-studio.pages.dev/ for production Terraform SCP/Permissions Boundary packs, CI/CD SARIF gates, SOC 2 / ISO 27001 / PCI-DSS crosswalk templates, and multi-seat commercial licensing.
