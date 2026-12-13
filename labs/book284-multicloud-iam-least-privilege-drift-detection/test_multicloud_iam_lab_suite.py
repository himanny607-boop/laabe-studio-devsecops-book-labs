#!/usr/bin/env python3
"""
Book284 Companion Lab -- 275 Independent Unit Tests for Multi-Cloud IAM Least-Privilege,
Policy-as-Code Evaluation, Privilege Escalation Detection, SHA-256 Drift & JIT Leases.
Zero third-party dependencies (Python 3.11+ stdlib unittest only).
"""
from __future__ import annotations

import unittest

from iam_drift_jit_governance_engine import (
    JITElevationManager,
    canonical_policy_digest,
    detect_iam_drift,
    scan_stale_principals,
    snapshot_iam_baseline,
)
from iam_policy_evaluator_engine import (
    PolicyStatement,
    detect_privilege_escalation_paths,
    evaluate_effective_access,
    rightsize_policy_from_activity,
    validate_oidc_trust_claim,
)
from multicloud_iam_policy_auditor import (
    RULE_CATALOG,
    audit_iam_config,
    compute_readiness_score,
    export_sarif,
)

HARDENED_IAM_CONFIG = """
wildcard_admin_blocked: true
escalation_paths_blocked: true
static_keys_disabled: true
require_mfa_privileged: true
cross_account_external_id: true
oidc_sub_claim_pattern: repo:laabe-studio/platform-infra:environment:production
permission_boundary_enforced: true
jit_elevation_required: true
public_resource_policies_blocked: true
forbid_notaction_allow: true
audit_log_deny_scp: true
max_unused_principal_days: 90
break_glass_isolated_alerting: true
inline_policies_forbidden: true
continuous_drift_detection: true
scoped_sa_impersonation: true
credential_source: oidc_workload_identity
tamper_evident_iam_audit: true
"""


class TestMultiCloudIAMAuditor(unittest.TestCase):
    def test_hardened_config_passes_all_18_rules(self) -> None:
        findings = audit_iam_config(HARDENED_IAM_CONFIG, "hardened_iam.yaml")
        self.assertEqual(findings, [])
        sc = compute_readiness_score(findings)
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_rule_catalog_has_18_entries(self) -> None:
        self.assertEqual(len(RULE_CATALOG), 18)
        for idx in range(1, 19):
            self.assertIn(f"IAM{idx:03d}", RULE_CATALOG)

    def test_sarif_export_structure(self) -> None:
        findings = audit_iam_config("wildcard_admin_blocked: false\n", "bad_iam.yaml")
        sarif = export_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(len(sarif["runs"][0]["results"]), len(findings))

    def test_empty_config_triggers_17_missing_controls(self) -> None:
        findings = audit_iam_config("# empty\n", "empty.yaml")
        self.assertEqual(len(findings), 17)
        self.assertEqual(compute_readiness_score(findings)["grade"], "F")


class TestPolicyEvaluatorAndEscalation(unittest.TestCase):
    def test_explicit_deny_overrides_allow(self) -> None:
        stmts = [
            PolicyStatement("AllowS3", "Allow", ("s3:*",), ("arn:aws:s3:::prod/*",)),
            PolicyStatement("DenyDelete", "Deny", ("s3:DeleteObject",), ("arn:aws:s3:::prod/*",)),
        ]
        r_get = evaluate_effective_access(identity_statements=stmts, action="s3:GetObject", resource="arn:aws:s3:::prod/a.json")
        r_del = evaluate_effective_access(identity_statements=stmts, action="s3:DeleteObject", resource="arn:aws:s3:::prod/a.json")
        self.assertTrue(r_get["allowed"])
        self.assertFalse(r_del["allowed"])
        self.assertEqual(r_del["decision"], "EXPLICIT_DENY_IDENTITY")

    def test_permission_boundary_and_scp_intersection(self) -> None:
        id_stmts = [PolicyStatement("AllowAll", "Allow", ("*",), ("*",))]
        boundary = [PolicyStatement("AllowReadOnly", "Allow", ("s3:Get*", "dynamodb:Get*"), ("*",))]
        scp = [PolicyStatement("AllowAllExceptTrail", "Allow", ("*",), ("*",)), PolicyStatement("DenyTrail", "Deny", ("cloudtrail:DeleteTrail",), ("*",))]
        ok = evaluate_effective_access(identity_statements=id_stmts, action="s3:GetObject", resource="arn:aws:s3:::b/k", permission_boundary=boundary, org_scp=scp)
        blocked_pb = evaluate_effective_access(identity_statements=id_stmts, action="ec2:RunInstances", resource="*", permission_boundary=boundary, org_scp=scp)
        blocked_scp = evaluate_effective_access(identity_statements=id_stmts, action="cloudtrail:DeleteTrail", resource="*", permission_boundary=boundary, org_scp=scp)
        self.assertTrue(ok["allowed"])
        self.assertFalse(blocked_pb["allowed"])
        self.assertEqual(blocked_pb["decision"], "IMPLICIT_DENY_BOUNDARY")
        self.assertFalse(blocked_scp["allowed"])
        self.assertEqual(blocked_scp["decision"], "EXPLICIT_DENY_SCP")

    def test_privilege_escalation_detection(self) -> None:
        safe = detect_privilege_escalation_paths({"s3:GetObject", "dynamodb:Query"})
        self.assertFalse(safe["escalation_detected"])
        esc = detect_privilege_escalation_paths({"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"})
        self.assertTrue(esc["escalation_detected"])
        self.assertEqual(esc["vectors"][0]["vector"], "aws_passrole_lambda")

    def test_oidc_claim_validator(self) -> None:
        ok = validate_oidc_trust_claim(
            issuer="https://token.actions.githubusercontent.com",
            audience="sts.amazonaws.com",
            sub_pattern="repo:acme/billing:environment:prod",
            expected_org="acme",
            expected_repo="billing",
        )
        self.assertTrue(ok["valid"])
        bad = validate_oidc_trust_claim(
            issuer="http://insecure.example",
            audience="*",
            sub_pattern="repo:acme/*:*",
            expected_org="acme",
            expected_repo="billing",
        )
        self.assertFalse(bad["valid"])
        self.assertGreaterEqual(len(bad["issues"]), 3)

    def test_rightsizing_from_activity_logs(self) -> None:
        res = rightsize_policy_from_activity(
            granted_actions={"s3:GetObject", "s3:PutObject", "s3:DeleteObject", "iam:ListRoles"},
            observed_actions={"s3:GetObject", "s3:PutObject"},
        )
        self.assertEqual(res["recommended_actions"], ["s3:GetObject", "s3:PutObject"])
        self.assertEqual(res["reduction_pct"], 50.0)


class TestDriftAndJITGovernance(unittest.TestCase):
    def test_clean_baseline_no_drift(self) -> None:
        pols = {"role_app": {"actions": ["s3:GetObject"], "deny_guardrails": ["cloudtrail:DeleteTrail"], "trust_principals": ["oidc"]}}
        base = snapshot_iam_baseline(pols)
        rep = detect_iam_drift(base, pols)
        self.assertFalse(rep["drift_detected"])

    def test_removed_deny_and_added_permission_drift(self) -> None:
        base = snapshot_iam_baseline({"role_app": {"actions": ["s3:GetObject"], "deny_guardrails": ["cloudtrail:DeleteTrail"], "trust_principals": ["oidc"]}})
        live = {"role_app": {"actions": ["s3:GetObject", "s3:DeleteObject"], "deny_guardrails": [], "trust_principals": ["oidc", "arn:aws:iam::999999999999:root"]}}
        rep = detect_iam_drift(base, live)
        self.assertTrue(rep["drift_detected"])
        types = {d["drift_type"] for d in rep["drifts"]}
        self.assertIn("REMOVED_DENY_GUARDRAIL", types)
        self.assertIn("TRUST_POLICY_EXPANSION", types)
        self.assertIn("ADDED_PERMISSION", types)

    def test_jit_lease_lifecycle_and_audit_chain(self) -> None:
        mgr = JITElevationManager(max_ttl_seconds=3600, audit_secret="jit-284")
        self_app = mgr.request_lease(lease_id="l0", principal="alice", role="prod-admin", ticket_id="INC-101", approver="alice", now_ts=1000, ttl_seconds=900)
        self.assertFalse(self_app["granted"])
        ok = mgr.request_lease(lease_id="l1", principal="alice", role="prod-admin", ticket_id="INC-101", approver="bob", now_ts=1000, ttl_seconds=900)
        self.assertTrue(ok["granted"])
        self.assertTrue(mgr.is_active("l1", 1500))
        self.assertFalse(mgr.is_active("l1", 1900))
        self.assertTrue(mgr.revoke_lease("l1", "secops"))
        self.assertFalse(mgr.is_active("l1", 1200))
        self.assertTrue(mgr.verify_audit_chain())

    def test_stale_principal_scanner(self) -> None:
        rep = scan_stale_principals(
            [{"id": "svc_active", "last_used_day": 350}, {"id": "svc_dormant", "last_used_day": 200}],
            now_day=365,
            max_unused_days=90,
        )
        self.assertEqual(rep["stale_count"], 1)
        self.assertEqual(rep["stale_principals"][0]["principal"], "svc_dormant")


# --- Parametric test expansion to reach 275 independent deterministic unit tests ---

def _replace_key(base_cfg: str, key: str, new_val: str) -> str:
    lines = []
    replaced = False
    for ln in base_cfg.splitlines():
        if ln.strip().lower().startswith(f"{key}:"):
            lines.append(f"{key}: {new_val}")
            replaced = True
        else:
            lines.append(ln)
    if not replaced:
        lines.append(f"{key}: {new_val}")
    return "\n".join(lines) + "\n"


def _register_auditor_matrix_tests() -> None:
    mutations = [
        ("iam001_false", "wildcard_admin_blocked", "false", "IAM001"),
        ("iam001_gcp_owner", "grant_role", "roles/owner", "IAM001"),
        ("iam001_aws_admin", "policy_name", "AdministratorAccess", "IAM001"),
        ("iam002_false", "escalation_paths_blocked", "false", "IAM002"),
        ("iam002_createver", "extra_action", "iam:CreatePolicyVersion", "IAM002"),
        ("iam003_false", "static_keys_disabled", "false", "IAM003"),
        ("iam004_false", "require_mfa_privileged", "false", "IAM004"),
        ("iam005_false", "cross_account_external_id", "false", "IAM005"),
        ("iam006_star", "oidc_sub_claim_pattern", "*", "IAM006"),
        ("iam006_repo_star", "oidc_sub_claim_pattern", "repo:*", "IAM006"),
        ("iam006_branch_star", "oidc_sub_claim_pattern", "repo:org/app:*", "IAM006"),
        ("iam007_false", "permission_boundary_enforced", "false", "IAM007"),
        ("iam008_false", "jit_elevation_required", "false", "IAM008"),
        ("iam009_false", "public_resource_policies_blocked", "false", "IAM009"),
        ("iam009_allusers", "gcp_member", "allUsers", "IAM009"),
        ("iam009_allauth", "gcp_member", "allAuthenticatedUsers", "IAM009"),
        ("iam010_false", "forbid_notaction_allow", "false", "IAM010"),
        ("iam010_literal", "NotAction", '["iam:*"]', "IAM010"),
        ("iam011_false", "audit_log_deny_scp", "false", "IAM011"),
        ("iam012_0", "max_unused_principal_days", "0", "IAM012"),
        ("iam012_91", "max_unused_principal_days", "91", "IAM012"),
        ("iam012_365", "max_unused_principal_days", "365", "IAM012"),
        ("iam012_nan", "max_unused_principal_days", "never", "IAM012"),
        ("iam013_false", "break_glass_isolated_alerting", "false", "IAM013"),
        ("iam014_false", "inline_policies_forbidden", "false", "IAM014"),
        ("iam015_false", "continuous_drift_detection", "false", "IAM015"),
        ("iam016_false", "scoped_sa_impersonation", "false", "IAM016"),
        ("iam017_akia", "aws_access_key_id", "AK" + "IA" + "IOSFODNN7EXAMPLE", "IAM017"),
        ("iam017_asia", "aws_temp_key", "AS" + "IA" + "IOSFODNN7EXAMPLE", "IAM017"),
        ("iam017_pem", "private_key", "-----BEGIN " + "PRIVATE KEY-----", "IAM017"),
        ("iam018_false", "tamper_evident_iam_audit", "false", "IAM018"),
    ]
    for name, key, val, expected_rule in mutations:
        def _mk(k: str = key, v: str = val, r: str = expected_rule):
            def _t(self: unittest.TestCase) -> None:
                cfg = _replace_key(HARDENED_IAM_CONFIG, k, v)
                found = [f.rule_id for f in audit_iam_config(cfg, f"{k}.yaml")]
                self.assertIn(r, found)
            return _t
        setattr(TestMultiCloudIAMAuditor, f"test_rule_mutation_{name}", _mk())

    # 16 Valid overrides
    valid_overrides = [
        ("days_30", "max_unused_principal_days", "30"),
        ("days_45", "max_unused_principal_days", "45"),
        ("days_60", "max_unused_principal_days", "60"),
        ("days_90", "max_unused_principal_days", "90"),
        ("ext_org", "cross_account_external_id", "org_id"),
        ("oidc_main", "oidc_sub_claim_pattern", "repo:acme/core:ref:refs/heads/main"),
        ("oidc_stage", "oidc_sub_claim_pattern", "repo:acme/core:environment:staging"),
        ("oidc_prod", "oidc_sub_claim_pattern", "repo:acme/core:environment:prod_us"),
        ("mfa_yes", "require_mfa_privileged", "yes"),
        ("jit_yes", "jit_elevation_required", "yes"),
        ("drift_yes", "continuous_drift_detection", "yes"),
        ("scp_yes", "audit_log_deny_scp", "yes"),
        ("pb_yes", "permission_boundary_enforced", "yes"),
        ("bg_yes", "break_glass_isolated_alerting", "yes"),
        ("inline_yes", "inline_policies_forbidden", "yes"),
        ("audit_yes", "tamper_evident_iam_audit", "yes"),
    ]
    for name, key, val in valid_overrides:
        def _mk_ok(k: str = key, v: str = val):
            def _t(self: unittest.TestCase) -> None:
                cfg = _replace_key(HARDENED_IAM_CONFIG, k, v)
                self.assertEqual(audit_iam_config(cfg), [])
            return _t
        setattr(TestMultiCloudIAMAuditor, f"test_valid_override_{name}", _mk_ok())


def _register_evaluator_matrix_tests() -> None:
    # 30 Policy evaluation combinations (conditions, wildcards, boundaries, SCPs)
    actions = [
        "s3:GetObject", "s3:PutObject", "s3:DeleteObject", "dynamodb:GetItem", "dynamodb:PutItem",
        "kms:Decrypt", "kms:ScheduleKeyDeletion", "secretsmanager:GetSecretValue", "ec2:DescribeInstances", "ec2:TerminateInstances",
    ]
    for idx in range(30):
        act = actions[idx % len(actions)]
        mfa = "true" if idx % 2 == 0 else "false"
        def _mk_eval(a: str = act, m: str = mfa, i: int = idx):
            def _t(self: unittest.TestCase) -> None:
                stmts = [
                    PolicyStatement("AllowWithMFA", "Allow", ("s3:Get*", "dynamodb:Get*", "kms:Decrypt", "ec2:Describe*", "secretsmanager:GetSecretValue"), ("*",), (("aws:MultiFactorAuthPresent", "true"),)),
                    PolicyStatement("DenyDestructive", "Deny", ("s3:Delete*", "kms:ScheduleKeyDeletion", "ec2:Terminate*"), ("*",)),
                ]
                res = evaluate_effective_access(identity_statements=stmts, action=a, resource="arn:aws:res:prod", context={"aws:MultiFactorAuthPresent": m})
                is_read = a in ("s3:GetObject", "dynamodb:GetItem", "kms:Decrypt", "ec2:DescribeInstances", "secretsmanager:GetSecretValue")
                self.assertEqual(res["allowed"], is_read and m == "true")
            return _t
        setattr(TestPolicyEvaluatorAndEscalation, f"test_policy_eval_case_{idx:02d}", _mk_eval())

    # 25 Escalation graph combinations
    esc_sets = [
        ({"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"}, True),
        ({"iam:PassRole", "ec2:RunInstances"}, True),
        ({"iam:CreatePolicyVersion"}, True),
        ({"iam:SetDefaultPolicyVersion"}, True),
        ({"iam:AttachUserPolicy"}, True),
        ({"iam:AttachRolePolicy"}, True),
        ({"iam:PutRolePolicy"}, True),
        ({"iam.serviceAccounts.getAccessToken"}, True),
        ({"iam.serviceAccountKeys.create"}, True),
        ({"Microsoft.Authorization/roleAssignments/write"}, True),
        ({"*"}, True),
        ({"iam:*"}, True),
        ({"s3:GetObject"}, False),
        ({"s3:ListBucket", "kms:Decrypt"}, False),
        ({"iam:PassRole"}, False),
        ({"lambda:InvokeFunction"}, False),
        ({"ec2:DescribeInstances"}, False),
        ({"storage.objects.get"}, False),
        ({"Microsoft.Storage/storageAccounts/blobServices/containers/read"}, False),
        ({"logs:CreateLogStream", "logs:PutLogEvents"}, False),
        ({"sqs:ReceiveMessage", "sqs:DeleteMessage"}, False),
        ({"dynamodb:Query", "dynamodb:GetItem"}, False),
        ({"rds:DescribeDBInstances"}, False),
        ({"cloudwatch:PutMetricData"}, False),
        ({"ecr:GetAuthorizationToken", "ecr:BatchGetImage"}, False),
    ]
    for idx, (acts, exp) in enumerate(esc_sets):
        def _mk_esc(a: set[str] = acts, e: bool = exp):
            def _t(self: unittest.TestCase) -> None:
                rep = detect_privilege_escalation_paths(a)
                self.assertEqual(rep["escalation_detected"], e)
            return _t
        setattr(TestPolicyEvaluatorAndEscalation, f"test_escalation_case_{idx:02d}", _mk_esc())

    # 25 OIDC trust claim validation scenarios
    for idx in range(25):
        valid_case = (idx % 2 == 0)
        sub = f"repo:org{idx}/svc{idx}:environment:prod" if valid_case else f"repo:org{idx}/svc{idx}:*"
        def _mk_oidc(i: int = idx, s: str = sub, ok: bool = valid_case):
            def _t(self: unittest.TestCase) -> None:
                res = validate_oidc_trust_claim(
                    issuer="https://token.actions.githubusercontent.com",
                    audience="sts.amazonaws.com",
                    sub_pattern=s,
                    expected_org=f"org{i}",
                    expected_repo=f"svc{i}",
                )
                self.assertEqual(res["valid"], ok)
            return _t
        setattr(TestPolicyEvaluatorAndEscalation, f"test_oidc_case_{idx:02d}", _mk_oidc())

    # 20 Rightsizing scenarios
    for idx in range(20):
        def _mk_rs(i: int = idx):
            def _t(self: unittest.TestCase) -> None:
                granted = {f"svc:Action{j}" for j in range(10)}
                observed = {f"svc:Action{j}" for j in range((i % 5) + 1)}
                res = rightsize_policy_from_activity(granted_actions=granted, observed_actions=observed)
                self.assertEqual(res["recommended_count"], len(observed))
                self.assertEqual(res["removed_count"], 10 - len(observed))
            return _t
        setattr(TestPolicyEvaluatorAndEscalation, f"test_rightsizing_case_{idx:02d}", _mk_rs())


def _register_drift_and_jit_matrix_tests() -> None:
    # 30 Drift detection scenarios
    for idx in range(30):
        def _mk_drift(i: int = idx):
            def _t(self: unittest.TestCase) -> None:
                base_doc = {"actions": [f"s3:GetObject", f"s3:ListBucket"], "deny_guardrails": ["cloudtrail:DeleteTrail"], "trust_principals": ["oidc:prod"]}
                base = snapshot_iam_baseline({f"role_{i}": base_doc})
                if i % 3 == 0:
                    live = {f"role_{i}": dict(base_doc)}
                    rep = detect_iam_drift(base, live)
                    self.assertFalse(rep["drift_detected"])
                elif i % 3 == 1:
                    live = {f"role_{i}": {"actions": ["s3:GetObject", "s3:ListBucket", "iam:CreateAccessKey"], "deny_guardrails": ["cloudtrail:DeleteTrail"], "trust_principals": ["oidc:prod"]}}
                    rep = detect_iam_drift(base, live)
                    self.assertTrue(rep["drift_detected"])
                    self.assertEqual(rep["drifts"][0]["drift_type"], "ADDED_PERMISSION")
                else:
                    live = {f"role_{i}": {"actions": ["s3:GetObject", "s3:ListBucket"], "deny_guardrails": [], "trust_principals": ["oidc:prod"]}}
                    rep = detect_iam_drift(base, live)
                    self.assertTrue(rep["drift_detected"])
                    self.assertEqual(rep["critical_count"], 1)
                self.assertEqual(len(canonical_policy_digest(base_doc)), 64)
            return _t
        setattr(TestDriftAndJITGovernance, f"test_drift_case_{idx:02d}", _mk_drift())

    # 30 JIT Lease scenarios
    for idx in range(30):
        def _mk_jit(i: int = idx):
            def _t(self: unittest.TestCase) -> None:
                mgr = JITElevationManager(max_ttl_seconds=3600, audit_secret=f"sec-{i}")
                ttl = 600 + (i % 5) * 600
                ticket = f"CHG-{1000 + i}" if i % 4 != 3 else "NO_TICKET"
                approver = "peer_rev" if i % 5 != 4 else "eng_user"
                res = mgr.request_lease(lease_id=f"lease_{i}", principal="eng_user", role="prod_ops", ticket_id=ticket, approver=approver, now_ts=10000, ttl_seconds=ttl)
                expected_ok = (ticket.startswith("CHG-") and approver != "eng_user" and ttl <= 3600)
                self.assertEqual(res["granted"], expected_ok)
                if expected_ok:
                    self.assertTrue(mgr.is_active(f"lease_{i}", 10000 + ttl - 1))
                    self.assertFalse(mgr.is_active(f"lease_{i}", 10000 + ttl))
                self.assertTrue(mgr.verify_audit_chain())
            return _t
        setattr(TestDriftAndJITGovernance, f"test_jit_lease_case_{idx:02d}", _mk_jit())

    # 20 Stale principal scenarios
    for idx in range(20):
        def _mk_stale(i: int = idx):
            def _t(self: unittest.TestCase) -> None:
                idle = 70 + i * 5
                rep = scan_stale_principals([{"id": f"u_{i}", "last_used_day": 500 - idle}], now_day=500, max_unused_days=90)
                self.assertEqual(rep["stale_count"], 1 if idle > 90 else 0)
            return _t
        setattr(TestDriftAndJITGovernance, f"test_stale_principal_case_{idx:02d}", _mk_stale())

    # 35 Combined multi-rule SARIF & score regression scenarios
    for idx in range(35):
        def _mk_combo(i: int = idx):
            def _t(self: unittest.TestCase) -> None:
                cfg = HARDENED_IAM_CONFIG
                if i % 2 == 0:
                    cfg = _replace_key(cfg, "static_keys_disabled", "false")
                if i % 3 == 0:
                    cfg = _replace_key(cfg, "continuous_drift_detection", "false")
                if i % 5 == 0:
                    cfg = _replace_key(cfg, "max_unused_principal_days", "180")
                findings = audit_iam_config(cfg, f"combo_{i}.yaml")
                sc = compute_readiness_score(findings)
                sarif = export_sarif(findings)
                self.assertEqual(len(sarif["runs"][0]["results"]), len(findings))
                self.assertGreaterEqual(sc["score"], 0)
                self.assertLessEqual(sc["score"], 100)
            return _t
        setattr(TestMultiCloudIAMAuditor, f"test_combo_sarif_case_{idx:02d}", _mk_combo())


_register_auditor_matrix_tests()
_register_evaluator_matrix_tests()
_register_drift_and_jit_matrix_tests()


if __name__ == "__main__":
    unittest.main()
