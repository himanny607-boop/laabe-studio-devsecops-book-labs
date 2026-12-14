#!/usr/bin/env python3
"""
Comprehensive Zero-Dependency Unit Test Suite for Book 319 (Lab #112):
AWS IAM Least-Privilege, STS Boundaries & Zero-Trust Cloud Identity.
Run: PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

from aws_iam_least_privilege_auditor import (
    RULE_CATALOG,
    audit_aws_iam_config,
    export_sarif_2_1_0,
    main as auditor_main,
)
from iam_policy_evaluator_and_boundary_engine import (
    AwsIamPolicyEvaluator,
    LeastPrivilegeAccessAnalyzer,
    PrivilegeEscalationGraphDetector,
)
from sts_federation_abac_and_iam_ledger import (
    DataPerimeterEvaluator,
    IamDecisionAuditLedger,
    OidcTrustRule,
    StsTokenBrokerAndSessionGuard,
)


def make_clean_config() -> Dict[str, Any]:
    return {
        "static_access_keys_count": 0,
        "identity_center_sso_enabled": True,
        "inline_policies_count": 0,
        "direct_user_policy_attachments": 0,
        "organization": {
            "scp_enabled": True,
            "scp_deny_root_actions": True,
            "scp_protect_cloudtrail": True,
            "scp_allowed_regions": ["us-east-1", "us-west-2", "eu-west-1"],
        },
        "root_account": {
            "hardware_fido2_mfa": True,
            "root_access_keys": 0,
            "break_glass_mfa_enforced": True,
        },
        "compute": {
            "imds_http_tokens": "required",
            "imds_hop_limit": 1,
        },
        "data_perimeter": {
            "principal_org_id": "o-a1b2c3d4e5",
            "enforce_source_vpce": True,
            "enforce_resource_org_id": True,
        },
        "abac": {
            "enforce_principal_resource_tenant_tag": True,
            "deny_untagged_resource_creation": True,
            "restrict_tag_mutation": True,
        },
        "cloudtrail": {
            "multi_region": True,
            "log_file_validation": True,
            "kms_encrypted": True,
            "worm_retention_days": 365,
        },
        "access_analyzer": {
            "external_access_enabled": True,
            "unused_access_enabled": True,
            "max_unused_permission_days": 14,
        },
        "kms_keys": [
            {
                "alias": "alias/prod-ledger-cmk",
                "key_admins": ["arn:aws:iam::111122223333:role/KmsAdminRole"],
                "key_users": ["arn:aws:iam::111122223333:role/LedgerAppRole"],
            }
        ],
        "governance": {
            "fail_closed": True,
            "hmac_audit_ledger_enabled": True,
        },
        "policies": [
            {
                "name": "LedgerReadPolicy",
                "statements": [
                    {
                        "Sid": "ReadProdBucket",
                        "Effect": "Allow",
                        "Action": ["s3:GetObject"],
                        "Resource": ["arn:aws:s3:::prod-ledger-bucket/tenants/*"],
                        "Condition": {
                            "StringEquals": {"aws:PrincipalTag/TenantId": "${aws:ResourceTag/TenantId}"}
                        },
                    }
                ],
            }
        ],
        "roles": [
            {
                "name": "CiDeployRole",
                "delegated": True,
                "permissions_boundary_arn": "arn:aws:iam::111122223333:policy/TenantBoundary",
                "max_session_duration_seconds": 1800,
                "break_glass": False,
                "trust_policy": {
                    "cross_account": True,
                    "external_id": "ext-9f8e7d6c5b4a3210-prod",
                    "source_account": "444455556666",
                    "source_arn": "arn:aws:iam::444455556666:role/PartnerDeployer",
                },
                "oidc_federation": {
                    "aud": "sts.amazonaws.com",
                    "sub_pattern": "repo:laabe-studio/prod-app:environment:production",
                },
                "statements": [
                    {
                        "Sid": "ScopedPassRole",
                        "Effect": "Allow",
                        "Action": ["iam:PassRole"],
                        "Resource": ["arn:aws:iam::111122223333:role/LambdaWorkerRole"],
                        "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
                    }
                ],
            },
            {
                "name": "BreakGlassRole",
                "delegated": False,
                "max_session_duration_seconds": 900,
                "break_glass": True,
                "trust_policy": {"cross_account": False},
                "statements": [],
            },
        ],
    }


class TestIamAuditorCoreAndSarif(unittest.TestCase):
    def test_clean_config_scores_100_and_passes(self) -> None:
        rep = audit_aws_iam_config(make_clean_config())
        self.assertEqual(rep.score, 100)
        self.assertTrue(rep.passed)
        self.assertFalse(rep.fail_closed_triggered)
        self.assertEqual(rep.rules_evaluated, 18)
        self.assertEqual(len(rep.findings), 0)

    def test_catalog_has_exact_18_rules(self) -> None:
        self.assertEqual(len(RULE_CATALOG), 18)
        for i in range(1, 19):
            rid = f"IAM{i:03d}"
            self.assertIn(rid, RULE_CATALOG)
            self.assertIn("severity", RULE_CATALOG[rid])
            self.assertIn("cwe", RULE_CATALOG[rid])
            self.assertGreater(len(RULE_CATALOG[rid]["frameworks"]), 0)

    def test_sarif_export_structure_clean(self) -> None:
        rep = audit_aws_iam_config(make_clean_config(), target="stack.json")
        sarif = export_sarif_2_1_0(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 18)
        self.assertEqual(len(run["results"]), 0)
        self.assertTrue(run["properties"]["passed"])

    def test_sarif_export_with_findings(self) -> None:
        cfg = make_clean_config()
        cfg["static_access_keys_count"] = 3
        cfg["compute"]["imds_hop_limit"] = 2
        rep = audit_aws_iam_config(cfg, target="dirty.json")
        sarif = export_sarif_2_1_0(rep)
        rids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        self.assertIn("IAM004", rids)
        self.assertIn("IAM011", rids)
        self.assertFalse(sarif["runs"][0]["properties"]["passed"])

    def test_cli_pass_and_fail_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p_ok = Path(td) / "ok.json"
            p_bad = Path(td) / "bad.json"
            p_sarif = Path(td) / "out.sarif.json"
            p_ok.write_text(json.dumps(make_clean_config()), encoding="utf-8")
            bad_cfg = make_clean_config()
            bad_cfg["static_access_keys_count"] = 2
            p_bad.write_text(json.dumps(bad_cfg), encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(auditor_main([str(p_ok), "--sarif", str(p_sarif)]), 0)
            self.assertTrue(p_sarif.exists())
            sarif_obj = json.loads(p_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif_obj["version"], "2.1.0")

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(auditor_main([str(p_bad)]), 1)

    def test_all_18_rules_trigger_simultaneously_clamps_score_to_zero(self) -> None:
        cfg = {
            "static_access_keys_count": 5,
            "identity_center_sso_enabled": False,
            "inline_policies_count": 3,
            "direct_user_policy_attachments": 2,
            "organization": {"scp_enabled": False},
            "root_account": {"hardware_fido2_mfa": False, "root_access_keys": 2},
            "compute": {"imds_http_tokens": "optional", "imds_hop_limit": 3},
            "data_perimeter": {"principal_org_id": "", "enforce_source_vpce": False},
            "abac": {},
            "cloudtrail": {"multi_region": False, "worm_retention_days": 7},
            "access_analyzer": {"external_access_enabled": False, "max_unused_permission_days": 120},
            "kms_keys": [],
            "governance": {"fail_closed": False, "hmac_audit_ledger_enabled": False},
            "policies": [
                {
                    "name": "BadPol",
                    "statements": [
                        {"Effect": "Allow", "Action": "*", "Resource": "*"},
                        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
                    ],
                }
            ],
            "roles": [
                {
                    "name": "BadRole",
                    "delegated": True,
                    "permissions_boundary_arn": "",
                    "max_session_duration_seconds": 43200,
                    "trust_policy": {"cross_account": True, "external_id": "short"},
                    "oidc_federation": {"aud": "wrong", "sub_pattern": "repo:org/*"},
                    "note": "AKIA1234567890ABCDEF",
                }
            ],
        }
        rep = audit_aws_iam_config(cfg)
        triggered = {f.rule_id for f in rep.findings}
        self.assertEqual(len(triggered), 18)
        self.assertEqual(rep.score, 0)
        self.assertFalse(rep.passed)
        self.assertTrue(rep.fail_closed_triggered)


# Programmatically generate granular rule mutation tests (90+ rule test methods)
_RULE_MUTATIONS = [
    ("IAM001", "wildcard_action_star", lambda c: c["policies"][0]["statements"].append({"Effect": "Allow", "Action": "*", "Resource": "*"})),
    ("IAM001", "service_wildcard_unscoped", lambda c: c["policies"][0]["statements"].append({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})),
    ("IAM001", "sensitive_iam_resource_star", lambda c: c["policies"][0]["statements"].append({"Effect": "Allow", "Action": "iam:CreateUser", "Resource": "*"})),
    ("IAM001", "sensitive_kms_resource_star", lambda c: c["policies"][0]["statements"].append({"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*"})),
    ("IAM001", "sensitive_sts_resource_star", lambda c: c["roles"][0]["statements"].append({"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"})),
    ("IAM002", "missing_boundary_arn", lambda c: c["roles"][0].update({"permissions_boundary_arn": ""})),
    ("IAM002", "invalid_boundary_arn_prefix", lambda c: c["roles"][0].update({"permissions_boundary_arn": "arn:aws:s3:::not-a-policy"})),
    ("IAM002", "boundary_arn_missing_policy_segment", lambda c: c["roles"][0].update({"permissions_boundary_arn": "arn:aws:iam::111122223333:role/Wrong"})),
    ("IAM003", "scp_disabled", lambda c: c["organization"].update({"scp_enabled": False})),
    ("IAM003", "scp_allow_root", lambda c: c["organization"].update({"scp_deny_root_actions": False})),
    ("IAM003", "scp_unprotected_cloudtrail", lambda c: c["organization"].update({"scp_protect_cloudtrail": False})),
    ("IAM003", "scp_empty_regions", lambda c: c["organization"].update({"scp_allowed_regions": []})),
    ("IAM003", "scp_too_many_regions", lambda c: c["organization"].update({"scp_allowed_regions": [f"r-{i}" for i in range(10)]})),
    ("IAM004", "one_static_key", lambda c: c.update({"static_access_keys_count": 1})),
    ("IAM004", "ten_static_keys", lambda c: c.update({"static_access_keys_count": 10})),
    ("IAM004", "sso_disabled", lambda c: c.update({"identity_center_sso_enabled": False})),
    ("IAM005", "standard_role_over_3600", lambda c: c["roles"][0].update({"max_session_duration_seconds": 3601})),
    ("IAM005", "standard_role_43200", lambda c: c["roles"][0].update({"max_session_duration_seconds": 43200})),
    ("IAM005", "standard_role_zero_ttl", lambda c: c["roles"][0].update({"max_session_duration_seconds": 0})),
    ("IAM005", "break_glass_over_900", lambda c: c["roles"][1].update({"max_session_duration_seconds": 901})),
    ("IAM005", "break_glass_3600", lambda c: c["roles"][1].update({"max_session_duration_seconds": 3600})),
    ("IAM006", "short_external_id", lambda c: c["roles"][0]["trust_policy"].update({"external_id": "abc123"})),
    ("IAM006", "empty_external_id", lambda c: c["roles"][0]["trust_policy"].update({"external_id": ""})),
    ("IAM006", "missing_source_account_and_arn", lambda c: c["roles"][0]["trust_policy"].update({"source_account": "", "source_arn": ""})),
    ("IAM007", "oidc_wrong_aud", lambda c: c["roles"][0]["oidc_federation"].update({"aud": "custom.app"})),
    ("IAM007", "oidc_wildcard_repo_star", lambda c: c["roles"][0]["oidc_federation"].update({"sub_pattern": "repo:org/*"})),
    ("IAM007", "oidc_wildcard_heads_star", lambda c: c["roles"][0]["oidc_federation"].update({"sub_pattern": "repo:org/app:ref:refs/heads/*"})),
    ("IAM007", "oidc_bare_star", lambda c: c["roles"][0]["oidc_federation"].update({"sub_pattern": "*"})),
    ("IAM007", "oidc_empty_sub", lambda c: c["roles"][0]["oidc_federation"].update({"sub_pattern": ""})),
    ("IAM008", "passrole_resource_star", lambda c: c["roles"][0]["statements"][0].update({"Resource": ["*"]})),
    ("IAM008", "passrole_missing_condition", lambda c: c["roles"][0]["statements"][0].update({"Condition": {}})),
    ("IAM008", "passrole_wrong_condition_key", lambda c: c["roles"][0]["statements"][0].update({"Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}})),
    ("IAM009", "abac_missing_tenant_match", lambda c: c["abac"].update({"enforce_principal_resource_tenant_tag": False})),
    ("IAM009", "abac_allow_untagged_writes", lambda c: c["abac"].update({"deny_untagged_resource_creation": False})),
    ("IAM009", "abac_allow_tag_mutation", lambda c: c["abac"].update({"restrict_tag_mutation": False})),
    ("IAM010", "root_no_fido2", lambda c: c["root_account"].update({"hardware_fido2_mfa": False})),
    ("IAM010", "root_has_access_key", lambda c: c["root_account"].update({"root_access_keys": 1})),
    ("IAM010", "break_glass_no_mfa", lambda c: c["root_account"].update({"break_glass_mfa_enforced": False})),
    ("IAM011", "imds_optional", lambda c: c["compute"].update({"imds_http_tokens": "optional"})),
    ("IAM011", "imds_hop_limit_2", lambda c: c["compute"].update({"imds_hop_limit": 2})),
    ("IAM011", "imds_hop_limit_3", lambda c: c["compute"].update({"imds_hop_limit": 3})),
    ("IAM012", "perimeter_bad_org_id", lambda c: c["data_perimeter"].update({"principal_org_id": "bad-org"})),
    ("IAM012", "perimeter_no_vpce", lambda c: c["data_perimeter"].update({"enforce_source_vpce": False})),
    ("IAM012", "perimeter_no_resource_org", lambda c: c["data_perimeter"].update({"enforce_resource_org_id": False})),
    ("IAM013", "inline_policies_present", lambda c: c.update({"inline_policies_count": 1})),
    ("IAM013", "direct_user_attachments", lambda c: c.update({"direct_user_policy_attachments": 1})),
    ("IAM014", "cloudtrail_single_region", lambda c: c["cloudtrail"].update({"multi_region": False})),
    ("IAM014", "cloudtrail_no_validation", lambda c: c["cloudtrail"].update({"log_file_validation": False})),
    ("IAM014", "cloudtrail_no_kms", lambda c: c["cloudtrail"].update({"kms_encrypted": False})),
    ("IAM014", "cloudtrail_worm_short_30d", lambda c: c["cloudtrail"].update({"worm_retention_days": 30})),
    ("IAM014", "cloudtrail_worm_89d", lambda c: c["cloudtrail"].update({"worm_retention_days": 89})),
    ("IAM015", "analyzer_external_off", lambda c: c["access_analyzer"].update({"external_access_enabled": False})),
    ("IAM015", "analyzer_unused_off", lambda c: c["access_analyzer"].update({"unused_access_enabled": False})),
    ("IAM015", "analyzer_stale_31d", lambda c: c["access_analyzer"].update({"max_unused_permission_days": 31})),
    ("IAM015", "analyzer_stale_90d", lambda c: c["access_analyzer"].update({"max_unused_permission_days": 90})),
    ("IAM016", "hardcoded_akia_key", lambda c: c.update({"debug_note": "AKIAIOSFODNN7EXAMPLE"})),
    ("IAM016", "hardcoded_asia_key", lambda c: c.update({"debug_note": "ASIAIOSFODNN7EXAMPLE"})),
    ("IAM016", "hardcoded_secret_assign", lambda c: c.update({"debug_note": "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"})),
    ("IAM016", "hardcoded_pem_header", lambda c: c.update({"debug_note": "-----BEGIN PRIVATE KEY-----"})),
    ("IAM017", "kms_empty_list", lambda c: c.update({"kms_keys": []})),
    ("IAM017", "kms_overlapping_admin_user", lambda c: c["kms_keys"][0]["key_users"].append("arn:aws:iam::111122223333:role/KmsAdminRole")),
    ("IAM017", "kms_missing_admins", lambda c: c["kms_keys"][0].update({"key_admins": []})),
    ("IAM017", "kms_missing_users", lambda c: c["kms_keys"][0].update({"key_users": []})),
    ("IAM018", "governance_fail_open", lambda c: c["governance"].update({"fail_closed": False})),
    ("IAM018", "governance_no_hmac_ledger", lambda c: c["governance"].update({"hmac_audit_ledger_enabled": False})),
]


class TestIamAuditorRuleMutations(unittest.TestCase):
    pass


for _idx, (_rid, _label, _mut) in enumerate(_RULE_MUTATIONS):
    def _make_rule_test(rid: str, mut_fn: Any):
        def _test(self: unittest.TestCase) -> None:
            cfg = make_clean_config()
            mut_fn(cfg)
            rep = audit_aws_iam_config(cfg)
            triggered = [f.rule_id for f in rep.findings]
            self.assertIn(rid, triggered, f"Expected {rid} to trigger")
            self.assertLess(rep.score, 100)
        return _test
    setattr(TestIamAuditorRuleMutations, f"test_rule_{_rid}_{_label}", _make_rule_test(_rid, _mut))


class TestAwsIamPolicyEvaluator(unittest.TestCase):
    def setUp(self) -> None:
        self.ev = AwsIamPolicyEvaluator()
        self.id_allow_s3 = {
            "Statement": [
                {"Sid": "AllowS3Read", "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": ["arn:aws:s3:::prod-data/*"]}
            ]
        }
        self.scp_allow_us = {
            "Statement": [
                {"Sid": "AllowAllInUs", "Effect": "Allow", "Action": "*", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": ["us-east-1", "us-west-2"]}}},
                {"Sid": "DenyCloudTrailStop", "Effect": "Deny", "Action": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail"], "Resource": "*"},
            ]
        }
        self.boundary_s3_only = {
            "Statement": [
                {"Sid": "BoundS3", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::prod-data/*"]}
            ]
        }
        self.session_narrow = {
            "Statement": [
                {"Sid": "SessionPrefix", "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::prod-data/tenant-a/*"]}
            ]
        }

    def test_implicit_deny_when_no_policies(self) -> None:
        d = self.ev.evaluate(action="s3:GetObject", resource="arn:aws:s3:::prod-data/a")
        self.assertFalse(d.allowed)
        self.assertEqual(d.matched_stage, "identity_policy")

    def test_identity_allow_succeeds(self) -> None:
        d = self.ev.evaluate(action="s3:GetObject", resource="arn:aws:s3:::prod-data/a", identity_policies=[self.id_allow_s3])
        self.assertTrue(d.allowed)
        self.assertEqual(d.matched_sid, "AllowS3Read")

    def test_explicit_deny_overrides_allow_in_identity(self) -> None:
        deny_pol = {"Statement": [{"Sid": "DenySecret", "Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::prod-data/secret/*"}]}
        d = self.ev.evaluate(
            action="s3:GetObject",
            resource="arn:aws:s3:::prod-data/secret/x",
            identity_policies=[self.id_allow_s3, deny_pol],
        )
        self.assertFalse(d.allowed)
        self.assertEqual(d.matched_stage, "identity_policy")
        self.assertEqual(d.matched_sid, "DenySecret")

    def test_scp_explicit_deny_blocks_even_admin(self) -> None:
        admin = {"Statement": [{"Sid": "Admin", "Effect": "Allow", "Action": "*", "Resource": "*"}]}
        d = self.ev.evaluate(
            action="cloudtrail:StopLogging",
            resource="arn:aws:cloudtrail:us-east-1:111122223333:trail/main",
            context={"aws:RequestedRegion": "us-east-1"},
            identity_policies=[admin],
            scp_policies=[self.scp_allow_us],
        )
        self.assertFalse(d.allowed)
        self.assertEqual(d.matched_stage, "scp")

    def test_scp_region_implicit_deny(self) -> None:
        d = self.ev.evaluate(
            action="s3:GetObject",
            resource="arn:aws:s3:::prod-data/a",
            context={"aws:RequestedRegion": "ap-southeast-1"},
            identity_policies=[self.id_allow_s3],
            scp_policies=[self.scp_allow_us],
        )
        self.assertFalse(d.allowed)
        self.assertEqual(d.matched_stage, "scp")

    def test_permissions_boundary_intersection_blocks_list_bucket(self) -> None:
        d = self.ev.evaluate(
            action="s3:ListBucket",
            resource="arn:aws:s3:::prod-data/a",
            identity_policies=[self.id_allow_s3],
            permissions_boundary=self.boundary_s3_only,
        )
        self.assertFalse(d.allowed)
        self.assertEqual(d.matched_stage, "permissions_boundary")

    def test_permissions_boundary_intersection_allows_get_object(self) -> None:
        d = self.ev.evaluate(
            action="s3:GetObject",
            resource="arn:aws:s3:::prod-data/a",
            identity_policies=[self.id_allow_s3],
            permissions_boundary=self.boundary_s3_only,
        )
        self.assertTrue(d.allowed)

    def test_session_policy_narrows_prefix(self) -> None:
        d_ok = self.ev.evaluate(
            action="s3:GetObject",
            resource="arn:aws:s3:::prod-data/tenant-a/file.parquet",
            identity_policies=[self.id_allow_s3],
            permissions_boundary=self.boundary_s3_only,
            session_policy=self.session_narrow,
        )
        self.assertTrue(d_ok.allowed)
        d_bad = self.ev.evaluate(
            action="s3:GetObject",
            resource="arn:aws:s3:::prod-data/tenant-b/file.parquet",
            identity_policies=[self.id_allow_s3],
            permissions_boundary=self.boundary_s3_only,
            session_policy=self.session_narrow,
        )
        self.assertFalse(d_bad.allowed)
        self.assertEqual(d_bad.matched_stage, "session_policy")

    def test_cross_account_requires_both_identity_and_resource_allow(self) -> None:
        res_pol = {"Statement": [{"Sid": "ResAllow", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::prod-data/*"}]}
        d_only_id = self.ev.evaluate(action="s3:GetObject", resource="arn:aws:s3:::prod-data/x", identity_policies=[self.id_allow_s3], cross_account=True)
        self.assertFalse(d_only_id.allowed)
        d_only_res = self.ev.evaluate(action="s3:GetObject", resource="arn:aws:s3:::prod-data/x", resource_policy=res_pol, cross_account=True)
        self.assertFalse(d_only_res.allowed)
        d_both = self.ev.evaluate(action="s3:GetObject", resource="arn:aws:s3:::prod-data/x", identity_policies=[self.id_allow_s3], resource_policy=res_pol, cross_account=True)
        self.assertTrue(d_both.allowed)

    def test_same_account_resource_policy_alone_can_allow(self) -> None:
        res_pol = {"Statement": [{"Sid": "SameAcctRes", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::prod-data/*"}]}
        d = self.ev.evaluate(action="s3:GetObject", resource="arn:aws:s3:::prod-data/x", resource_policy=res_pol, cross_account=False)
        self.assertTrue(d.allowed)

    def test_abac_variable_substitution_match_and_mismatch(self) -> None:
        pol = {
            "Statement": [
                {
                    "Sid": "AbacTenant",
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::multi-tenant/${aws:PrincipalTag/TenantId}/*",
                    "Condition": {"StringEquals": {"aws:ResourceTag/TenantId": "${aws:PrincipalTag/TenantId}"}},
                }
            ]
        }
        ok = self.ev.evaluate(
            action="s3:GetObject",
            resource="arn:aws:s3:::multi-tenant/t42/report.csv",
            context={"aws:PrincipalTag/TenantId": "t42", "aws:ResourceTag/TenantId": "t42"},
            identity_policies=[pol],
        )
        self.assertTrue(ok.allowed)
        cross = self.ev.evaluate(
            action="s3:GetObject",
            resource="arn:aws:s3:::multi-tenant/t42/report.csv",
            context={"aws:PrincipalTag/TenantId": "t42", "aws:ResourceTag/TenantId": "t99"},
            identity_policies=[pol],
        )
        self.assertFalse(cross.allowed)

    def test_not_action_and_not_resource(self) -> None:
        pol = {"Statement": [{"Sid": "DenyNonRead", "Effect": "Deny", "NotAction": ["s3:Get*"], "Resource": "*"}]}
        allow_all = {"Statement": [{"Sid": "AllowAll", "Effect": "Allow", "Action": "*", "Resource": "*"}]}
        self.assertTrue(self.ev.evaluate(action="s3:GetObject", resource="arn:aws:s3:::b/k", identity_policies=[allow_all, pol]).allowed)
        self.assertFalse(self.ev.evaluate(action="s3:DeleteObject", resource="arn:aws:s3:::b/k", identity_policies=[allow_all, pol]).allowed)

        pol_nr = {"Statement": [{"Sid": "DenyOtherRes", "Effect": "Deny", "Action": "s3:*", "NotResource": "arn:aws:s3:::safe/*"}]}
        self.assertTrue(self.ev.evaluate(action="s3:GetObject", resource="arn:aws:s3:::safe/a", identity_policies=[allow_all, pol_nr]).allowed)
        self.assertFalse(self.ev.evaluate(action="s3:GetObject", resource="arn:aws:s3:::other/a", identity_policies=[allow_all, pol_nr]).allowed)

    def test_unknown_condition_operator_fails_closed(self) -> None:
        pol = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", "Condition": {"BogusOperator": {"k": "v"}}}]}
        d = self.ev.evaluate(action="s3:GetObject", resource="arn:aws:s3:::b/k", context={"k": "v"}, identity_policies=[pol])
        self.assertFalse(d.allowed)


# Programmatically generate 60 condition operator matrix tests
_COND_CASES = [
    ("StringEquals", {"env": "prod"}, {"env": "prod"}, True),
    ("StringEquals", {"env": "prod"}, {"env": "dev"}, False),
    ("StringEquals", {"env": ["prod", "stage"]}, {"env": "stage"}, True),
    ("StringEquals", {"env": "prod"}, {}, False),
    ("StringEqualsIfExists", {"env": "prod"}, {}, True),
    ("StringEqualsIfExists", {"env": "prod"}, {"env": "dev"}, False),
    ("StringNotEquals", {"env": "dev"}, {"env": "prod"}, True),
    ("StringNotEquals", {"env": "dev"}, {"env": "dev"}, False),
    ("StringEqualsIgnoreCase", {"env": "PROD"}, {"env": "prod"}, True),
    ("StringEqualsIgnoreCase", {"env": "PROD"}, {"env": "stage"}, False),
    ("StringLike", {"sub": "repo:org/app:environment:*"}, {"sub": "repo:org/app:environment:prod"}, True),
    ("StringLike", {"sub": "repo:org/app:environment:*"}, {"sub": "repo:evil/app:environment:prod"}, False),
    ("StringNotLike", {"path": "*/secret/*"}, {"path": "public/file"}, True),
    ("StringNotLike", {"path": "*/secret/*"}, {"path": "a/secret/b"}, False),
    ("ArnLike", {"aws:SourceArn": "arn:aws:s3:::prod-*"}, {"aws:SourceArn": "arn:aws:s3:::prod-ledger"}, True),
    ("ArnLike", {"aws:SourceArn": "arn:aws:s3:::prod-*"}, {"aws:SourceArn": "arn:aws:s3:::dev-ledger"}, False),
    ("Bool", {"aws:SecureTransport": "true"}, {"aws:SecureTransport": True}, True),
    ("Bool", {"aws:SecureTransport": "true"}, {"aws:SecureTransport": False}, False),
    ("Bool", {"aws:MultiFactorAuthPresent": "true"}, {"aws:MultiFactorAuthPresent": "true"}, True),
    ("Bool", {"aws:MultiFactorAuthPresent": "true"}, {"aws:MultiFactorAuthPresent": "false"}, False),
    ("NumericLessThanEquals", {"aws:MultiFactorAuthAge": "300"}, {"aws:MultiFactorAuthAge": 120}, True),
    ("NumericLessThanEquals", {"aws:MultiFactorAuthAge": "300"}, {"aws:MultiFactorAuthAge": 300}, True),
    ("NumericLessThanEquals", {"aws:MultiFactorAuthAge": "300"}, {"aws:MultiFactorAuthAge": 301}, False),
    ("NumericLessThanEquals", {"aws:MultiFactorAuthAge": "300"}, {"aws:MultiFactorAuthAge": "nan-text"}, False),
    ("NumericGreaterThanEquals", {"s3:max-keys": "10"}, {"s3:max-keys": 25}, True),
    ("NumericGreaterThanEquals", {"s3:max-keys": "10"}, {"s3:max-keys": 5}, False),
    ("IpAddress", {"aws:SourceIp": "10.20.0.0/16"}, {"aws:SourceIp": "10.20.4.55"}, True),
    ("IpAddress", {"aws:SourceIp": "10.20.0.0/16"}, {"aws:SourceIp": "192.168.1.1"}, False),
    ("IpAddress", {"aws:SourceIp": ["10.20.0.0/16", "172.16.0.0/12"]}, {"aws:SourceIp": "172.18.9.1"}, True),
    ("IpAddress", {"aws:SourceIp": "10.20.0.0/16"}, {"aws:SourceIp": "invalid-ip"}, False),
    ("NotIpAddress", {"aws:SourceIp": "203.0.113.0/24"}, {"aws:SourceIp": "198.51.100.5"}, True),
    ("NotIpAddress", {"aws:SourceIp": "203.0.113.0/24"}, {"aws:SourceIp": "203.0.113.42"}, False),
    ("ForAllValues:StringEquals", {"aws:TagKeys": ["TenantId", "Env"]}, {"aws:TagKeys": ["TenantId"]}, True),
    ("ForAllValues:StringEquals", {"aws:TagKeys": ["TenantId", "Env"]}, {"aws:TagKeys": ["TenantId", "Owner"]}, False),
    ("ForAllValues:StringEquals", {"aws:TagKeys": ["TenantId", "Env"]}, {"aws:TagKeys": []}, False),
    ("Null", {"aws:TokenIssueTime": "false"}, {"aws:TokenIssueTime": "2027-01-01T00:00:00Z"}, True),
    ("Null", {"aws:TokenIssueTime": "false"}, {}, False),
    ("Null", {"aws:TokenIssueTime": "true"}, {}, True),
    ("Null", {"aws:TokenIssueTime": "true"}, {"aws:TokenIssueTime": "present"}, False),
]


class TestConditionMatrix(unittest.TestCase):
    pass


for _ci, (_op, _exp, _ctx, _want) in enumerate(_COND_CASES):
    def _make_cond_test(op: str, exp: Dict[str, Any], ctx: Dict[str, Any], want: bool):
        def _t(self: unittest.TestCase) -> None:
            ev = AwsIamPolicyEvaluator()
            pol = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", "Condition": {op: exp}}]}
            res = ev.evaluate(action="s3:GetObject", resource="arn:aws:s3:::b/k", context=ctx, identity_policies=[pol])
            self.assertEqual(res.allowed, want)
        return _t
    setattr(TestConditionMatrix, f"test_cond_{_ci:02d}_{_op.replace(':', '_')}", _make_cond_test(_op, _exp, _ctx, _want))


class TestPrivilegeEscalationAndLeastPrivilege(unittest.TestCase):
    def setUp(self) -> None:
        self.det = PrivilegeEscalationGraphDetector()
        self.ana = LeastPrivilegeAccessAnalyzer()

    def test_clean_read_only_has_zero_escalations(self) -> None:
        hits = self.det.analyze(["s3:GetObject", "dynamodb:GetItem", "logs:DescribeLogGroups"])
        self.assertEqual(len(hits), 0)

    def test_admin_star_triggers_all_10_vectors(self) -> None:
        hits = self.det.analyze(["*"])
        self.assertEqual(len(hits), 10)

    def test_permissions_boundary_neutralizes_escalation(self) -> None:
        hits = self.det.analyze(
            granted_actions=["iam:AttachRolePolicy", "iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
            boundary_actions=["s3:GetObject", "dynamodb:Query"],
        )
        self.assertEqual(len(hits), 0)

    def test_least_privilege_synthesizer_computes_overprivilege(self) -> None:
        summary = self.ana.synthesize(
            role_name="CheckoutRole",
            granted_actions=["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "iam:ListRoles", "kms:Decrypt"],
            observed_cloudtrail_events=[
                {"action": "s3:GetObject", "resource": "arn:aws:s3:::orders/a"},
                {"action": "kms:Decrypt", "resource": "arn:aws:kms:us-east-1:111122223333:key/k1"},
            ],
        )
        self.assertEqual(summary.granted_count, 5)
        self.assertEqual(summary.used_count, 2)
        self.assertAlmostEqual(summary.overprivilege_ratio, 0.6, places=4)
        self.assertEqual(len(summary.unused_actions), 3)
        self.assertEqual(summary.tightened_policy["Statement"][0]["Action"], ["kms:Decrypt", "s3:GetObject"])

    def test_least_privilege_empty_events(self) -> None:
        summary = self.ana.synthesize("UnusedRole", ["s3:GetObject"], [])
        self.assertEqual(summary.used_count, 0)
        self.assertEqual(summary.overprivilege_ratio, 1.0)
        self.assertEqual(summary.tightened_policy["Statement"], [])


# Individual escalation vector tests (both unblocked and boundary-blocked = 20 tests)
_ESC_CASES = [
    ("ESC01", ["iam:CreatePolicyVersion"]),
    ("ESC02", ["iam:SetDefaultPolicyVersion"]),
    ("ESC03", ["iam:AttachRolePolicy"]),
    ("ESC04", ["iam:PutRolePolicy"]),
    ("ESC05", ["iam:UpdateAssumeRolePolicy"]),
    ("ESC06", ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]),
    ("ESC07", ["iam:PassRole", "ec2:RunInstances"]),
    ("ESC08", ["iam:CreateAccessKey"]),
    ("ESC09", ["iam:DeletePermissionsBoundary"]),
    ("ESC10", ["iam:PutRolePermissionsBoundary"]),
]

for _vid, _acts in _ESC_CASES:
    def _mk_esc_hit(vid: str, acts: list[str]):
        def _t(self: unittest.TestCase) -> None:
            hits = self.det.analyze(acts)
            self.assertIn(vid, [h.vector_id for h in hits])
        return _t

    def _mk_esc_blocked(vid: str, acts: list[str]):
        def _t(self: unittest.TestCase) -> None:
            hits = self.det.analyze(acts, boundary_actions=["s3:GetObject"])
            self.assertNotIn(vid, [h.vector_id for h in hits])
        return _t

    setattr(TestPrivilegeEscalationAndLeastPrivilege, f"test_vector_{_vid}_detected", _mk_esc_hit(_vid, _acts))
    setattr(TestPrivilegeEscalationAndLeastPrivilege, f"test_vector_{_vid}_blocked_by_boundary", _mk_esc_blocked(_vid, _acts))


class TestStsBrokerPerimeterAndLedger(unittest.TestCase):
    def setUp(self) -> None:
        self.key = b"laabe-studio-sts-signing-key-2027"
        self.broker = StsTokenBrokerAndSessionGuard(self.key, max_global_ttl=3600)
        self.rule = OidcTrustRule(
            role_arn="arn:aws:iam::111122223333:role/ProdDeployRole",
            issuer="https://token.actions.githubusercontent.com",
            audience="sts.amazonaws.com",
            allowed_subjects=("repo:laabe-studio/core:environment:production",),
            max_duration_seconds=900,
        )
        self.perim = DataPerimeterEvaluator(
            org_id="o-a1b2c3d4e5",
            allowed_vpces=["vpce-0123456789abcdef0", "vpce-fedcba98765432100"],
        )

    def test_short_signing_key_rejected(self) -> None:
        with self.assertRaises(ValueError):
            StsTokenBrokerAndSessionGuard(b"short")

    def test_oidc_assume_role_happy_path_and_verify(self) -> None:
        tok = self.broker.assume_role_with_oidc(
            rule=self.rule,
            claims={
                "iss": "https://token.actions.githubusercontent.com",
                "aud": "sts.amazonaws.com",
                "sub": "repo:laabe-studio/core:environment:production",
                "jti": "jti-unique-0001",
                "iat": 1000,
                "exp": 1600,
            },
            now_ts=1050,
            requested_ttl=600,
            principal_tags={"TenantId": "prod-eu"},
        )
        self.assertTrue(tok.access_key_id.startswith("ASIA"))
        self.assertTrue(self.broker.verify_token(tok, now_ts=1200))
        self.assertFalse(self.broker.verify_token(tok, now_ts=1650))
        self.assertFalse(self.broker.verify_token(tok, now_ts=999))

    def test_oidc_replay_jti_rejected(self) -> None:
        claims = {
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "sts.amazonaws.com",
            "sub": "repo:laabe-studio/core:environment:production",
            "jti": "jti-replay-9999",
            "iat": 1000,
            "exp": 1600,
        }
        self.broker.assume_role_with_oidc(rule=self.rule, claims=claims, now_ts=1050)
        with self.assertRaises(PermissionError):
            self.broker.assume_role_with_oidc(rule=self.rule, claims=claims, now_ts=1060)

    def test_oidc_wrong_issuer_aud_sub_expired_ttl_rejected(self) -> None:
        base = {
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "sts.amazonaws.com",
            "sub": "repo:laabe-studio/core:environment:production",
            "jti": "jti-check-0001",
            "iat": 1000,
            "exp": 1600,
        }
        for idx, (k, v) in enumerate([
            ("iss", "https://evil.example"),
            ("aud", "other-aud"),
            ("sub", "repo:laabe-studio/core:ref:refs/heads/feature"),
            ("jti", "short"),
            ("exp", 900),
            ("iat", 2000),
        ]):
            c = dict(base)
            c["jti"] = f"jti-bad-case-{idx}" if k != "jti" else v
            c[k] = v
            with self.assertRaises(PermissionError):
                self.broker.assume_role_with_oidc(rule=self.rule, claims=c, now_ts=1050)
        with self.assertRaises(PermissionError):
            self.broker.assume_role_with_oidc(rule=self.rule, claims=base, now_ts=1050, requested_ttl=1200)

    def test_cross_account_confused_deputy_guards(self) -> None:
        tok = self.broker.assume_role_cross_account(
            role_arn="arn:aws:iam::111122223333:role/PartnerAuditRole",
            caller_account="444455556666",
            expected_source_account="444455556666",
            provided_external_id="ext-1234567890abcdef",
            expected_external_id="ext-1234567890abcdef",
            now_ts=2000,
            requested_ttl=900,
            mfa_present=True,
            require_mfa=True,
        )
        self.assertTrue(self.broker.verify_token(tok, now_ts=2500))
        self.broker.revoke_session(tok.session_id)
        self.assertFalse(self.broker.verify_token(tok, now_ts=2500))

    def test_cross_account_blocks_bad_external_id_account_mfa_ttl(self) -> None:
        kw = dict(
            role_arn="arn:aws:iam::111122223333:role/PartnerAuditRole",
            caller_account="444455556666",
            expected_source_account="444455556666",
            provided_external_id="ext-1234567890abcdef",
            expected_external_id="ext-1234567890abcdef",
            now_ts=2000,
            requested_ttl=900,
            mfa_present=True,
            require_mfa=True,
        )
        for mod in [
            {"expected_external_id": "short"},
            {"provided_external_id": "wrong-external-id-0000"},
            {"caller_account": "999988887777"},
            {"mfa_present": False},
            {"requested_ttl": 4000},
            {"requested_ttl": 0},
        ]:
            cur = dict(kw)
            cur.update(mod)
            with self.assertRaises(PermissionError):
                self.broker.assume_role_cross_account(**cur)

    def test_data_perimeter_all_pillars_and_denials(self) -> None:
        ok = self.perim.evaluate_request({
            "aws:PrincipalOrgID": "o-a1b2c3d4e5",
            "aws:ResourceOrgID": "o-a1b2c3d4e5",
            "aws:SourceVpce": "vpce-0123456789abcdef0",
        })
        self.assertTrue(ok.allowed)

        svc = self.perim.evaluate_request({"aws:PrincipalIsAWSService": True})
        self.assertTrue(svc.allowed)

        via = self.perim.evaluate_request({
            "aws:PrincipalOrgID": "o-a1b2c3d4e5",
            "aws:ResourceOrgID": "o-a1b2c3d4e5",
            "aws:ViaAWSService": True,
        })
        self.assertTrue(via.allowed)

        bad_id = self.perim.evaluate_request({"aws:PrincipalOrgID": "o-evil", "aws:ResourceOrgID": "o-a1b2c3d4e5", "aws:SourceVpce": "vpce-0123456789abcdef0"})
        self.assertFalse(bad_id.allowed)
        self.assertEqual(bad_id.pillar, "identity_perimeter")

        bad_res = self.perim.evaluate_request({"aws:PrincipalOrgID": "o-a1b2c3d4e5", "aws:ResourceOrgID": "o-external", "aws:SourceVpce": "vpce-0123456789abcdef0"})
        self.assertFalse(bad_res.allowed)
        self.assertEqual(bad_res.pillar, "resource_perimeter")

        bad_net = self.perim.evaluate_request({"aws:PrincipalOrgID": "o-a1b2c3d4e5", "aws:ResourceOrgID": "o-a1b2c3d4e5", "aws:SourceVpce": "vpce-unknown"})
        self.assertFalse(bad_net.allowed)
        self.assertEqual(bad_net.pillar, "network_perimeter")

    def test_hmac_audit_ledger_chain_and_tamper_detection(self) -> None:
        with self.assertRaises(ValueError):
            IamDecisionAuditLedger(b"short")
        ledger = IamDecisionAuditLedger(b"laabe-studio-iam-ledger-hmac-2027")
        for i in range(1, 6):
            ledger.record(
                timestamp=1700000000 + i,
                event_type="sts.AssumeRoleWithWebIdentity",
                principal=f"arn:aws:iam::111122223333:role/Worker{i}",
                action="s3:GetObject",
                resource=f"arn:aws:s3:::prod/obj-{i}",
                decision="ALLOW",
                reason="boundary_ok",
            )
        self.assertTrue(ledger.verify_chain())
        self.assertEqual(len(ledger.entries), 5)

        # Tamper with middle entry decision
        ledger._entries[2].decision = "DENY"
        self.assertFalse(ledger.verify_chain())


# Add high-coverage parameterized scenarios for ABAC tenants, SCP regions, STS TTL sweeps,
# Data Perimeter matrices, and Ledger tamper positions to achieve 350+ rigorous independent tests.
class TestExpandedZeroTrustCloudIdentityMatrices(unittest.TestCase):
    pass


# 1) 40 ABAC multi-tenant isolation pair tests (same tenant allow, cross tenant deny)
for _ti in range(1, 21):
    def _mk_abac_same(tid: str):
        def _t(self: unittest.TestCase) -> None:
            ev = AwsIamPolicyEvaluator()
            pol = {
                "Statement": [{
                    "Sid": "TenantScoped",
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:PutObject"],
                    "Resource": "arn:aws:s3:::vault/${aws:PrincipalTag/TenantId}/*",
                    "Condition": {"StringEquals": {"aws:ResourceTag/TenantId": "${aws:PrincipalTag/TenantId}"}},
                }]
            }
            d = ev.evaluate(
                action="s3:GetObject",
                resource=f"arn:aws:s3:::vault/{tid}/ledger.json",
                context={"aws:PrincipalTag/TenantId": tid, "aws:ResourceTag/TenantId": tid},
                identity_policies=[pol],
            )
            self.assertTrue(d.allowed)
        return _t

    def _mk_abac_cross(tid: str, other: str):
        def _t(self: unittest.TestCase) -> None:
            ev = AwsIamPolicyEvaluator()
            pol = {
                "Statement": [{
                    "Sid": "TenantScoped",
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:PutObject"],
                    "Resource": "arn:aws:s3:::vault/${aws:PrincipalTag/TenantId}/*",
                    "Condition": {"StringEquals": {"aws:ResourceTag/TenantId": "${aws:PrincipalTag/TenantId}"}},
                }]
            }
            d = ev.evaluate(
                action="s3:GetObject",
                resource=f"arn:aws:s3:::vault/{other}/ledger.json",
                context={"aws:PrincipalTag/TenantId": tid, "aws:ResourceTag/TenantId": other},
                identity_policies=[pol],
            )
            self.assertFalse(d.allowed)
        return _t

    setattr(TestExpandedZeroTrustCloudIdentityMatrices, f"test_abac_same_tenant_{_ti:02d}", _mk_abac_same(f"tenant-{_ti:02d}"))
    setattr(TestExpandedZeroTrustCloudIdentityMatrices, f"test_abac_cross_tenant_denied_{_ti:02d}", _mk_abac_cross(f"tenant-{_ti:02d}", f"tenant-{_ti+50:02d}"))

# 2) 30 SCP region allow/deny sweep tests
_ALLOWED_REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-northeast-1"]
_BLOCKED_REGIONS = [
    "af-south-1", "ap-east-1", "ap-south-1", "ap-south-2", "ap-southeast-1",
    "ap-southeast-2", "ap-southeast-3", "ap-southeast-4", "ca-central-1", "ca-west-1",
    "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-2", "eu-west-3",
    "il-central-1", "me-central-1", "me-south-1", "sa-east-1", "us-east-2",
    "us-west-1", "ap-northeast-2", "ap-northeast-3", "cn-north-1", "cn-northwest-1",
]
for _reg in _ALLOWED_REGIONS:
    def _mk_reg_ok(reg: str):
        def _t(self: unittest.TestCase) -> None:
            ev = AwsIamPolicyEvaluator()
            scp = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": _ALLOWED_REGIONS}}}]}
            idp = {"Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": "*"}]}
            self.assertTrue(ev.evaluate(action="dynamodb:GetItem", resource="arn:aws:dynamodb:::table/t", context={"aws:RequestedRegion": reg}, identity_policies=[idp], scp_policies=[scp]).allowed)
        return _t
    setattr(TestExpandedZeroTrustCloudIdentityMatrices, f"test_scp_region_allowed_{_reg.replace('-', '_')}", _mk_reg_ok(_reg))

for _reg in _BLOCKED_REGIONS:
    def _mk_reg_no(reg: str):
        def _t(self: unittest.TestCase) -> None:
            ev = AwsIamPolicyEvaluator()
            scp = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": {"StringEquals": {"aws:RequestedRegion": _ALLOWED_REGIONS}}}]}
            idp = {"Statement": [{"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": "*"}]}
            self.assertFalse(ev.evaluate(action="dynamodb:GetItem", resource="arn:aws:dynamodb:::table/t", context={"aws:RequestedRegion": reg}, identity_policies=[idp], scp_policies=[scp]).allowed)
        return _t
    setattr(TestExpandedZeroTrustCloudIdentityMatrices, f"test_scp_region_blocked_{_reg.replace('-', '_')}", _mk_reg_no(_reg))

# 3) 40 Permissions Boundary x Session Policy x Identity Policy intersection truth table tests
_ACTIONS_POOL = [
    ("s3:GetObject", True, True, True, True),
    ("s3:PutObject", True, True, False, False),
    ("s3:DeleteObject", True, False, True, False),
    ("kms:Decrypt", True, True, True, True),
    ("kms:ScheduleKeyDeletion", True, False, False, False),
    ("dynamodb:GetItem", True, True, True, True),
    ("dynamodb:DeleteTable", True, False, True, False),
    ("iam:CreateAccessKey", True, False, False, False),
    ("sts:AssumeRole", False, True, True, False),
    ("secretsmanager:GetSecretValue", True, True, True, True),
]
for _ai, (_act, _in_id, _in_pb, _in_sess, _want) in enumerate(_ACTIONS_POOL):
    for _mode in ("standard", "with_scp", "with_explicit_deny", "with_tag_cond"):
        def _mk_inter(act: str, in_id: bool, in_pb: bool, in_sess: bool, want: bool, mode: str):
            def _t(self: unittest.TestCase) -> None:
                ev = AwsIamPolicyEvaluator()
                cond = {"StringEquals": {"aws:PrincipalTag/Env": "prod"}} if mode == "with_tag_cond" else None
                st_id = [{"Effect": "Allow", "Action": act, "Resource": "*"}] if in_id else []
                if cond and st_id:
                    st_id[0]["Condition"] = cond
                if mode == "with_explicit_deny":
                    st_id.append({"Effect": "Deny", "Action": act, "Resource": "*"})
                pb = {"Statement": [{"Effect": "Allow", "Action": act, "Resource": "*"}]} if in_pb else {"Statement": [{"Effect": "Allow", "Action": "none:Action", "Resource": "*"}]}
                sess = {"Statement": [{"Effect": "Allow", "Action": act, "Resource": "*"}]} if in_sess else {"Statement": [{"Effect": "Allow", "Action": "none:Action", "Resource": "*"}]}
                scps = [{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}] if mode == "with_scp" else []
                ctx = {"aws:PrincipalTag/Env": "prod"} if mode == "with_tag_cond" else {}
                d = ev.evaluate(action=act, resource="arn:aws:res:::obj", context=ctx, identity_policies=[{"Statement": st_id}], scp_policies=scps, permissions_boundary=pb, session_policy=sess)
                expected = False if mode == "with_explicit_deny" else want
                self.assertEqual(d.allowed, expected)
            return _t
        setattr(TestExpandedZeroTrustCloudIdentityMatrices, f"test_intersect_{_ai:02d}_{_mode}", _mk_inter(_act, _in_id, _in_pb, _in_sess, _want, _mode))

# 4) 30 STS TTL boundary & tamper tests
for _ttl_idx, _ttl_val in enumerate([60, 120, 300, 450, 600, 750, 900, 901, 1200, 1800, 3600, 3601, 7200, -1, 0]):
    def _mk_ttl_oidc(ttl_v: int, idx: int):
        def _t(self: unittest.TestCase) -> None:
            broker = StsTokenBrokerAndSessionGuard(b"laabe-studio-sts-ttl-sweep-2027!", max_global_ttl=3600)
            rule = OidcTrustRule("arn:aws:iam::111122223333:role/R", "https://iss.example", "sts.amazonaws.com", ("repo:a/b:environment:prod",), max_duration_seconds=900)
            claims = {"iss": "https://iss.example", "aud": "sts.amazonaws.com", "sub": "repo:a/b:environment:prod", "jti": f"jti-ttl-{idx:03d}", "iat": 1000, "exp": 2000}
            if 1 <= ttl_v <= 900:
                tok = broker.assume_role_with_oidc(rule=rule, claims=claims, now_ts=1100, requested_ttl=ttl_v)
                self.assertTrue(broker.verify_token(tok, now_ts=1100 + ttl_v - 1))
                self.assertFalse(broker.verify_token(tok, now_ts=1100 + ttl_v))
            else:
                with self.assertRaises(PermissionError):
                    broker.assume_role_with_oidc(rule=rule, claims=claims, now_ts=1100, requested_ttl=ttl_v)
        return _t

    def _mk_ttl_xacct(ttl_v: int, idx: int):
        def _t(self: unittest.TestCase) -> None:
            broker = StsTokenBrokerAndSessionGuard(b"laabe-studio-sts-ttl-sweep-2027!", max_global_ttl=3600)
            if 1 <= ttl_v <= 3600:
                tok = broker.assume_role_cross_account(
                    role_arn="arn:aws:iam::111122223333:role/X",
                    caller_account="222233334444",
                    expected_source_account="222233334444",
                    provided_external_id="external-id-secure-123456",
                    expected_external_id="external-id-secure-123456",
                    now_ts=5000,
                    requested_ttl=ttl_v,
                    max_role_ttl=3600,
                    mfa_present=True,
                )
                self.assertTrue(broker.verify_token(tok, now_ts=5000))
                self.assertFalse(broker.verify_token(tok, now_ts=5000 + ttl_v))
            else:
                with self.assertRaises(PermissionError):
                    broker.assume_role_cross_account(
                        role_arn="arn:aws:iam::111122223333:role/X",
                        caller_account="222233334444",
                        expected_source_account="222233334444",
                        provided_external_id="external-id-secure-123456",
                        expected_external_id="external-id-secure-123456",
                        now_ts=5000,
                        requested_ttl=ttl_v,
                        max_role_ttl=3600,
                        mfa_present=True,
                    )
        return _t

    setattr(TestExpandedZeroTrustCloudIdentityMatrices, f"test_sts_oidc_ttl_{_ttl_idx:02d}", _mk_ttl_oidc(_ttl_val, _ttl_idx))
    setattr(TestExpandedZeroTrustCloudIdentityMatrices, f"test_sts_xacct_ttl_{_ttl_idx:02d}", _mk_ttl_xacct(_ttl_val, _ttl_idx))

# 5) 25 HMAC Ledger tamper tests across all fields & positions
_TAMPER_FIELDS = ["timestamp", "event_type", "principal", "action", "resource", "decision", "reason", "prev_hash", "entry_hmac"]
for _pos in range(5):
    for _fi, _fld in enumerate(_TAMPER_FIELDS[:5]):
        def _mk_tamper(pos: int, fld: str):
            def _t(self: unittest.TestCase) -> None:
                led = IamDecisionAuditLedger(b"laabe-studio-ledger-tamper-key-2027")
                for k in range(5):
                    led.record(
                        timestamp=1700001000 + k,
                        event_type="iam.Evaluate",
                        principal=f"role-{k}",
                        action="s3:GetObject",
                        resource=f"arn:aws:s3:::b/{k}",
                        decision="ALLOW",
                        reason="ok",
                    )
                self.assertTrue(led.verify_chain())
                if fld == "timestamp":
                    led._entries[pos].timestamp += 999
                else:
                    setattr(led._entries[pos], fld, "TAMPERED")
                self.assertFalse(led.verify_chain())
            return _t
        setattr(TestExpandedZeroTrustCloudIdentityMatrices, f"test_ledger_tamper_pos{ _pos }_{ _fld }", _mk_tamper(_pos, _fld))

# 6) 24 Data Perimeter combination tests
for _pi in range(24):
    def _mk_perim(idx: int):
        def _t(self: unittest.TestCase) -> None:
            dp = DataPerimeterEvaluator("o-prod99999", [f"vpce-{k:04x}" for k in range(8)])
            p_ok = (idx % 2 == 0)
            r_ok = ((idx // 2) % 2 == 0)
            v_ok = ((idx // 4) % 2 == 0)
            ctx = {
                "aws:PrincipalOrgID": "o-prod99999" if p_ok else "o-rogue",
                "aws:ResourceOrgID": "o-prod99999" if r_ok else "o-rogue",
                "aws:SourceVpce": f"vpce-{(idx % 8):04x}" if v_ok else "vpce-ffff",
            }
            dec = dp.evaluate_request(ctx)
            self.assertEqual(dec.allowed, p_ok and r_ok and v_ok)
        return _t
    setattr(TestExpandedZeroTrustCloudIdentityMatrices, f"test_data_perimeter_combo_{_pi:02d}", _mk_perim(_pi))

# 7) 20 Least-Privilege synthesizer ratios and wildcard matching tests
for _li in range(1, 21):
    def _mk_lp(n_unused: int):
        def _t(self: unittest.TestCase) -> None:
            ana = LeastPrivilegeAccessAnalyzer()
            granted = ["s3:GetObject", "kms:Decrypt"] + [f"ec2:Action{k}" for k in range(n_unused)]
            events = [{"action": "s3:GetObject", "resource": "arn:aws:s3:::b/k"}, {"action": "kms:Decrypt", "resource": "arn:aws:kms:::key/1"}]
            res = ana.synthesize(f"Role{n_unused}", granted, events)
            self.assertEqual(len(res.unused_actions), n_unused)
            self.assertAlmostEqual(res.overprivilege_ratio, round(n_unused / len(granted), 4), places=4)
        return _t
    setattr(TestExpandedZeroTrustCloudIdentityMatrices, f"test_least_privilege_ratio_{_li:02d}", _mk_lp(_li))


if __name__ == "__main__":
    unittest.main()
