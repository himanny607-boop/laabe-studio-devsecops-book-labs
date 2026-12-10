#!/usr/bin/env python3
"""
Comprehensive Zero-Dependency Unit Test Suite (>= 170 tests) for Book193_EN:
  - postgres_rls_pii_auditor.py (LS-109 / tool_229, PGRLS-001..020)
  - aws_org_scp_auditor.py (LS-110 / tool_230, AWSSCP-001..020)
  - unified_rls_scp_sarif_gate.py (LS-100, DBORG-001..005, SARIF 2.1.0, CLI)

Run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_rls_scp_security_suite.py
"""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

import aws_org_scp_auditor as aws_mod
import postgres_rls_pii_auditor as pg_mod
import unified_rls_scp_sarif_gate as gate_mod


def make_clean_pg_snapshot() -> dict[str, Any]:
    """Return a fully hardened PostgreSQL 15+ multi-tenant snapshot (0 findings)."""
    return {
        "tables": [
            {
                "name": "app.tenants",
                "is_tenant_table": True,
                "tenant_column": "tenant_id",
                "rls_enabled": True,
                "rls_forced": True,
                "owner": "db_migrator",
                "columns": [
                    {"name": "tenant_id", "type": "uuid", "is_pii": False},
                    {"name": "name", "type": "text", "is_pii": False},
                ],
                "foreign_keys": [],
            },
            {
                "name": "app.customers",
                "is_tenant_table": True,
                "tenant_column": "tenant_id",
                "rls_enabled": True,
                "rls_forced": True,
                "owner": "db_migrator",
                "columns": [
                    {"name": "id", "type": "uuid", "is_pii": False},
                    {"name": "tenant_id", "type": "uuid", "is_pii": False},
                    {
                        "name": "ssn_enc",
                        "type": "bytea",
                        "is_pii": True,
                        "encrypted": True,
                        "kms_key_id": "arn:aws:kms:us-east-1:111122223333:key/tenant-cmk",
                        "cipher": "aes-256-gcm",
                    },
                    {
                        "name": "email_enc",
                        "type": "bytea",
                        "is_pii": True,
                        "encrypted": True,
                        "kms_key_id": "arn:aws:kms:us-east-1:111122223333:key/tenant-cmk",
                        "cipher": "aes-256-gcm",
                    },
                ],
                "foreign_keys": [
                    {
                        "columns": ["tenant_id", "id"],
                        "ref_table": "app.tenants",
                        "ref_columns": ["tenant_id", "tenant_id"],
                    }
                ],
            },
        ],
        "policies": [
            {
                "name": "customers_tenant_isolation",
                "table": "app.customers",
                "permissive": True,
                "command": "ALL",
                "using": "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid",
                "with_check": "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid",
            }
        ],
        "roles": [
            {
                "name": "app_runtime",
                "is_app_role": True,
                "bypassrls": False,
                "superuser": False,
                "replication": False,
            },
            {
                "name": "db_migrator",
                "is_app_role": False,
                "bypassrls": False,
                "superuser": False,
                "replication": False,
            },
        ],
        "functions": [
            {
                "name": "app.current_tenant_uuid",
                "security_definer": True,
                "search_path": "pg_catalog, pg_temp",
                "used_in_rls": True,
                "leakproof": True,
            }
        ],
        "views": [
            {
                "name": "app.v_customers_summary",
                "referenced_tables": ["app.customers"],
                "security_invoker": True,
            }
        ],
        "materialized_views": [
            {
                "name": "app.mv_tenant_metrics_p1",
                "referenced_tables": ["app.customers"],
                "per_tenant_isolated": True,
            }
        ],
        "indexes": [
            {"name": "idx_tenants_tid", "table": "app.tenants", "columns": ["tenant_id"]},
            {"name": "idx_customers_tid_id", "table": "app.customers", "columns": ["tenant_id", "id"]},
        ],
        "pgbouncer": {
            "pool_mode": "transaction",
            "server_reset_query": "DISCARD ALL",
            "uses_set_local": True,
            "uses_session_set": False,
        },
        "kms": {
            "key_id": "arn:aws:kms:us-east-1:111122223333:key/tenant-cmk",
            "cipher": "aes-256-gcm",
            "rotation_enabled": True,
            "rotation_days": 90,
        },
        "encryption": {"cipher": "aes-256-gcm"},
        "transport": {"ssl_enabled": True, "sslmode": "verify-full"},
        "pg_hba": [
            {"type": "hostssl", "database": "appdb", "user": "app_runtime", "address": "10.0.0.0/16", "method": "scram-sha-256"}
        ],
        "server_settings": {"password_encryption": "scram-sha-256"},
        "pgaudit": {"enabled": True, "log": ["ddl", "role", "read", "write"], "pii_schemas_covered": True},
        "schemas": {"public_create_revoked": True},
        "replication": {
            "unrestricted_pii_export": False,
            "slots": [{"name": "analytics_slot", "pii_filtered": True}],
            "publications": [
                {
                    "name": "pub_safe_metrics",
                    "for_all_tables": False,
                    "has_row_filter": True,
                    "excludes_pii_columns": True,
                }
            ],
        },
    }


def make_clean_aws_org() -> dict[str, Any]:
    """Return a fully hardened AWS Organizations SCP/RCP baseline (0 findings)."""
    return {
        "organization": {
            "root_id": "r-abcd",
            "root_attached_scps": ["p-FullAWSAccess", "scp-root-guardrails", "scp-data-perimeter"],
            "ous": [
                {
                    "id": "ou-workloads",
                    "name": "Workloads",
                    "parent_ou": None,
                    "attached_scps": ["p-FullAWSAccess", "scp-rds-kms-network"],
                },
                {
                    "id": "ou-prod",
                    "name": "Production",
                    "parent_ou": "ou-workloads",
                    "attached_scps": ["p-FullAWSAccess", "scp-iam-governance"],
                },
            ],
            "accounts": [
                {
                    "id": "111122223333",
                    "name": "prod-saas-db",
                    "parent_ou": "ou-prod",
                    "attached_scps": ["p-FullAWSAccess"],
                }
            ],
        },
        "management_account": {
            "account_id": "999988887777",
            "has_workloads": False,
            "workload_services": [],
            "rds_instances": [],
            "ec2_instances": [],
        },
        "break_glass": {
            "role_arns": ["arn:aws:iam::*:role/OrgSecurityBreakGlassRole"],
            "mfa_required": True,
        },
        "scps": [
            {
                "id": "scp-root-guardrails",
                "name": "OrgRootGuardrails",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "DenyRootUserActions",
                            "Effect": "Deny",
                            "Action": "*",
                            "Resource": "*",
                            "Condition": {"ArnLike": {"aws:PrincipalArn": ["arn:aws:iam::*:root"]}},
                        },
                        {
                            "Sid": "DenyLeaveOrg",
                            "Effect": "Deny",
                            "Action": ["organizations:LeaveOrganization"],
                            "Resource": "*",
                        },
                        {
                            "Sid": "ProtectTelemetry",
                            "Effect": "Deny",
                            "Action": [
                                "cloudtrail:StopLogging",
                                "cloudtrail:DeleteTrail",
                                "cloudtrail:UpdateTrail",
                                "guardduty:DeleteDetector",
                                "guardduty:UpdateDetector",
                                "securityhub:DisableSecurityHub",
                                "config:StopConfigurationRecorder",
                                "config:DeleteConfigurationRecorder",
                                "config:DeleteDeliveryChannel",
                            ],
                            "Resource": "*",
                            "Condition": {
                                "ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/OrgSecurityBreakGlassRole"]}
                            },
                        },
                    ],
                },
            },
            {
                "id": "scp-data-perimeter",
                "name": "RegionAndStorageGuardrails",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "DenyUnapprovedRegions",
                            "Effect": "Deny",
                            "NotAction": ["iam:*", "organizations:*", "sts:*", "support:*"],
                            "Resource": "*",
                            "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["us-east-1", "eu-central-1"]}},
                        },
                        {
                            "Sid": "ProtectS3PABAndEBS",
                            "Effect": "Deny",
                            "Action": [
                                "s3:PutAccountPublicAccessBlock",
                                "s3:DeleteAccountPublicAccessBlock",
                                "ec2:DisableEbsEncryptionByDefault",
                            ],
                            "Resource": "*",
                        },
                    ],
                },
            },
            {
                "id": "scp-rds-kms-network",
                "name": "RdsKmsVpcGuardrails",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "DenyUnencryptedRDS",
                            "Effect": "Deny",
                            "Action": ["rds:CreateDBInstance", "rds:CreateDBCluster"],
                            "Resource": "*",
                            "Condition": {"Bool": {"rds:StorageEncrypted": "false"}},
                        },
                        {
                            "Sid": "DenyPublicRDS",
                            "Effect": "Deny",
                            "Action": ["rds:CreateDBInstance", "rds:ModifyDBInstance"],
                            "Resource": "*",
                            "Condition": {"Bool": {"rds:PubliclyAccessible": "true"}},
                        },
                        {
                            "Sid": "DenyRDSSnapshotSharingAndKMSDelete",
                            "Effect": "Deny",
                            "Action": [
                                "rds:ModifyDBSnapshotAttribute",
                                "rds:ModifyDBClusterSnapshotAttribute",
                                "kms:ScheduleKeyDeletion",
                                "kms:DisableKey",
                            ],
                            "Resource": "*",
                        },
                        {
                            "Sid": "EnforceIMDSv2",
                            "Effect": "Deny",
                            "Action": ["ec2:RunInstances"],
                            "Resource": "*",
                            "Condition": {"StringNotEquals": {"ec2:MetadataHttpTokens": "required"}},
                        },
                        {
                            "Sid": "DenyUnauthorizedVPCNetwork",
                            "Effect": "Deny",
                            "Action": [
                                "ec2:AttachInternetGateway",
                                "ec2:CreateInternetGateway",
                                "ec2:CreateVpcPeeringConnection",
                                "ec2:AcceptVpcPeeringConnection",
                            ],
                            "Resource": "*",
                        },
                    ],
                },
            },
            {
                "id": "scp-iam-governance",
                "name": "IamGovernanceGuardrails",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "ProtectAccessAnalyzerAndPasswordPolicy",
                            "Effect": "Deny",
                            "Action": [
                                "access-analyzer:DeleteAnalyzer",
                                "iam:DeleteAccountPasswordPolicy",
                                "iam:UpdateAccountPasswordPolicy",
                            ],
                            "Resource": "*",
                        },
                        {
                            "Sid": "RequirePermissionsBoundary",
                            "Effect": "Deny",
                            "Action": ["iam:CreateRole"],
                            "Resource": "*",
                            "Condition": {
                                "StringNotLike": {
                                    "iam:PermissionsBoundary": "arn:aws:iam::*:policy/OrgWorkloadBoundary"
                                }
                            },
                        },
                    ],
                },
            },
        ],
        "rcps": [
            {
                "id": "rcp-org-perimeter",
                "name": "OrgDataPerimeterRCP",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "EnforcePrincipalOrgID",
                            "Effect": "Deny",
                            "Principal": "*",
                            "Action": ["s3:*", "kms:*", "sqs:*"],
                            "Resource": "*",
                            "Condition": {
                                "StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-1234567890"}
                            },
                        }
                    ],
                },
            }
        ],
    }


def _rule_ids(findings: list[Any]) -> set[str]:
    return {f.rule_id if hasattr(f, "rule_id") else f["rule_id"] for f in findings}


class TestPostgresRLSRules(unittest.TestCase):
    """65+ tests verifying PGRLS-001 through PGRLS-020 (LS-109 / tool_229)."""

    def test_001_clean_baseline_zero_findings(self) -> None:
        self.assertEqual(pg_mod.audit_postgres_snapshot(make_clean_pg_snapshot()), [])

    def test_002_rules_registry_has_exactly_20_rules(self) -> None:
        self.assertEqual(len(pg_mod.RULES), 20)
        for i in range(1, 21):
            self.assertIn(f"PGRLS-{i:03d}", pg_mod.RULES)

    def test_003_pgrls001_missing_enable_rls(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["tables"][1]["rls_enabled"] = False
        findings = pg_mod.audit_postgres_snapshot(snap)
        self.assertIn("PGRLS-001", _rule_ids(findings))
        f = [x for x in findings if x.rule_id == "PGRLS-001"][0]
        self.assertEqual(f.severity, "CRITICAL")
        self.assertEqual(f.tool_ref, "LS-109/tool_229")

    def test_004_pgrls001_non_tenant_table_exempt(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["tables"].append(
            {
                "name": "app.countries_lookup",
                "is_tenant_table": False,
                "rls_enabled": False,
                "rls_forced": False,
                "owner": "db_migrator",
                "columns": [{"name": "code", "type": "text"}],
            }
        )
        self.assertNotIn("PGRLS-001", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_005_pgrls001_detects_org_id_tenant_column_automatically(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["tables"].append(
            {
                "name": "app.invoices",
                "rls_enabled": False,
                "rls_forced": True,
                "owner": "db_migrator",
                "columns": [{"name": "org_id", "type": "uuid"}],
            }
        )
        self.assertIn("PGRLS-001", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_006_pgrls002_missing_force_rls(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["tables"][1]["rls_forced"] = False
        findings = pg_mod.audit_postgres_snapshot(snap)
        self.assertIn("PGRLS-002", _rule_ids(findings))
        self.assertEqual([x for x in findings if x.rule_id == "PGRLS-002"][0].severity, "HIGH")

    def test_007_pgrls002_passes_when_forced(self) -> None:
        snap = make_clean_pg_snapshot()
        self.assertNotIn("PGRLS-002", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_008_pgrls003_all_policy_missing_with_check(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"][0]["with_check"] = None
        self.assertIn("PGRLS-003", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_009_pgrls003_insert_policy_missing_with_check(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"].append(
            {
                "name": "ins_only",
                "table": "app.customers",
                "command": "INSERT",
                "permissive": True,
                "using": None,
                "with_check": "",
            }
        )
        self.assertIn("PGRLS-003", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_010_pgrls003_update_policy_missing_with_check(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"].append(
            {
                "name": "upd_only",
                "table": "app.customers",
                "command": "UPDATE",
                "permissive": True,
                "using": "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid",
                "with_check": "   ",
            }
        )
        self.assertIn("PGRLS-003", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_011_pgrls003_select_policy_does_not_require_with_check(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"].append(
            {
                "name": "sel_only",
                "table": "app.customers",
                "command": "SELECT",
                "permissive": True,
                "using": "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid",
                "with_check": None,
            }
        )
        self.assertNotIn("PGRLS-003", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_012_pgrls003_delete_policy_does_not_require_with_check(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"].append(
            {
                "name": "del_only",
                "table": "app.customers",
                "command": "DELETE",
                "permissive": True,
                "using": "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid",
                "with_check": None,
            }
        )
        self.assertNotIn("PGRLS-003", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_013_pgrls004_using_true_detected(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"][0]["using"] = "true"
        self.assertIn("PGRLS-004", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_014_pgrls004_one_equals_one_detected(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"][0]["using"] = "(1 = 1)"
        self.assertIn("PGRLS-004", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_015_pgrls004_or_true_in_with_check_detected(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"][0]["with_check"] = "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid OR true"
        self.assertIn("PGRLS-004", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_016_pgrls004_not_false_detected(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"][0]["using"] = "NOT FALSE"
        self.assertIn("PGRLS-004", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_017_pgrls004_restrictive_policy_not_flagged_as_permissive_always_true(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"].append(
            {
                "name": "rest_guard",
                "table": "app.customers",
                "permissive": False,
                "command": "SELECT",
                "using": "true",
            }
        )
        self.assertNotIn("PGRLS-004", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_018_pgrls005_bare_current_setting_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"][0]["using"] = "tenant_id = current_setting('app.tenant_id')::uuid"
        self.assertIn("PGRLS-005", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_019_pgrls005_current_setting_true_without_nullif_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"][0]["using"] = "tenant_id::text = current_setting('app.tenant_id', true)"
        self.assertIn("PGRLS-005", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_020_pgrls005_current_setting_false_even_with_nullif_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"][0]["using"] = "tenant_id = NULLIF(current_setting('app.tenant_id', false), '')::uuid"
        self.assertIn("PGRLS-005", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_021_pgrls005_explicit_nonempty_check_passes(self) -> None:
        snap = make_clean_pg_snapshot()
        expr = "current_setting('app.tenant_id', true) <> '' AND tenant_id = current_setting('app.tenant_id', true)::uuid"
        snap["policies"][0]["using"] = expr
        snap["policies"][0]["with_check"] = expr
        self.assertNotIn("PGRLS-005", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_022_pgrls005_non_tenant_guc_ignored(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["policies"][0]["using"] = (
            "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid "
            "AND region = current_setting('app.region')"
        )
        self.assertNotIn("PGRLS-005", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_023_pgrls006_app_role_bypassrls_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["roles"][0]["bypassrls"] = True
        self.assertIn("PGRLS-006", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_024_pgrls006_app_role_superuser_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["roles"][0]["superuser"] = True
        self.assertIn("PGRLS-006", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_025_pgrls006_non_app_dba_role_not_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["roles"].append(
            {"name": "rdsadmin", "is_app_role": False, "bypassrls": True, "superuser": True}
        )
        self.assertNotIn("PGRLS-006", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_026_pgrls007_table_owner_is_app_role_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["tables"][1]["owner"] = "app_runtime"
        self.assertIn("PGRLS-007", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_027_pgrls007_owner_is_app_role_flag_direct(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["tables"][1]["owner_is_app_role"] = True
        self.assertIn("PGRLS-007", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_028_pgrls008_security_definer_missing_search_path(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["functions"][0]["search_path"] = None
        self.assertIn("PGRLS-008", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_029_pgrls008_security_definer_with_public_in_search_path(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["functions"][0]["search_path"] = "public, pg_catalog"
        self.assertIn("PGRLS-008", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_030_pgrls008_security_definer_with_dollar_user_in_search_path(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["functions"][0]["search_path"] = '"$user", app'
        self.assertIn("PGRLS-008", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_031_pgrls008_security_invoker_function_without_search_path_passes(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["functions"].append(
            {"name": "app.helper_invoker", "security_definer": False, "search_path": None}
        )
        self.assertNotIn("PGRLS-008", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_032_pgrls009_pgbouncer_transaction_missing_reset_query(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["pgbouncer"]["server_reset_query"] = ""
        self.assertIn("PGRLS-009", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_033_pgrls009_pgbouncer_transaction_uses_session_set(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["pgbouncer"]["uses_session_set"] = True
        self.assertIn("PGRLS-009", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_034_pgrls009_pgbouncer_uses_set_local_false(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["pgbouncer"]["uses_set_local"] = False
        self.assertIn("PGRLS-009", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_035_pgrls009_statement_mode_missing_reset_query(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["pgbouncer"]["pool_mode"] = "statement"
        snap["pgbouncer"]["server_reset_query"] = ""
        self.assertIn("PGRLS-009", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_036_pgrls009_session_mode_with_session_set_still_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["pgbouncer"] = {"pool_mode": "session", "uses_session_set": True}
        self.assertIn("PGRLS-009", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_037_pgrls010_view_without_security_invoker_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["views"][0]["security_invoker"] = False
        self.assertIn("PGRLS-010", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_038_pgrls010_view_over_non_tenant_table_passes(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["views"].append(
            {"name": "app.v_static_ref", "referenced_tables": ["app.static_codes"], "security_invoker": False}
        )
        self.assertNotIn("PGRLS-010", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_039_pgrls011_materialized_view_without_isolation_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["materialized_views"][0]["per_tenant_isolated"] = False
        self.assertIn("PGRLS-011", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_040_pgrls011_materialized_view_non_tenant_passes(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["materialized_views"].append(
            {"name": "app.mv_public_catalog", "referenced_tables": ["app.catalog"], "per_tenant_isolated": False}
        )
        self.assertNotIn("PGRLS-011", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_041_pgrls012_plaintext_ssn_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["tables"][1]["columns"].append({"name": "ssn", "type": "text", "encrypted": False})
        self.assertIn("PGRLS-012", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_042_pgrls012_plaintext_pan_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["tables"][1]["columns"].append({"name": "card_number", "type": "varchar", "encrypted": False})
        self.assertIn("PGRLS-012", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_043_pgrls012_plaintext_dob_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["tables"][1]["columns"].append({"name": "date_of_birth", "type": "date", "encrypted": False})
        self.assertIn("PGRLS-012", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_044_pgrls012_plaintext_phone_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["tables"][1]["columns"].append({"name": "phone_number", "type": "text", "encrypted": False})
        self.assertIn("PGRLS-012", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_045_pgrls012_encrypted_without_kms_key_id_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["tables"][1]["columns"][2]["kms_key_id"] = None
        self.assertIn("PGRLS-012", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_046_pgrls013_weak_aes_ecb_cipher_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["encryption"]["cipher"] = "AES-128-ECB"
        self.assertIn("PGRLS-013", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_047_pgrls013_weak_des_column_cipher_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["tables"][1]["columns"][2]["cipher"] = "DES"
        self.assertIn("PGRLS-013", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_048_pgrls013_md5_pg_hba_auth_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["pg_hba"][0]["method"] = "md5"
        self.assertIn("PGRLS-013", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_049_pgrls013_trust_pg_hba_auth_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["pg_hba"][0]["method"] = "trust"
        self.assertIn("PGRLS-013", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_050_pgrls014_kms_rotation_disabled_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["kms"]["rotation_enabled"] = False
        self.assertIn("PGRLS-014", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_051_pgrls014_kms_rotation_over_365_days_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["kms"]["rotation_days"] = 366
        self.assertIn("PGRLS-014", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_052_pgrls014_kms_rotation_exact_365_days_passes(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["kms"]["rotation_days"] = 365
        self.assertNotIn("PGRLS-014", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_053_pgrls014_kms_rotation_zero_days_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["kms"]["rotation_days"] = 0
        self.assertIn("PGRLS-014", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_054_pgrls015_ssl_disabled_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["transport"]["ssl_enabled"] = False
        self.assertIn("PGRLS-015", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_055_pgrls015_sslmode_require_weaker_than_verify_full_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["transport"]["sslmode"] = "require"
        self.assertIn("PGRLS-015", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_056_pgrls015_sslmode_verify_ca_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["transport"]["sslmode"] = "verify-ca"
        self.assertIn("PGRLS-015", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_057_pgrls015_pg_hba_host_without_ssl_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["pg_hba"][0]["type"] = "host"
        self.assertIn("PGRLS-015", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_058_pgrls016_password_encryption_md5_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["server_settings"]["password_encryption"] = "md5"
        self.assertIn("PGRLS-016", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_059_pgrls016_password_encryption_empty_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["server_settings"]["password_encryption"] = ""
        self.assertIn("PGRLS-016", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_060_pgrls017_pgaudit_disabled_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["pgaudit"]["enabled"] = False
        self.assertIn("PGRLS-017", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_061_pgrls017_pgaudit_missing_read_class_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["pgaudit"]["log"] = ["ddl", "role"]
        self.assertIn("PGRLS-017", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_062_pgrls017_pgaudit_all_class_passes(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["pgaudit"]["log"] = ["all"]
        self.assertNotIn("PGRLS-017", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_063_pgrls018_public_create_not_revoked_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["schemas"]["public_create_revoked"] = False
        self.assertIn("PGRLS-018", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_064_pgrls019_unrestricted_replication_slot_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["replication"]["slots"][0]["pii_filtered"] = False
        self.assertIn("PGRLS-019", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_065_pgrls019_for_all_tables_publication_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["replication"]["publications"][0]["for_all_tables"] = True
        self.assertIn("PGRLS-019", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_066_pgrls019_unrestricted_dump_replication_role_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["roles"].append({"name": "bi_dump", "replication": True, "unrestricted_dump": True})
        self.assertIn("PGRLS-019", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_067_pgrls020_cross_tenant_fk_missing_tenant_id_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["tables"][1]["foreign_keys"] = [
            {"columns": ["id"], "ref_table": "app.tenants", "ref_columns": ["tenant_id"]}
        ]
        self.assertIn("PGRLS-020", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_068_pgrls020_missing_leading_tenant_id_index_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["indexes"] = [
            {"name": "idx_tenants_tid", "table": "app.tenants", "columns": ["tenant_id"]},
            {"name": "idx_customers_id_only", "table": "app.customers", "columns": ["id"]},
        ]
        self.assertIn("PGRLS-020", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))

    def test_069_pgrls020_non_leakproof_rls_helper_flagged(self) -> None:
        snap = make_clean_pg_snapshot()
        snap["functions"][0]["leakproof"] = False
        self.assertIn("PGRLS-020", _rule_ids(pg_mod.audit_postgres_snapshot(snap)))


class TestPostgresDDLParser(unittest.TestCase):
    """20 tests verifying raw SQL DDL parsing and auto-detection."""

    HARDENED_DDL = """
    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    CREATE EXTENSION IF NOT EXISTS pgaudit;
    ALTER SYSTEM SET password_encryption = 'scram-sha-256';
    ALTER SYSTEM SET pgaudit.log = 'ddl, role, read, write';
    CREATE ROLE app_runtime NOBYPASSRLS NOSUPERUSER;
    CREATE ROLE db_migrator NOBYPASSRLS NOSUPERUSER;

    CREATE TABLE app.tenants (
        tenant_id uuid PRIMARY KEY,
        org_name text NOT NULL
    );
    ALTER TABLE app.tenants OWNER TO db_migrator;
    ALTER TABLE app.tenants ENABLE ROW LEVEL SECURITY;
    ALTER TABLE app.tenants FORCE ROW LEVEL SECURITY;

    CREATE TABLE app.accounts (
        tenant_id uuid NOT NULL,
        account_id uuid NOT NULL,
        ssn_enc bytea NOT NULL, -- vault:kms
        FOREIGN KEY (tenant_id) REFERENCES app.tenants (tenant_id)
    );
    ALTER TABLE app.accounts OWNER TO db_migrator;
    ALTER TABLE app.accounts ENABLE ROW LEVEL SECURITY;
    ALTER TABLE app.accounts FORCE ROW LEVEL SECURITY;

    CREATE INDEX idx_tenants_tid ON app.tenants (tenant_id);
    CREATE INDEX idx_accounts_tid_aid ON app.accounts (tenant_id, account_id);

    CREATE POLICY accounts_iso ON app.accounts
        FOR ALL
        USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

    CREATE FUNCTION app.tenant_ctx() RETURNS uuid
        LANGUAGE sql SECURITY DEFINER LEAKPROOF SET search_path = pg_catalog, pg_temp
        AS $$ SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid $$;

    CREATE VIEW app.v_accounts WITH (security_invoker = true) AS SELECT tenant_id, account_id FROM app.accounts;
    """

    def test_070_hardened_ddl_zero_findings(self) -> None:
        self.assertEqual(pg_mod.audit_postgres_ddl(self.HARDENED_DDL), [])

    def test_071_ddl_detects_pgrls001_and_pgrls002(self) -> None:
        sql = "CREATE TABLE public.orders (id uuid, tenant_id uuid);"
        ids = _rule_ids(pg_mod.audit_postgres_ddl(sql))
        self.assertIn("PGRLS-001", ids)
        self.assertIn("PGRLS-002", ids)

    def test_072_ddl_detects_pgrls003_missing_with_check(self) -> None:
        sql = """
        CREATE TABLE orders (id uuid, tenant_id uuid);
        ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
        ALTER TABLE orders FORCE ROW LEVEL SECURITY;
        CREATE POLICY p1 ON orders FOR ALL USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
        """
        self.assertIn("PGRLS-003", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_073_ddl_detects_pgrls004_using_true(self) -> None:
        sql = "CREATE POLICY open_all ON orders FOR ALL USING (true) WITH CHECK (true);"
        self.assertIn("PGRLS-004", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_074_ddl_detects_pgrls005_unsafe_current_setting(self) -> None:
        sql = "CREATE POLICY bad_guc ON orders FOR ALL USING (tenant_id = current_setting('app.tenant_id')::uuid) WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);"
        self.assertIn("PGRLS-005", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_075_ddl_detects_pgrls006_bypassrls_app_role(self) -> None:
        sql = "CREATE ROLE app_api_user BYPASSRLS;"
        self.assertIn("PGRLS-006", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_076_ddl_detects_pgrls007_app_role_owns_table(self) -> None:
        sql = """
        CREATE ROLE app_service NOBYPASSRLS;
        CREATE TABLE orders (id uuid, tenant_id uuid);
        ALTER TABLE orders OWNER TO app_service;
        """
        self.assertIn("PGRLS-007", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_077_ddl_detects_pgrls008_security_definer_unpinned(self) -> None:
        sql = "CREATE FUNCTION app.read_secret() RETURNS text LANGUAGE sql SECURITY DEFINER AS $$ SELECT 'x' $$;"
        self.assertIn("PGRLS-008", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_078_ddl_detects_pgrls009_session_set_tenant(self) -> None:
        sql = "SET app.tenant_id = '11111111-1111-1111-1111-111111111111';"
        self.assertIn("PGRLS-009", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_079_ddl_set_local_does_not_trigger_pgrls009(self) -> None:
        sql = "SET LOCAL app.tenant_id = '11111111-1111-1111-1111-111111111111';"
        self.assertNotIn("PGRLS-009", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_080_ddl_detects_pgrls010_view_without_security_invoker(self) -> None:
        sql = """
        CREATE TABLE orders (id uuid, tenant_id uuid);
        CREATE VIEW v_orders AS SELECT * FROM orders;
        """
        self.assertIn("PGRLS-010", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_081_ddl_detects_pgrls011_materialized_view(self) -> None:
        sql = """
        CREATE TABLE orders (id uuid, tenant_id uuid);
        CREATE MATERIALIZED VIEW mv_orders AS SELECT * FROM orders;
        """
        self.assertIn("PGRLS-011", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_082_ddl_detects_pgrls012_plaintext_pii_column(self) -> None:
        sql = "CREATE TABLE users (id uuid, tenant_id uuid, ssn text, email varchar(255));"
        ids = _rule_ids(pg_mod.audit_postgres_ddl(sql))
        self.assertIn("PGRLS-012", ids)

    def test_083_ddl_vault_comment_marks_pii_encrypted(self) -> None:
        sql = "CREATE TABLE users (id uuid, tenant_id uuid, ssn bytea -- vault:kms\n);"
        self.assertNotIn("PGRLS-012", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_084_ddl_detects_pgrls016_md5_password_encryption(self) -> None:
        sql = "ALTER SYSTEM SET password_encryption = 'md5';"
        self.assertIn("PGRLS-016", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_085_ddl_detects_pgrls017_incomplete_pgaudit(self) -> None:
        sql = "CREATE EXTENSION pgaudit; ALTER SYSTEM SET pgaudit.log = 'ddl';"
        self.assertIn("PGRLS-017", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_086_ddl_detects_pgrls019_for_all_tables_pub(self) -> None:
        sql = "CREATE PUBLICATION pub_all FOR ALL TABLES;"
        self.assertIn("PGRLS-019", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_087_ddl_detects_pgrls020_inline_cross_tenant_fk(self) -> None:
        sql = """
        CREATE TABLE parents (id uuid PRIMARY KEY, tenant_id uuid);
        CREATE TABLE children (id uuid, tenant_id uuid, parent_id uuid REFERENCES parents(id));
        """
        self.assertIn("PGRLS-020", _rule_ids(pg_mod.audit_postgres_ddl(sql)))

    def test_088_audit_postgres_input_accepts_json_string(self) -> None:
        raw = json.dumps(make_clean_pg_snapshot())
        self.assertEqual(pg_mod.audit_postgres_input(raw), [])

    def test_089_block_comments_stripped_safely(self) -> None:
        sql = "/* CREATE TABLE fake (tenant_id uuid); */\nCREATE ROLE harmless_role;"
        self.assertEqual(pg_mod.audit_postgres_ddl(sql), [])


class TestAwsOrgSCPRules(unittest.TestCase):
    """60+ tests verifying AWSSCP-001 through AWSSCP-020 (LS-110 / tool_230) & OU inheritance."""

    def _remove_statement(self, org: dict[str, Any], sid: str) -> dict[str, Any]:
        for scp in org["scps"]:
            stmts = scp["document"]["Statement"]
            scp["document"]["Statement"] = [s for s in stmts if s.get("Sid") != sid]
        return org

    def test_090_clean_aws_org_zero_findings(self) -> None:
        self.assertEqual(aws_mod.audit_aws_org(make_clean_aws_org()), [])

    def test_091_aws_rules_registry_has_exactly_20_rules(self) -> None:
        self.assertEqual(len(aws_mod.RULES), 20)
        for i in range(1, 21):
            self.assertIn(f"AWSSCP-{i:03d}", aws_mod.RULES)

    def test_092_awsscp001_missing_root_user_deny(self) -> None:
        org = self._remove_statement(make_clean_aws_org(), "DenyRootUserActions")
        findings = aws_mod.audit_aws_org(org)
        self.assertIn("AWSSCP-001", _rule_ids(findings))
        f = [x for x in findings if x.rule_id == "AWSSCP-001"][0]
        self.assertEqual(f.severity, "CRITICAL")
        self.assertEqual(f.tool_ref, "LS-110/tool_230")

    def test_093_awsscp001_accepts_arn_equals_root(self) -> None:
        org = make_clean_aws_org()
        org["scps"][0]["document"]["Statement"][0]["Condition"] = {
            "ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::111122223333:root"}
        }
        self.assertNotIn("AWSSCP-001", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_094_awsscp002_missing_leave_organization_deny(self) -> None:
        org = self._remove_statement(make_clean_aws_org(), "DenyLeaveOrg")
        self.assertIn("AWSSCP-002", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_095_awsscp002_wildcard_organizations_satisfies_leave_deny(self) -> None:
        org = make_clean_aws_org()
        org["scps"][0]["document"]["Statement"][1]["Action"] = ["organizations:*"]
        self.assertNotIn("AWSSCP-002", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_096_awsscp003_missing_cloudtrail_protection(self) -> None:
        org = self._remove_statement(make_clean_aws_org(), "ProtectTelemetry")
        self.assertIn("AWSSCP-003", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_097_awsscp003_partial_cloudtrail_missing_update_trail(self) -> None:
        org = make_clean_aws_org()
        acts = org["scps"][0]["document"]["Statement"][2]["Action"]
        acts.remove("cloudtrail:UpdateTrail")
        self.assertIn("AWSSCP-003", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_098_awsscp004_missing_guardduty_protection(self) -> None:
        org = make_clean_aws_org()
        acts = org["scps"][0]["document"]["Statement"][2]["Action"]
        acts.remove("guardduty:DeleteDetector")
        self.assertIn("AWSSCP-004", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_099_awsscp004_missing_securityhub_protection(self) -> None:
        org = make_clean_aws_org()
        acts = org["scps"][0]["document"]["Statement"][2]["Action"]
        acts.remove("securityhub:DisableSecurityHub")
        self.assertIn("AWSSCP-004", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_100_awsscp004_guardduty_disassociate_variant_passes(self) -> None:
        org = make_clean_aws_org()
        acts = org["scps"][0]["document"]["Statement"][2]["Action"]
        acts.remove("guardduty:UpdateDetector")
        acts.append("guardduty:DisassociateFromMasterAccount")
        self.assertNotIn("AWSSCP-004", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_101_awsscp005_missing_config_protection(self) -> None:
        org = make_clean_aws_org()
        acts = org["scps"][0]["document"]["Statement"][2]["Action"]
        acts.remove("config:StopConfigurationRecorder")
        self.assertIn("AWSSCP-005", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_102_awsscp005_missing_delete_delivery_channel(self) -> None:
        org = make_clean_aws_org()
        acts = org["scps"][0]["document"]["Statement"][2]["Action"]
        acts.remove("config:DeleteDeliveryChannel")
        self.assertIn("AWSSCP-005", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_103_awsscp006_missing_region_fence(self) -> None:
        org = self._remove_statement(make_clean_aws_org(), "DenyUnapprovedRegions")
        self.assertIn("AWSSCP-006", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_104_awsscp006_empty_region_list_fails(self) -> None:
        org = make_clean_aws_org()
        org["scps"][1]["document"]["Statement"][0]["Condition"]["StringNotEquals"]["aws:RequestedRegion"] = []
        self.assertIn("AWSSCP-006", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_105_awsscp007_missing_s3_public_access_block(self) -> None:
        org = make_clean_aws_org()
        acts = org["scps"][1]["document"]["Statement"][1]["Action"]
        acts.remove("s3:PutAccountPublicAccessBlock")
        acts.remove("s3:DeleteAccountPublicAccessBlock")
        self.assertIn("AWSSCP-007", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_106_awsscp008_missing_ebs_encryption_guard(self) -> None:
        org = make_clean_aws_org()
        acts = org["scps"][1]["document"]["Statement"][1]["Action"]
        acts.remove("ec2:DisableEbsEncryptionByDefault")
        self.assertIn("AWSSCP-008", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_107_awsscp008_create_volume_encrypted_false_condition_passes(self) -> None:
        org = make_clean_aws_org()
        acts = org["scps"][1]["document"]["Statement"][1]["Action"]
        acts.remove("ec2:DisableEbsEncryptionByDefault")
        org["scps"][1]["document"]["Statement"].append(
            {
                "Sid": "DenyUnencryptedVolume",
                "Effect": "Deny",
                "Action": "ec2:CreateVolume",
                "Resource": "*",
                "Condition": {"Bool": {"ec2:Encrypted": "false"}},
            }
        )
        self.assertNotIn("AWSSCP-008", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_108_awsscp009_missing_rds_encryption_deny(self) -> None:
        org = self._remove_statement(make_clean_aws_org(), "DenyUnencryptedRDS")
        self.assertIn("AWSSCP-009", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_109_awsscp009_missing_rds_public_access_deny(self) -> None:
        org = self._remove_statement(make_clean_aws_org(), "DenyPublicRDS")
        self.assertIn("AWSSCP-009", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_110_awsscp010_missing_db_snapshot_sharing_deny(self) -> None:
        org = make_clean_aws_org()
        org["scps"][2]["document"]["Statement"][2]["Action"].remove("rds:ModifyDBSnapshotAttribute")
        self.assertIn("AWSSCP-010", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_111_awsscp010_missing_cluster_snapshot_sharing_deny(self) -> None:
        org = make_clean_aws_org()
        org["scps"][2]["document"]["Statement"][2]["Action"].remove("rds:ModifyDBClusterSnapshotAttribute")
        self.assertIn("AWSSCP-010", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_112_awsscp011_missing_kms_schedule_deletion_deny(self) -> None:
        org = make_clean_aws_org()
        org["scps"][2]["document"]["Statement"][2]["Action"].remove("kms:ScheduleKeyDeletion")
        self.assertIn("AWSSCP-011", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_113_awsscp011_missing_kms_disable_key_deny(self) -> None:
        org = make_clean_aws_org()
        org["scps"][2]["document"]["Statement"][2]["Action"].remove("kms:DisableKey")
        self.assertIn("AWSSCP-011", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_114_awsscp012_missing_imdsv2_enforcement(self) -> None:
        org = self._remove_statement(make_clean_aws_org(), "EnforceIMDSv2")
        self.assertIn("AWSSCP-012", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_115_awsscp012_accepts_string_not_equals_if_exists(self) -> None:
        org = make_clean_aws_org()
        org["scps"][2]["document"]["Statement"][3]["Condition"] = {
            "StringNotEqualsIfExists": {"ec2:MetadataHttpTokens": "required"}
        }
        self.assertNotIn("AWSSCP-012", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_116_awsscp013_missing_access_analyzer_deny(self) -> None:
        org = make_clean_aws_org()
        org["scps"][3]["document"]["Statement"][0]["Action"].remove("access-analyzer:DeleteAnalyzer")
        self.assertIn("AWSSCP-013", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_117_awsscp013_missing_password_policy_deny(self) -> None:
        org = make_clean_aws_org()
        acts = org["scps"][3]["document"]["Statement"][0]["Action"]
        acts.remove("iam:DeleteAccountPasswordPolicy")
        acts.remove("iam:UpdateAccountPasswordPolicy")
        self.assertIn("AWSSCP-013", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_118_awsscp014_scp_over_5120_bytes_flagged(self) -> None:
        org = make_clean_aws_org()
        org["scps"].append(
            {
                "id": "scp-huge",
                "name": "HugeSCP",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "Pad",
                            "Effect": "Deny",
                            "Action": [f"s3:GetObject{i:04d}" for i in range(400)],
                            "Resource": "*",
                        }
                    ],
                },
            }
        )
        self.assertGreater(aws_mod.minify_scp_bytes(org["scps"][-1]["document"]), 5120)
        self.assertIn("AWSSCP-014", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_119_awsscp014_scp_exact_5120_bytes_passes(self) -> None:
        org = make_clean_aws_org()
        doc = {
            "Version": "2012-10-17",
            "Statement": [{"Sid": "Exact", "Effect": "Deny", "Action": "s3:PutBucketAcl", "Resource": "arn:aws:s3:::x"}],
        }
        base_len = aws_mod.minify_scp_bytes(doc)
        pad = 5120 - base_len
        doc["Statement"][0]["Resource"] = "arn:aws:s3:::x" + ("a" * pad)
        self.assertEqual(aws_mod.minify_scp_bytes(doc), 5120)
        org["scps"].append({"id": "scp-exact", "name": "Exact5120", "document": doc})
        self.assertNotIn("AWSSCP-014", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_120_awsscp014_invalid_policy_version_flagged(self) -> None:
        org = make_clean_aws_org()
        org["scps"][0]["document"]["Version"] = "2008-10-17"
        self.assertIn("AWSSCP-014", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_121_awsscp014_empty_statement_array_flagged(self) -> None:
        org = make_clean_aws_org()
        org["scps"].append({"id": "scp-empty", "name": "Empty", "document": {"Version": "2012-10-17", "Statement": []}})
        self.assertIn("AWSSCP-014", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_122_awsscp015_six_scps_attached_to_ou_flagged(self) -> None:
        org = make_clean_aws_org()
        org["organization"]["ous"][0]["attached_scps"] = [
            "p-FullAWSAccess",
            "scp-1",
            "scp-2",
            "scp-3",
            "scp-4",
            "scp-5",
        ]
        self.assertIn("AWSSCP-015", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_123_awsscp015_five_scps_attached_passes(self) -> None:
        org = make_clean_aws_org()
        org["organization"]["ous"][0]["attached_scps"] = [
            "p-FullAWSAccess",
            "scp-1",
            "scp-2",
            "scp-3",
            "scp-4",
        ]
        self.assertNotIn("AWSSCP-015", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_124_awsscp015_detached_full_aws_access_without_allow_flagged(self) -> None:
        org = make_clean_aws_org()
        org["organization"]["accounts"][0]["attached_scps"] = ["scp-rds-kms-network"]
        self.assertIn("AWSSCP-015", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_125_awsscp015_custom_allow_replacement_passes(self) -> None:
        org = make_clean_aws_org()
        org["scps"].append(
            {
                "id": "scp-custom-allow",
                "name": "CustomAllowBaseline",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": ["rds:*", "ec2:*"], "Resource": "*"}],
                },
            }
        )
        org["organization"]["accounts"][0]["attached_scps"] = ["scp-custom-allow"]
        self.assertNotIn("AWSSCP-015", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_126_awsscp016_broad_wildcard_scp_exemption_flagged(self) -> None:
        org = make_clean_aws_org()
        org["scps"][0]["document"]["Statement"][2]["Condition"] = {
            "ArnNotLike": {"aws:PrincipalArn": ["arn:aws:iam::*:role/*"]}
        }
        self.assertIn("AWSSCP-016", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_127_awsscp016_star_break_glass_metadata_flagged(self) -> None:
        org = make_clean_aws_org()
        org["break_glass"]["role_arns"] = ["*"]
        self.assertIn("AWSSCP-016", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_128_awsscp016_missing_mfa_on_break_glass_flagged(self) -> None:
        org = make_clean_aws_org()
        org["break_glass"]["mfa_required"] = False
        self.assertIn("AWSSCP-016", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_129_awsscp016_require_mfa_on_scp_exemptions_enforced(self) -> None:
        org = make_clean_aws_org()
        org["require_mfa_on_scp_exemptions"] = True
        self.assertIn("AWSSCP-016", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_130_awsscp016_mfa_present_on_scp_exemption_passes(self) -> None:
        org = make_clean_aws_org()
        org["require_mfa_on_scp_exemptions"] = True
        org["scps"][0]["document"]["Statement"][2]["Condition"]["Bool"] = {
            "aws:MultiFactorAuthPresent": "false"
        }
        self.assertNotIn("AWSSCP-016", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_131_awsscp017_missing_rcps_flagged(self) -> None:
        org = make_clean_aws_org()
        org["rcps"] = []
        self.assertIn("AWSSCP-017", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_132_awsscp017_rcp_missing_sqs_flagged(self) -> None:
        org = make_clean_aws_org()
        org["rcps"][0]["document"]["Statement"][0]["Action"] = ["s3:*", "kms:*"]
        self.assertIn("AWSSCP-017", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_133_awsscp017_rcp_missing_principal_org_id_condition_flagged(self) -> None:
        org = make_clean_aws_org()
        org["rcps"][0]["document"]["Statement"][0]["Condition"] = {}
        self.assertIn("AWSSCP-017", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_134_awsscp018_management_account_has_workloads_flagged(self) -> None:
        org = make_clean_aws_org()
        org["management_account"]["has_workloads"] = True
        self.assertIn("AWSSCP-018", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_135_awsscp018_management_account_rds_instances_flagged(self) -> None:
        org = make_clean_aws_org()
        org["management_account"]["rds_instances"] = ["prod-postgres-01"]
        self.assertIn("AWSSCP-018", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_136_awsscp018_management_account_ec2_instances_flagged(self) -> None:
        org = make_clean_aws_org()
        org["management_account"]["ec2_instances"] = ["i-0123456789abcdef0"]
        self.assertIn("AWSSCP-018", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_137_awsscp019_missing_igw_guard_flagged(self) -> None:
        org = make_clean_aws_org()
        acts = org["scps"][2]["document"]["Statement"][4]["Action"]
        acts.remove("ec2:AttachInternetGateway")
        acts.remove("ec2:CreateInternetGateway")
        self.assertIn("AWSSCP-019", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_138_awsscp019_missing_vpc_peering_guard_flagged(self) -> None:
        org = make_clean_aws_org()
        acts = org["scps"][2]["document"]["Statement"][4]["Action"]
        acts.remove("ec2:CreateVpcPeeringConnection")
        acts.remove("ec2:AcceptVpcPeeringConnection")
        self.assertIn("AWSSCP-019", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_139_awsscp020_missing_permissions_boundary_guard_flagged(self) -> None:
        org = self._remove_statement(make_clean_aws_org(), "RequirePermissionsBoundary")
        self.assertIn("AWSSCP-020", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_140_awsscp020_create_role_without_boundary_condition_flagged(self) -> None:
        org = make_clean_aws_org()
        org["scps"][3]["document"]["Statement"][1]["Condition"] = {}
        self.assertIn("AWSSCP-020", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_141_ou_inheritance_resolves_root_parent_child_account(self) -> None:
        org = make_clean_aws_org()
        eff = aws_mod.resolve_effective_scps(org, "111122223333")
        eff_ids = [s["id"] for s in eff]
        self.assertEqual(
            eff_ids,
            ["scp-root-guardrails", "scp-data-perimeter", "scp-rds-kms-network", "scp-iam-governance"],
        )

    def test_142_ou_inheritance_resolves_intermediate_ou(self) -> None:
        org = make_clean_aws_org()
        eff = aws_mod.resolve_effective_scps(org, "ou-workloads")
        self.assertEqual([s["id"] for s in eff], ["scp-root-guardrails", "scp-data-perimeter", "scp-rds-kms-network"])

    def test_143_ou_inheritance_deduplicates_repeated_scps(self) -> None:
        org = make_clean_aws_org()
        org["organization"]["accounts"][0]["attached_scps"].append("scp-root-guardrails")
        eff = aws_mod.resolve_effective_scps(org, "111122223333")
        eff_ids = [s["id"] for s in eff]
        self.assertEqual(eff_ids.count("scp-root-guardrails"), 1)

    def test_144_ou_inheritance_handles_cycle_safely(self) -> None:
        org = make_clean_aws_org()
        org["organization"]["ous"][0]["parent_ou"] = "ou-prod"
        eff = aws_mod.resolve_effective_scps(org, "111122223333")
        self.assertGreaterEqual(len(eff), 2)

    def test_145_dict_formatted_scps_supported(self) -> None:
        org = make_clean_aws_org()
        org["scps"] = {s["id"]: s["document"] for s in org["scps"]}
        self.assertEqual(aws_mod.audit_aws_org(org), [])

    def test_146_empty_org_triggers_core_rules(self) -> None:
        ids = _rule_ids(aws_mod.audit_aws_org({}))
        for rid in (
            "AWSSCP-001",
            "AWSSCP-002",
            "AWSSCP-003",
            "AWSSCP-004",
            "AWSSCP-005",
            "AWSSCP-006",
            "AWSSCP-007",
            "AWSSCP-008",
            "AWSSCP-009",
            "AWSSCP-010",
            "AWSSCP-011",
            "AWSSCP-012",
            "AWSSCP-013",
            "AWSSCP-017",
            "AWSSCP-019",
            "AWSSCP-020",
        ):
            self.assertIn(rid, ids)

    def test_147_minify_scp_bytes_strips_whitespace(self) -> None:
        doc = {"Version": "2012-10-17", "Statement": []}
        pretty_len = len(json.dumps(doc, indent=4).encode("utf-8"))
        mini_len = aws_mod.minify_scp_bytes(doc)
        self.assertLess(mini_len, pretty_len)

    def test_148_aws_scp_invalid_non_dict_document_flagged(self) -> None:
        org = make_clean_aws_org()
        org["scps"].append({"id": "scp-bad", "name": "BadDoc", "document": "not-a-dict"})
        self.assertIn("AWSSCP-014", _rule_ids(aws_mod.audit_aws_org(org)))

    def test_149_aws_scp_root_attached_over_quota_flagged(self) -> None:
        org = make_clean_aws_org()
        org["organization"]["root_attached_scps"] = ["p-FullAWSAccess", "a", "b", "c", "d", "e"]
        self.assertIn("AWSSCP-015", _rule_ids(aws_mod.audit_aws_org(org)))


class TestUnifiedGateAndSARIF(unittest.TestCase):
    """35+ tests verifying DBORG-001..005, risk scores, SARIF 2.1.0, and CLI exit codes."""

    def test_150_clean_unified_audit_zero_risk_score(self) -> None:
        res = gate_mod.run_unified_audit(make_clean_pg_snapshot(), make_clean_aws_org())
        self.assertEqual(res["risk_score"], 0)
        self.assertEqual(res["risk_tier"], "MINIMAL")
        self.assertEqual(res["summary"]["total"], 0)
        self.assertEqual(res["sku"], "LS-100")

    def test_151_dborg001_snapshot_exfiltration_triggers(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["tables"][1]["rls_enabled"] = False  # PGRLS-001
        aws = make_clean_aws_org()
        aws["scps"][2]["document"]["Statement"][2]["Action"].remove("rds:ModifyDBSnapshotAttribute")  # AWSSCP-010
        res = gate_mod.run_unified_audit(pg, aws)
        self.assertIn("DBORG-001", _rule_ids(res["findings"]))

    def test_152_dborg001_does_not_trigger_with_pg_only(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["tables"][1]["rls_enabled"] = False
        res = gate_mod.run_unified_audit(pg, make_clean_aws_org())
        self.assertNotIn("DBORG-001", _rule_ids(res["findings"]))

    def test_153_dborg001_does_not_trigger_with_aws_only(self) -> None:
        aws = make_clean_aws_org()
        aws["scps"][2]["document"]["Statement"][2]["Action"].remove("rds:ModifyDBSnapshotAttribute")
        res = gate_mod.run_unified_audit(make_clean_pg_snapshot(), aws)
        self.assertNotIn("DBORG-001", _rule_ids(res["findings"]))

    def test_154_dborg002_kms_destruction_triggers(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["kms"]["rotation_enabled"] = False  # PGRLS-014
        aws = make_clean_aws_org()
        aws["scps"][2]["document"]["Statement"][2]["Action"].remove("kms:ScheduleKeyDeletion")  # AWSSCP-011
        res = gate_mod.run_unified_audit(pg, aws)
        self.assertIn("DBORG-002", _rule_ids(res["findings"]))

    def test_155_dborg002_triggers_with_rcp_missing_and_weak_cipher(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["encryption"]["cipher"] = "AES-128-ECB"  # PGRLS-013
        aws = make_clean_aws_org()
        aws["rcps"] = []  # AWSSCP-017
        res = gate_mod.run_unified_audit(pg, aws)
        self.assertIn("DBORG-002", _rule_ids(res["findings"]))

    def test_156_dborg003_silent_audit_evasion_triggers(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["pgaudit"]["enabled"] = False  # PGRLS-017
        aws = make_clean_aws_org()
        aws["scps"][0]["document"]["Statement"][2]["Action"].remove("cloudtrail:StopLogging")  # AWSSCP-003
        res = gate_mod.run_unified_audit(pg, aws)
        self.assertIn("DBORG-003", _rule_ids(res["findings"]))

    def test_157_dborg003_does_not_trigger_single_layer(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["pgaudit"]["enabled"] = False
        res = gate_mod.run_unified_audit(pg, make_clean_aws_org())
        self.assertNotIn("DBORG-003", _rule_ids(res["findings"]))

    def test_158_dborg004_network_session_takeover_triggers(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["pgbouncer"]["uses_session_set"] = True  # PGRLS-009
        aws = make_clean_aws_org()
        aws["scps"][2]["document"]["Statement"] = [
            s for s in aws["scps"][2]["document"]["Statement"] if s.get("Sid") != "EnforceIMDSv2"
        ]  # AWSSCP-012
        res = gate_mod.run_unified_audit(pg, aws)
        self.assertIn("DBORG-004", _rule_ids(res["findings"]))

    def test_159_dborg005_privilege_escalation_triggers(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["roles"][0]["bypassrls"] = True  # PGRLS-006
        aws = make_clean_aws_org()
        aws["management_account"]["has_workloads"] = True  # AWSSCP-018
        res = gate_mod.run_unified_audit(pg, aws)
        self.assertIn("DBORG-005", _rule_ids(res["findings"]))

    def test_160_all_five_dborg_kill_chains_trigger_on_unhardened_stack(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["tables"][1]["rls_enabled"] = False
        pg["tables"][1]["columns"].append({"name": "ssn", "type": "text", "encrypted": False})
        pg["pgaudit"]["enabled"] = False
        pg["pgbouncer"]["uses_session_set"] = True
        pg["roles"][0]["bypassrls"] = True
        res = gate_mod.run_unified_audit(pg, {})
        ids = _rule_ids(res["findings"])
        for i in range(1, 6):
            self.assertIn(f"DBORG-{i:03d}", ids)
        self.assertEqual(res["risk_score"], 100)
        self.assertEqual(res["risk_tier"], "CRITICAL")

    def test_161_risk_score_deterministic_and_bounded(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["schemas"]["public_create_revoked"] = False  # 1 MEDIUM -> 5
        r1 = gate_mod.run_unified_audit(pg, make_clean_aws_org())
        r2 = gate_mod.run_unified_audit(pg, make_clean_aws_org())
        self.assertEqual(r1["risk_score"], r2["risk_score"])
        self.assertEqual(r1["risk_score"], 5)
        self.assertEqual(r1["risk_tier"], "LOW")

    def test_162_risk_tier_moderate_band(self) -> None:
        findings = [
            gate_mod.UnifiedFinding("R1", "HIGH", "t", "r", "d", "rem"),
            gate_mod.UnifiedFinding("R2", "HIGH", "t", "r", "d", "rem"),
            gate_mod.UnifiedFinding("R3", "MEDIUM", "t", "r", "d", "rem"),
        ]
        score, tier = gate_mod.compute_risk_score(findings)
        self.assertEqual(score, 25)
        self.assertEqual(tier, "MODERATE")

    def test_163_risk_tier_high_band(self) -> None:
        findings = [gate_mod.UnifiedFinding(f"R{i}", "HIGH", "t", "r", "d", "rem") for i in range(5)]
        score, tier = gate_mod.compute_risk_score(findings)
        self.assertEqual(score, 50)
        self.assertEqual(tier, "HIGH")

    def test_164_risk_score_capped_at_100(self) -> None:
        findings = [gate_mod.UnifiedFinding(f"R{i}", "CRITICAL", "t", "r", "d", "rem") for i in range(20)]
        score, tier = gate_mod.compute_risk_score(findings)
        self.assertEqual(score, 100)
        self.assertEqual(tier, "CRITICAL")

    def test_165_sarif_schema_and_version_fields(self) -> None:
        res = gate_mod.run_unified_audit(make_clean_pg_snapshot(), make_clean_aws_org())
        sarif = res["sarif"]
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_166_sarif_populates_driver_rules_and_levels(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["tables"][1]["rls_enabled"] = False  # CRITICAL -> error
        pg["schemas"]["public_create_revoked"] = False  # MEDIUM -> warning
        res = gate_mod.run_unified_audit(pg, make_clean_aws_org(), pg_artifact="schema.sql", aws_artifact="org.json")
        run = res["sarif"]["runs"][0]
        levels = {r["ruleId"]: r["level"] for r in run["results"]}
        self.assertEqual(levels["PGRLS-001"], "error")
        self.assertEqual(levels["PGRLS-018"], "warning")
        driver_rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(driver_rule_ids, {"PGRLS-001", "PGRLS-018"})
        self.assertEqual(run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "schema.sql")

    def test_167_sarif_low_severity_maps_to_note(self) -> None:
        sarif = gate_mod.build_sarif_report(
            [gate_mod.UnifiedFinding("CUSTOM-LOW", "LOW", "Low issue", "res:1", "detail", "fix")],
            risk_score=2,
            risk_tier="LOW",
        )
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "note")

    def test_168_sarif_run_properties_include_components_and_risk(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["tables"][1]["rls_enabled"] = False
        res = gate_mod.run_unified_audit(pg, make_clean_aws_org())
        props = res["sarif"]["runs"][0]["properties"]
        self.assertEqual(props["suite_sku"], "LS-100")
        self.assertIn("LS-109/tool_229", props["components"])
        self.assertIn("LS-110/tool_230", props["components"])
        self.assertEqual(props["risk_score"], res["risk_score"])

    def test_169_should_fail_gate_thresholds(self) -> None:
        med = [gate_mod.UnifiedFinding("R1", "MEDIUM", "t", "r", "d", "rem")]
        self.assertFalse(gate_mod.should_fail_gate(med, "CRITICAL"))
        self.assertFalse(gate_mod.should_fail_gate(med, "HIGH"))
        self.assertTrue(gate_mod.should_fail_gate(med, "MEDIUM"))
        self.assertTrue(gate_mod.should_fail_gate(med, "LOW"))
        self.assertFalse(gate_mod.should_fail_gate(med, "NONE"))

    def test_170_cli_clean_configs_exit_0_and_writes_sarif_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            pg_p = td / "pg.json"
            aws_p = td / "aws.json"
            sarif_p = td / "out.sarif"
            json_p = td / "out.json"
            pg_p.write_text(json.dumps(make_clean_pg_snapshot()), encoding="utf-8")
            aws_p.write_text(json.dumps(make_clean_aws_org()), encoding="utf-8")

            rc = gate_mod.main(
                [
                    "--pg-config",
                    str(pg_p),
                    "--aws-config",
                    str(aws_p),
                    "--sarif",
                    str(sarif_p),
                    "--json-out",
                    str(json_p),
                    "--fail-on",
                    "HIGH",
                ]
            )
            self.assertEqual(rc, 0)
            sarif_data = json.loads(sarif_p.read_text(encoding="utf-8"))
            json_data = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif_data["version"], "2.1.0")
            self.assertEqual(json_data["risk_score"], 0)

    def test_171_cli_vulnerable_configs_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            pg_p = td / "bad.sql"
            aws_p = td / "aws.json"
            sarif_p = td / "gate.sarif"
            pg_p.write_text("CREATE TABLE orders (id uuid, tenant_id uuid, ssn text);", encoding="utf-8")
            aws_p.write_text(json.dumps({}), encoding="utf-8")

            rc = gate_mod.main(
                ["--pg-config", str(pg_p), "--aws-config", str(aws_p), "--sarif", str(sarif_p), "--fail-on", "HIGH"]
            )
            self.assertEqual(rc, 2)
            sarif_data = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertGreater(len(sarif_data["runs"][0]["results"]), 5)

    def test_172_cli_fail_on_none_returns_0_even_with_criticals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            pg_p = td / "bad.sql"
            pg_p.write_text("CREATE TABLE orders (id uuid, tenant_id uuid);", encoding="utf-8")
            rc = gate_mod.main(["--pg-config", str(pg_p), "--fail-on", "NONE", "--json-out", str(td / "o.json")])
            self.assertEqual(rc, 0)

    def test_173_cli_fail_on_critical_allows_high_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            pg = make_clean_pg_snapshot()
            pg["tables"][1]["rls_forced"] = False  # HIGH only
            pg_p = td / "pg.json"
            pg_p.write_text(json.dumps(pg), encoding="utf-8")
            rc = gate_mod.main(["--pg-config", str(pg_p), "--fail-on", "CRITICAL", "--json-out", str(td / "o.json")])
            self.assertEqual(rc, 0)

    def test_174_cli_aws_only_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            aws_p = td / "aws.json"
            aws_p.write_text(json.dumps(make_clean_aws_org()), encoding="utf-8")
            rc = gate_mod.main(["--aws-config", str(aws_p), "--json-out", str(td / "o.json")])
            self.assertEqual(rc, 0)

    def test_175_standalone_pg_cli_exit_0_and_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            clean_p = td / "clean.json"
            bad_p = td / "bad.sql"
            clean_p.write_text(json.dumps(make_clean_pg_snapshot()), encoding="utf-8")
            bad_p.write_text("CREATE TABLE t (tenant_id uuid);", encoding="utf-8")
            self.assertEqual(pg_mod.main(["--input", str(clean_p), "--json-out", str(td / "c.json")]), 0)
            self.assertEqual(pg_mod.main(["--input", str(bad_p), "--json-out", str(td / "b.json")]), 2)

    def test_176_standalone_aws_cli_exit_0_and_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            clean_p = td / "clean.json"
            bad_p = td / "bad.json"
            clean_p.write_text(json.dumps(make_clean_aws_org()), encoding="utf-8")
            bad_p.write_text(json.dumps({}), encoding="utf-8")
            self.assertEqual(aws_mod.main(["--input", str(clean_p), "--json-out", str(td / "c.json")]), 0)
            self.assertEqual(aws_mod.main(["--input", str(bad_p), "--json-out", str(td / "b.json")]), 2)

    def test_177_correlation_rules_registry_has_5_rules(self) -> None:
        self.assertEqual(len(gate_mod.CORRELATION_RULES), 5)
        for i in range(1, 6):
            self.assertIn(f"DBORG-{i:03d}", gate_mod.CORRELATION_RULES)

    def test_178_finding_to_dict_serializable(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["tables"][1]["rls_enabled"] = False
        findings = pg_mod.audit_postgres_snapshot(pg)
        encoded = json.dumps([f.to_dict() for f in findings])
        self.assertIn("PGRLS-001", encoded)

    def test_179_cross_layer_artifact_uri_combines_inputs(self) -> None:
        pg = make_clean_pg_snapshot()
        pg["tables"][1]["rls_enabled"] = False
        aws = make_clean_aws_org()
        aws["scps"][2]["document"]["Statement"][2]["Action"].remove("rds:ModifyDBSnapshotAttribute")
        res = gate_mod.run_unified_audit(pg, aws, pg_artifact="db.sql", aws_artifact="org.json")
        dborg_results = [r for r in res["sarif"]["runs"][0]["results"] if r["ruleId"] == "DBORG-001"]
        self.assertEqual(len(dborg_results), 1)
        self.assertEqual(
            dborg_results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "db.sql+org.json",
        )

    def test_180_deep_copy_input_immutability(self) -> None:
        pg = make_clean_pg_snapshot()
        aws = make_clean_aws_org()
        pg_before = copy.deepcopy(pg)
        aws_before = copy.deepcopy(aws)
        gate_mod.run_unified_audit(pg, aws)
        self.assertEqual(pg, pg_before)
        self.assertEqual(aws, aws_before)


if __name__ == "__main__":
    unittest.main()
