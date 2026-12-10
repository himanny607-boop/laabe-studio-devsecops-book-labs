"""Comprehensive 240-Test Verification Suite for the 200th Edition Master Bible Engine.

Covers:
- 60 Domain Rules x 2 (fail + pass) = 120 tests
- 8 Cross-Domain Enterprise Kill-Chains x 2 (triggered + isolated) = 16 tests
- 5 International Compliance Frameworks coverage & posture = 20 tests
- OASIS SARIF 2.1.0 schema, SHA-256 determinism & risk scoring = 20 tests
- Edge cases, malformed/empty/mixed/directory configs = 32 tests
- CLI exit codes, Fail-Closed semantics, performance & zero-dependency AST audit = 32 tests

Total: 240 independent unittest test methods.
Run with:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_enterprise_devsecops_bible_suite.py
"""

from __future__ import annotations

import ast
import copy
import json
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict

CODE_DIR = Path(__file__).resolve().parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import ai_agent_boundary_auditor as ai_mod
import cloud_iam_scp_auditor as iam_mod
import compliance_evidence_auditor as comp_mod
import core_engine as core_mod
import edge_waf_zerotrust_auditor as edge_mod
import k8s_gitops_auditor as k8s_mod
import lakehouse_db_auditor as data_mod
import unified_enterprise_sarif_gate as gate_mod

VALID_SHA256 = "a" * 64
VALID_IMAGE_DIGEST = "registry.enterprise.internal/platform/api@sha256:" + ("b" * 64)


def make_clean_enterprise_config() -> Dict[str, Any]:
    """Return a 100% compliant 6-domain baseline configuration (0 findings, risk=0)."""
    return {
        "cloud_iam": {
            "organizations": {
                "org_id": "o-ent200corp",
                "scp_enabled": True,
                "scps": [{"name": "scp-deny-root", "denies_root_account": True}],
            },
            "roles": [
                {
                    "name": "platform-deploy-role",
                    "delegated": True,
                    "permissions_boundary_arn": "arn:aws:iam::111122223333:policy/EntBoundary",
                }
            ],
            "policies": [
                {
                    "name": "scoped-s3-read",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["s3:GetObject"],
                            "Resource": ["arn:aws:s3:::ent-prod-artifacts/*"],
                        },
                        {
                            "Effect": "Allow",
                            "Action": ["iam:PassRole"],
                            "Resource": ["arn:aws:iam::111122223333:role/eks-worker"],
                            "Condition": {"StringEquals": {"iam:PassedToService": "eks.amazonaws.com"}},
                        },
                    ],
                }
            ],
            "cross_account_trusts": [
                {
                    "role_name": "siem-partner-ingest",
                    "is_third_party": True,
                    "external_id": "ext-9f8e7d6c-ent200",
                    "principal_org_id": "o-ent200corp",
                }
            ],
            "oidc_trusts": [
                {
                    "role_name": "gha-prod-release",
                    "sub_claim": "repo:ent-corp/core-platform:environment:prod",
                    "aud_claim": "sts.amazonaws.com",
                }
            ],
            "access_keys": [
                {"user": "svc-legacy-rotated", "status": "Active", "age_days": 30}
            ],
            "break_glass_roles": [
                {
                    "name": "break-glass-sre-admin",
                    "mfa_required": True,
                    "realtime_alerting_enabled": True,
                    "max_session_seconds": 3600,
                }
            ],
            "kms_keys": [
                {
                    "key_id": "mrk-ent200-prod",
                    "allows_kms_wildcard_principal": False,
                    "policy_statements": [
                        {
                            "Effect": "Allow",
                            "Principal": "arn:aws:iam::111122223333:role/kms-key-admin",
                            "Action": ["kms:DescribeKey", "kms:ScheduleKeyDeletion"],
                        }
                    ],
                }
            ],
            "cloudtrail": {
                "name": "org-master-trail",
                "is_multi_region": True,
                "log_file_validation_enabled": True,
                "kms_encrypted": True,
                "s3_object_lock_compliance": True,
            },
        },
        "k8s_gitops": {
            "workloads": [
                {
                    "name": "payments-api",
                    "namespace": "prod-payments",
                    "privileged": False,
                    "host_path_mount": False,
                    "image": VALID_IMAGE_DIGEST,
                    "cosign_verified": True,
                    "unrestricted_egress": False,
                    "plaintext_secret_env": False,
                }
            ],
            "namespaces": [
                {
                    "name": "prod-payments",
                    "pod_security_enforce": "restricted",
                    "default_deny_network_policy": True,
                }
            ],
            "rbac_bindings": [
                {
                    "name": "sre-jit-admin",
                    "role_ref": "cluster-admin",
                    "subject": "group:sre-breakglass",
                    "jit_break_glass_only": True,
                }
            ],
            "argocd": {
                "applications": [
                    {"name": "payments-gitops", "project": "prod-payments-project"}
                ],
                "app_projects": [
                    {
                        "name": "prod-payments-project",
                        "source_repos": ["https://git.enterprise.internal/platform/payments.git"],
                    }
                ],
            },
            "ci_cd": {
                "runners": [
                    {
                        "name": "ephemeral-buildkit-01",
                        "privileged_dind": False,
                        "docker_sock_mounted": False,
                    }
                ],
                "slsa_admission_gate_enabled": True,
                "slsa_verified_level": 3,
            },
        },
        "lakehouse_db": {
            "privileged_grants": [
                {"principal": "sec-breakglass-1", "role": "ACCOUNTADMIN", "principal_type": "human"},
                {"principal": "sec-breakglass-2", "role": "ACCOUNTADMIN", "principal_type": "human"},
            ],
            "tables": [
                {
                    "name": "prod_gold.customer_ledger",
                    "contains_pii": True,
                    "pii_columns": ["ssn", "email"],
                    "dynamic_data_masking_enabled": True,
                    "multi_tenant": True,
                    "row_level_security_enabled": True,
                }
            ],
            "encryption": {"cmk_enabled": True, "tri_secret_secure": True},
            "network": {
                "public_access_enabled": False,
                "privatelink_enabled": True,
                "network_policy_enforced": True,
            },
            "storage": {
                "legacy_dbfs_enabled": False,
                "ungoverned_external_locations": [],
            },
            "backup": {"immutable_worm_enabled": True, "time_travel_days": 30},
            "delta_sharing_recipients": [
                {"recipient": "analytics-partner-a", "token_never_expires": False, "token_ttl_days": 14}
            ],
            "transport": {"allow_plaintext": False, "min_tls_version": "1.3"},
            "audit_logging": {"access_history_enabled": True, "retention_days": 365},
        },
        "edge_waf_zerotrust": {
            "tls": {"mode": "full_strict", "min_version": "1.3"},
            "hsts": {
                "enabled": True,
                "preload": True,
                "include_subdomains": True,
                "max_age": 31536000,
            },
            "waf": {"managed_owasp_enabled": True, "action": "block"},
            "rate_limiting": {
                "enabled": True,
                "auth_routes_protected": True,
                "api_routes_protected": True,
            },
            "origin": {"public_ip_exposed": False, "outbound_tunnel_cloaking": True},
            "zero_trust_access": {
                "idp_sso_enforced": True,
                "origin_jwt_verification": True,
                "mtls_or_device_posture": True,
            },
            "dns": {"dnssec_enabled": True, "caa_records_present": True},
            "api_shield": {"schema_validation_enabled": True, "mode": "block"},
            "service_mesh": {"mtls_mode": "STRICT"},
            "edge_logging": {"pii_redaction_enabled": True, "auth_header_scrubbed": True},
        },
        "ai_agent_boundary": {
            "mcp_servers": [
                {
                    "name": "readonly-kb-mcp",
                    "tool_allowlist_enforced": True,
                    "allows_arbitrary_shell": False,
                    "allowed_tools": ["search_docs", "read_ticket"],
                }
            ],
            "egress_control": {
                "domain_allowlist_enforced": True,
                "imds_metadata_blocked": True,
                "allowed_domains": ["api.internal.corp", "kb.internal.corp"],
            },
            "rag_pipeline": {
                "prompt_injection_firewall": True,
                "system_data_isolation": True,
            },
            "hitl_governance": {
                "require_approval_for_writes": True,
                "require_approval_for_deletes": True,
            },
            "credentials": {
                "uses_static_admin_key": False,
                "ephemeral_least_privilege_tokens": True,
                "token_ttl_seconds": 300,
            },
            "output_dlp": {
                "pii_redaction_enabled": True,
                "secret_redaction_enabled": True,
            },
            "models": [
                {
                    "name": "ent-reasoning-v2",
                    "version": "2026-11-01-pinned",
                    "sha256_digest": VALID_SHA256,
                    "allow_pickle_weights": False,
                }
            ],
            "tool_audit_logging": {"enabled": True, "immutable_worm": True},
            "execution_limits": {
                "circuit_breaker_enabled": True,
                "max_tokens_per_session": 32000,
                "max_recursive_steps": 12,
            },
            "eu_ai_act": {
                "high_risk_system": True,
                "risk_management_doc_signed": True,
                "human_override_kill_switch": True,
            },
        },
        "compliance_evidence": {
            "change_management": {
                "ticket_traceability_enforced": True,
                "independent_peer_approval": True,
                "untracked_prod_changes": 0,
            },
            "evidence_anchoring": {
                "manifest_sha256": VALID_SHA256,
                "worm_vault_locked": True,
            },
            "access_reviews": {
                "days_since_last_review": 45,
                "all_privileged_roles_attested": True,
            },
            "vulnerability_sla": {
                "days_since_pentest": 120,
                "overdue_critical_cves": 0,
            },
            "hipaa_evidence": {
                "baa_executed": True,
                "ephi_aes256_at_rest_verified": True,
                "ephi_tls13_in_transit_verified": True,
            },
            "pci_dss_4_0": {
                "cde_segmentation_verified": True,
                "quarterly_asv_scan_passed": True,
                "days_since_asv_scan": 30,
            },
            "eu_ai_act_package": {
                "art9_risk_management": True,
                "art12_record_keeping": True,
                "art14_human_oversight": True,
                "art15_robustness_cybersecurity": True,
            },
            "disaster_recovery": {
                "days_since_last_drill": 60,
                "rpo_sla_met": True,
                "rto_sla_met": True,
            },
            "key_rotation": {
                "max_key_age_days": 45,
                "automated_rotation_verified": True,
            },
            "vendor_risk": {
                "overdue_tier1_vendors": 0,
                "max_days_since_review": 180,
            },
        },
    }


# =============================================================================
# 1. Domain 1: Cloud IAM & SCP (20 tests: 10 fail + 10 pass)
# =============================================================================
class TestDomain1CloudIamScp(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = make_clean_enterprise_config()

    def test_iam_001_fail_missing_root_deny_scp(self) -> None:
        self.cfg["cloud_iam"]["organizations"]["scps"] = [{"name": "noop", "denies_root_account": False}]
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-001", res.failed_rules)

    def test_iam_001_pass_root_deny_scp_present(self) -> None:
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-001", res.passed_rules)

    def test_iam_002_fail_missing_permissions_boundary(self) -> None:
        self.cfg["cloud_iam"]["roles"][0]["permissions_boundary_arn"] = ""
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-002", res.failed_rules)

    def test_iam_002_pass_permissions_boundary_attached(self) -> None:
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-002", res.passed_rules)

    def test_iam_003_fail_wildcard_admin_policy(self) -> None:
        self.cfg["cloud_iam"]["policies"].append(
            {"name": "bad-admin", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        )
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-003", res.failed_rules)

    def test_iam_003_pass_scoped_policy(self) -> None:
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-003", res.passed_rules)

    def test_iam_004_fail_cross_account_missing_external_id(self) -> None:
        self.cfg["cloud_iam"]["cross_account_trusts"][0]["external_id"] = ""
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-004", res.failed_rules)

    def test_iam_004_pass_cross_account_with_external_id(self) -> None:
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-004", res.passed_rules)

    def test_iam_005_fail_oidc_wildcard_sub(self) -> None:
        self.cfg["cloud_iam"]["oidc_trusts"][0]["sub_claim"] = "repo:ent-corp/*:*"
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-005", res.failed_rules)

    def test_iam_005_pass_oidc_pinned_sub(self) -> None:
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-005", res.passed_rules)

    def test_iam_006_fail_stale_access_key_over_90d(self) -> None:
        self.cfg["cloud_iam"]["access_keys"][0]["age_days"] = 120
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-006", res.failed_rules)

    def test_iam_006_pass_fresh_access_key(self) -> None:
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-006", res.passed_rules)

    def test_iam_007_fail_break_glass_no_alerting(self) -> None:
        self.cfg["cloud_iam"]["break_glass_roles"][0]["realtime_alerting_enabled"] = False
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-007", res.failed_rules)

    def test_iam_007_pass_break_glass_governed(self) -> None:
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-007", res.passed_rules)

    def test_iam_008_fail_unconstrained_passrole(self) -> None:
        self.cfg["cloud_iam"]["policies"].append(
            {"name": "passrole-esc", "Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]}
        )
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-008", res.failed_rules)

    def test_iam_008_pass_constrained_passrole(self) -> None:
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-008", res.passed_rules)

    def test_iam_009_fail_kms_wildcard_principal(self) -> None:
        self.cfg["cloud_iam"]["kms_keys"][0]["policy_statements"] = [
            {"Effect": "Allow", "Principal": "*", "Action": "kms:*"}
        ]
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-009", res.failed_rules)

    def test_iam_009_pass_kms_separated_duties(self) -> None:
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-009", res.passed_rules)

    def test_iam_010_fail_cloudtrail_log_validation_off(self) -> None:
        self.cfg["cloud_iam"]["cloudtrail"]["log_file_validation_enabled"] = False
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-010", res.failed_rules)

    def test_iam_010_pass_cloudtrail_tamper_proof(self) -> None:
        res = iam_mod.audit_cloud_iam_scp(self.cfg)
        self.assertIn("ENT-IAM-010", res.passed_rules)


# =============================================================================
# 2. Domain 2: Kubernetes, SLSA & ArgoCD GitOps (20 tests: 10 fail + 10 pass)
# =============================================================================
class TestDomain2K8sGitOps(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = make_clean_enterprise_config()

    def test_k8s_001_fail_privileged_container(self) -> None:
        self.cfg["k8s_gitops"]["workloads"][0]["privileged"] = True
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-001", res.failed_rules)

    def test_k8s_001_pass_hardened_container(self) -> None:
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-001", res.passed_rules)

    def test_k8s_002_fail_pss_baseline_namespace(self) -> None:
        self.cfg["k8s_gitops"]["namespaces"][0]["pod_security_enforce"] = "baseline"
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-002", res.failed_rules)

    def test_k8s_002_pass_pss_restricted_namespace(self) -> None:
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-002", res.passed_rules)

    def test_k8s_003_fail_missing_network_policy(self) -> None:
        self.cfg["k8s_gitops"]["namespaces"][0]["default_deny_network_policy"] = False
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-003", res.failed_rules)

    def test_k8s_003_pass_default_deny_network_policy(self) -> None:
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-003", res.passed_rules)

    def test_k8s_004_fail_persistent_cluster_admin_binding(self) -> None:
        self.cfg["k8s_gitops"]["rbac_bindings"][0]["jit_break_glass_only"] = False
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-004", res.failed_rules)

    def test_k8s_004_pass_jit_break_glass_binding(self) -> None:
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-004", res.passed_rules)

    def test_k8s_005_fail_argocd_default_project(self) -> None:
        self.cfg["k8s_gitops"]["argocd"]["applications"][0]["project"] = "default"
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-005", res.failed_rules)

    def test_k8s_005_pass_argocd_scoped_project(self) -> None:
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-005", res.passed_rules)

    def test_k8s_006_fail_argocd_wildcard_source_repos(self) -> None:
        self.cfg["k8s_gitops"]["argocd"]["app_projects"][0]["source_repos"] = ["*"]
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-006", res.failed_rules)

    def test_k8s_006_pass_argocd_pinned_source_repos(self) -> None:
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-006", res.passed_rules)

    def test_k8s_007_fail_mutable_latest_tag_unverified(self) -> None:
        self.cfg["k8s_gitops"]["workloads"][0]["image"] = "registry.internal/api:latest"
        self.cfg["k8s_gitops"]["workloads"][0]["cosign_verified"] = False
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-007", res.failed_rules)

    def test_k8s_007_pass_cosign_digest_pinned(self) -> None:
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-007", res.passed_rules)

    def test_k8s_008_fail_privileged_dind_runner(self) -> None:
        self.cfg["k8s_gitops"]["ci_cd"]["runners"][0]["privileged_dind"] = True
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-008", res.failed_rules)

    def test_k8s_008_pass_rootless_buildkit_runner(self) -> None:
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-008", res.passed_rules)

    def test_k8s_009_fail_slsa_level_below_3(self) -> None:
        self.cfg["k8s_gitops"]["ci_cd"]["slsa_verified_level"] = 1
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-009", res.failed_rules)

    def test_k8s_009_pass_slsa_level_3_enforced(self) -> None:
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-009", res.passed_rules)

    def test_k8s_010_fail_unrestricted_egress_or_plaintext_secret(self) -> None:
        self.cfg["k8s_gitops"]["workloads"][0]["plaintext_secret_env"] = True
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-010", res.failed_rules)

    def test_k8s_010_pass_restricted_egress_and_csi_secrets(self) -> None:
        res = k8s_mod.audit_k8s_gitops(self.cfg)
        self.assertIn("ENT-K8S-010", res.passed_rules)


# =============================================================================
# 3. Domain 3: Multi-Tenant Database & Lakehouse (20 tests: 10 fail + 10 pass)
# =============================================================================
class TestDomain3LakehouseDb(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = make_clean_enterprise_config()

    def test_data_001_fail_service_accountadmin_grant(self) -> None:
        self.cfg["lakehouse_db"]["privileged_grants"].append(
            {"principal": "tableau-bi-svc", "role": "ACCOUNTADMIN", "principal_type": "bi_tool"}
        )
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-001", res.failed_rules)

    def test_data_001_pass_two_breakglass_admins(self) -> None:
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-001", res.passed_rules)

    def test_data_002_fail_pii_missing_ddm(self) -> None:
        self.cfg["lakehouse_db"]["tables"][0]["dynamic_data_masking_enabled"] = False
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-002", res.failed_rules)

    def test_data_002_pass_pii_masked_with_ddm(self) -> None:
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-002", res.passed_rules)

    def test_data_003_fail_multi_tenant_missing_rls(self) -> None:
        self.cfg["lakehouse_db"]["tables"][0]["row_level_security_enabled"] = False
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-003", res.failed_rules)

    def test_data_003_pass_multi_tenant_rls_enforced(self) -> None:
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-003", res.passed_rules)

    def test_data_004_fail_missing_cmk_trisecret(self) -> None:
        self.cfg["lakehouse_db"]["encryption"] = {"cmk_enabled": False, "tri_secret_secure": False}
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-004", res.failed_rules)

    def test_data_004_pass_cmk_enabled(self) -> None:
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-004", res.passed_rules)

    def test_data_005_fail_public_exposure_no_privatelink(self) -> None:
        self.cfg["lakehouse_db"]["network"]["public_access_enabled"] = True
        self.cfg["lakehouse_db"]["network"]["privatelink_enabled"] = False
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-005", res.failed_rules)

    def test_data_005_pass_privatelink_and_network_policy(self) -> None:
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-005", res.passed_rules)

    def test_data_006_fail_legacy_dbfs_enabled(self) -> None:
        self.cfg["lakehouse_db"]["storage"]["legacy_dbfs_enabled"] = True
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-006", res.failed_rules)

    def test_data_006_pass_unity_catalog_governed_storage(self) -> None:
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-006", res.passed_rules)

    def test_data_007_fail_mutable_backup_short_timetravel(self) -> None:
        self.cfg["lakehouse_db"]["backup"] = {"immutable_worm_enabled": False, "time_travel_days": 1}
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-007", res.failed_rules)

    def test_data_007_pass_immutable_worm_and_30d_timetravel(self) -> None:
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-007", res.passed_rules)

    def test_data_008_fail_delta_sharing_permanent_token(self) -> None:
        self.cfg["lakehouse_db"]["delta_sharing_recipients"][0]["token_never_expires"] = True
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-008", res.failed_rules)

    def test_data_008_pass_delta_sharing_short_ttl_token(self) -> None:
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-008", res.passed_rules)

    def test_data_009_fail_plaintext_or_tls12_db(self) -> None:
        self.cfg["lakehouse_db"]["transport"]["min_tls_version"] = "1.2"
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-009", res.failed_rules)

    def test_data_009_pass_tls13_strict_db(self) -> None:
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-009", res.passed_rules)

    def test_data_010_fail_access_history_short_retention(self) -> None:
        self.cfg["lakehouse_db"]["audit_logging"]["retention_days"] = 30
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-010", res.failed_rules)

    def test_data_010_pass_access_history_365d(self) -> None:
        res = data_mod.audit_lakehouse_db(self.cfg)
        self.assertIn("ENT-DATA-010", res.passed_rules)


# =============================================================================
# 4. Domain 4: Edge WAF, Zero Trust & API Shield (20 tests: 10 fail + 10 pass)
# =============================================================================
class TestDomain4EdgeWafZeroTrust(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = make_clean_enterprise_config()

    def test_edge_001_fail_flexible_tls(self) -> None:
        self.cfg["edge_waf_zerotrust"]["tls"]["mode"] = "flexible"
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-001", res.failed_rules)

    def test_edge_001_pass_full_strict_tls13(self) -> None:
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-001", res.passed_rules)

    def test_edge_002_fail_missing_hsts_preload(self) -> None:
        self.cfg["edge_waf_zerotrust"]["hsts"]["preload"] = False
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-002", res.failed_rules)

    def test_edge_002_pass_hsts_preload_enabled(self) -> None:
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-002", res.passed_rules)

    def test_edge_003_fail_waf_log_only(self) -> None:
        self.cfg["edge_waf_zerotrust"]["waf"]["action"] = "log"
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-003", res.failed_rules)

    def test_edge_003_pass_waf_owasp_blocking(self) -> None:
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-003", res.passed_rules)

    def test_edge_004_fail_missing_auth_rate_limit(self) -> None:
        self.cfg["edge_waf_zerotrust"]["rate_limiting"]["auth_routes_protected"] = False
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-004", res.failed_rules)

    def test_edge_004_pass_rate_limiting_active(self) -> None:
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-004", res.passed_rules)

    def test_edge_005_fail_direct_origin_ip_exposed(self) -> None:
        self.cfg["edge_waf_zerotrust"]["origin"]["public_ip_exposed"] = True
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-005", res.failed_rules)

    def test_edge_005_pass_outbound_tunnel_cloaking(self) -> None:
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-005", res.passed_rules)

    def test_edge_006_fail_zta_missing_jwt_verification(self) -> None:
        self.cfg["edge_waf_zerotrust"]["zero_trust_access"]["origin_jwt_verification"] = False
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-006", res.failed_rules)

    def test_edge_006_pass_zta_sso_mtls_jwt(self) -> None:
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-006", res.passed_rules)

    def test_edge_007_fail_missing_dnssec(self) -> None:
        self.cfg["edge_waf_zerotrust"]["dns"]["dnssec_enabled"] = False
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-007", res.failed_rules)

    def test_edge_007_pass_dnssec_and_caa(self) -> None:
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-007", res.passed_rules)

    def test_edge_008_fail_api_shield_disabled(self) -> None:
        self.cfg["edge_waf_zerotrust"]["api_shield"]["schema_validation_enabled"] = False
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-008", res.failed_rules)

    def test_edge_008_pass_api_shield_blocking(self) -> None:
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-008", res.passed_rules)

    def test_edge_009_fail_service_mesh_permissive(self) -> None:
        self.cfg["edge_waf_zerotrust"]["service_mesh"]["mtls_mode"] = "PERMISSIVE"
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-009", res.failed_rules)

    def test_edge_009_pass_service_mesh_strict(self) -> None:
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-009", res.passed_rules)

    def test_edge_010_fail_edge_logs_unscrubbed_pii(self) -> None:
        self.cfg["edge_waf_zerotrust"]["edge_logging"]["pii_redaction_enabled"] = False
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-010", res.failed_rules)

    def test_edge_010_pass_edge_logs_scrubbed(self) -> None:
        res = edge_mod.audit_edge_waf_zerotrust(self.cfg)
        self.assertIn("ENT-EDGE-010", res.passed_rules)


# =============================================================================
# 5. Domain 5: AI Agent, LLM & MCP Security Boundary (20 tests: 10 fail + 10 pass)
# =============================================================================
class TestDomain5AiAgentBoundary(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = make_clean_enterprise_config()

    def test_ai_001_fail_mcp_arbitrary_shell(self) -> None:
        self.cfg["ai_agent_boundary"]["mcp_servers"][0]["allowed_tools"] = ["bash", "search_docs"]
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-001", res.failed_rules)

    def test_ai_001_pass_mcp_allowlist_safe_tools(self) -> None:
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-001", res.passed_rules)

    def test_ai_002_fail_egress_wildcard_domain(self) -> None:
        self.cfg["ai_agent_boundary"]["egress_control"]["allowed_domains"] = ["*"]
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-002", res.failed_rules)

    def test_ai_002_pass_egress_strict_allowlist(self) -> None:
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-002", res.passed_rules)

    def test_ai_003_fail_rag_no_prompt_injection_firewall(self) -> None:
        self.cfg["ai_agent_boundary"]["rag_pipeline"]["prompt_injection_firewall"] = False
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-003", res.failed_rules)

    def test_ai_003_pass_rag_firewall_and_isolation(self) -> None:
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-003", res.passed_rules)

    def test_ai_004_fail_missing_hitl_write_gate(self) -> None:
        self.cfg["ai_agent_boundary"]["hitl_governance"]["require_approval_for_writes"] = False
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-004", res.failed_rules)

    def test_ai_004_pass_hitl_write_delete_enforced(self) -> None:
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-004", res.passed_rules)

    def test_ai_005_fail_static_admin_agent_key(self) -> None:
        self.cfg["ai_agent_boundary"]["credentials"]["uses_static_admin_key"] = True
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-005", res.failed_rules)

    def test_ai_005_pass_ephemeral_300s_token(self) -> None:
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-005", res.passed_rules)

    def test_ai_006_fail_output_dlp_disabled(self) -> None:
        self.cfg["ai_agent_boundary"]["output_dlp"]["secret_redaction_enabled"] = False
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-006", res.failed_rules)

    def test_ai_006_pass_output_dlp_enforced(self) -> None:
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-006", res.passed_rules)

    def test_ai_007_fail_unpinned_latest_model(self) -> None:
        self.cfg["ai_agent_boundary"]["models"][0]["version"] = "latest"
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-007", res.failed_rules)

    def test_ai_007_pass_pinned_sha256_model(self) -> None:
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-007", res.passed_rules)

    def test_ai_008_fail_mutable_tool_audit_log(self) -> None:
        self.cfg["ai_agent_boundary"]["tool_audit_logging"]["immutable_worm"] = False
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-008", res.failed_rules)

    def test_ai_008_pass_immutable_tool_audit_log(self) -> None:
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-008", res.passed_rules)

    def test_ai_009_fail_unbounded_recursive_steps(self) -> None:
        self.cfg["ai_agent_boundary"]["execution_limits"]["max_recursive_steps"] = 100
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-009", res.failed_rules)

    def test_ai_009_pass_circuit_breaker_bounded(self) -> None:
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-009", res.passed_rules)

    def test_ai_010_fail_eu_ai_act_missing_kill_switch(self) -> None:
        self.cfg["ai_agent_boundary"]["eu_ai_act"]["human_override_kill_switch"] = False
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-010", res.failed_rules)

    def test_ai_010_pass_eu_ai_act_controls_complete(self) -> None:
        res = ai_mod.audit_ai_agent_boundary(self.cfg)
        self.assertIn("ENT-AI-010", res.passed_rules)


# =============================================================================
# 6. Domain 6: Five-Framework Compliance Evidence (20 tests: 10 fail + 10 pass)
# =============================================================================
class TestDomain6ComplianceEvidence(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = make_clean_enterprise_config()

    def test_comp_001_fail_untracked_prod_changes(self) -> None:
        self.cfg["compliance_evidence"]["change_management"]["untracked_prod_changes"] = 2
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-001", res.failed_rules)

    def test_comp_001_pass_peer_reviewed_changes(self) -> None:
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-001", res.passed_rules)

    def test_comp_002_fail_invalid_sha256_anchor(self) -> None:
        self.cfg["compliance_evidence"]["evidence_anchoring"]["manifest_sha256"] = "not-a-hash"
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-002", res.failed_rules)

    def test_comp_002_pass_worm_sha256_anchor(self) -> None:
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-002", res.passed_rules)

    def test_comp_003_fail_access_review_overdue(self) -> None:
        self.cfg["compliance_evidence"]["access_reviews"]["days_since_last_review"] = 120
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-003", res.failed_rules)

    def test_comp_003_pass_quarterly_access_review(self) -> None:
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-003", res.passed_rules)

    def test_comp_004_fail_overdue_critical_cve(self) -> None:
        self.cfg["compliance_evidence"]["vulnerability_sla"]["overdue_critical_cves"] = 1
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-004", res.failed_rules)

    def test_comp_004_pass_pentest_and_zero_overdue_cves(self) -> None:
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-004", res.passed_rules)

    def test_comp_005_fail_hipaa_baa_missing(self) -> None:
        self.cfg["compliance_evidence"]["hipaa_evidence"]["baa_executed"] = False
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-005", res.failed_rules)

    def test_comp_005_pass_hipaa_baa_and_encryption(self) -> None:
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-005", res.passed_rules)

    def test_comp_006_fail_pci4_asv_scan_overdue(self) -> None:
        self.cfg["compliance_evidence"]["pci_dss_4_0"]["days_since_asv_scan"] = 110
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-006", res.failed_rules)

    def test_comp_006_pass_pci4_cde_and_asv(self) -> None:
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-006", res.passed_rules)

    def test_comp_007_fail_eu_ai_act_art14_missing(self) -> None:
        self.cfg["compliance_evidence"]["eu_ai_act_package"]["art14_human_oversight"] = False
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-007", res.failed_rules)

    def test_comp_007_pass_eu_ai_act_full_package(self) -> None:
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-007", res.passed_rules)

    def test_comp_008_fail_dr_drill_stale(self) -> None:
        self.cfg["compliance_evidence"]["disaster_recovery"]["days_since_last_drill"] = 240
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-008", res.failed_rules)

    def test_comp_008_pass_dr_drill_within_180d(self) -> None:
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-008", res.passed_rules)

    def test_comp_009_fail_key_rotation_exceeds_90d(self) -> None:
        self.cfg["compliance_evidence"]["key_rotation"]["max_key_age_days"] = 180
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-009", res.failed_rules)

    def test_comp_009_pass_key_rotation_within_90d(self) -> None:
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-009", res.passed_rules)

    def test_comp_010_fail_vendor_risk_overdue(self) -> None:
        self.cfg["compliance_evidence"]["vendor_risk"]["overdue_tier1_vendors"] = 3
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-010", res.failed_rules)

    def test_comp_010_pass_vendor_risk_current(self) -> None:
        res = comp_mod.audit_compliance_evidence(self.cfg)
        self.assertIn("ENT-COMP-010", res.passed_rules)


# =============================================================================
# 7. Cross-Domain Enterprise Kill-Chains (16 tests: 8 triggered + 8 clean)
# =============================================================================
class TestCrossDomainKillChains(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = make_clean_enterprise_config()

    def test_kc_001_triggered_edge_to_lakehouse(self) -> None:
        self.cfg["edge_waf_zerotrust"]["origin"]["public_ip_exposed"] = True
        self.cfg["lakehouse_db"]["network"]["public_access_enabled"] = True
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertIn("ENT-KC-001", out["kill_chains_triggered"])

    def test_kc_001_not_triggered_when_only_edge_fails(self) -> None:
        self.cfg["edge_waf_zerotrust"]["origin"]["public_ip_exposed"] = True
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertNotIn("ENT-KC-001", out["kill_chains_triggered"])

    def test_kc_002_triggered_gitops_to_iam_admin(self) -> None:
        self.cfg["k8s_gitops"]["argocd"]["app_projects"][0]["source_repos"] = ["*"]
        self.cfg["cloud_iam"]["oidc_trusts"][0]["sub_claim"] = "*"
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertIn("ENT-KC-002", out["kill_chains_triggered"])

    def test_kc_002_not_triggered_when_iam_clean(self) -> None:
        self.cfg["k8s_gitops"]["argocd"]["app_projects"][0]["source_repos"] = ["*"]
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertNotIn("ENT-KC-002", out["kill_chains_triggered"])

    def test_kc_003_triggered_ai_agent_to_pii_exfil(self) -> None:
        self.cfg["ai_agent_boundary"]["rag_pipeline"]["prompt_injection_firewall"] = False
        self.cfg["lakehouse_db"]["tables"][0]["dynamic_data_masking_enabled"] = False
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertIn("ENT-KC-003", out["kill_chains_triggered"])

    def test_kc_003_not_triggered_when_pii_masked(self) -> None:
        self.cfg["ai_agent_boundary"]["rag_pipeline"]["prompt_injection_firewall"] = False
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertNotIn("ENT-KC-003", out["kill_chains_triggered"])

    def test_kc_004_triggered_k8s_to_kms_exfil(self) -> None:
        self.cfg["k8s_gitops"]["workloads"][0]["privileged"] = True
        self.cfg["cloud_iam"]["kms_keys"][0]["allows_kms_wildcard_principal"] = True
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertIn("ENT-KC-004", out["kill_chains_triggered"])

    def test_kc_004_not_triggered_when_kms_clean(self) -> None:
        self.cfg["k8s_gitops"]["workloads"][0]["privileged"] = True
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertNotIn("ENT-KC-004", out["kill_chains_triggered"])

    def test_kc_005_triggered_no_scp_to_shadow_ai(self) -> None:
        self.cfg["cloud_iam"]["organizations"]["scp_enabled"] = False
        self.cfg["ai_agent_boundary"]["models"][0]["version"] = "latest"
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertIn("ENT-KC-005", out["kill_chains_triggered"])

    def test_kc_005_not_triggered_when_scp_enforced(self) -> None:
        self.cfg["ai_agent_boundary"]["models"][0]["version"] = "latest"
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertNotIn("ENT-KC-005", out["kill_chains_triggered"])

    def test_kc_006_triggered_unmasked_to_hipaa_breach(self) -> None:
        self.cfg["lakehouse_db"]["tables"][0]["dynamic_data_masking_enabled"] = False
        self.cfg["compliance_evidence"]["hipaa_evidence"]["baa_executed"] = False
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertIn("ENT-KC-006", out["kill_chains_triggered"])

    def test_kc_006_not_triggered_when_hipaa_and_audit_clean(self) -> None:
        self.cfg["lakehouse_db"]["tables"][0]["dynamic_data_masking_enabled"] = False
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertNotIn("ENT-KC-006", out["kill_chains_triggered"])

    def test_kc_007_triggered_waf_off_to_pci4_cde(self) -> None:
        self.cfg["edge_waf_zerotrust"]["waf"]["managed_owasp_enabled"] = False
        self.cfg["compliance_evidence"]["pci_dss_4_0"]["cde_segmentation_verified"] = False
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertIn("ENT-KC-007", out["kill_chains_triggered"])

    def test_kc_007_not_triggered_when_pci4_clean(self) -> None:
        self.cfg["edge_waf_zerotrust"]["waf"]["managed_owasp_enabled"] = False
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertNotIn("ENT-KC-007", out["kill_chains_triggered"])

    def test_kc_008_triggered_drift_to_eu_ai_act(self) -> None:
        self.cfg["ai_agent_boundary"]["eu_ai_act"]["human_override_kill_switch"] = False
        self.cfg["compliance_evidence"]["eu_ai_act_package"]["art14_human_oversight"] = False
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertIn("ENT-KC-008", out["kill_chains_triggered"])

    def test_kc_008_not_triggered_when_compliance_clean(self) -> None:
        self.cfg["ai_agent_boundary"]["eu_ai_act"]["human_override_kill_switch"] = False
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertNotIn("ENT-KC-008", out["kill_chains_triggered"])


# =============================================================================
# 8. Five International Compliance Frameworks Coverage & Mapping (20 tests)
# =============================================================================
class TestFiveFrameworkComplianceMapping(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = make_clean_enterprise_config()
        self.domain_rules = gate_mod.get_all_domain_rules()
        self.kc_rules = [kc.rule for kc in gate_mod.KILL_CHAIN_SPECS]

    def test_all_60_domain_rules_map_to_soc2(self) -> None:
        self.assertEqual(len(self.domain_rules), 60)
        for rule in self.domain_rules:
            self.assertIn("SOC2_Type_II", rule.frameworks)
            self.assertGreater(len(rule.frameworks["SOC2_Type_II"]), 0)

    def test_all_60_domain_rules_map_to_iso27001(self) -> None:
        for rule in self.domain_rules:
            self.assertIn("ISO_27001_2022", rule.frameworks)
            self.assertGreater(len(rule.frameworks["ISO_27001_2022"]), 0)

    def test_all_60_domain_rules_map_to_hipaa(self) -> None:
        for rule in self.domain_rules:
            self.assertIn("HIPAA", rule.frameworks)
            self.assertGreater(len(rule.frameworks["HIPAA"]), 0)

    def test_all_60_domain_rules_map_to_pcidss4(self) -> None:
        for rule in self.domain_rules:
            self.assertIn("PCI_DSS_4_0", rule.frameworks)
            self.assertGreater(len(rule.frameworks["PCI_DSS_4_0"]), 0)

    def test_all_60_domain_rules_map_to_eu_ai_act(self) -> None:
        for rule in self.domain_rules:
            self.assertIn("EU_AI_Act", rule.frameworks)
            self.assertGreater(len(rule.frameworks["EU_AI_Act"]), 0)

    def test_all_8_kill_chains_map_to_soc2(self) -> None:
        self.assertEqual(len(self.kc_rules), 8)
        for rule in self.kc_rules:
            self.assertIn("SOC2_Type_II", rule.frameworks)

    def test_all_8_kill_chains_map_to_iso27001(self) -> None:
        for rule in self.kc_rules:
            self.assertIn("ISO_27001_2022", rule.frameworks)

    def test_all_8_kill_chains_map_to_hipaa(self) -> None:
        for rule in self.kc_rules:
            self.assertIn("HIPAA", rule.frameworks)

    def test_all_8_kill_chains_map_to_pcidss4(self) -> None:
        for rule in self.kc_rules:
            self.assertIn("PCI_DSS_4_0", rule.frameworks)

    def test_all_8_kill_chains_map_to_eu_ai_act(self) -> None:
        for rule in self.kc_rules:
            self.assertIn("EU_AI_Act", rule.frameworks)

    def test_clean_posture_soc2_100_percent(self) -> None:
        fw = gate_mod.run_unified_audit(self.cfg)["summary"]["framework_summary"]["SOC2_Type_II"]
        self.assertEqual(fw["compliance_percentage"], 100.0)
        self.assertEqual(fw["status"], "COMPLIANT")

    def test_clean_posture_iso27001_100_percent(self) -> None:
        fw = gate_mod.run_unified_audit(self.cfg)["summary"]["framework_summary"]["ISO_27001_2022"]
        self.assertEqual(fw["compliance_percentage"], 100.0)
        self.assertEqual(fw["status"], "COMPLIANT")

    def test_clean_posture_hipaa_100_percent(self) -> None:
        fw = gate_mod.run_unified_audit(self.cfg)["summary"]["framework_summary"]["HIPAA"]
        self.assertEqual(fw["compliance_percentage"], 100.0)
        self.assertEqual(fw["status"], "COMPLIANT")

    def test_clean_posture_pcidss4_100_percent(self) -> None:
        fw = gate_mod.run_unified_audit(self.cfg)["summary"]["framework_summary"]["PCI_DSS_4_0"]
        self.assertEqual(fw["compliance_percentage"], 100.0)
        self.assertEqual(fw["status"], "COMPLIANT")

    def test_clean_posture_eu_ai_act_100_percent(self) -> None:
        fw = gate_mod.run_unified_audit(self.cfg)["summary"]["framework_summary"]["EU_AI_Act"]
        self.assertEqual(fw["compliance_percentage"], 100.0)
        self.assertEqual(fw["status"], "COMPLIANT")

    def test_noncompliant_soc2_decrements_score(self) -> None:
        self.cfg["compliance_evidence"]["change_management"]["untracked_prod_changes"] = 5
        fw = gate_mod.run_unified_audit(self.cfg)["summary"]["framework_summary"]["SOC2_Type_II"]
        self.assertEqual(fw["status"], "NON_COMPLIANT")
        self.assertIn("ENT-COMP-001", fw["failed_rules"])

    def test_noncompliant_iso27001_decrements_score(self) -> None:
        self.cfg["cloud_iam"]["cloudtrail"]["kms_encrypted"] = False
        fw = gate_mod.run_unified_audit(self.cfg)["summary"]["framework_summary"]["ISO_27001_2022"]
        self.assertEqual(fw["status"], "NON_COMPLIANT")
        self.assertIn("ENT-IAM-010", fw["failed_rules"])

    def test_noncompliant_hipaa_decrements_score(self) -> None:
        self.cfg["compliance_evidence"]["hipaa_evidence"]["baa_executed"] = False
        fw = gate_mod.run_unified_audit(self.cfg)["summary"]["framework_summary"]["HIPAA"]
        self.assertEqual(fw["status"], "NON_COMPLIANT")
        self.assertIn("ENT-COMP-005", fw["failed_rules"])

    def test_noncompliant_pcidss4_decrements_score(self) -> None:
        self.cfg["compliance_evidence"]["pci_dss_4_0"]["quarterly_asv_scan_passed"] = False
        fw = gate_mod.run_unified_audit(self.cfg)["summary"]["framework_summary"]["PCI_DSS_4_0"]
        self.assertEqual(fw["status"], "NON_COMPLIANT")
        self.assertIn("ENT-COMP-006", fw["failed_rules"])

    def test_noncompliant_eu_ai_act_decrements_score(self) -> None:
        self.cfg["compliance_evidence"]["eu_ai_act_package"]["art9_risk_management"] = False
        fw = gate_mod.run_unified_audit(self.cfg)["summary"]["framework_summary"]["EU_AI_Act"]
        self.assertEqual(fw["status"], "NON_COMPLIANT")
        self.assertIn("ENT-COMP-007", fw["failed_rules"])


# =============================================================================
# 9. SARIF 2.1.0 Schema, Determinism & Risk Scoring (20 tests)
# =============================================================================
class TestSarif210AndDeterminism(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = make_clean_enterprise_config()

    def test_sarif_schema_uri_present(self) -> None:
        sarif = gate_mod.run_unified_audit(self.cfg)["sarif"]
        self.assertEqual(sarif["$schema"], core_mod.SARIF_SCHEMA_URI)

    def test_sarif_version_2_1_0(self) -> None:
        sarif = gate_mod.run_unified_audit(self.cfg)["sarif"]
        self.assertEqual(sarif["version"], "2.1.0")

    def test_sarif_single_run_structure(self) -> None:
        sarif = gate_mod.run_unified_audit(self.cfg)["sarif"]
        self.assertEqual(len(sarif["runs"]), 1)

    def test_sarif_driver_metadata(self) -> None:
        driver = gate_mod.run_unified_audit(self.cfg)["sarif"]["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], core_mod.ENGINE_NAME)
        self.assertEqual(driver["version"], core_mod.ENGINE_VERSION)

    def test_sarif_contains_all_68_rules(self) -> None:
        rules = gate_mod.run_unified_audit(self.cfg)["sarif"]["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 68)

    def test_sarif_rule_ids_are_unique(self) -> None:
        rules = gate_mod.run_unified_audit(self.cfg)["sarif"]["runs"][0]["tool"]["driver"]["rules"]
        ids = [r["id"] for r in rules]
        self.assertEqual(len(ids), len(set(ids)))

    def test_sarif_rule_tags_include_frameworks_and_cwe(self) -> None:
        rules = gate_mod.run_unified_audit(self.cfg)["sarif"]["runs"][0]["tool"]["driver"]["rules"]
        for r in rules:
            tags = r["properties"]["tags"]
            self.assertTrue(any(t.startswith("CWE-") for t in tags))
            self.assertIn("SOC2_Type_II", tags)
            self.assertIn("EU_AI_Act", tags)

    def test_sarif_results_reference_valid_driver_rules(self) -> None:
        self.cfg["cloud_iam"]["organizations"]["scp_enabled"] = False
        self.cfg["edge_waf_zerotrust"]["hsts"]["preload"] = False
        sarif = gate_mod.run_unified_audit(self.cfg)["sarif"]
        valid_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
        for res in sarif["runs"][0]["results"]:
            self.assertIn(res["ruleId"], valid_ids)

    def test_sarif_level_mapping_error_vs_warning(self) -> None:
        self.cfg["cloud_iam"]["organizations"]["scp_enabled"] = False
        self.cfg["edge_waf_zerotrust"]["hsts"]["preload"] = False
        results = gate_mod.run_unified_audit(self.cfg)["sarif"]["runs"][0]["results"]
        by_id = {r["ruleId"]: r["level"] for r in results}
        self.assertEqual(by_id["ENT-IAM-001"], "error")
        self.assertEqual(by_id["ENT-EDGE-002"], "warning")

    def test_sarif_result_locations_populated(self) -> None:
        self.cfg["cloud_iam"]["organizations"]["scp_enabled"] = False
        res = gate_mod.run_unified_audit(self.cfg)["sarif"]["runs"][0]["results"][0]
        self.assertIn("physicalLocation", res["locations"][0])
        self.assertIn("logicalLocations", res["locations"][0])

    def test_sarif_partial_fingerprint_is_64_hex_sha256(self) -> None:
        self.cfg["cloud_iam"]["organizations"]["scp_enabled"] = False
        res = gate_mod.run_unified_audit(self.cfg)["sarif"]["runs"][0]["results"][0]
        fp = res["partialFingerprints"]["evidenceSha256"]
        self.assertRegex(fp, r"^[0-9a-f]{64}$")

    def test_fingerprint_deterministic_across_repeated_runs(self) -> None:
        self.cfg["ai_agent_boundary"]["output_dlp"]["pii_redaction_enabled"] = False
        fp1 = gate_mod.run_unified_audit(self.cfg)["sarif"]["runs"][0]["results"][0]["partialFingerprints"]["evidenceSha256"]
        fp2 = gate_mod.run_unified_audit(self.cfg)["sarif"]["runs"][0]["results"][0]["partialFingerprints"]["evidenceSha256"]
        self.assertEqual(fp1, fp2)

    def test_bundle_sha256_deterministic_under_dict_key_reorder(self) -> None:
        cfg_reordered = {k: self.cfg[k] for k in reversed(list(self.cfg.keys()))}
        h1 = gate_mod.run_unified_audit(self.cfg)["summary"]["evidence_bundle_sha256"]
        h2 = gate_mod.run_unified_audit(cfg_reordered)["summary"]["evidence_bundle_sha256"]
        self.assertEqual(h1, h2)
        self.assertRegex(h1, r"^[0-9a-f]{64}$")

    def test_risk_score_zero_on_clean_config(self) -> None:
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertEqual(out["risk_score"], 0)

    def test_risk_score_capped_at_100(self) -> None:
        bad = {}
        out = gate_mod.run_unified_audit(bad)["summary"]
        self.assertLessEqual(out["risk_score"], 100)
        self.assertGreater(out["risk_score"], 50)

    def test_risk_score_exact_weighted_sum(self) -> None:
        self.cfg["edge_waf_zerotrust"]["hsts"]["preload"] = False  # MEDIUM = 4
        self.cfg["edge_waf_zerotrust"]["dns"]["dnssec_enabled"] = False  # MEDIUM = 4
        out = gate_mod.run_unified_audit(self.cfg)["summary"]
        self.assertEqual(out["risk_score"], 8)

    def test_posture_transitions_pass_conditional_blocked(self) -> None:
        self.assertEqual(gate_mod.run_unified_audit(self.cfg)["summary"]["compliance_posture"], "PASS")
        self.cfg["edge_waf_zerotrust"]["hsts"]["preload"] = False
        self.assertEqual(gate_mod.run_unified_audit(self.cfg)["summary"]["compliance_posture"], "CONDITIONAL")
        self.cfg["cloud_iam"]["organizations"]["scp_enabled"] = False
        self.assertEqual(gate_mod.run_unified_audit(self.cfg)["summary"]["compliance_posture"], "BLOCKED")

    def test_sarif_invocations_exit_code_reflects_posture(self) -> None:
        inv_pass = gate_mod.run_unified_audit(self.cfg)["sarif"]["runs"][0]["invocations"][0]
        self.assertEqual(inv_pass["exitCode"], 0)
        self.cfg["cloud_iam"]["organizations"]["scp_enabled"] = False
        inv_block = gate_mod.run_unified_audit(self.cfg)["sarif"]["runs"][0]["invocations"][0]
        self.assertEqual(inv_block["exitCode"], 2)

    def test_sarif_json_roundtrip_fidelity(self) -> None:
        sarif = gate_mod.run_unified_audit(self.cfg)["sarif"]
        dumped = json.dumps(sarif, sort_keys=True)
        reloaded = json.loads(dumped)
        self.assertEqual(sarif, reloaded)

    def test_kill_chain_sarif_result_contains_source_and_target_evidence(self) -> None:
        self.cfg["edge_waf_zerotrust"]["waf"]["managed_owasp_enabled"] = False
        self.cfg["compliance_evidence"]["pci_dss_4_0"]["cde_segmentation_verified"] = False
        results = gate_mod.run_unified_audit(self.cfg)["sarif"]["runs"][0]["results"]
        kc_res = [r for r in results if r["ruleId"] == "ENT-KC-007"]
        self.assertEqual(len(kc_res), 1)
        ev = kc_res[0]["properties"]["evidence"]
        self.assertIn("ENT-EDGE-003", ev["matched_sources"])
        self.assertIn("ENT-COMP-006", ev["matched_targets"])


# =============================================================================
# 10. Edge Cases, Malformed, Empty & Mixed Configs (32 tests)
# =============================================================================
class TestEdgeCasesMalformedMixedConfigs(unittest.TestCase):
    def test_empty_dict_domain1_iam(self) -> None:
        res = iam_mod.audit_cloud_iam_scp({})
        self.assertIn("ENT-IAM-001", res.failed_rules)
        self.assertIn("ENT-IAM-010", res.failed_rules)

    def test_empty_dict_domain2_k8s(self) -> None:
        res = k8s_mod.audit_k8s_gitops({})
        self.assertIn("ENT-K8S-009", res.failed_rules)

    def test_empty_dict_domain3_lakehouse(self) -> None:
        res = data_mod.audit_lakehouse_db({})
        self.assertIn("ENT-DATA-004", res.failed_rules)
        self.assertIn("ENT-DATA-005", res.failed_rules)

    def test_empty_dict_domain4_edge(self) -> None:
        res = edge_mod.audit_edge_waf_zerotrust({})
        self.assertEqual(len(res.failed_rules), 10)

    def test_empty_dict_domain5_ai(self) -> None:
        res = ai_mod.audit_ai_agent_boundary({})
        self.assertIn("ENT-AI-002", res.failed_rules)
        self.assertIn("ENT-AI-010", res.failed_rules)

    def test_empty_dict_domain6_compliance(self) -> None:
        res = comp_mod.audit_compliance_evidence({})
        self.assertEqual(len(res.failed_rules), 10)

    def test_empty_dict_unified_gate_blocked(self) -> None:
        out = gate_mod.run_unified_audit({})["summary"]
        self.assertEqual(out["compliance_posture"], "BLOCKED")
        self.assertGreater(out["kill_chains_triggered_count"], 0)

    def test_malformed_json_file_raises_decode_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.json"
            p.write_text("{broken json", encoding="utf-8")
            with self.assertRaises(json.JSONDecodeError):
                core_mod.load_config_file(p)

    def test_malformed_json_cli_returns_1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.json"
            p.write_text("{broken json", encoding="utf-8")
            rc = gate_mod.main(["--target", str(p)])
            self.assertEqual(rc, 1)

    def test_missing_file_raises_file_not_found(self) -> None:
        with self.assertRaises(FileNotFoundError):
            core_mod.load_config_file(Path("/nonexistent/path/book200_missing.json"))

    def test_missing_file_unified_loader_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            gate_mod.load_unified_target(Path("/nonexistent/path/book200_missing_dir"))

    def test_top_level_json_array_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "arr.json"
            p.write_text("[1, 2, 3]", encoding="utf-8")
            with self.assertRaises(ValueError):
                core_mod.load_config_file(p)

    def test_empty_file_loads_as_empty_dict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "empty.json"
            p.write_text("   \n", encoding="utf-8")
            data, uri = core_mod.load_config_file(p)
            self.assertEqual(data, {})
            self.assertEqual(uri, "empty.json")

    def test_kv_fallback_parses_booleans(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "edge.conf"
            p.write_text("dnssec_enabled: true\ncaa_records_present: false\n", encoding="utf-8")
            data, _ = core_mod.load_config_file(p)
            self.assertIs(data["dnssec_enabled"], True)
            self.assertIs(data["caa_records_present"], False)

    def test_kv_fallback_parses_integers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "limits.conf"
            p.write_text("max_age = 31536000\n", encoding="utf-8")
            data, _ = core_mod.load_config_file(p)
            self.assertEqual(data["max_age"], 31536000)

    def test_kv_fallback_parses_floats(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "tls.conf"
            p.write_text("ratio: 0.95\n", encoding="utf-8")
            data, _ = core_mod.load_config_file(p)
            self.assertAlmostEqual(data["ratio"], 0.95)

    def test_kv_fallback_ignores_comments_and_blank_lines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "commented.conf"
            p.write_text("# comment\n// another\n\nmode: full_strict\n", encoding="utf-8")
            data, _ = core_mod.load_config_file(p)
            self.assertEqual(data, {"mode": "full_strict"})

    def test_wrong_types_domain1_no_crash(self) -> None:
        res = iam_mod.audit_cloud_iam_scp({"organizations": "bad", "roles": "bad", "policies": [None], "cloudtrail": []})
        self.assertEqual(res.rules_evaluated, 10)

    def test_wrong_types_domain2_no_crash(self) -> None:
        res = k8s_mod.audit_k8s_gitops({"workloads": [123], "namespaces": "bad", "argocd": "bad", "ci_cd": None})
        self.assertEqual(res.rules_evaluated, 10)

    def test_wrong_types_domain3_no_crash(self) -> None:
        res = data_mod.audit_lakehouse_db({"privileged_grants": "bad", "tables": [None], "encryption": 42})
        self.assertEqual(res.rules_evaluated, 10)

    def test_wrong_types_domain4_no_crash(self) -> None:
        res = edge_mod.audit_edge_waf_zerotrust({"tls": "bad", "hsts": [], "waf": None, "service_mesh": 123})
        self.assertEqual(res.rules_evaluated, 10)

    def test_wrong_types_domain5_no_crash(self) -> None:
        res = ai_mod.audit_ai_agent_boundary({"mcp_servers": [None], "models": "bad", "eu_ai_act": 99})
        self.assertEqual(res.rules_evaluated, 10)

    def test_wrong_types_domain6_no_crash(self) -> None:
        res = comp_mod.audit_compliance_evidence({"change_management": [], "hipaa_evidence": None, "pci_dss_4_0": "bad"})
        self.assertEqual(res.rules_evaluated, 10)

    def test_directory_target_loads_six_clean_domain_files(self) -> None:
        clean = make_clean_enterprise_config()
        with tempfile.TemporaryDirectory() as td:
            for name, payload in clean.items():
                (Path(td) / f"{name}.json").write_text(json.dumps(payload), encoding="utf-8")
            merged, uri = gate_mod.load_unified_target(Path(td))
            out = gate_mod.run_unified_audit(merged, uri)["summary"]
            self.assertEqual(out["compliance_posture"], "PASS")
            self.assertEqual(out["risk_score"], 0)

    def test_directory_target_detects_cross_file_kill_chain(self) -> None:
        clean = make_clean_enterprise_config()
        clean["edge_waf_zerotrust"]["origin"]["public_ip_exposed"] = True
        clean["lakehouse_db"]["network"]["privatelink_enabled"] = False
        with tempfile.TemporaryDirectory() as td:
            for name, payload in clean.items():
                (Path(td) / f"{name}.json").write_text(json.dumps(payload), encoding="utf-8")
            merged, uri = gate_mod.load_unified_target(Path(td))
            out = gate_mod.run_unified_audit(merged, uri)["summary"]
            self.assertIn("ENT-KC-001", out["kill_chains_triggered"])

    def test_empty_directory_target_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                gate_mod.load_unified_target(Path(td))

    def test_mixed_roles_reports_exact_failing_role(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["cloud_iam"]["roles"].append({"name": "unbounded-dev", "delegated": True, "permissions_boundary_arn": ""})
        res = iam_mod.audit_cloud_iam_scp(cfg)
        self.assertEqual(len(res.findings), 1)
        self.assertEqual(res.findings[0].resource, "iam:role/unbounded-dev")

    def test_mixed_workloads_reports_exact_failing_pod(self) -> None:
        cfg = make_clean_enterprise_config()
        bad_wl = copy.deepcopy(cfg["k8s_gitops"]["workloads"][0])
        bad_wl["name"] = "rogue-daemon"
        bad_wl["host_path_mount"] = True
        cfg["k8s_gitops"]["workloads"].append(bad_wl)
        res = k8s_mod.audit_k8s_gitops(cfg)
        self.assertEqual(len(res.findings), 1)
        self.assertIn("rogue-daemon", res.findings[0].resource)

    def test_mixed_tables_reports_exact_unmasked_table(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["lakehouse_db"]["tables"].append(
            {
                "name": "raw_bronze.patient_intake",
                "contains_pii": True,
                "dynamic_data_masking_enabled": False,
                "multi_tenant": False,
            }
        )
        res = data_mod.audit_lakehouse_db(cfg)
        self.assertEqual(len(res.findings), 1)
        self.assertIn("patient_intake", res.findings[0].resource)

    def test_mixed_mcp_servers_flags_only_unsafe_server(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["ai_agent_boundary"]["mcp_servers"].append(
            {
                "name": "danger-shell-mcp",
                "tool_allowlist_enforced": False,
                "allows_arbitrary_shell": True,
                "allowed_tools": ["shell"],
            }
        )
        res = ai_mod.audit_ai_agent_boundary(cfg)
        self.assertEqual(len(res.findings), 1)
        self.assertIn("danger-shell-mcp", res.findings[0].resource)

    def test_mixed_models_flags_pickle_weights(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["ai_agent_boundary"]["models"].append(
            {
                "name": "legacy-pickle-llm",
                "version": "1.0.0",
                "sha256_digest": VALID_SHA256,
                "allow_pickle_weights": True,
            }
        )
        res = ai_mod.audit_ai_agent_boundary(cfg)
        self.assertEqual(len(res.findings), 1)
        self.assertIn("legacy-pickle-llm", res.findings[0].resource)

    def test_k8s_nested_container_security_context_privileged_detected(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["k8s_gitops"]["workloads"][0]["containers"] = [{"name": "sidecar", "securityContext": {"privileged": True}}]
        res = k8s_mod.audit_k8s_gitops(cfg)
        self.assertIn("ENT-K8S-001", res.failed_rules)


# =============================================================================
# 11. CLI Exit Codes, Performance & Zero-Dependency Audit (32 tests)
# =============================================================================
class TestCliExitCodesPerformanceAndZeroDeps(unittest.TestCase):
    def _write_temp_json(self, td: str, name: str, data: Dict[str, Any]) -> Path:
        p = Path(td) / name
        p.write_text(json.dumps(data), encoding="utf-8")
        return p

    def test_cli_exit_0_on_clean_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "clean.json", make_clean_enterprise_config())
            sarif_p = Path(td) / "out.sarif"
            rc = gate_mod.main(["--target", str(p), "--sarif", str(sarif_p)])
            self.assertEqual(rc, 0)

    def test_cli_exit_2_on_critical_finding(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["cloud_iam"]["organizations"]["scp_enabled"] = False
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "crit.json", cfg)
            rc = gate_mod.main(["--target", str(p), "--json-out", str(Path(td) / "out.json")])
            self.assertEqual(rc, 2)

    def test_cli_exit_2_on_high_finding_default_threshold(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["cloud_iam"]["access_keys"][0]["age_days"] = 200  # HIGH
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "high.json", cfg)
            rc = gate_mod.main(["--target", str(p), "--json-out", str(Path(td) / "out.json")])
            self.assertEqual(rc, 2)

    def test_cli_exit_0_on_medium_only_default_high_threshold(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["edge_waf_zerotrust"]["hsts"]["preload"] = False  # MEDIUM
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "med.json", cfg)
            rc = gate_mod.main(["--target", str(p), "--json-out", str(Path(td) / "out.json")])
            self.assertEqual(rc, 0)

    def test_cli_exit_2_on_medium_when_fail_on_medium(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["edge_waf_zerotrust"]["hsts"]["preload"] = False  # MEDIUM
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "med.json", cfg)
            rc = gate_mod.main(["--target", str(p), "--fail-on", "MEDIUM", "--json-out", str(Path(td) / "out.json")])
            self.assertEqual(rc, 2)

    def test_cli_exit_0_on_high_when_fail_on_critical(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["cloud_iam"]["access_keys"][0]["age_days"] = 200  # HIGH only
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "high.json", cfg)
            rc = gate_mod.main(["--target", str(p), "--fail-on", "CRITICAL", "--json-out", str(Path(td) / "out.json")])
            self.assertEqual(rc, 0)

    def test_cli_exit_0_on_high_when_fail_on_none_no_killchain(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["cloud_iam"]["access_keys"][0]["age_days"] = 200
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "high.json", cfg)
            rc = gate_mod.main(["--target", str(p), "--fail-on", "NONE", "--json-out", str(Path(td) / "out.json")])
            self.assertEqual(rc, 0)

    def test_cli_exit_2_fail_closed_killchain_overrides_fail_on_none(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["edge_waf_zerotrust"]["origin"]["public_ip_exposed"] = True
        cfg["lakehouse_db"]["network"]["public_access_enabled"] = True
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "kc.json", cfg)
            rc = gate_mod.main(["--target", str(p), "--fail-on", "NONE", "--json-out", str(Path(td) / "out.json")])
            self.assertEqual(rc, 2)

    def test_cli_writes_valid_sarif_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "clean.json", make_clean_enterprise_config())
            sarif_p = Path(td) / "report.sarif"
            gate_mod.main(["--target", str(p), "--sarif", str(sarif_p)])
            loaded = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(loaded["version"], "2.1.0")

    def test_cli_writes_valid_json_summary_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "clean.json", make_clean_enterprise_config())
            json_p = Path(td) / "summary.json"
            gate_mod.main(["--target", str(p), "--json-out", str(json_p)])
            loaded = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertEqual(loaded["total_rules_evaluated"], 60)

    def test_cli_runs_against_directory_target(self) -> None:
        clean = make_clean_enterprise_config()
        with tempfile.TemporaryDirectory() as td:
            cfg_dir = Path(td) / "configs"
            cfg_dir.mkdir()
            for name, payload in clean.items():
                (cfg_dir / f"{name}.json").write_text(json.dumps(payload), encoding="utf-8")
            rc = gate_mod.main(["--target", str(cfg_dir), "--sarif", str(Path(td) / "dir.sarif")])
            self.assertEqual(rc, 0)

    def test_cli_returns_1_on_missing_target(self) -> None:
        rc = gate_mod.main(["--target", "/does/not/exist/enterprise.json"])
        self.assertEqual(rc, 1)

    def test_cli_returns_1_on_empty_directory_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rc = gate_mod.main(["--target", td])
            self.assertEqual(rc, 1)

    def test_domain1_cli_pass_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "iam.json", make_clean_enterprise_config())
            rc = core_mod.run_domain_cli(iam_mod.audit_cloud_iam_scp, "iam", ["--target", str(p), "--json-out", str(Path(td) / "o.json")])
            self.assertEqual(rc, 0)

    def test_domain1_cli_fail_exit_2(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["cloud_iam"]["organizations"]["scp_enabled"] = False
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "iam.json", cfg)
            rc = core_mod.run_domain_cli(iam_mod.audit_cloud_iam_scp, "iam", ["--target", str(p), "--json-out", str(Path(td) / "o.json")])
            self.assertEqual(rc, 2)

    def test_domain2_cli_pass_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "k8s.json", make_clean_enterprise_config())
            rc = core_mod.run_domain_cli(k8s_mod.audit_k8s_gitops, "k8s", ["--target", str(p), "--json-out", str(Path(td) / "o.json")])
            self.assertEqual(rc, 0)

    def test_domain2_cli_fail_exit_2(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["k8s_gitops"]["workloads"][0]["privileged"] = True
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "k8s.json", cfg)
            rc = core_mod.run_domain_cli(k8s_mod.audit_k8s_gitops, "k8s", ["--target", str(p), "--json-out", str(Path(td) / "o.json")])
            self.assertEqual(rc, 2)

    def test_domain3_cli_pass_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "data.json", make_clean_enterprise_config())
            rc = core_mod.run_domain_cli(data_mod.audit_lakehouse_db, "data", ["--target", str(p), "--json-out", str(Path(td) / "o.json")])
            self.assertEqual(rc, 0)

    def test_domain3_cli_fail_exit_2(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["lakehouse_db"]["tables"][0]["dynamic_data_masking_enabled"] = False
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "data.json", cfg)
            rc = core_mod.run_domain_cli(data_mod.audit_lakehouse_db, "data", ["--target", str(p), "--json-out", str(Path(td) / "o.json")])
            self.assertEqual(rc, 2)

    def test_domain4_cli_pass_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "edge.json", make_clean_enterprise_config())
            rc = core_mod.run_domain_cli(edge_mod.audit_edge_waf_zerotrust, "edge", ["--target", str(p), "--json-out", str(Path(td) / "o.json")])
            self.assertEqual(rc, 0)

    def test_domain4_cli_fail_exit_2(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["edge_waf_zerotrust"]["waf"]["managed_owasp_enabled"] = False
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "edge.json", cfg)
            rc = core_mod.run_domain_cli(edge_mod.audit_edge_waf_zerotrust, "edge", ["--target", str(p), "--json-out", str(Path(td) / "o.json")])
            self.assertEqual(rc, 2)

    def test_domain5_cli_pass_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "ai.json", make_clean_enterprise_config())
            rc = core_mod.run_domain_cli(ai_mod.audit_ai_agent_boundary, "ai", ["--target", str(p), "--json-out", str(Path(td) / "o.json")])
            self.assertEqual(rc, 0)

    def test_domain5_cli_fail_exit_2(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["ai_agent_boundary"]["hitl_governance"]["require_approval_for_writes"] = False
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "ai.json", cfg)
            rc = core_mod.run_domain_cli(ai_mod.audit_ai_agent_boundary, "ai", ["--target", str(p), "--json-out", str(Path(td) / "o.json")])
            self.assertEqual(rc, 2)

    def test_domain6_cli_pass_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "comp.json", make_clean_enterprise_config())
            rc = core_mod.run_domain_cli(comp_mod.audit_compliance_evidence, "comp", ["--target", str(p), "--json-out", str(Path(td) / "o.json")])
            self.assertEqual(rc, 0)

    def test_domain6_cli_fail_exit_2(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["compliance_evidence"]["hipaa_evidence"]["baa_executed"] = False
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "comp.json", cfg)
            rc = core_mod.run_domain_cli(comp_mod.audit_compliance_evidence, "comp", ["--target", str(p), "--json-out", str(Path(td) / "o.json")])
            self.assertEqual(rc, 2)

    def test_domain_cli_writes_json_out_correctly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = self._write_temp_json(td, "iam.json", make_clean_enterprise_config())
            out_p = Path(td) / "iam_report.json"
            core_mod.run_domain_cli(iam_mod.audit_cloud_iam_scp, "iam", ["--target", str(p), "--json-out", str(out_p)])
            rep = json.loads(out_p.read_text(encoding="utf-8"))
            self.assertEqual(rep["domain"], "cloud_iam_scp")
            self.assertEqual(rep["rules_evaluated"], 10)

    def test_domain_cli_returns_1_on_missing_file(self) -> None:
        rc = core_mod.run_domain_cli(iam_mod.audit_cloud_iam_scp, "iam", ["--target", "/missing/file.json"])
        self.assertEqual(rc, 1)

    def test_performance_50_full_unified_audits_under_2s(self) -> None:
        cfg = make_clean_enterprise_config()
        t0 = time.perf_counter()
        for _ in range(50):
            res = gate_mod.run_unified_audit(cfg)
            self.assertEqual(res["summary"]["total_rules_evaluated"], 60)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 2.0, f"50 unified audits took {elapsed:.3f}s")

    def test_performance_large_scale_300_resources_under_1s(self) -> None:
        cfg = make_clean_enterprise_config()
        cfg["cloud_iam"]["roles"] = [
            {"name": f"role-{i}", "delegated": True, "permissions_boundary_arn": "arn:aws:iam::1:policy/B"}
            for i in range(100)
        ]
        cfg["k8s_gitops"]["workloads"] = [
            {
                "name": f"svc-{i}",
                "namespace": "prod",
                "privileged": False,
                "host_path_mount": False,
                "image": VALID_IMAGE_DIGEST,
                "cosign_verified": True,
                "unrestricted_egress": False,
                "plaintext_secret_env": False,
            }
            for i in range(100)
        ]
        cfg["lakehouse_db"]["tables"] = [
            {
                "name": f"tbl_{i}",
                "contains_pii": True,
                "dynamic_data_masking_enabled": True,
                "multi_tenant": True,
                "row_level_security_enabled": True,
            }
            for i in range(100)
        ]
        t0 = time.perf_counter()
        res = gate_mod.run_unified_audit(cfg)
        elapsed = time.perf_counter() - t0
        self.assertEqual(res["summary"]["compliance_posture"], "PASS")
        self.assertLess(elapsed, 1.0, f"300-resource audit took {elapsed:.3f}s")

    def test_zero_third_party_dependencies_ast_check(self) -> None:
        local_modules = {p.stem for p in CODE_DIR.glob("*.py")}
        stdlib_names = set(sys.stdlib_module_names) | {"__future__"}
        for py_file in sorted(CODE_DIR.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertIn(root, stdlib_names | local_modules, f"Non-stdlib import '{root}' in {py_file.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertIn(root, stdlib_names | local_modules, f"Non-stdlib from-import '{root}' in {py_file.name}")

    def test_zero_bytecode_or_pycache_artifacts(self) -> None:
        pyc_files = list(CODE_DIR.rglob("*.pyc"))
        pycache_dirs = list(CODE_DIR.rglob("__pycache__"))
        self.assertEqual(len(pyc_files), 0, f"Found .pyc files: {pyc_files}")
        self.assertEqual(len(pycache_dirs), 0, f"Found __pycache__ dirs: {pycache_dirs}")

    def test_rule_id_naming_convention_across_all_68_rules(self) -> None:
        domain_re = re.compile(r"^ENT-(IAM|K8S|DATA|EDGE|AI|COMP)-(00[1-9]|010)$")
        kc_re = re.compile(r"^ENT-KC-00[1-8]$")
        for r in gate_mod.get_all_domain_rules():
            self.assertRegex(r.rule_id, domain_re)
        for kc in gate_mod.KILL_CHAIN_SPECS:
            self.assertRegex(kc.rule.rule_id, kc_re)


if __name__ == "__main__":
    unittest.main()
