#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Automated Unit & Integration Test Suite for Book142 Zero-Trust Auditors.

Covers all 28 Multi-Cloud IAM Drift & Escalation Graph rules (IAM-001..IAM-028),
all 27 GraphQL Lexer/AST/SDL/Cross-Doc rules (GQL-001..GQL-027), SARIF 2.1.0
schema validation, baseline suppression, and subprocess CLI integration.

Run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -v
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from multicloud_iam_drift_auditor import (
    MultiCloudIAMDriftAuditor,
    RULE_CATALOG as IAM_RULES,
    report_to_markdown,
    report_to_sarif,
)
from graphql_sdl_ast_auditor import (
    GQL_RULE_CATALOG,
    GraphQLSyntaxError,
    GraphQLZeroTrustAuditor,
    graphql_report_to_markdown,
    graphql_report_to_sarif,
    lex_graphql,
    parse_graphql,
)


def _rule_ids(report) -> set:
    return {f.rule_id for f in report.findings}


class TestAWSIAMRules(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = MultiCloudIAMDriftAuditor(max_key_age_days=90)

    def test_001_aws_full_wildcard_detected(self) -> None:
        snap = {"aws": {"policies": [{"name": "admin-pol", "document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}}
        self.assertIn("IAM-001", _rule_ids(self.auditor.audit(snap)))

    def test_002_aws_scoped_policy_clean(self) -> None:
        snap = {"aws": {"policies": [{"name": "s3-read", "document": {"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::app-bucket/*"}]}}]}}
        self.assertNotIn("IAM-001", _rule_ids(self.auditor.audit(snap)))
        self.assertNotIn("IAM-002", _rule_ids(self.auditor.audit(snap)))

    def test_003_aws_service_wildcard_detected(self) -> None:
        snap = {"aws": {"policies": [{"name": "iam-wild", "document": {"Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]}}]}}
        self.assertIn("IAM-002", _rule_ids(self.auditor.audit(snap)))

    def test_004_aws_deny_wildcard_ignored(self) -> None:
        snap = {"aws": {"policies": [{"name": "deny-all", "document": {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}}]}}
        self.assertEqual(len(self.auditor.audit(snap).findings), 0)

    def test_005_aws_public_trust_principal_detected(self) -> None:
        snap = {"aws": {"roles": [{"name": "open-role", "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}}]}}
        self.assertIn("IAM-003", _rule_ids(self.auditor.audit(snap)))

    def test_006_aws_public_trust_with_org_condition_safe(self) -> None:
        snap = {"aws": {"roles": [{"name": "org-role", "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-123456"}}}]}}]}}
        self.assertNotIn("IAM-003", _rule_ids(self.auditor.audit(snap)))

    def test_007_aws_cross_account_missing_external_id(self) -> None:
        snap = {"aws": {"account_id": "111111111111", "roles": [{"name": "vendor-role", "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::222222222222:root"}, "Action": "sts:AssumeRole"}]}}]}}
        self.assertIn("IAM-004", _rule_ids(self.auditor.audit(snap)))

    def test_008_aws_cross_account_with_external_id_clean(self) -> None:
        snap = {"aws": {"account_id": "111111111111", "roles": [{"name": "vendor-role", "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::222222222222:root"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "ext-9988"}}}]}}]}}
        self.assertNotIn("IAM-004", _rule_ids(self.auditor.audit(snap)))

    def test_009_aws_oidc_missing_sub_condition(self) -> None:
        snap = {"aws": {"roles": [{"name": "gh-deploy", "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}}]}}]}}
        self.assertIn("IAM-005", _rule_ids(self.auditor.audit(snap)))

    def test_010_aws_oidc_wildcard_repo_sub_detected(self) -> None:
        snap = {"aws": {"roles": [{"name": "gh-wild", "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/*"}}}]}}]}}
        self.assertIn("IAM-005", _rule_ids(self.auditor.audit(snap)))

    def test_011_aws_oidc_pinned_sub_clean(self) -> None:
        snap = {"aws": {"roles": [{"name": "gh-safe", "trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"token.actions.githubusercontent.com:sub": "repo:acme/prod-api:environment:production"}}}]}}]}}
        self.assertNotIn("IAM-005", _rule_ids(self.auditor.audit(snap)))

    def test_012_aws_privileged_role_missing_boundary(self) -> None:
        snap = {"aws": {"roles": [{"name": "dev-admin", "attached_policies": ["arn:aws:iam::aws:policy/AdministratorAccess"]}]}}
        self.assertIn("IAM-006", _rule_ids(self.auditor.audit(snap)))

    def test_013_aws_privileged_role_with_boundary_clean(self) -> None:
        snap = {"aws": {"roles": [{"name": "dev-admin", "attached_policies": ["arn:aws:iam::aws:policy/PowerUserAccess"], "permissions_boundary": "arn:aws:iam::111111111111:policy/MaxBoundary"}]}}
        self.assertNotIn("IAM-006", _rule_ids(self.auditor.audit(snap)))

    def test_014_aws_stale_access_key_detected(self) -> None:
        snap = {"aws": {"users": [{"name": "ci-bot", "access_keys": [{"id": "AKIA123", "status": "Active", "age_days": 145}]}]}}
        self.assertIn("IAM-007", _rule_ids(self.auditor.audit(snap)))

    def test_015_aws_root_access_key_critical(self) -> None:
        snap = {"aws": {"users": [{"name": "root", "is_root": True, "access_keys": [{"id": "AKIAROOT", "status": "Active", "age_days": 5}]}]}}
        rep = self.auditor.audit(snap)
        self.assertIn("IAM-007", _rule_ids(rep))
        self.assertEqual(next(f.severity for f in rep.findings if f.rule_id == "IAM-007"), "CRITICAL")

    def test_016_aws_fresh_access_key_clean(self) -> None:
        snap = {"aws": {"users": [{"name": "ci-bot", "access_keys": [{"id": "AKIA999", "status": "Active", "age_days": 30}]}]}}
        self.assertNotIn("IAM-007", _rule_ids(self.auditor.audit(snap)))

    def test_017_aws_console_user_without_mfa(self) -> None:
        snap = {"aws": {"users": [{"name": "alice", "console_access": True, "mfa_enabled": False}]}}
        self.assertIn("IAM-008", _rule_ids(self.auditor.audit(snap)))

    def test_018_aws_console_user_with_mfa_clean(self) -> None:
        snap = {"aws": {"users": [{"name": "bob", "console_access": True, "mfa_enabled": True}]}}
        self.assertNotIn("IAM-008", _rule_ids(self.auditor.audit(snap)))

    def test_019_aws_scp_missing_guardrails(self) -> None:
        snap = {"aws": {"scps": [{"name": "base-scp", "document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}}
        self.assertIn("IAM-009", _rule_ids(self.auditor.audit(snap)))

    def test_020_aws_scp_with_guardrails_clean(self) -> None:
        snap = {"aws": {"scps": [{"name": "guard-scp", "document": {"Statement": [{"Effect": "Deny", "Action": ["cloudtrail:StopLogging", "organizations:LeaveOrganization"], "Resource": "*"}]}}]}}
        self.assertNotIn("IAM-009", _rule_ids(self.auditor.audit(snap)))

    def test_021_aws_notaction_allow_detected(self) -> None:
        snap = {"aws": {"policies": [{"name": "sneaky", "document": {"Statement": [{"Effect": "Allow", "NotAction": "iam:DeleteUser", "Resource": "*"}]}}]}}
        self.assertIn("IAM-010", _rule_ids(self.auditor.audit(snap)))

    def test_022_aws_baseline_drift_added_policy(self) -> None:
        base = {"aws": {"policies": []}}
        live = {"aws": {"policies": [{"name": "shadow-pol", "document": {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]}}]}}
        rep = self.auditor.audit(live, base)
        self.assertIn("IAM-011", _rule_ids(rep))
        self.assertTrue(any(d.drift_type == "ADDED" for d in rep.drift_records))

    def test_023_aws_baseline_drift_escalated_role_attachment(self) -> None:
        base = {"aws": {"roles": [{"name": "app-role", "attached_policies": ["ReadOnlyAccess"]}]}}
        live = {"aws": {"roles": [{"name": "app-role", "attached_policies": ["ReadOnlyAccess", "S3FullAccess"]}]}}
        rep = self.auditor.audit(live, base)
        self.assertIn("IAM-011", _rule_ids(rep))
        self.assertTrue(any(d.drift_type == "ESCALATED" for d in rep.drift_records))


class TestGCPAndAzureIAMRules(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = MultiCloudIAMDriftAuditor(max_key_age_days=90)

    def test_024_gcp_public_allusers_detected(self) -> None:
        snap = {"gcp": {"project_id": "prod-1", "bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}}
        self.assertIn("IAM-012", _rule_ids(self.auditor.audit(snap)))

    def test_025_gcp_public_allauthenticatedusers_detected(self) -> None:
        snap = {"gcp": {"project_id": "prod-1", "bindings": [{"role": "roles/viewer", "members": ["allAuthenticatedUsers"]}]}}
        self.assertIn("IAM-012", _rule_ids(self.auditor.audit(snap)))

    def test_026_gcp_primitive_owner_editor_detected(self) -> None:
        snap = {"gcp": {"project_id": "prod-1", "bindings": [{"role": "roles/editor", "members": ["user:dev@example.com"]}]}}
        self.assertIn("IAM-013", _rule_ids(self.auditor.audit(snap)))

    def test_027_gcp_fine_grained_role_clean(self) -> None:
        snap = {"gcp": {"project_id": "prod-1", "bindings": [{"role": "roles/pubsub.publisher", "members": ["serviceAccount:app@prod-1.iam.gserviceaccount.com"]}]}}
        self.assertEqual(len(self.auditor.audit(snap).findings), 0)

    def test_028_gcp_user_managed_sa_key_detected(self) -> None:
        snap = {"gcp": {"service_accounts": [{"email": "ci@prod.iam.gserviceaccount.com", "keys": [{"id": "k1", "key_type": "USER_MANAGED", "age_days": 120}]}]}}
        self.assertIn("IAM-014", _rule_ids(self.auditor.audit(snap)))

    def test_029_gcp_system_managed_sa_key_clean(self) -> None:
        snap = {"gcp": {"service_accounts": [{"email": "ci@prod.iam.gserviceaccount.com", "keys": [{"id": "k1", "key_type": "SYSTEM_MANAGED", "age_days": 10}]}]}}
        self.assertNotIn("IAM-014", _rule_ids(self.auditor.audit(snap)))

    def test_030_gcp_wif_missing_attribute_condition(self) -> None:
        snap = {"gcp": {"workload_identity_providers": [{"name": "gh-pool/provider-1", "attribute_condition": ""}]}}
        self.assertIn("IAM-015", _rule_ids(self.auditor.audit(snap)))

    def test_031_gcp_wif_tautological_condition_detected(self) -> None:
        snap = {"gcp": {"workload_identity_providers": [{"name": "gh-pool/provider-2", "attribute_condition": "true"}]}}
        self.assertIn("IAM-015", _rule_ids(self.auditor.audit(snap)))

    def test_032_gcp_wif_strict_cel_condition_clean(self) -> None:
        snap = {"gcp": {"workload_identity_providers": [{"name": "gh-pool/provider-3", "attribute_condition": "assertion.repository_owner == 'acme' && assertion.ref == 'refs/heads/main'"}]}}
        self.assertNotIn("IAM-015", _rule_ids(self.auditor.audit(snap)))

    def test_033_gcp_project_wide_impersonation_detected(self) -> None:
        snap = {"gcp": {"project_id": "prod-1", "bindings": [{"scope": "projects/prod-1", "role": "roles/iam.serviceAccountTokenCreator", "members": ["user:bob@acme.io"]}]}}
        self.assertIn("IAM-016", _rule_ids(self.auditor.audit(snap)))

    def test_034_gcp_scoped_sa_impersonation_no_iam016(self) -> None:
        snap = {"gcp": {"project_id": "prod-1", "bindings": [{"scope": "projects/prod-1/serviceAccounts/target@prod-1.iam.gserviceaccount.com", "role": "roles/iam.serviceAccountTokenCreator", "members": ["user:bob@acme.io"]}]}}
        self.assertNotIn("IAM-016", _rule_ids(self.auditor.audit(snap)))

    def test_035_gcp_custom_role_dangerous_perm_detected(self) -> None:
        snap = {"gcp": {"custom_roles": [{"name": "projects/p/roles/appMgr", "permissions": ["storage.objects.get", "resourcemanager.projects.setIamPolicy"]}]}}
        self.assertIn("IAM-017", _rule_ids(self.auditor.audit(snap)))

    def test_036_gcp_baseline_drift_member_added(self) -> None:
        base = {"gcp": {"project_id": "p", "bindings": [{"role": "roles/viewer", "members": ["user:a@x.com"]}]}}
        live = {"gcp": {"project_id": "p", "bindings": [{"role": "roles/viewer", "members": ["user:a@x.com", "user:evil@x.com"]}]}}
        rep = self.auditor.audit(live, base)
        self.assertIn("IAM-018", _rule_ids(rep))

    def test_037_azure_wildcard_custom_role_detected(self) -> None:
        snap = {"azure": {"custom_roles": [{"name": "SuperCustom", "actions": ["*"]}]}}
        self.assertIn("IAM-019", _rule_ids(self.auditor.audit(snap)))

    def test_038_azure_subscription_owner_detected(self) -> None:
        snap = {"azure": {"role_assignments": [{"principal_id": "sp-1", "role_name": "Owner", "scope": "/subscriptions/sub-123"}]}}
        self.assertIn("IAM-019", _rule_ids(self.auditor.audit(snap)))

    def test_039_azure_pim_eligible_owner_clean(self) -> None:
        snap = {"azure": {"role_assignments": [{"principal_id": "sp-1", "role_name": "Owner", "scope": "/subscriptions/sub-123", "pim_eligible_only": True}]}}
        self.assertNotIn("IAM-019", _rule_ids(self.auditor.audit(snap)))

    def test_040_azure_custom_role_assignment_write_detected(self) -> None:
        snap = {"azure": {"custom_roles": [{"name": "RoleMutator", "actions": ["Microsoft.Authorization/roleAssignments/write"]}]}}
        self.assertIn("IAM-020", _rule_ids(self.auditor.audit(snap)))

    def test_041_azure_fic_pull_request_subject_detected(self) -> None:
        snap = {"azure": {"federated_credentials": [{"name": "pr-fic", "subject": "repo:acme/app:pull_request"}]}}
        self.assertIn("IAM-021", _rule_ids(self.auditor.audit(snap)))

    def test_042_azure_fic_environment_subject_clean(self) -> None:
        snap = {"azure": {"federated_credentials": [{"name": "prod-fic", "subject": "repo:acme/app:environment:production"}]}}
        self.assertNotIn("IAM-021", _rule_ids(self.auditor.audit(snap)))

    def test_043_azure_sp_long_lived_secret_detected(self) -> None:
        snap = {"azure": {"service_principals": [{"name": "sp-billing", "client_secrets": [{"id": "s1", "age_days": 110, "validity_days": 365}]}]}}
        self.assertIn("IAM-022", _rule_ids(self.auditor.audit(snap)))

    def test_044_azure_baseline_drift_assignment_added(self) -> None:
        base = {"azure": {"role_assignments": [{"principal_id": "u1", "role_name": "Reader", "scope": "/subscriptions/s1/resourceGroups/rg1"}]}}
        live = {"azure": {"role_assignments": [{"principal_id": "u1", "role_name": "Reader", "scope": "/subscriptions/s1/resourceGroups/rg1"}, {"principal_id": "u2", "role_name": "Contributor", "scope": "/subscriptions/s1/resourceGroups/rg1"}]}}
        rep = self.auditor.audit(live, base)
        self.assertIn("IAM-023", _rule_ids(rep))


class TestEscalationGraphRules(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = MultiCloudIAMDriftAuditor()

    def test_045_aws_passrole_lambda_multihop_escalation(self) -> None:
        snap = {
            "aws": {
                "roles": [
                    {
                        "name": "dev-role",
                        "permissions_boundary": "arn:aws:iam::111:policy/B",
                        "inline_policies": [
                            {
                                "name": "deploy",
                                "document": {
                                    "Statement": [
                                        {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction"], "Resource": "arn:aws:iam::111111111111:role/admin-exec"}
                                    ]
                                },
                            }
                        ],
                    },
                    {"name": "admin-exec", "attached_policies": ["AdministratorAccess"], "permissions_boundary": "arn:aws:iam::111:policy/B"},
                ]
            }
        }
        rep = self.auditor.audit(snap)
        self.assertIn("IAM-024", _rule_ids(rep))
        self.assertIn("IAM-028", _rule_ids(rep))
        self.assertGreaterEqual(len(rep.escalation_paths), 1)

    def test_046_aws_direct_attachrolepolicy_escalation(self) -> None:
        snap = {
            "aws": {
                "roles": [
                    {
                        "name": "ops-role",
                        "inline_policies": [
                            {"name": "p1", "document": {"Statement": [{"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": "arn:aws:iam::111:role/ops-role"}]}}
                        ],
                    }
                ]
            }
        }
        rep = self.auditor.audit(snap)
        self.assertIn("IAM-024", _rule_ids(rep))

    def test_047_gcp_actas_cloudfunction_escalation(self) -> None:
        snap = {
            "gcp": {
                "project_id": "p1",
                "service_accounts": [{"email": "admin@p1.iam.gserviceaccount.com", "is_admin": True, "declared_admin": True}],
                "bindings": [
                    {"scope": "projects/p1", "role": "roles/iam.serviceAccountUser", "members": ["user:dev@acme.io"]},
                    {"scope": "projects/p1", "role": "roles/cloudfunctions.developer", "members": ["user:dev@acme.io"]},
                ],
            }
        }
        rep = self.auditor.audit(snap)
        self.assertIn("IAM-025", _rule_ids(rep))
        self.assertIn("IAM-028", _rule_ids(rep))

    def test_048_azure_runbook_managed_identity_escalation(self) -> None:
        snap = {
            "azure": {
                "custom_roles": [{"name": "RunbookEditor", "actions": ["Microsoft.Automation/automationAccounts/runbooks/write"]}],
                "managed_identities": [{"id": "mi-prod-admin", "is_admin": True}],
                "role_assignments": [{"principal_id": "dev-sp", "role_name": "RunbookEditor", "scope": "/subscriptions/s1/resourceGroups/rg1"}],
            }
        }
        rep = self.auditor.audit(snap)
        self.assertIn("IAM-026", _rule_ids(rep))

    def test_049_cross_cloud_federation_pivot_chain(self) -> None:
        snap = {
            "aws": {"roles": [{"name": "aws-admin", "is_admin": True, "declared_admin": True, "permissions_boundary": "b"}]},
            "federation_links": [{"source": "gcp:sa:ci-runner@p1.iam.gserviceaccount.com", "target": "aws:role:aws-admin", "protocol": "oidc", "strictly_constrained": False}],
        }
        rep = self.auditor.audit(snap)
        self.assertIn("IAM-027", _rule_ids(rep))
        self.assertIn("IAM-028", _rule_ids(rep))

    def test_050_iam_catalog_has_28_rules(self) -> None:
        self.assertEqual(len(IAM_RULES), 28)

    def test_051_iam_sarif_and_markdown_export(self) -> None:
        snap = {"aws": {"policies": [{"name": "bad", "document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}}
        rep = self.auditor.audit(snap)
        sarif = report_to_sarif(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "IAM-001")
        md = report_to_markdown(rep)
        self.assertIn("IAM-001", md)

    def test_052_iam_fingerprint_suppression(self) -> None:
        snap = {"aws": {"policies": [{"name": "bad", "document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}}
        rep1 = self.auditor.audit(snap)
        fp = rep1.findings[0].fingerprint
        rep2 = self.auditor.audit(snap, suppressed_fingerprints={fp})
        self.assertEqual(len(rep2.findings), 0)
        self.assertEqual(rep2.suppressed_count, 1)


class TestGraphQLLexerAndParser(unittest.TestCase):
    def test_053_lex_comments_commas_and_numbers(self) -> None:
        src = "# header comment\nquery Q($a: Int = -42, $b: Float = 3.14e2) { user(id: 1, flag: true) { id } }"
        toks = lex_graphql(src)
        kinds = [t.kind for t in toks]
        self.assertIn("INT", kinds)
        self.assertIn("FLOAT", kinds)
        self.assertEqual(toks[-1].kind, "EOF")

    def test_054_lex_block_string_and_escaped_string(self) -> None:
        src = '"""Multi-line\nSchema Description"""\ntype Query { ping(msg: String = "hi\\n\\u0041"): String }'
        doc = parse_graphql(src)
        self.assertIn("Query", doc.types)
        self.assertEqual(doc.types["Query"].fields[0].arguments[0].default_value, "hi\nA")

    def test_055_lex_unterminated_string_raises(self) -> None:
        with self.assertRaises(GraphQLSyntaxError):
            lex_graphql('query { a(x: "unterminated) }')

    def test_056_lex_unterminated_block_string_raises(self) -> None:
        with self.assertRaises(GraphQLSyntaxError):
            lex_graphql('"""oops never closed')

    def test_057_lex_bad_dot_raises(self) -> None:
        with self.assertRaises(GraphQLSyntaxError):
            lex_graphql("query { ..bad }")

    def test_058_parse_shorthand_query(self) -> None:
        doc = parse_graphql("{ health status }")
        self.assertEqual(len(doc.operations), 1)
        self.assertEqual(doc.operations[0].operation, "query")
        self.assertEqual(len(doc.operations[0].selections), 2)

    def test_059_parse_full_sdl_constructs(self) -> None:
        sdl = """
        directive @auth(role: Role = USER) on FIELD_DEFINITION | OBJECT
        scalar DateTime
        enum Role { USER ADMIN }
        union SearchResult = User | Order
        interface Node { id: ID! }
        type User implements Node @key(fields: "id") { id: ID! name: String! }
        type Order implements Node { id: ID! total: Int! }
        input CreateOrderInput { sku: String! qty: Int = 1 }
        extend type User { email: String @auth(role: ADMIN) }
        schema { query: Query }
        type Query { health: String }
        """
        doc = parse_graphql(sdl)
        self.assertIn("auth", doc.directive_defs)
        self.assertIn("DateTime", doc.scalars)
        self.assertIn("Role", doc.enums)
        self.assertIn("SearchResult", doc.unions)
        self.assertEqual(len(doc.types["User"].fields), 3)

    def test_060_parse_fragments_and_inline_fragments(self) -> None:
        q = "query Q { node(id: \"1\") { ... on User { id ...UserCore } } } fragment UserCore on User { name }"
        doc = parse_graphql(q)
        self.assertEqual(len(doc.operations), 1)
        self.assertIn("UserCore", doc.fragments)

    def test_061_parse_nested_input_object_and_list_values(self) -> None:
        q = 'query Q { search(filter: { tags: ["a", "b"], nested: { min: 1, active: false, extra: null } }) { id } }'
        doc = parse_graphql(q)
        args = doc.operations[0].selections[0].arguments
        self.assertEqual(args["filter"]["tags"], ["a", "b"])
        self.assertIsNone(args["filter"]["nested"]["extra"])

    def test_062_parser_recursion_guard(self) -> None:
        deep = "{ " * 140 + "id" + " }" * 140
        with self.assertRaises(GraphQLSyntaxError):
            parse_graphql(deep)


class TestGraphQLQueryRules(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = GraphQLZeroTrustAuditor(
            max_depth=6,
            max_aliases=10,
            max_complexity=250,
            max_duplicates=6,
            max_directives=12,
            max_page_size=100,
        )

    def test_063_gql001_depth_bomb_detected(self) -> None:
        q = "query Deep { a { b { c { d { e { f { g { id } } } } } } } }"
        self.assertIn("GQL-001", _rule_ids(self.auditor.audit(query_source=q)))

    def test_064_gql001_shallow_query_clean(self) -> None:
        q = "query Safe { a { b { c { id } } } }"
        self.assertNotIn("GQL-001", _rule_ids(self.auditor.audit(query_source=q)))

    def test_065_gql002_cyclic_fragment_detected(self) -> None:
        q = """
        query Loop { ...A }
        fragment A on Query { ...B }
        fragment B on Query { ...A }
        """
        self.assertIn("GQL-002", _rule_ids(self.auditor.audit(query_source=q)))

    def test_066_gql002_acyclic_fragment_clean(self) -> None:
        q = """
        query Good { ...A }
        fragment A on Query { ...B }
        fragment B on Query { health }
        """
        self.assertNotIn("GQL-002", _rule_ids(self.auditor.audit(query_source=q)))

    def test_067_gql003_alias_amplification_detected(self) -> None:
        aliases = "\n".join(f"a{i}: ping" for i in range(15))
        q = f"query Aliases {{ {aliases} }}"
        self.assertIn("GQL-003", _rule_ids(self.auditor.audit(query_source=q)))

    def test_068_gql003_few_aliases_clean(self) -> None:
        q = "query Small { a1: ping a2: ping }"
        self.assertNotIn("GQL-003", _rule_ids(self.auditor.audit(query_source=q)))

    def test_069_gql004_multiplicative_complexity_explosion(self) -> None:
        q = "query Cost { users(first: 50) { orders(first: 20) { id total } } }"
        self.assertIn("GQL-004", _rule_ids(self.auditor.audit(query_source=q)))

    def test_070_gql004_bounded_complexity_clean(self) -> None:
        q = "query LowCost { users(first: 5) { id name } }"
        self.assertNotIn("GQL-004", _rule_ids(self.auditor.audit(query_source=q)))

    def test_071_gql005_duplicate_field_overload(self) -> None:
        q = "query Dup { " + " ".join(["health"] * 8) + " }"
        self.assertIn("GQL-005", _rule_ids(self.auditor.audit(query_source=q)))

    def test_072_gql006_directive_overload_repeated(self) -> None:
        q = "query Dirs { health @include(if: true) @include(if: true) }"
        self.assertIn("GQL-006", _rule_ids(self.auditor.audit(query_source=q)))

    def test_073_gql006_directive_count_overload(self) -> None:
        dirs = " ".join(f"@d{i}" for i in range(14))
        q = f"query ManyDirs {{ health {dirs} }}"
        self.assertIn("GQL-006", _rule_ids(self.auditor.audit(query_source=q)))

    def test_074_gql007_introspection_schema_detected(self) -> None:
        q = "query Introspect { __schema { types { name } } }"
        self.assertIn("GQL-007", _rule_ids(self.auditor.audit(query_source=q)))

    def test_075_gql007_introspection_type_detected(self) -> None:
        q = 'query TypeCheck { __type(name: "User") { name } }'
        self.assertIn("GQL-007", _rule_ids(self.auditor.audit(query_source=q)))

    def test_076_gql008_excessive_pagination_limit(self) -> None:
        q = "query BigPage { products(first: 5000) { id } }"
        self.assertIn("GQL-008", _rule_ids(self.auditor.audit(query_source=q)))

    def test_077_gql008_negative_pagination_limit(self) -> None:
        q = "query NegPage { products(limit: -5) { id } }"
        self.assertIn("GQL-008", _rule_ids(self.auditor.audit(query_source=q)))

    def test_078_gql009_excessive_inline_fragment_nesting(self) -> None:
        q = "query Inl { node { ... on A { ... on B { ... on C { ... on D { id } } } } } }"
        self.assertIn("GQL-009", _rule_ids(self.auditor.audit(query_source=q)))

    def test_079_gql010_deep_argument_nesting(self) -> None:
        q = "query DeepArg { search(filter: { a: { b: { c: { d: { e: 1 } } } } }) { id } }"
        self.assertIn("GQL-010", _rule_ids(self.auditor.audit(query_source=q)))

    def test_080_gql011_batched_multi_mutation_detected(self) -> None:
        q = 'mutation Batch { m1: resetPassword(email: "a@b.c") m2: resetPassword(email: "d@e.f") }'
        self.assertIn("GQL-011", _rule_ids(self.auditor.audit(query_source=q)))

    def test_081_gql011_single_mutation_clean(self) -> None:
        q = 'mutation One { updateProfile(name: "Alice") { id } }'
        self.assertNotIn("GQL-011", _rule_ids(self.auditor.audit(query_source=q)))

    def test_082_gql012_unfiltered_subscription_detected(self) -> None:
        q = "subscription AllEvents { orderUpdated { id } }"
        self.assertIn("GQL-012", _rule_ids(self.auditor.audit(query_source=q)))

    def test_083_gql012_filtered_shallow_subscription_clean(self) -> None:
        q = 'subscription Scoped { orderUpdated(tenantId: "t-1") { id status } }'
        self.assertNotIn("GQL-012", _rule_ids(self.auditor.audit(query_source=q)))


class TestGraphQLSDLRulesAndCrossDoc(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = GraphQLZeroTrustAuditor()

    def test_084_gql013_sensitive_query_missing_auth(self) -> None:
        sdl = "type Query { users(first: Int): [User!]! @rateLimit(max: 30) } type User { id: ID! }"
        self.assertIn("GQL-013", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_085_gql013_sensitive_query_with_auth_clean(self) -> None:
        sdl = "type Query { users(first: Int): [User!]! @auth(role: ADMIN) @rateLimit(max: 30) } type User { id: ID! }"
        self.assertNotIn("GQL-013", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_086_gql014_mutation_missing_auth(self) -> None:
        sdl = "type Mutation { deleteAccount(id: ID!): Boolean @owner }"
        self.assertIn("GQL-014", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_087_gql015_subscription_missing_auth(self) -> None:
        sdl = "type Subscription { auditEvents(tenantId: ID!): String }"
        self.assertIn("GQL-015", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_088_gql016_list_field_missing_ratelimit(self) -> None:
        sdl = "type Query { catalog(first: Int): [String!]! }"
        self.assertIn("GQL-016", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_089_gql017_unbounded_list_missing_pagination(self) -> None:
        sdl = "type Query { products: [String!]! @rateLimit(max: 10) }"
        self.assertIn("GQL-017", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_090_gql018_sensitive_pii_field_exposed(self) -> None:
        sdl = "type User { id: ID! passwordHash: String! ssn: String }"
        self.assertIn("GQL-018", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_091_gql018_sensitive_field_with_redact_clean(self) -> None:
        sdl = "type User { id: ID! ssn: String @redact @auth(role: COMPLIANCE) }"
        self.assertNotIn("GQL-018", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_092_gql019_idor_mutation_missing_owner(self) -> None:
        sdl = "type Mutation { updateOrder(id: ID!, status: String!): Boolean @auth }"
        self.assertIn("GQL-019", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_093_gql019_idor_mutation_with_tenant_scope_clean(self) -> None:
        sdl = "type Mutation { updateOrder(id: ID!, status: String!): Boolean @auth @tenantScope }"
        self.assertNotIn("GQL-019", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_094_gql020_arbitrary_json_scalar_detected(self) -> None:
        sdl = "scalar JSON\ntype Query { config: JSON @auth }"
        self.assertIn("GQL-020", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_095_gql021_deprecated_legacy_auth_detected(self) -> None:
        sdl = 'type Query { legacyAdminToken: String @auth @deprecated(reason: "use OAuth") }'
        self.assertIn("GQL-021", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_096_gql022_federated_key_entity_missing_auth(self) -> None:
        sdl = 'type Account @key(fields: "id") { id: ID! billingEmail: String! }'
        self.assertIn("GQL-022", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_097_gql023_debug_field_exposed(self) -> None:
        sdl = "type Query { debugRawSql(q: String!): String @auth }"
        self.assertIn("GQL-023", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_098_gql024_public_mutation_detected(self) -> None:
        sdl = "type Mutation { approveWireTransfer(id: ID!): Boolean @auth(role: PUBLIC) @owner }"
        self.assertIn("GQL-024", _rule_ids(self.auditor.audit(sdl_source=sdl)))

    def test_099_gql025_cross_doc_unauth_mutation_call(self) -> None:
        sdl = "type Mutation { wipeTenant(id: ID!): Boolean @owner }"
        q = 'mutation Exploit { wipeTenant(id: "t-9") }'
        self.assertIn("GQL-025", _rule_ids(self.auditor.audit(sdl_source=sdl, query_source=q)))

    def test_100_gql026_and_gql027_cross_doc_nested_lists_and_pii(self) -> None:
        sdl = """
        type Query { orgs(first: Int): [Org!]! @auth @rateLimit(max: 20) }
        type Org { id: ID! members: [Member!]! }
        type Member { id: ID! apiKey: String! }
        """
        q = "query Harvest { orgs(first: 5) { id members { id apiKey } } }"
        rids = _rule_ids(self.auditor.audit(sdl_source=sdl, query_source=q))
        self.assertIn("GQL-026", rids)
        self.assertIn("GQL-027", rids)
        self.assertEqual(len(GQL_RULE_CATALOG), 27)


class TestUnifiedCLISubprocess(unittest.TestCase):
    def setUp(self) -> None:
        self.cli = os.path.join(os.path.dirname(os.path.abspath(__file__)), "zerotrust_gate_cli.py")
        self.env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", self.cli, *args],
            capture_output=True,
            text=True,
            env=self.env,
            check=False,
        )

    def test_101_cli_audit_iam_fail_exit_1_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            live_p = os.path.join(td, "live.json")
            with open(live_p, "w", encoding="utf-8") as fh:
                json.dump({"aws": {"policies": [{"name": "wild", "document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}}, fh)
            proc = self._run_cli("audit-iam", "--live", live_p, "--format", "sarif", "--fail-on", "critical")
            self.assertEqual(proc.returncode, 1)
            sarif = json.loads(proc.stdout)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "IAM-001")

    def test_102_cli_audit_graphql_pass_exit_0_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sdl_p = os.path.join(td, "schema.graphql")
            q_p = os.path.join(td, "query.graphql")
            with open(sdl_p, "w", encoding="utf-8") as fh:
                fh.write("type Query { health: String }\n")
            with open(q_p, "w", encoding="utf-8") as fh:
                fh.write("query HealthCheck { health }\n")
            proc = self._run_cli("audit-graphql", "--sdl", sdl_p, "--query", q_p, "--format", "markdown", "--fail-on", "low")
            self.assertEqual(proc.returncode, 0)
            self.assertIn("PASS", proc.stdout)

    def test_103_cli_audit_all_with_baseline_suppression_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            live_p = os.path.join(td, "live.json")
            q_p = os.path.join(td, "q.graphql")
            base_p = os.path.join(td, "suppress.json")
            with open(live_p, "w", encoding="utf-8") as fh:
                json.dump({"aws": {"users": [{"name": "alice", "console_access": True, "mfa_enabled": False}]}}, fh)
            with open(q_p, "w", encoding="utf-8") as fh:
                fh.write("query Intro { __schema { types { name } } }\n")
            first = self._run_cli("audit-all", "--live", live_p, "--query", q_p, "--format", "json", "--fail-on", "high")
            self.assertEqual(first.returncode, 1)
            data = json.loads(first.stdout)
            fps = [f["fingerprint"] for f in data["findings"]]
            with open(base_p, "w", encoding="utf-8") as fh:
                json.dump({"suppressed_fingerprints": fps}, fh)
            second = self._run_cli("audit-all", "--live", live_p, "--query", q_p, "--baseline", base_p, "--format", "json", "--fail-on", "high")
            self.assertEqual(second.returncode, 0)
            self.assertEqual(json.loads(second.stdout)["summary"]["total_findings"], 0)

    def test_104_cli_invalid_graphql_syntax_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_p = os.path.join(td, "broken.graphql")
            with open(bad_p, "w", encoding="utf-8") as fh:
                fh.write("query Broken { unclosed(id: 1")
            proc = self._run_cli("audit-graphql", "--query", bad_p)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("ERROR:", proc.stderr)


if __name__ == "__main__":
    unittest.main()
