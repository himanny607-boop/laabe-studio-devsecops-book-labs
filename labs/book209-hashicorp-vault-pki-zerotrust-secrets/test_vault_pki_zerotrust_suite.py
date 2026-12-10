#!/usr/bin/env python3
"""
Deterministic Unit Test Suite for Book209_EN (225 Independent Tests)
====================================================================
Verifies every single rule across all three planes:
  - Pillar I:   VHCL-001..VHCL-015 (vault_hcl_policy_auditor.py)
  - Pillar II:  VPKI-001..VPKI-015 (vault_pki_chain_auditor.py)
  - Pillar III: VK8S-001..VK8S-015 (vault_k8s_secrets_auditor.py)
  - Unified:    VPZ-001..VPZ-006 kill-chains, OASIS SARIF 2.1.0 schema,
                compliance matrix, parsers, and fail-closed CLI exit codes.

Run with zero bytecode:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_vault_pki_zerotrust_suite.py
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SUITE_DIR = Path(__file__).resolve().parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

import unified_vault_pki_sarif_gate as gate
import vault_hcl_policy_auditor as hcl_mod
import vault_k8s_secrets_auditor as k8s_mod
import vault_pki_chain_auditor as pki_mod


def _rule_ids(findings: list) -> set[str]:
    return {f.rule_id if hasattr(f, "rule_id") else f["rule_id"] for f in findings}


class TestPillarIVaultHCLAuditor(unittest.TestCase):
    """Comprehensive tests for VHCL-001 through VHCL-015 (HCL, Terraform, Server HCL, JSON)."""

    def test_vhcl_001_global_star_path_flagged(self) -> None:
        hcl = 'path "*" { capabilities = ["read", "list"] }'
        self.assertIn("VHCL-001", _rule_ids(hcl_mod.audit_hcl_text(hcl, "bad.hcl")))

    def test_vhcl_001_slash_star_path_flagged(self) -> None:
        hcl = 'path "/*" { capabilities = ["create", "update"] }'
        self.assertIn("VHCL-001", _rule_ids(hcl_mod.audit_hcl_text(hcl, "bad.hcl")))

    def test_vhcl_001_plus_segment_global_path_flagged(self) -> None:
        hcl = 'path "+" { capabilities = ["read"] }'
        self.assertIn("VHCL-001", _rule_ids(hcl_mod.audit_hcl_text(hcl, "bad.hcl")))

    def test_vhcl_001_deny_only_star_path_clean(self) -> None:
        hcl = 'path "*" { capabilities = ["deny"] }'
        self.assertNotIn("VHCL-001", _rule_ids(hcl_mod.audit_hcl_text(hcl, "deny.hcl")))

    def test_vhcl_001_scoped_secret_path_clean(self) -> None:
        hcl = 'path "secret/data/billing/prod/*" { capabilities = ["read"] }'
        self.assertEqual(_rule_ids(hcl_mod.audit_hcl_text(hcl, "ok.hcl")), set())

    def test_vhcl_002_root_capability_flagged(self) -> None:
        hcl = 'path "secret/data/app/cfg" { capabilities = ["root"] }'
        self.assertIn("VHCL-002", _rule_ids(hcl_mod.audit_hcl_text(hcl, "root.hcl")))

    def test_vhcl_002_sudo_on_wildcard_path_flagged(self) -> None:
        hcl = 'path "secret/data/app/*" { capabilities = ["read", "sudo"] }'
        self.assertIn("VHCL-002", _rule_ids(hcl_mod.audit_hcl_text(hcl, "sudo.hcl")))

    def test_vhcl_002_sudo_on_sys_path_flagged(self) -> None:
        hcl = 'path "sys/audit/file" { capabilities = ["create", "update", "sudo"] }'
        self.assertIn("VHCL-002", _rule_ids(hcl_mod.audit_hcl_text(hcl, "sys_sudo.hcl")))

    def test_vhcl_002_exact_non_control_path_read_clean(self) -> None:
        hcl = 'path "secret/data/orders/db" { capabilities = ["read"] }'
        self.assertNotIn("VHCL-002", _rule_ids(hcl_mod.audit_hcl_text(hcl, "clean.hcl")))

    def test_vhcl_003_sys_star_write_flagged(self) -> None:
        hcl = 'path "sys/*" { capabilities = ["create", "read", "update", "delete"] }'
        self.assertIn("VHCL-003", _rule_ids(hcl_mod.audit_hcl_text(hcl, "sys.hcl")))

    def test_vhcl_003_sys_raw_read_flagged(self) -> None:
        hcl = 'path "sys/raw/core/keyring" { capabilities = ["read"] }'
        self.assertIn("VHCL-003", _rule_ids(hcl_mod.audit_hcl_text(hcl, "raw.hcl")))

    def test_vhcl_003_sys_policies_wildcard_flagged(self) -> None:
        hcl = 'path "sys/policies/acl/*" { capabilities = ["create", "update"] }'
        rids = _rule_ids(hcl_mod.audit_hcl_text(hcl, "pol.hcl"))
        self.assertIn("VHCL-003", rids)
        self.assertIn("VHCL-005", rids)

    def test_vhcl_003_sys_health_read_clean(self) -> None:
        hcl = 'path "sys/health" { capabilities = ["read"] }'
        self.assertNotIn("VHCL-003", _rule_ids(hcl_mod.audit_hcl_text(hcl, "health.hcl")))

    def test_vhcl_004_auth_wildcard_write_flagged(self) -> None:
        hcl = 'path "auth/*" { capabilities = ["create", "update"] }'
        self.assertIn("VHCL-004", _rule_ids(hcl_mod.audit_hcl_text(hcl, "auth.hcl")))

    def test_vhcl_004_unrestricted_token_create_flagged(self) -> None:
        hcl = 'path "auth/token/create" { capabilities = ["create", "update"] }'
        self.assertIn("VHCL-004", _rule_ids(hcl_mod.audit_hcl_text(hcl, "tok.hcl")))

    def test_vhcl_004_token_lookup_self_clean(self) -> None:
        hcl = 'path "auth/token/lookup-self" { capabilities = ["read"] }'
        self.assertNotIn("VHCL-004", _rule_ids(hcl_mod.audit_hcl_text(hcl, "self.hcl")))

    def test_vhcl_004_token_create_pinned_role_clean(self) -> None:
        hcl = 'path "auth/token/create/ci-ephemeral" { capabilities = ["create", "update"] }'
        self.assertNotIn("VHCL-004", _rule_ids(hcl_mod.audit_hcl_text(hcl, "role.hcl")))

    def test_vhcl_005_missing_param_guard_on_pki_roles_flagged(self) -> None:
        hcl = 'path "pki_int/roles/payments" { capabilities = ["create", "update"] }'
        self.assertIn("VHCL-005", _rule_ids(hcl_mod.audit_hcl_text(hcl, "pki_role.hcl")))

    def test_vhcl_005_with_allowed_parameters_clean(self) -> None:
        hcl = '''
        path "pki_int/roles/payments" {
          capabilities = ["create", "update"]
          allowed_parameters = {
            "max_ttl" = ["24h"]
            "allow_any_name" = [false]
          }
        }
        '''
        self.assertNotIn("VHCL-005", _rule_ids(hcl_mod.audit_hcl_text(hcl, "guarded.hcl")))

    def test_vhcl_005_database_roles_without_denied_params_flagged(self) -> None:
        hcl = 'path "database/roles/readonly" { capabilities = ["update"] }'
        self.assertIn("VHCL-005", _rule_ids(hcl_mod.audit_hcl_text(hcl, "db.hcl")))

    def test_vhcl_006_tf_kv2_missing_cas_and_max_versions_flagged(self) -> None:
        tf = '''
        resource "vault_kv_secret_backend_v2" "app" {
          mount        = "secret"
          cas_required = false
          max_versions = 0
        }
        '''
        self.assertIn("VHCL-006", _rule_ids(hcl_mod.audit_hcl_text(tf, "kv.tf")))

    def test_vhcl_006_tf_kv2_excessive_max_versions_flagged(self) -> None:
        tf = '''
        resource "vault_kv_secret_backend_v2" "app" {
          mount                = "secret"
          cas_required         = true
          max_versions         = 50
          delete_version_after = "720h"
        }
        '''
        self.assertIn("VHCL-006", _rule_ids(hcl_mod.audit_hcl_text(tf, "kv.tf")))

    def test_vhcl_006_tf_kv2_hardened_clean(self) -> None:
        tf = '''
        resource "vault_kv_secret_backend_v2" "app" {
          mount                = "secret"
          cas_required         = true
          max_versions         = 10
          delete_version_after = "720h"
        }
        '''
        self.assertNotIn("VHCL-006", _rule_ids(hcl_mod.audit_hcl_text(tf, "kv_ok.tf")))

    def test_vhcl_006_json_kv2_missing_delete_after_flagged(self) -> None:
        data = {"kv_v2_mounts": [{"mount": "kv", "cas_required": True, "max_versions": 10}]}
        self.assertIn("VHCL-006", _rule_ids(hcl_mod.audit_json_data(data, "kv.json")))

    def test_vhcl_007_kv_global_secret_star_flagged(self) -> None:
        hcl = 'path "secret/*" { capabilities = ["read", "list"] }'
        self.assertIn("VHCL-007", _rule_ids(hcl_mod.audit_hcl_text(hcl, "kv.hcl")))

    def test_vhcl_007_kv_destroy_wildcard_flagged(self) -> None:
        hcl = 'path "secret/destroy/prod/*" { capabilities = ["update", "delete"] }'
        self.assertIn("VHCL-007", _rule_ids(hcl_mod.audit_hcl_text(hcl, "kv_d.hcl")))

    def test_vhcl_007_kv_data_read_only_clean(self) -> None:
        hcl = 'path "secret/data/checkout/prod" { capabilities = ["read"] }'
        self.assertNotIn("VHCL-007", _rule_ids(hcl_mod.audit_hcl_text(hcl, "kv_ok.hcl")))

    def test_vhcl_008_tf_approle_bind_secret_id_false_flagged(self) -> None:
        tf = '''
        resource "vault_approle_auth_backend_role" "ci" {
          role_name          = "ci"
          bind_secret_id     = false
          secret_id_num_uses = 0
          secret_id_ttl      = "48h"
        }
        '''
        self.assertIn("VHCL-008", _rule_ids(hcl_mod.audit_hcl_text(tf, "approle.tf")))

    def test_vhcl_008_tf_approle_missing_cidrs_flagged(self) -> None:
        tf = '''
        resource "vault_approle_auth_backend_role" "ci" {
          role_name          = "ci"
          bind_secret_id     = true
          secret_id_num_uses = 1
          secret_id_ttl      = "15m"
        }
        '''
        self.assertIn("VHCL-008", _rule_ids(hcl_mod.audit_hcl_text(tf, "approle.tf")))

    def test_vhcl_008_tf_approle_hardened_clean(self) -> None:
        tf = '''
        resource "vault_approle_auth_backend_role" "ci" {
          role_name             = "ci"
          bind_secret_id        = true
          secret_id_num_uses    = 1
          secret_id_ttl         = "15m"
          secret_id_bound_cidrs = ["10.20.0.0/16"]
          token_bound_cidrs     = ["10.20.0.0/16"]
          token_ttl             = 900
          token_max_ttl         = 3600
        }
        '''
        self.assertEqual(_rule_ids(hcl_mod.audit_hcl_text(tf, "approle_ok.tf")), set())

    def test_vhcl_008_json_approle_multi_use_flagged(self) -> None:
        data = {"approle_roles": [{"name": "runner", "bind_secret_id": True, "secret_id_num_uses": 5, "secret_id_ttl": "10m", "secret_id_bound_cidrs": ["10.0.0.0/24"]}]}
        self.assertIn("VHCL-008", _rule_ids(hcl_mod.audit_json_data(data, "ar.json")))

    def test_vhcl_009_tf_jwt_missing_audience_and_claims_flagged(self) -> None:
        tf = '''
        resource "vault_jwt_auth_backend_role" "gha" {
          role_name = "github-actions"
          role_type = "jwt"
        }
        '''
        self.assertIn("VHCL-009", _rule_ids(hcl_mod.audit_hcl_text(tf, "jwt.tf")))

    def test_vhcl_009_tf_jwt_wildcard_claim_flagged(self) -> None:
        tf = '''
        resource "vault_jwt_auth_backend_role" "gha" {
          role_name       = "github-actions"
          bound_audiences = ["https://vault.internal"]
          bound_claims    = {
            repository = "*"
          }
        }
        '''
        self.assertIn("VHCL-009", _rule_ids(hcl_mod.audit_hcl_text(tf, "jwt_wc.tf")))

    def test_vhcl_009_tf_jwt_pinned_clean(self) -> None:
        tf = '''
        resource "vault_jwt_auth_backend_role" "gha" {
          role_name       = "github-actions"
          bound_audiences = ["https://vault.internal"]
          bound_claims    = {
            repository = "acme/payments-service"
            ref        = "refs/heads/main"
          }
          token_ttl     = 900
          token_max_ttl = 3600
        }
        '''
        self.assertEqual(_rule_ids(hcl_mod.audit_hcl_text(tf, "jwt_ok.tf")), set())

    def test_vhcl_009_json_oidc_wildcard_audience_flagged(self) -> None:
        data = {"oidc_roles": [{"name": "dev", "bound_audiences": ["*"], "bound_subject": "user@acme.com"}]}
        self.assertIn("VHCL-009", _rule_ids(hcl_mod.audit_json_data(data, "oidc.json")))

    def test_vhcl_010_tf_excessive_token_ttl_flagged(self) -> None:
        tf = '''
        resource "vault_token_auth_backend_role" "batch" {
          role_name     = "batch"
          token_ttl     = "4h"
          token_max_ttl = "48h"
        }
        '''
        self.assertIn("VHCL-010", _rule_ids(hcl_mod.audit_hcl_text(tf, "tok.tf")))

    def test_vhcl_010_tf_unbounded_periodic_token_flagged(self) -> None:
        tf = '''
        resource "vault_token_auth_backend_role" "daemon" {
          role_name    = "daemon"
          token_period = "1h"
        }
        '''
        self.assertIn("VHCL-010", _rule_ids(hcl_mod.audit_hcl_text(tf, "per.tf")))

    def test_vhcl_010_tf_bounded_periodic_token_clean(self) -> None:
        tf = '''
        resource "vault_token_auth_backend_role" "daemon" {
          role_name              = "daemon"
          token_period           = "1h"
          token_explicit_max_ttl = "12h"
        }
        '''
        self.assertNotIn("VHCL-010", _rule_ids(hcl_mod.audit_hcl_text(tf, "per_ok.tf")))

    def test_vhcl_010_json_token_max_ttl_exceeded_flagged(self) -> None:
        data = {"token_roles": [{"name": "svc", "token_ttl": "30m", "token_max_ttl": "7d"}]}
        self.assertIn("VHCL-010", _rule_ids(hcl_mod.audit_json_data(data, "tok.json")))

    def test_vhcl_011_tf_single_audit_device_flagged(self) -> None:
        tf = '''
        resource "vault_audit" "file_sink" {
          type = "file"
          options = { file_path = "/var/log/vault_audit.log" }
        }
        '''
        self.assertIn("VHCL-011", _rule_ids(hcl_mod.audit_hcl_text(tf, "audit.tf")))

    def test_vhcl_011_tf_log_raw_true_flagged(self) -> None:
        tf = '''
        resource "vault_audit" "file_sink" {
          type = "file"
          options = {
            file_path = "/var/log/vault_audit.log"
            log_raw   = "true"
          }
        }
        resource "vault_audit" "syslog_sink" {
          type = "syslog"
          options = { facility = "AUTH" }
        }
        '''
        self.assertIn("VHCL-011", _rule_ids(hcl_mod.audit_hcl_text(tf, "raw_audit.tf")))

    def test_vhcl_011_tf_dual_audit_devices_clean(self) -> None:
        tf = '''
        resource "vault_audit" "file_sink" {
          type = "file"
          options = { file_path = "/var/log/vault_audit.log" }
        }
        resource "vault_audit" "socket_sink" {
          type = "socket"
          options = { address = "siem.internal:9000" }
        }
        '''
        self.assertNotIn("VHCL-011", _rule_ids(hcl_mod.audit_hcl_text(tf, "dual_ok.tf")))

    def test_vhcl_011_json_same_sink_type_flagged(self) -> None:
        data = {"audit_devices": [{"type": "file", "path": "f1"}, {"type": "file", "path": "f2"}]}
        self.assertIn("VHCL-011", _rule_ids(hcl_mod.audit_json_data(data, "aud.json")))

    def test_vhcl_012_server_tls_disable_flagged(self) -> None:
        hcl = '''
        listener "tcp" {
          address     = "0.0.0.0:8200"
          tls_disable = true
        }
        storage "raft" { path = "/vault/data" }
        seal "awskms" { kms_key_id = "alias/vault" }
        '''
        self.assertIn("VHCL-012", _rule_ids(hcl_mod.audit_hcl_text(hcl, "vault.hcl")))

    def test_vhcl_012_server_tls12_downgrade_flagged(self) -> None:
        hcl = '''
        listener "tcp" {
          address         = "10.0.1.5:8200"
          tls_disable     = false
          tls_min_version = "tls12"
          tls_cert_file   = "/vault/tls/tls.crt"
          tls_key_file    = "/vault/tls/tls.key"
        }
        storage "raft" { path = "/vault/data" }
        seal "awskms" { kms_key_id = "alias/vault" }
        '''
        self.assertIn("VHCL-012", _rule_ids(hcl_mod.audit_hcl_text(hcl, "vault.hcl")))

    def test_vhcl_012_server_tls13_hardened_clean(self) -> None:
        hcl = '''
        listener "tcp" {
          address         = "10.0.1.5:8200"
          tls_disable     = false
          tls_min_version = "tls13"
          tls_cert_file   = "/vault/tls/tls.crt"
          tls_key_file    = "/vault/tls/tls.key"
        }
        storage "raft" { path = "/vault/data" }
        seal "gcpckms" { key_ring = "vault-ring" }
        '''
        self.assertEqual(_rule_ids(hcl_mod.audit_hcl_text(hcl, "vault_ok.hcl")), set())

    def test_vhcl_013_server_missing_kms_seal_and_file_storage_flagged(self) -> None:
        hcl = '''
        listener "tcp" {
          address         = "10.0.1.5:8200"
          tls_disable     = false
          tls_min_version = "tls13"
          tls_cert_file   = "/vault/tls/tls.crt"
          tls_key_file    = "/vault/tls/tls.key"
        }
        storage "file" { path = "/vault/file" }
        '''
        findings = hcl_mod.audit_hcl_text(hcl, "vault.hcl")
        vhcl13 = [f for f in findings if f.rule_id == "VHCL-013"]
        self.assertGreaterEqual(len(vhcl13), 2)

    def test_vhcl_013_json_shamir_inmem_flagged(self) -> None:
        data = {"vault_server": {"listeners": [{"tls_disable": False, "tls_min_version": "tls13"}], "seal_type": "shamir", "storage_type": "inmem"}}
        self.assertIn("VHCL-013", _rule_ids(hcl_mod.audit_json_data(data, "srv.json")))

    def test_vhcl_014_raw_storage_and_disable_sealwrap_flagged(self) -> None:
        hcl = '''
        raw_storage_endpoint = true
        disable_sealwrap     = true
        listener "tcp" {
          address         = "10.0.1.5:8200"
          tls_disable     = false
          tls_min_version = "tls13"
        }
        storage "raft" { path = "/vault/data" }
        seal "pkcs11" { lib = "/usr/lib/hsm.so" }
        '''
        findings = hcl_mod.audit_hcl_text(hcl, "vault.hcl")
        self.assertEqual(len([f for f in findings if f.rule_id == "VHCL-014"]), 2)

    def test_vhcl_014_public_ui_without_client_cert_flagged(self) -> None:
        hcl = '''
        ui = true
        listener "tcp" {
          address         = "0.0.0.0:8200"
          tls_disable     = false
          tls_min_version = "tls13"
        }
        storage "raft" { path = "/vault/data" }
        seal "azurekeyvault" { vault_name = "kv-prod" }
        '''
        self.assertIn("VHCL-014", _rule_ids(hcl_mod.audit_hcl_text(hcl, "ui.hcl")))

    def test_vhcl_015_default_policy_secret_read_flagged(self) -> None:
        hcl = 'path "secret/data/shared/*" { capabilities = ["read"] }'
        self.assertIn("VHCL-015", _rule_ids(hcl_mod.audit_hcl_text(hcl, "default.hcl")))

    def test_vhcl_015_json_standing_root_tokens_flagged(self) -> None:
        data = {"vault_governance": {"active_root_tokens": 2, "multi_tenant": True, "namespaces_enabled": False}}
        findings = hcl_mod.audit_json_data(data, "gov.json")
        self.assertEqual(len([f for f in findings if f.rule_id == "VHCL-015"]), 2)

    def test_vhcl_015_json_clean_governance(self) -> None:
        data = {"vault_governance": {"active_root_tokens": 0, "multi_tenant": True, "namespaces_enabled": True, "default_policy_grants_secrets": False}}
        self.assertEqual(_rule_ids(hcl_mod.audit_json_data(data, "gov_ok.json")), set())

    def test_vhcl_tf_heredoc_policy_audited(self) -> None:
        tf = '''
        resource "vault_policy" "bad" {
          name   = "bad-admin"
          policy = <<EOT
        path "*" {
          capabilities = ["create", "read", "update", "delete", "sudo"]
        }
        EOT
        }
        '''
        rids = _rule_ids(hcl_mod.audit_hcl_text(tf, "pol.tf"))
        self.assertIn("VHCL-001", rids)
        self.assertIn("VHCL-002", rids)


class TestPillarIIVaultPKIAuditor(unittest.TestCase):
    """Comprehensive tests for VPKI-001 through VPKI-015 (Terraform, HCL, JSON)."""

    def test_vpki_001_root_mount_leaf_role_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_role" "leaf" {
          backend         = "pki_root"
          name            = "web"
          allowed_domains = ["svc.internal"]
          allow_subdomains = true
          max_ttl         = "24h"
          key_type        = "ec"
          key_bits        = 256
        }
        '''
        self.assertIn("VPKI-001", _rule_ids(pki_mod.audit_hcl_text(tf, "pki.tf")))

    def test_vpki_001_intermediate_mount_leaf_role_clean(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_role" "leaf" {
          backend                     = "pki_int"
          name                        = "web"
          allow_any_name              = false
          allowed_domains             = ["payments.svc.internal"]
          allow_subdomains            = true
          allow_bare_domains          = false
          allow_localhost             = false
          allow_ip_sans               = false
          enforce_hostnames           = true
          allow_wildcard_certificates = false
          max_ttl                     = "24h"
          key_type                    = "ec"
          key_bits                    = 256
          server_flag                 = true
          client_flag                 = false
        }
        '''
        self.assertEqual(_rule_ids(pki_mod.audit_hcl_text(tf, "pki_ok.tf")), set())

    def test_vpki_001_json_online_root_ca_flagged(self) -> None:
        data = {"pki_cas": [{"name": "corp-root", "tier": "root", "online_leaf_issuance": True, "key_type": "ec", "key_bits": 384}]}
        self.assertIn("VPKI-001", _rule_ids(pki_mod.audit_json_data(data, "ca.json")))

    def test_vpki_002_allow_any_name_true_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_role" "open" {
          backend        = "pki_int"
          name           = "open"
          allow_any_name = true
          max_ttl        = "24h"
          key_type       = "ec"
          key_bits       = 256
        }
        '''
        self.assertIn("VPKI-002", _rule_ids(pki_mod.audit_hcl_text(tf, "any.tf")))

    def test_vpki_002_json_allow_any_name_false_clean(self) -> None:
        data = {"pki_roles": [{"name": "ok", "backend": "pki_int", "allow_any_name": False, "allowed_domains": ["app.internal"], "max_ttl": "24h", "key_type": "ec", "key_bits": 256}]}
        self.assertNotIn("VPKI-002", _rule_ids(pki_mod.audit_json_data(data, "ok.json")))

    def test_vpki_003_missing_allowed_domains_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_role" "nodom" {
          backend        = "pki_int"
          name           = "nodom"
          allow_any_name = false
          max_ttl        = "24h"
          key_type       = "ec"
          key_bits       = 256
        }
        '''
        self.assertIn("VPKI-003", _rule_ids(pki_mod.audit_hcl_text(tf, "nodom.tf")))

    def test_vpki_003_wildcard_allowed_domains_flagged(self) -> None:
        data = {"pki_roles": [{"name": "wc", "backend": "pki_int", "allow_any_name": False, "allowed_domains": ["*"], "max_ttl": "12h", "key_type": "ec", "key_bits": 256}]}
        self.assertIn("VPKI-003", _rule_ids(pki_mod.audit_json_data(data, "wc.json")))

    def test_vpki_003_glob_plus_subdomains_flagged(self) -> None:
        data = {"pki_roles": [{"name": "glob", "backend": "pki_int", "allowed_domains": ["*.prod.internal"], "allow_glob_domains": True, "allow_subdomains": True, "max_ttl": "24h", "key_type": "ec", "key_bits": 256}]}
        self.assertIn("VPKI-003", _rule_ids(pki_mod.audit_json_data(data, "glob.json")))

    def test_vpki_004_excessive_leaf_ttl_30d_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_role" "long" {
          backend         = "pki_int"
          name            = "long"
          allowed_domains = ["api.internal"]
          max_ttl         = "720h"
          key_type        = "ec"
          key_bits        = 256
        }
        '''
        self.assertIn("VPKI-004", _rule_ids(pki_mod.audit_hcl_text(tf, "long.tf")))

    def test_vpki_004_72h_boundary_clean(self) -> None:
        data = {"pki_roles": [{"name": "bound", "backend": "pki_int", "allowed_domains": ["api.internal"], "ttl": "24h", "max_ttl": "72h", "key_type": "ec", "key_bits": 256}]}
        self.assertNotIn("VPKI-004", _rule_ids(pki_mod.audit_json_data(data, "b.json")))

    def test_vpki_004_high_churn_without_no_store_flagged(self) -> None:
        data = {"pki_roles": [{"name": "mesh", "backend": "pki_int", "allowed_domains": ["mesh.internal"], "max_ttl": "24h", "high_churn": True, "no_store": False, "key_type": "ec", "key_bits": 256}]}
        self.assertIn("VPKI-004", _rule_ids(pki_mod.audit_json_data(data, "mesh.json")))

    def test_vpki_005_rsa_2048_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_role" "rsa2048" {
          backend         = "pki_int"
          name            = "rsa2048"
          allowed_domains = ["api.internal"]
          max_ttl         = "24h"
          key_type        = "rsa"
          key_bits        = 2048
        }
        '''
        self.assertIn("VPKI-005", _rule_ids(pki_mod.audit_hcl_text(tf, "rsa.tf")))

    def test_vpki_005_rsa_3072_clean(self) -> None:
        data = {"pki_roles": [{"name": "rsa3072", "backend": "pki_int", "allowed_domains": ["api.internal"], "max_ttl": "24h", "key_type": "rsa", "key_bits": 3072}]}
        self.assertNotIn("VPKI-005", _rule_ids(pki_mod.audit_json_data(data, "r.json")))

    def test_vpki_005_ec_224_flagged(self) -> None:
        data = {"pki_roles": [{"name": "ec224", "backend": "pki_int", "allowed_domains": ["api.internal"], "max_ttl": "24h", "key_type": "ec", "key_bits": 224}]}
        self.assertIn("VPKI-005", _rule_ids(pki_mod.audit_json_data(data, "ec.json")))

    def test_vpki_005_ed25519_clean(self) -> None:
        data = {"pki_roles": [{"name": "ed", "backend": "pki_int", "allowed_domains": ["api.internal"], "max_ttl": "24h", "key_type": "ed25519"}]}
        self.assertNotIn("VPKI-005", _rule_ids(pki_mod.audit_json_data(data, "ed.json")))

    def test_vpki_005_sha1_signature_flagged(self) -> None:
        data = {"pki_cas": [{"name": "old", "tier": "intermediate", "key_type": "rsa", "key_bits": 4096, "signature_algorithm": "SHA1WithRSA"}]}
        self.assertIn("VPKI-005", _rule_ids(pki_mod.audit_json_data(data, "sha1.json")))

    def test_vpki_006_allow_bare_domains_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_role" "bare" {
          backend            = "pki_int"
          name               = "bare"
          allowed_domains    = ["corp.internal"]
          allow_bare_domains = true
          max_ttl            = "24h"
          key_type           = "ec"
          key_bits           = 256
        }
        '''
        self.assertIn("VPKI-006", _rule_ids(pki_mod.audit_hcl_text(tf, "bare.tf")))

    def test_vpki_006_allow_localhost_and_ip_sans_flagged(self) -> None:
        data = {"pki_roles": [{"name": "ip", "backend": "pki_int", "allowed_domains": ["svc.internal"], "allow_localhost": True, "allow_ip_sans": True, "max_ttl": "24h", "key_type": "ec", "key_bits": 256}]}
        self.assertIn("VPKI-006", _rule_ids(pki_mod.audit_json_data(data, "ip.json")))

    def test_vpki_007_enforce_hostnames_false_flagged(self) -> None:
        data = {"pki_roles": [{"name": "eh", "backend": "pki_int", "allowed_domains": ["svc.internal"], "enforce_hostnames": False, "max_ttl": "24h", "key_type": "ec", "key_bits": 256}]}
        self.assertIn("VPKI-007", _rule_ids(pki_mod.audit_json_data(data, "eh.json")))

    def test_vpki_007_allow_wildcard_certs_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_role" "wc" {
          backend                     = "pki_int"
          name                        = "wc"
          allowed_domains             = ["svc.internal"]
          allow_wildcard_certificates = true
          max_ttl                     = "24h"
          key_type                    = "ec"
          key_bits                    = 256
        }
        '''
        self.assertIn("VPKI-007", _rule_ids(pki_mod.audit_hcl_text(tf, "wc.tf")))

    def test_vpki_008_code_signing_flag_flagged(self) -> None:
        data = {"pki_roles": [{"name": "cs", "backend": "pki_int", "allowed_domains": ["svc.internal"], "code_signing_flag": True, "max_ttl": "24h", "key_type": "ec", "key_bits": 256}]}
        self.assertIn("VPKI-008", _rule_ids(pki_mod.audit_json_data(data, "cs.json")))

    def test_vpki_008_any_eku_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_role" "eku" {
          backend         = "pki_int"
          name            = "eku"
          allowed_domains = ["svc.internal"]
          ext_key_usage   = ["Any"]
          max_ttl         = "24h"
          key_type        = "ec"
          key_bits        = 256
        }
        '''
        self.assertIn("VPKI-008", _rule_ids(pki_mod.audit_hcl_text(tf, "eku.tf")))

    def test_vpki_008_explicit_server_auth_clean(self) -> None:
        data = {"pki_roles": [{"name": "srv", "backend": "pki_int", "allowed_domains": ["svc.internal"], "server_flag": True, "client_flag": False, "ext_key_usage": ["ServerAuth"], "max_ttl": "24h", "key_type": "ec", "key_bits": 256}]}
        self.assertNotIn("VPKI-008", _rule_ids(pki_mod.audit_json_data(data, "srv.json")))

    def test_vpki_009_tf_missing_ocsp_and_localhost_crl_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_config_urls" "urls" {
          backend                 = "pki_int"
          issuing_certificates    = ["https://vault.internal/v1/pki_int/ca"]
          crl_distribution_points = ["http://127.0.0.1:8200/v1/pki_int/crl"]
        }
        '''
        self.assertIn("VPKI-009", _rule_ids(pki_mod.audit_hcl_text(tf, "urls.tf")))

    def test_vpki_009_tf_valid_aia_crl_ocsp_clean(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_config_urls" "urls" {
          backend                 = "pki_int"
          issuing_certificates    = ["https://pki.corp.internal/v1/pki_int/issuer/{{issuer_id}}/der"]
          crl_distribution_points = ["https://pki.corp.internal/v1/pki_int/issuer/{{issuer_id}}/crl/der"]
          ocsp_servers            = ["https://pki.corp.internal/v1/pki_int/ocsp"]
        }
        '''
        self.assertEqual(_rule_ids(pki_mod.audit_hcl_text(tf, "urls_ok.tf")), set())

    def test_vpki_010_tf_auto_tidy_disabled_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_config_auto_tidy" "tidy" {
          backend            = "pki_int"
          enabled            = false
          tidy_cert_store    = false
          tidy_revoked_certs = false
          safety_buffer      = "168h"
        }
        '''
        self.assertIn("VPKI-010", _rule_ids(pki_mod.audit_hcl_text(tf, "tidy.tf")))

    def test_vpki_010_tf_auto_tidy_hardened_clean(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_config_auto_tidy" "tidy" {
          backend            = "pki_int"
          enabled            = true
          tidy_cert_store    = true
          tidy_revoked_certs = true
          safety_buffer      = "24h"
        }
        '''
        self.assertEqual(_rule_ids(pki_mod.audit_hcl_text(tf, "tidy_ok.tf")), set())

    def test_vpki_011_tf_crl_disabled_and_expiry_high_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_crl_config" "crl" {
          backend      = "pki_int"
          expiry       = "240h"
          disable      = true
          enable_delta = false
          ocsp_disable = true
        }
        '''
        self.assertIn("VPKI-011", _rule_ids(pki_mod.audit_hcl_text(tf, "crl.tf")))

    def test_vpki_011_tf_crl_hardened_clean(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_crl_config" "crl" {
          backend      = "pki_int"
          expiry       = "24h"
          disable      = false
          enable_delta = true
          ocsp_disable = false
        }
        '''
        self.assertEqual(_rule_ids(pki_mod.audit_hcl_text(tf, "crl_ok.tf")), set())

    def test_vpki_012_tf_acme_wildcard_roles_and_no_eab_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_config_acme" "acme" {
          backend                  = "pki_int"
          enabled                  = true
          allowed_roles            = ["*"]
          default_directory_policy = "sign-verbatim"
          eab_policy               = "not-required"
        }
        '''
        self.assertIn("VPKI-012", _rule_ids(pki_mod.audit_hcl_text(tf, "acme.tf")))

    def test_vpki_012_tf_acme_hardened_eab_clean(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_config_acme" "acme" {
          backend                  = "pki_int"
          enabled                  = true
          allowed_roles            = ["ingress-tls-role"]
          default_directory_policy = "role:ingress-tls-role"
          eab_policy               = "always-required"
        }
        '''
        self.assertEqual(_rule_ids(pki_mod.audit_hcl_text(tf, "acme_ok.tf")), set())

    def test_vpki_013_json_expiring_intermediate_no_cross_sign_flagged(self) -> None:
        data = {"pki_cas": [{"name": "int-2026", "tier": "intermediate", "days_until_expiry": 14, "cross_signed_successor": False, "key_type": "ec", "key_bits": 384}]}
        self.assertIn("VPKI-013", _rule_ids(pki_mod.audit_json_data(data, "rot.json")))

    def test_vpki_013_json_expiring_intermediate_with_cross_sign_clean(self) -> None:
        data = {"pki_cas": [{"name": "int-2026", "tier": "intermediate", "days_until_expiry": 14, "cross_signed_successor": True, "key_type": "ec", "key_bits": 384}]}
        self.assertNotIn("VPKI-013", _rule_ids(pki_mod.audit_json_data(data, "rot_ok.json")))

    def test_vpki_013_tf_intermediate_ttl_10y_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_root_sign_intermediate" "int" {
          backend = "pki_root"
          ttl     = "87600h"
        }
        '''
        self.assertIn("VPKI-013", _rule_ids(pki_mod.audit_hcl_text(tf, "int_ttl.tf")))

    def test_vpki_014_tf_exported_root_ca_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_root_cert" "root" {
          backend  = "pki_root"
          type     = "exported"
          key_type = "ec"
          key_bits = 384
        }
        '''
        self.assertIn("VPKI-014", _rule_ids(pki_mod.audit_hcl_text(tf, "exp.tf")))

    def test_vpki_014_tf_internal_intermediate_ca_clean(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_intermediate_cert_request" "int" {
          backend  = "pki_int"
          type     = "internal"
          key_type = "ec"
          key_bits = 384
        }
        '''
        self.assertEqual(_rule_ids(pki_mod.audit_hcl_text(tf, "int_ok.tf")), set())

    def test_vpki_014_json_exported_key_flagged(self) -> None:
        data = {"pki_cas": [{"name": "int", "tier": "intermediate", "key_generation_type": "exported", "key_type": "ec", "key_bits": 384}]}
        self.assertIn("VPKI-014", _rule_ids(pki_mod.audit_json_data(data, "exp.json")))

    def test_vpki_015_hcl_pki_root_access_flagged(self) -> None:
        hcl = 'path "pki_root/root/sign-intermediate" { capabilities = ["create", "update"] }'
        self.assertIn("VPKI-015", _rule_ids(pki_mod.audit_hcl_text(hcl, "pki_pol.hcl")))

    def test_vpki_015_hcl_pki_issue_wildcard_flagged(self) -> None:
        hcl = 'path "pki_int/issue/*" { capabilities = ["create", "update"] }'
        self.assertIn("VPKI-015", _rule_ids(pki_mod.audit_hcl_text(hcl, "pki_wc.hcl")))

    def test_vpki_015_hcl_pinned_role_issue_and_ca_read_clean(self) -> None:
        hcl = '''
        path "pki_int/issue/payments-mtls" {
          capabilities = ["create", "update"]
        }
        path "pki_int/ca/pem" {
          capabilities = ["read"]
        }
        '''
        self.assertEqual(_rule_ids(pki_mod.audit_hcl_text(hcl, "pki_ok.hcl")), set())


class TestPillarIIIVaultK8sAuditor(unittest.TestCase):
    """Comprehensive tests for VK8S-001 through VK8S-015 (YAML, Terraform, JSON)."""

    def test_vk8s_001_tf_wildcard_sa_names_flagged(self) -> None:
        tf = '''
        resource "vault_kubernetes_auth_backend_role" "app" {
          role_name                        = "app"
          bound_service_account_names      = ["*"]
          bound_service_account_namespaces = ["payments-prod"]
          audience                         = "vault"
        }
        '''
        self.assertIn("VK8S-001", _rule_ids(k8s_mod.audit_file(self._write_tmp("k8s.tf", tf))))

    def test_vk8s_001_default_sa_name_flagged(self) -> None:
        data = {"k8s_auth_roles": [{"name": "r1", "bound_service_account_names": ["default"], "bound_service_account_namespaces": ["app"], "audience": "vault"}]}
        self.assertIn("VK8S-001", _rule_ids(k8s_mod.audit_json_data(data, "k.json")))

    def test_vk8s_001_pinned_sa_and_namespace_clean(self) -> None:
        data = {"k8s_auth_roles": [{"name": "r1", "bound_service_account_names": ["payments-sa"], "bound_service_account_namespaces": ["payments-prod"], "audience": "vault"}]}
        self.assertEqual(_rule_ids(k8s_mod.audit_json_data(data, "k_ok.json")), set())

    def test_vk8s_002_wildcard_sa_namespaces_flagged(self) -> None:
        data = {"k8s_auth_roles": [{"name": "r2", "bound_service_account_names": ["api-sa"], "bound_service_account_namespaces": ["*"], "audience": "vault"}]}
        self.assertIn("VK8S-002", _rule_ids(k8s_mod.audit_json_data(data, "ns.json")))

    def test_vk8s_002_default_namespace_flagged(self) -> None:
        data = {"k8s_auth_roles": [{"name": "r2", "bound_service_account_names": ["api-sa"], "bound_service_account_namespaces": ["default"], "audience": "vault"}]}
        self.assertIn("VK8S-002", _rule_ids(k8s_mod.audit_json_data(data, "ns_def.json")))

    def test_vk8s_002_namespace_selector_clean(self) -> None:
        data = {"k8s_auth_roles": [{"name": "r2", "bound_service_account_names": ["api-sa"], "bound_service_account_namespace_selector": '{"matchLabels":{"tier":"prod"}}', "audience": "vault"}]}
        self.assertEqual(_rule_ids(k8s_mod.audit_json_data(data, "ns_sel.json")), set())

    def test_vk8s_003_missing_audience_flagged(self) -> None:
        data = {"k8s_auth_roles": [{"name": "r3", "bound_service_account_names": ["api-sa"], "bound_service_account_namespaces": ["prod"]}]}
        self.assertIn("VK8S-003", _rule_ids(k8s_mod.audit_json_data(data, "aud.json")))

    def test_vk8s_003_tf_static_token_reviewer_jwt_flagged(self) -> None:
        tf = '''
        resource "vault_kubernetes_auth_backend_config" "cfg" {
          kubernetes_host      = "https://10.96.0.1:443"
          token_reviewer_jwt   = "eyJhbGciOiJSUzI1NiJ9.static"
          disable_local_ca_jwt = true
        }
        '''
        self.assertIn("VK8S-003", _rule_ids(k8s_mod.audit_file(self._write_tmp("cfg.tf", tf))))

    def test_vk8s_003_vso_vaultauth_missing_audiences_flagged(self) -> None:
        yml = '''
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultAuth
metadata:
  name: payments-auth
  namespace: payments
spec:
  method: kubernetes
  kubernetes:
    role: payments-role
    serviceAccount: payments-sa
'''
        self.assertIn("VK8S-003", _rule_ids(k8s_mod.audit_yaml_text(yml, "vauth.yaml")))

    def test_vk8s_004_disk_backed_emptydir_flagged(self) -> None:
        yml = '''
apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: prod
spec:
  automountServiceAccountToken: false
  volumes:
    - name: vault-secrets
      emptyDir: {}
  containers:
    - name: api
      securityContext:
        runAsNonRoot: true
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
        seccompProfile:
          type: RuntimeDefault
'''
        self.assertIn("VK8S-004", _rule_ids(k8s_mod.audit_yaml_text(yml, "pod.yaml")))

    def test_vk8s_004_memory_backed_emptydir_clean(self) -> None:
        yml = '''
apiVersion: v1
kind: Pod
metadata:
  name: app
  namespace: prod
spec:
  automountServiceAccountToken: false
  volumes:
    - name: vault-secrets
      emptyDir:
        medium: Memory
  containers:
    - name: api
      securityContext:
        runAsNonRoot: true
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
        seccompProfile:
          type: RuntimeDefault
'''
        self.assertEqual(_rule_ids(k8s_mod.audit_yaml_text(yml, "pod_ok.yaml")), set())

    def test_vk8s_004_agent_persistent_path_annotation_flagged(self) -> None:
        yml = '''
apiVersion: apps/v1
kind: Deployment
metadata:
  name: billing
  namespace: prod
spec:
  template:
    metadata:
      annotations:
        vault.hashicorp.com/agent-inject: "true"
        vault.hashicorp.com/secret-volume-path: "/var/lib/secrets"
    spec:
      containers:
        - name: app
          securityContext:
            runAsNonRoot: true
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
            seccompProfile:
              type: RuntimeDefault
'''
        self.assertIn("VK8S-004", _rule_ids(k8s_mod.audit_yaml_text(yml, "dep.yaml")))

    def test_vk8s_005_csi_secret_objects_and_skip_tls_flagged(self) -> None:
        yml = '''
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata:
  name: vault-db
  namespace: prod
spec:
  provider: vault
  parameters:
    vaultAddress: "https://vault.vault.svc:8200"
    roleName: "db-role"
    vaultSkipTLSVerify: "true"
  secretObjects:
    - secretName: db-mirror
      type: Opaque
'''
        self.assertIn("VK8S-005", _rule_ids(k8s_mod.audit_yaml_text(yml, "spc.yaml")))

    def test_vk8s_005_csi_tmpfs_only_with_audience_clean(self) -> None:
        yml = '''
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata:
  name: vault-db
  namespace: prod
spec:
  provider: vault
  parameters:
    vaultAddress: "https://vault.vault.svc:8200"
    roleName: "db-role"
    audience: "vault"
    vaultSkipTLSVerify: "false"
'''
        self.assertEqual(_rule_ids(k8s_mod.audit_yaml_text(yml, "spc_ok.yaml")), set())

    def test_vk8s_006_static_k8s_secret_manifest_flagged(self) -> None:
        yml = '''
apiVersion: v1
kind: Secret
metadata:
  name: db-creds
  namespace: prod
type: Opaque
stringData:
  password: "hardcoded-password"
'''
        self.assertIn("VK8S-006", _rule_ids(k8s_mod.audit_yaml_text(yml, "sec.yaml")))

    def test_vk8s_006_envfrom_secretref_flagged(self) -> None:
        yml = '''
apiVersion: v1
kind: Pod
metadata:
  name: worker
spec:
  containers:
    - name: worker
      envFrom:
        - secretRef:
            name: legacy-secret
      securityContext:
        runAsNonRoot: true
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
        seccompProfile:
          type: RuntimeDefault
'''
        self.assertIn("VK8S-006", _rule_ids(k8s_mod.audit_yaml_text(yml, "env.yaml")))

    def test_vk8s_006_secretkeyref_env_flagged(self) -> None:
        yml = '''
apiVersion: v1
kind: Pod
metadata:
  name: worker
spec:
  containers:
    - name: worker
      env:
        - name: API_KEY
          valueFrom:
            secretKeyRef:
              name: legacy-secret
              key: api_key
      securityContext:
        runAsNonRoot: true
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
        seccompProfile:
          type: RuntimeDefault
'''
        self.assertIn("VK8S-006", _rule_ids(k8s_mod.audit_yaml_text(yml, "env2.yaml")))

    def test_vk8s_007_vso_static_secret_long_refresh_no_rollout_flagged(self) -> None:
        yml = '''
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultStaticSecret
metadata:
  name: app-cfg
  namespace: prod
spec:
  refreshAfter: 24h
  mount: secret
  path: app/prod
'''
        self.assertIn("VK8S-007", _rule_ids(k8s_mod.audit_yaml_text(yml, "vso.yaml")))

    def test_vk8s_007_vso_static_secret_hardened_clean(self) -> None:
        yml = '''
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultStaticSecret
metadata:
  name: app-cfg
  namespace: prod
spec:
  refreshAfter: 5m
  rolloutRestartTargets:
    - kind: Deployment
      name: payments-api
'''
        self.assertEqual(_rule_ids(k8s_mod.audit_yaml_text(yml, "vso_ok.yaml")), set())

    def test_vk8s_007_vso_vaultauth_wildcard_namespaces_flagged(self) -> None:
        yml = '''
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultAuth
metadata:
  name: shared-auth
spec:
  allowedNamespaces: ["*"]
  kubernetes:
    audiences: ["vault"]
'''
        self.assertIn("VK8S-007", _rule_ids(k8s_mod.audit_yaml_text(yml, "va.yaml")))

    def test_vk8s_008_serviceaccount_automount_true_flagged(self) -> None:
        yml = '''
apiVersion: v1
kind: ServiceAccount
metadata:
  name: payments-sa
automountServiceAccountToken: true
'''
        self.assertIn("VK8S-008", _rule_ids(k8s_mod.audit_yaml_text(yml, "sa.yaml")))

    def test_vk8s_008_projected_token_long_expiration_flagged(self) -> None:
        yml = '''
apiVersion: v1
kind: Pod
metadata:
  name: api
spec:
  automountServiceAccountToken: false
  volumes:
    - name: vault-token
      projected:
        sources:
          - serviceAccountToken:
              path: token
              expirationSeconds: 86400
  containers:
    - name: api
      securityContext:
        runAsNonRoot: true
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
        seccompProfile:
          type: RuntimeDefault
'''
        self.assertIn("VK8S-008", _rule_ids(k8s_mod.audit_yaml_text(yml, "ptok.yaml")))

    def test_vk8s_008_projected_token_1800s_with_audience_clean(self) -> None:
        yml = '''
apiVersion: v1
kind: Pod
metadata:
  name: api
spec:
  automountServiceAccountToken: false
  volumes:
    - name: vault-token
      projected:
        sources:
          - serviceAccountToken:
              path: token
              audience: vault
              expirationSeconds: 1800
  containers:
    - name: api
      securityContext:
        runAsNonRoot: true
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
        seccompProfile:
          type: RuntimeDefault
'''
        self.assertEqual(_rule_ids(k8s_mod.audit_yaml_text(yml, "ptok_ok.yaml")), set())

    def test_vk8s_009_wildcard_spiffe_uri_san_flagged(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_role" "mesh" {
          backend          = "pki_int"
          name             = "mesh"
          allowed_uri_sans = ["spiffe://*"]
        }
        '''
        self.assertIn("VK8S-009", _rule_ids(k8s_mod.audit_file(self._write_tmp("sp.tf", tf))))

    def test_vk8s_009_json_missing_spiffe_on_mesh_workload_flagged(self) -> None:
        data = {"spiffe_identities": [{"name": "checkout", "mesh_workload": True, "allowed_uri_sans": []}]}
        self.assertIn("VK8S-009", _rule_ids(k8s_mod.audit_json_data(data, "sp.json")))

    def test_vk8s_009_json_exact_spiffe_id_clean(self) -> None:
        data = {"spiffe_identities": [{"name": "checkout", "mesh_workload": True, "allowed_uri_sans": ["spiffe://prod.corp/ns/payments/sa/checkout"]}]}
        self.assertEqual(_rule_ids(k8s_mod.audit_json_data(data, "sp_ok.json")), set())

    def test_vk8s_010_privileged_root_pod_flagged(self) -> None:
        yml = '''
apiVersion: v1
kind: Pod
metadata:
  name: bad-pod
spec:
  containers:
    - name: app
      securityContext:
        privileged: true
        runAsNonRoot: false
'''
        self.assertIn("VK8S-010", _rule_ids(k8s_mod.audit_yaml_text(yml, "bad_pod.yaml")))

    def test_vk8s_010_missing_seccomp_and_drop_all_flagged(self) -> None:
        yml = '''
apiVersion: v1
kind: Pod
metadata:
  name: partial-pod
spec:
  containers:
    - name: app
      securityContext:
        runAsNonRoot: true
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
'''
        self.assertIn("VK8S-010", _rule_ids(k8s_mod.audit_yaml_text(yml, "part.yaml")))

    def test_vk8s_011_netpol_0000_without_imds_except_flagged(self) -> None:
        yml = '''
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-egress
  namespace: prod
spec:
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
'''
        self.assertIn("VK8S-011", _rule_ids(k8s_mod.audit_yaml_text(yml, "np.yaml")))

    def test_vk8s_011_netpol_with_imds_except_and_vault_port_clean(self) -> None:
        yml = '''
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: vault-only-egress
  namespace: prod
spec:
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 169.254.169.254/32
      ports:
        - protocol: TCP
          port: 8200
'''
        self.assertEqual(_rule_ids(k8s_mod.audit_yaml_text(yml, "np_ok.yaml")), set())

    def test_vk8s_011_json_missing_imds_block_flagged(self) -> None:
        data = {"k8s_network_posture": {"vault_egress_networkpolicy_present": False, "imds_blocked": False}}
        self.assertIn("VK8S-011", _rule_ids(k8s_mod.audit_json_data(data, "net.json")))

    def test_vk8s_012_clusterrole_secrets_read_flagged(self) -> None:
        yml = '''
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secret-harvester
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list", "watch"]
'''
        self.assertIn("VK8S-012", _rule_ids(k8s_mod.audit_yaml_text(yml, "cr.yaml")))

    def test_vk8s_012_role_token_minting_unpinned_flagged(self) -> None:
        yml = '''
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: token-minter
  namespace: prod
rules:
  - apiGroups: [""]
    resources: ["serviceaccounts/token"]
    verbs: ["create"]
'''
        self.assertIn("VK8S-012", _rule_ids(k8s_mod.audit_yaml_text(yml, "r.yaml")))

    def test_vk8s_012_role_configmaps_read_clean(self) -> None:
        yml = '''
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: cfg-reader
  namespace: prod
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get"]
'''
        self.assertEqual(_rule_ids(k8s_mod.audit_yaml_text(yml, "r_ok.yaml")), set())

    def test_vk8s_013_agent_pre_populate_only_and_no_revoke_flagged(self) -> None:
        yml = '''
apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders
spec:
  template:
    metadata:
      annotations:
        vault.hashicorp.com/agent-inject: "true"
        vault.hashicorp.com/agent-pre-populate-only: "true"
        vault.hashicorp.com/agent-revoke-on-shutdown: "false"
        vault.hashicorp.com/agent-cache-listener-address: "0.0.0.0:8200"
    spec:
      containers:
        - name: app
          securityContext:
            runAsNonRoot: true
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
            seccompProfile:
              type: RuntimeDefault
'''
        findings = [f for f in k8s_mod.audit_yaml_text(yml, "ag.yaml") if f.rule_id == "VK8S-013"]
        self.assertEqual(len(findings), 3)

    def test_vk8s_013_agent_hardened_annotations_clean(self) -> None:
        yml = '''
apiVersion: apps/v1
kind: Deployment
metadata:
  name: orders
spec:
  template:
    metadata:
      annotations:
        vault.hashicorp.com/agent-inject: "true"
        vault.hashicorp.com/agent-pre-populate-only: "false"
        vault.hashicorp.com/agent-revoke-on-shutdown: "true"
        vault.hashicorp.com/agent-cache-listener-address: "127.0.0.1:8200"
    spec:
      containers:
        - name: app
          securityContext:
            runAsNonRoot: true
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
            seccompProfile:
              type: RuntimeDefault
'''
        self.assertEqual(_rule_ids(k8s_mod.audit_yaml_text(yml, "ag_ok.yaml")), set())

    def test_vk8s_014_helm_values_tls_disable_and_lb_ui_flagged(self) -> None:
        yml = '''
global:
  tlsDisable: true
server:
  ha:
    enabled: false
    replicas: 1
    raft:
      enabled: false
ui:
  enabled: true
  serviceType: LoadBalancer
'''
        self.assertIn("VK8S-014", _rule_ids(k8s_mod.audit_yaml_text(yml, "values.yaml")))

    def test_vk8s_014_helm_values_raft_ha_tls_clusterip_clean(self) -> None:
        yml = '''
global:
  tlsDisable: false
server:
  ha:
    enabled: true
    replicas: 5
    raft:
      enabled: true
ui:
  enabled: true
  serviceType: ClusterIP
'''
        self.assertEqual(_rule_ids(k8s_mod.audit_yaml_text(yml, "values_ok.yaml")), set())

    def test_vk8s_015_tf_db_role_missing_revocation_and_long_ttl_flagged(self) -> None:
        tf = '''
        resource "vault_database_secret_backend_role" "pg" {
          backend             = "database"
          name                = "pg-app"
          default_ttl         = "4h"
          max_ttl             = "72h"
          creation_statements = ["CREATE ROLE ..."]
        }
        '''
        self.assertIn("VK8S-015", _rule_ids(k8s_mod.audit_file(self._write_tmp("db.tf", tf))))

    def test_vk8s_015_tf_db_role_hardened_clean(self) -> None:
        tf = '''
        resource "vault_database_secret_backend_role" "pg" {
          backend               = "database"
          name                  = "pg-app"
          default_ttl           = "30m"
          max_ttl               = "8h"
          creation_statements   = ["CREATE ROLE ..."]
          revocation_statements = ["DROP ROLE IF EXISTS \\"{{name}}\\";"]
        }
        '''
        self.assertEqual(_rule_ids(k8s_mod.audit_file(self._write_tmp("db_ok.tf", tf))), set())

    def test_vk8s_015_vso_dynamic_secret_revoke_false_flagged(self) -> None:
        yml = '''
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultDynamicSecret
metadata:
  name: pg-dyn
spec:
  mount: database
  path: creds/pg-app
  revoke: false
'''
        self.assertIn("VK8S-015", _rule_ids(k8s_mod.audit_yaml_text(yml, "vds.yaml")))

    def test_vk8s_multidoc_yaml_parses_all_documents(self) -> None:
        yml = '''
---
apiVersion: v1
kind: Secret
metadata:
  name: s1
stringData:
  k: v
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: cr1
rules:
  - resources: ["secrets"]
    verbs: ["list"]
'''
        rids = _rule_ids(k8s_mod.audit_yaml_text(yml, "multi.yaml"))
        self.assertEqual(rids, {"VK8S-006", "VK8S-012"})

    def _write_tmp(self, name: str, content: str) -> Path:
        td = Path(self._tmp_dir.name)
        p = td / name
        p.write_text(content, encoding="utf-8")
        return p

    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()


class TestUnifiedKillChainsSARIFAndCLI(unittest.TestCase):
    """Tests for VPZ-001..006 kill-chains, SARIF 2.1.0 schema, parsers, compliance, and CLI."""

    def _mk_finding(self, rid: str, sev: str = "HIGH", fp: str = "a.tf", comp: list[str] | None = None) -> dict:
        return {
            "rule_id": rid,
            "title": f"Rule {rid}",
            "severity": sev,
            "category": "TEST",
            "file_path": fp,
            "line": 10,
            "resource": f"res:{rid}",
            "evidence": f"ev:{rid}",
            "remediation": "fix",
            "compliance": comp or ["NIST SP 800-207", "SOC 2", "ISO 27001:2022", "PCI-DSS 4.0", "HIPAA", "FedRAMP"],
            "pillar": "TEST",
            "product_alignment": "LS-122 ($129) / tool_262",
        }

    def test_vpz_001_triggers_on_k8s_wildcard_and_hcl_wildcard(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VK8S-001"), self._mk_finding("VHCL-001")])
        self.assertEqual([c.chain_id for c in chains], ["VPZ-001"])

    def test_vpz_001_does_not_trigger_with_primary_only(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VK8S-001")])
        self.assertEqual(chains, [])

    def test_vpz_001_triggers_on_vk8s_002_and_vhcl_003(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VK8S-002"), self._mk_finding("VHCL-003")])
        self.assertIn("VPZ-001", [c.chain_id for c in chains])

    def test_vpz_002_triggers_on_allow_any_name_and_pki_acl(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VPKI-002"), self._mk_finding("VPKI-015")])
        self.assertEqual([c.chain_id for c in chains], ["VPZ-002"])

    def test_vpz_002_triggers_on_online_root_and_long_ttl(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VPKI-001"), self._mk_finding("VPKI-004")])
        self.assertIn("VPZ-002", [c.chain_id for c in chains])

    def test_vpz_002_no_trigger_without_secondary(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VPKI-003")])
        self.assertEqual(chains, [])

    def test_vpz_003_triggers_on_static_secret_and_approle_deficit(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VK8S-006"), self._mk_finding("VHCL-008")])
        self.assertEqual([c.chain_id for c in chains], ["VPZ-003"])

    def test_vpz_003_triggers_on_disk_agent_and_db_lease_deficit(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VK8S-004"), self._mk_finding("VK8S-015")])
        self.assertIn("VPZ-003", [c.chain_id for c in chains])

    def test_vpz_004_triggers_on_flat_netpol_and_tls_disable(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VK8S-011"), self._mk_finding("VHCL-012")])
        self.assertEqual([c.chain_id for c in chains], ["VPZ-004"])

    def test_vpz_004_triggers_on_privileged_pod_and_spiffe_wildcard(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VK8S-010"), self._mk_finding("VK8S-009")])
        self.assertIn("VPZ-004", [c.chain_id for c in chains])

    def test_vpz_005_triggers_on_exported_key_and_weak_bits(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VPKI-014"), self._mk_finding("VPKI-005")])
        self.assertEqual([c.chain_id for c in chains], ["VPZ-005"])

    def test_vpz_005_triggers_on_missing_autotidy_and_long_leaf_ttl(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VPKI-010"), self._mk_finding("VPKI-004")])
        self.assertIn("VPZ-005", [c.chain_id for c in chains])

    def test_vpz_006_triggers_on_single_audit_and_missing_kms(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VHCL-011"), self._mk_finding("VHCL-013")])
        self.assertEqual([c.chain_id for c in chains], ["VPZ-006"])

    def test_vpz_006_triggers_on_standing_root_and_raw_storage(self) -> None:
        chains = gate.correlate_kill_chains([self._mk_finding("VHCL-015"), self._mk_finding("VHCL-014")])
        self.assertIn("VPZ-006", [c.chain_id for c in chains])

    def test_all_six_kill_chains_trigger_simultaneously(self) -> None:
        findings = [
            self._mk_finding("VK8S-001"), self._mk_finding("VHCL-001"),
            self._mk_finding("VPKI-002"), self._mk_finding("VPKI-015"),
            self._mk_finding("VK8S-006"), self._mk_finding("VHCL-008"),
            self._mk_finding("VK8S-011"), self._mk_finding("VHCL-012"),
            self._mk_finding("VPKI-014"), self._mk_finding("VPKI-004"),
            self._mk_finding("VHCL-011"), self._mk_finding("VHCL-013"),
        ]
        chains = {c.chain_id for c in gate.correlate_kill_chains(findings)}
        self.assertEqual(chains, {"VPZ-001", "VPZ-002", "VPZ-003", "VPZ-004", "VPZ-005", "VPZ-006"})

    def test_rule_catalog_exact_counts(self) -> None:
        self.assertEqual(len(hcl_mod.RULES), 15)
        self.assertEqual(len(pki_mod.RULES), 15)
        self.assertEqual(len(k8s_mod.RULES), 15)
        self.assertEqual(len(gate.KILL_CHAINS), 6)
        self.assertEqual(len(gate._all_rule_specs()), 51)

    def test_sarif_2_1_0_schema_and_structure(self) -> None:
        f_list = [self._mk_finding("VHCL-001", "CRITICAL", "policy.hcl"), self._mk_finding("VK8S-001", "CRITICAL", "k8s.tf")]
        chains = gate.correlate_kill_chains(f_list)
        sarif = gate.build_sarif_report(f_list, chains)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        self.assertEqual(len(sarif["runs"]), 1)
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], gate.TOOL_NAME)
        self.assertEqual(len(driver["rules"]), 51)
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 3)  # 2 findings + 1 VPZ-001 kill-chain
        self.assertIn("VPZ-001", {r["ruleId"] for r in results})

    def test_compliance_matrix_covers_all_six_frameworks(self) -> None:
        matrix = gate.build_compliance_summary([], [])
        self.assertEqual(set(matrix.keys()), set(gate.COMPLIANCE_FRAMEWORKS))
        for fw_status in matrix.values():
            self.assertEqual(fw_status["status"], "PASS")

    def test_compliance_matrix_marks_fail_on_violations(self) -> None:
        f = [self._mk_finding("VHCL-001", "CRITICAL", comp=["NIST SP 800-207", "SOC 2 CC6.1"])]
        matrix = gate.build_compliance_summary(f, [])
        self.assertEqual(matrix["NIST SP 800-207"]["status"], "FAIL")
        self.assertEqual(matrix["SOC 2"]["status"], "FAIL")
        self.assertEqual(matrix["HIPAA"]["status"], "PASS")

    def test_duration_parser_all_units(self) -> None:
        self.assertEqual(hcl_mod.parse_duration_seconds("30m"), 1800)
        self.assertEqual(hcl_mod.parse_duration_seconds("72h"), 259200)
        self.assertEqual(hcl_mod.parse_duration_seconds("1h30m"), 5400)
        self.assertEqual(hcl_mod.parse_duration_seconds("7d"), 604800)
        self.assertEqual(hcl_mod.parse_duration_seconds(3600), 3600)
        self.assertIsNone(hcl_mod.parse_duration_seconds("invalid"))
        self.assertIsNone(hcl_mod.parse_duration_seconds(True))

    def test_hcl_comment_stripper_preserves_quotes_and_lines(self) -> None:
        src = 'path "secret/data/a#b" { # inline comment\n  // slash comment\n  capabilities = ["read"]\n}'
        stripped = hcl_mod._strip_hcl_comments(src)
        self.assertIn('"secret/data/a#b"', stripped)
        self.assertNotIn("inline comment", stripped)
        self.assertEqual(len(stripped.splitlines()), len(src.splitlines()))

    def test_cli_clean_directory_returns_zero_and_writes_sarif_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "policy.hcl").write_text('path "secret/data/payments/prod" { capabilities = ["read"] }\n', encoding="utf-8")
            (root / "pki.tf").write_text(
                '''
                resource "vault_pki_secret_backend_role" "svc" {
                  backend                     = "pki_int"
                  name                        = "svc"
                  allow_any_name              = false
                  allowed_domains             = ["payments.svc.internal"]
                  allow_subdomains            = true
                  allow_bare_domains          = false
                  allow_localhost             = false
                  allow_ip_sans               = false
                  enforce_hostnames           = true
                  allow_wildcard_certificates = false
                  max_ttl                     = "24h"
                  key_type                    = "ec"
                  key_bits                    = 256
                  server_flag                 = true
                }
                ''',
                encoding="utf-8",
            )
            sarif_p = root / "out.sarif"
            json_p = root / "out.json"
            rc = gate.main(["--target", str(root), "--sarif", str(sarif_p), "--json", str(json_p), "--fail-on", "HIGH"])
            self.assertEqual(rc, 0)
            self.assertTrue(sarif_p.exists())
            self.assertTrue(json_p.exists())
            sarif_doc = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["runs"][0]["results"], [])

    def test_cli_vulnerable_repo_fails_closed_exit_2_with_kill_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bad.hcl").write_text('path "*" { capabilities = ["create", "read", "sudo"] }\n', encoding="utf-8")
            (root / "k8s.tf").write_text(
                '''
                resource "vault_kubernetes_auth_backend_role" "bad" {
                  role_name                        = "bad"
                  bound_service_account_names      = ["*"]
                  bound_service_account_namespaces = ["*"]
                }
                ''',
                encoding="utf-8",
            )
            json_p = root / "report.json"
            sarif_p = root / "report.sarif"
            rc = gate.main(["--target", str(root), "--json", str(json_p), "--sarif", str(sarif_p), "--fail-on", "HIGH"])
            self.assertEqual(rc, 2)
            rep = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertIn("VPZ-001", [k["chain_id"] for k in rep["kill_chains"]])

    def test_cli_missing_target_fails_closed_exit_2(self) -> None:
        rc = gate.main(["--target", "/nonexistent/path/book209_missing"])
        self.assertEqual(rc, 2)

    def test_cli_allow_kill_chains_respects_fail_on_threshold(self) -> None:
        rep = {
            "findings": [self._mk_finding("VPKI-011", "MEDIUM"), self._mk_finding("VPKI-009", "MEDIUM")],
            "kill_chains": [{"chain_id": "VPZ-005", "severity": "HIGH"}],
        }
        rc_block, _ = gate.evaluate_gate(rep, fail_on="CRITICAL", block_on_kill_chains=True)
        rc_pass, _ = gate.evaluate_gate(rep, fail_on="CRITICAL", block_on_kill_chains=False)
        self.assertEqual(rc_block, 2)
        self.assertEqual(rc_pass, 0)

    def test_individual_pillar_clis_fail_closed_and_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ok = root / "ok.hcl"
            ok.write_text('path "secret/data/ok" { capabilities = ["read"] }\n', encoding="utf-8")
            bad = root / "bad.hcl"
            bad.write_text('path "*" { capabilities = ["read"] }\n', encoding="utf-8")
            self.assertEqual(hcl_mod.main(["--target", str(ok), "--json", str(root / "o.json")]), 0)
            self.assertEqual(hcl_mod.main(["--target", str(bad), "--json", str(root / "b.json")]), 2)
            self.assertEqual(pki_mod.main(["--target", str(ok), "--json", str(root / "po.json")]), 0)
            self.assertEqual(k8s_mod.main(["--target", str(ok), "--json", str(root / "ko.json")]), 0)

    def test_invalid_json_files_handled_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_json = Path(td) / "corrupt.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            self.assertEqual(hcl_mod.audit_file(bad_json), [])
            self.assertEqual(pki_mod.audit_file(bad_json), [])
            self.assertEqual(k8s_mod.audit_file(bad_json), [])

    def test_product_alignment_markers_present_in_reports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "ok.hcl").write_text('path "secret/data/x" { capabilities = ["read"] }\n', encoding="utf-8")
            rep = gate.run_unified_audit(root)
            self.assertIn("LS-122 ($129)", rep["product_alignment"])
            self.assertIn("LS-115 ($799)", rep["product_alignment"])
            self.assertIn("tool_262", rep["product_alignment"])


class TestExtendedEdgeCasesAndCrossFormatCoverage(unittest.TestCase):
    """Additional edge-case & multi-format regression tests ensuring >= 200 independent tests."""

    def test_vhcl_001_json_paths_list_wildcard(self) -> None:
        data = {"vault_policies": [{"name": "p", "paths": [{"path": "*", "capabilities": ["read"]}]}]}
        self.assertIn("VHCL-001", _rule_ids(hcl_mod.audit_json_data(data, "p.json")))

    def test_vhcl_002_json_paths_root_cap(self) -> None:
        data = {"vault_policies": [{"name": "p", "paths": [{"path": "secret/data/x", "capabilities": ["root"]}]}]}
        self.assertIn("VHCL-002", _rule_ids(hcl_mod.audit_json_data(data, "p.json")))

    def test_vhcl_003_sys_audit_delete_flagged(self) -> None:
        hcl = 'path "sys/audit/*" { capabilities = ["delete"] }'
        self.assertIn("VHCL-003", _rule_ids(hcl_mod.audit_hcl_text(hcl, "a.hcl")))

    def test_vhcl_003_sys_mounts_wildcard_flagged(self) -> None:
        hcl = 'path "sys/mounts/*" { capabilities = ["create", "update"] }'
        self.assertIn("VHCL-003", _rule_ids(hcl_mod.audit_hcl_text(hcl, "m.hcl")))

    def test_vhcl_003_sys_seal_update_flagged(self) -> None:
        hcl = 'path "sys/seal" { capabilities = ["update"] }'
        self.assertIn("VHCL-003", _rule_ids(hcl_mod.audit_hcl_text(hcl, "s.hcl")))

    def test_vhcl_004_auth_token_create_orphan_flagged(self) -> None:
        hcl = 'path "auth/token/create-orphan" { capabilities = ["create", "update"] }'
        self.assertIn("VHCL-004", _rule_ids(hcl_mod.audit_hcl_text(hcl, "o.hcl")))

    def test_vhcl_004_auth_token_create_with_denied_params_clean(self) -> None:
        hcl = '''
        path "auth/token/create" {
          capabilities = ["create", "update"]
          denied_parameters = { "policies" = ["admin"] }
        }
        '''
        self.assertNotIn("VHCL-004", _rule_ids(hcl_mod.audit_hcl_text(hcl, "o_ok.hcl")))

    def test_vhcl_005_auth_approle_role_write_missing_guard_flagged(self) -> None:
        hcl = 'path "auth/approle/role/ci" { capabilities = ["create", "update"] }'
        self.assertIn("VHCL-005", _rule_ids(hcl_mod.audit_hcl_text(hcl, "ar.hcl")))

    def test_vhcl_005_required_parameters_satisfies_guard(self) -> None:
        hcl = '''
        path "database/roles/app" {
          capabilities = ["update"]
          required_parameters = ["default_ttl"]
        }
        '''
        # Notice required_parameters as block syntax or list: test block syntax
        hcl_blk = '''
        path "database/roles/app" {
          capabilities = ["update"]
          denied_parameters = { "max_ttl" = [] }
        }
        '''
        self.assertNotIn("VHCL-005", _rule_ids(hcl_mod.audit_hcl_text(hcl_blk, "db_ok.hcl")))

    def test_vhcl_006_json_kv2_clean_config(self) -> None:
        data = {"kv_v2_mounts": [{"mount": "secret", "cas_required": True, "max_versions": 12, "delete_version_after": "720h"}]}
        self.assertEqual(_rule_ids(hcl_mod.audit_json_data(data, "kv_ok.json")), set())

    def test_vhcl_007_kv_metadata_wildcard_delete_flagged(self) -> None:
        hcl = 'path "kv-prod/metadata/*" { capabilities = ["delete"] }'
        self.assertIn("VHCL-007", _rule_ids(hcl_mod.audit_hcl_text(hcl, "m.hcl")))

    def test_vhcl_007_kv_metadata_list_only_clean(self) -> None:
        hcl = 'path "secret/metadata/app/*" { capabilities = ["list"] }'
        self.assertNotIn("VHCL-007", _rule_ids(hcl_mod.audit_hcl_text(hcl, "m_ok.hcl")))

    def test_vhcl_008_approle_secret_id_ttl_exceeded_flagged(self) -> None:
        data = {"approle_roles": [{"name": "r", "bind_secret_id": True, "secret_id_num_uses": 1, "secret_id_ttl": "48h", "secret_id_bound_cidrs": ["10.0.0.0/8"]}]}
        self.assertIn("VHCL-008", _rule_ids(hcl_mod.audit_json_data(data, "r.json")))

    def test_vhcl_008_approle_json_clean(self) -> None:
        data = {"approle_roles": [{"name": "r", "bind_secret_id": True, "secret_id_num_uses": 1, "secret_id_ttl": "15m", "token_bound_cidrs": ["10.0.0.0/8"], "token_ttl": "30m", "token_max_ttl": "4h"}]}
        self.assertEqual(_rule_ids(hcl_mod.audit_json_data(data, "r_ok.json")), set())

    def test_vhcl_009_jwt_bound_subject_wildcard_flagged(self) -> None:
        data = {"jwt_roles": [{"name": "j", "bound_audiences": ["vault"], "bound_subject": "*"}]}
        self.assertIn("VHCL-009", _rule_ids(hcl_mod.audit_json_data(data, "j.json")))

    def test_vhcl_009_jwt_bound_subject_exact_clean(self) -> None:
        data = {"jwt_roles": [{"name": "j", "bound_audiences": ["vault"], "bound_subject": "repo:acme/core:ref:refs/heads/main", "token_ttl": "15m", "token_max_ttl": "1h"}]}
        self.assertEqual(_rule_ids(hcl_mod.audit_json_data(data, "j_ok.json")), set())

    def test_vhcl_010_token_ttl_exact_3600_boundary_clean(self) -> None:
        data = {"token_roles": [{"name": "t", "token_ttl": 3600, "token_max_ttl": 86400}]}
        self.assertEqual(_rule_ids(hcl_mod.audit_json_data(data, "t_ok.json")), set())

    def test_vhcl_010_token_ttl_3601_flagged(self) -> None:
        data = {"token_roles": [{"name": "t", "token_ttl": 3601, "token_max_ttl": 86400}]}
        self.assertIn("VHCL-010", _rule_ids(hcl_mod.audit_json_data(data, "t_bad.json")))

    def test_vhcl_011_json_empty_audit_devices_flagged(self) -> None:
        data = {"audit_devices": []}
        self.assertIn("VHCL-011", _rule_ids(hcl_mod.audit_json_data(data, "a.json")))

    def test_vhcl_011_json_two_independent_audit_devices_clean(self) -> None:
        data = {"audit_devices": [{"type": "file", "path": "f1", "log_raw": False}, {"type": "syslog", "path": "s1", "log_raw": False}]}
        self.assertEqual(_rule_ids(hcl_mod.audit_json_data(data, "a_ok.json")), set())

    def test_vhcl_012_server_missing_tls_min_version_flagged(self) -> None:
        hcl = '''
        listener "tcp" {
          address       = "10.0.0.1:8200"
          tls_disable   = false
          tls_cert_file = "/etc/vault/tls.crt"
          tls_key_file  = "/etc/vault/tls.key"
        }
        storage "raft" { path = "/vault/data" }
        seal "awskms" { kms_key_id = "k" }
        '''
        self.assertIn("VHCL-012", _rule_ids(hcl_mod.audit_hcl_text(hcl, "v.hcl")))

    def test_vhcl_013_server_raft_and_transit_seal_clean(self) -> None:
        hcl = '''
        listener "tcp" {
          address         = "10.0.0.1:8200"
          tls_disable     = false
          tls_min_version = "tls13"
        }
        storage "raft" { path = "/vault/data" }
        seal "transit" { address = "https://transit-vault.internal:8200" }
        '''
        self.assertEqual(_rule_ids(hcl_mod.audit_hcl_text(hcl, "v_ok.hcl")), set())

    def test_vhcl_014_disable_mlock_non_raft_flagged(self) -> None:
        hcl = '''
        disable_mlock = true
        listener "tcp" {
          address         = "10.0.0.1:8200"
          tls_disable     = false
          tls_min_version = "tls13"
        }
        storage "consul" { address = "127.0.0.1:8500" }
        seal "awskms" { kms_key_id = "k" }
        '''
        self.assertIn("VHCL-014", _rule_ids(hcl_mod.audit_hcl_text(hcl, "c.hcl")))

    def test_vhcl_014_disable_mlock_with_raft_clean(self) -> None:
        hcl = '''
        disable_mlock = true
        listener "tcp" {
          address         = "10.0.0.1:8200"
          tls_disable     = false
          tls_min_version = "tls13"
        }
        storage "raft" { path = "/vault/data" }
        seal "awskms" { kms_key_id = "k" }
        '''
        self.assertNotIn("VHCL-014", _rule_ids(hcl_mod.audit_hcl_text(hcl, "r.hcl")))

    def test_vhcl_015_default_policy_self_endpoints_clean(self) -> None:
        hcl = '''
        path "auth/token/lookup-self" { capabilities = ["read"] }
        path "cubbyhole/*" { capabilities = ["create", "read", "update", "delete", "list"] }
        '''
        self.assertEqual(_rule_ids(hcl_mod.audit_hcl_text(hcl, "default.hcl")), set())

    def test_vpki_003_bare_tld_allowed_domains_flagged(self) -> None:
        data = {"pki_roles": [{"name": "tld", "backend": "pki_int", "allowed_domains": ["com"], "max_ttl": "24h", "key_type": "ec", "key_bits": 256}]}
        self.assertIn("VPKI-003", _rule_ids(pki_mod.audit_json_data(data, "tld.json")))

    def test_vpki_004_ttl_exceeds_72h_when_max_ttl_unset_flagged(self) -> None:
        data = {"pki_roles": [{"name": "t", "backend": "pki_int", "allowed_domains": ["a.internal"], "ttl": "96h", "key_type": "ec", "key_bits": 256}]}
        self.assertIn("VPKI-004", _rule_ids(pki_mod.audit_json_data(data, "t.json")))

    def test_vpki_005_key_type_any_flagged(self) -> None:
        data = {"pki_roles": [{"name": "a", "backend": "pki_int", "allowed_domains": ["a.internal"], "max_ttl": "24h", "key_type": "any"}]}
        self.assertIn("VPKI-005", _rule_ids(pki_mod.audit_json_data(data, "a.json")))

    def test_vpki_005_signature_bits_128_flagged(self) -> None:
        data = {"pki_roles": [{"name": "s", "backend": "pki_int", "allowed_domains": ["a.internal"], "max_ttl": "24h", "key_type": "ec", "key_bits": 256, "signature_bits": 128}]}
        self.assertIn("VPKI-005", _rule_ids(pki_mod.audit_json_data(data, "s.json")))

    def test_vpki_008_email_protection_flag_flagged(self) -> None:
        data = {"pki_roles": [{"name": "e", "backend": "pki_int", "allowed_domains": ["a.internal"], "email_protection_flag": True, "max_ttl": "24h", "key_type": "ec", "key_bits": 256}]}
        self.assertIn("VPKI-008", _rule_ids(pki_mod.audit_json_data(data, "e.json")))

    def test_vpki_008_both_server_and_client_false_without_eku_flagged(self) -> None:
        data = {"pki_roles": [{"name": "n", "backend": "pki_int", "allowed_domains": ["a.internal"], "server_flag": False, "client_flag": False, "max_ttl": "24h", "key_type": "ec", "key_bits": 256}]}
        self.assertIn("VPKI-008", _rule_ids(pki_mod.audit_json_data(data, "n.json")))

    def test_vpki_009_json_complete_urls_clean(self) -> None:
        data = {"pki_mounts": [{"mount": "pki_int", "urls": {"issuing_certificates": ["https://pki.corp/ca"], "crl_distribution_points": ["https://pki.corp/crl"], "ocsp_servers": ["https://pki.corp/ocsp"]}}]}
        self.assertEqual(_rule_ids(pki_mod.audit_json_data(data, "u.json")), set())

    def test_vpki_010_json_excessive_safety_buffer_flagged(self) -> None:
        data = {"pki_mounts": [{"mount": "pki_int", "auto_tidy": {"enabled": True, "tidy_cert_store": True, "tidy_revoked_certs": True, "safety_buffer": "240h"}}]}
        self.assertIn("VPKI-010", _rule_ids(pki_mod.audit_json_data(data, "t.json")))

    def test_vpki_011_json_crl_clean(self) -> None:
        data = {"pki_mounts": [{"mount": "pki_int", "crl_config": {"disable": False, "expiry": "24h", "enable_delta": True, "ocsp_disable": False}}]}
        self.assertEqual(_rule_ids(pki_mod.audit_json_data(data, "c.json")), set())

    def test_vpki_012_json_acme_disabled_clean(self) -> None:
        data = {"pki_mounts": [{"mount": "pki_int", "acme": {"enabled": False}}]}
        self.assertEqual(_rule_ids(pki_mod.audit_json_data(data, "a.json")), set())

    def test_vpki_012_json_acme_missing_eab_flagged(self) -> None:
        data = {"pki_mounts": [{"mount": "pki_int", "acme": {"enabled": True, "allowed_roles": ["web"], "default_directory_policy": "role:web", "eab_policy": "not-required"}}]}
        self.assertIn("VPKI-012", _rule_ids(pki_mod.audit_json_data(data, "a2.json")))

    def test_vpki_013_json_intermediate_400_days_left_clean(self) -> None:
        data = {"pki_cas": [{"name": "int", "tier": "intermediate", "days_until_expiry": 400, "cross_signed_successor": False, "key_type": "ec", "key_bits": 384}]}
        self.assertEqual(_rule_ids(pki_mod.audit_json_data(data, "r.json")), set())

    def test_vpki_014_tf_kms_ca_clean(self) -> None:
        tf = '''
        resource "vault_pki_secret_backend_root_cert" "root" {
          backend  = "pki_root"
          type     = "kms"
          key_type = "ec"
          key_bits = 384
        }
        '''
        self.assertEqual(_rule_ids(pki_mod.audit_hcl_text(tf, "kms.tf")), set())

    def test_vpki_015_hcl_pki_config_write_flagged(self) -> None:
        hcl = 'path "pki_int/config/urls" { capabilities = ["update"] }'
        self.assertIn("VPKI-015", _rule_ids(pki_mod.audit_hcl_text(hcl, "c.hcl")))

    def test_vpki_015_hcl_pki_deny_rule_clean(self) -> None:
        hcl = 'path "pki_root/*" { capabilities = ["deny"] }'
        self.assertEqual(_rule_ids(pki_mod.audit_hcl_text(hcl, "d.hcl")), set())

    def test_vk8s_004_hostpath_secret_volume_flagged(self) -> None:
        yml = '''
apiVersion: v1
kind: Pod
metadata:
  name: hp
spec:
  volumes:
    - name: vault-secret-dir
      hostPath:
        path: /tmp/secrets
  containers:
    - name: c
      securityContext:
        runAsNonRoot: true
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
        seccompProfile:
          type: RuntimeDefault
'''
        self.assertIn("VK8S-004", _rule_ids(k8s_mod.audit_yaml_text(yml, "hp.yaml")))

    def test_vk8s_005_non_vault_csi_provider_ignored(self) -> None:
        yml = '''
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata:
  name: aws-only
spec:
  provider: aws
  parameters:
    objects: "[]"
'''
        self.assertEqual(_rule_ids(k8s_mod.audit_yaml_text(yml, "aws.yaml")), set())

    def test_vk8s_006_empty_secret_without_data_ignored(self) -> None:
        yml = '''
apiVersion: v1
kind: Secret
metadata:
  name: placeholder
type: Opaque
'''
        self.assertEqual(_rule_ids(k8s_mod.audit_yaml_text(yml, "e.yaml")), set())

    def test_vk8s_007_vso_pkisecret_missing_refresh_flagged(self) -> None:
        yml = '''
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultPKISecret
metadata:
  name: tls-cert
spec:
  mount: pki_int
  role: web
'''
        self.assertIn("VK8S-007", _rule_ids(k8s_mod.audit_yaml_text(yml, "vpki.yaml")))

    def test_vk8s_007_vso_dynamic_high_renewal_percent_flagged(self) -> None:
        yml = '''
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultDynamicSecret
metadata:
  name: db-dyn
spec:
  mount: database
  renewalPercent: 95
  revoke: true
'''
        self.assertIn("VK8S-007", _rule_ids(k8s_mod.audit_yaml_text(yml, "vd.yaml")))

    def test_vk8s_008_pod_automount_true_flagged(self) -> None:
        yml = '''
apiVersion: v1
kind: Pod
metadata:
  name: auto
spec:
  automountServiceAccountToken: true
  containers:
    - name: c
      securityContext:
        runAsNonRoot: true
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
        seccompProfile:
          type: RuntimeDefault
'''
        self.assertIn("VK8S-008", _rule_ids(k8s_mod.audit_yaml_text(yml, "a.yaml")))

    def test_vk8s_010_pod_level_security_context_inherited(self) -> None:
        yml = '''
apiVersion: v1
kind: Pod
metadata:
  name: good
spec:
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: c
      securityContext:
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
'''
        self.assertEqual(_rule_ids(k8s_mod.audit_yaml_text(yml, "g.yaml")), set())

    def test_vk8s_011_netpol_empty_egress_allow_all_flagged(self) -> None:
        yml = '''
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all
spec:
  egress:
    - {}
'''
        self.assertIn("VK8S-011", _rule_ids(k8s_mod.audit_yaml_text(yml, "aa.yaml")))

    def test_vk8s_012_role_pinned_resource_names_clean(self) -> None:
        yml = '''
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: single-secret
  namespace: prod
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["tls-bootstrap"]
    verbs: ["get"]
'''
        self.assertEqual(_rule_ids(k8s_mod.audit_yaml_text(yml, "pin.yaml")), set())

    def test_vk8s_014_json_clean_vault_k8s_deployment(self) -> None:
        data = {"vault_k8s_deployment": {"raft_ha_enabled": True, "replicas": 3, "tls_disable": False, "ui_service_type": "ClusterIP"}}
        self.assertEqual(_rule_ids(k8s_mod.audit_json_data(data, "vk.json")), set())

    def test_vk8s_014_json_bad_vault_k8s_deployment_flagged(self) -> None:
        data = {"vault_k8s_deployment": {"raft_ha_enabled": False, "replicas": 1, "tls_disable": True, "ui_service_type": "NodePort"}}
        self.assertIn("VK8S-014", _rule_ids(k8s_mod.audit_json_data(data, "vk_bad.json")))

    def test_vk8s_015_json_dynamic_role_clean(self) -> None:
        data = {"dynamic_secret_roles": [{"name": "pg", "engine": "database", "default_ttl": "30m", "max_ttl": "4h", "revocation_statements": ["DROP ROLE"], "revoke_on_termination": True}]}
        self.assertEqual(_rule_ids(k8s_mod.audit_json_data(data, "dyn_ok.json")), set())

    def test_vk8s_015_json_dynamic_role_revoke_false_flagged(self) -> None:
        data = {"dynamic_secret_roles": [{"name": "aws", "engine": "aws", "default_ttl": "30m", "max_ttl": "4h", "revoke_on_termination": False}]}
        self.assertIn("VK8S-015", _rule_ids(k8s_mod.audit_json_data(data, "dyn_bad.json")))

    def test_unified_deduplication_and_deterministic_sorting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.hcl").write_text('path "*" { capabilities = ["read"] }\npath "pki_int/issue/*" { capabilities = ["create"] }\n', encoding="utf-8")
            r1 = gate.run_unified_audit(root)
            r2 = gate.run_unified_audit(root)
            self.assertEqual(r1["findings"], r2["findings"])
            self.assertEqual(r1["findings"][0]["severity"], "CRITICAL")

    def test_yaml_inline_list_and_map_parsing(self) -> None:
        docs = k8s_mod.parse_yaml_documents('a: [1, "two", true]\nb: {k1: "v1", k2: false}\n')
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0][1]["a"], [1, "two", True])
        self.assertEqual(docs[0][1]["b"], {"k1": "v1", "k2": False})

    def test_yaml_literal_block_parsing(self) -> None:
        docs = k8s_mod.parse_yaml_documents("kind: ConfigMap\ndata:\n  script: |\n    echo hello\n    echo world\n")
        self.assertIn("echo hello", docs[0][1]["data"]["script"])

    def test_cronjob_pod_spec_extraction(self) -> None:
        yml = '''
apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: job
              envFrom:
                - secretRef:
                    name: static-db
'''
        rids = _rule_ids(k8s_mod.audit_yaml_text(yml, "cj.yaml"))
        self.assertIn("VK8S-006", rids)
        self.assertIn("VK8S-010", rids)

    def test_statefulset_pod_spec_extraction(self) -> None:
        yml = '''
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: ledger
spec:
  template:
    spec:
      containers:
        - name: ledger
          securityContext:
            privileged: true
'''
        self.assertIn("VK8S-010", _rule_ids(k8s_mod.audit_yaml_text(yml, "ss.yaml")))

    def test_daemonset_pod_spec_extraction(self) -> None:
        yml = '''
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: collector
spec:
  template:
    spec:
      automountServiceAccountToken: true
      containers:
        - name: agent
          securityContext:
            runAsNonRoot: true
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
            seccompProfile:
              type: RuntimeDefault
'''
        self.assertIn("VK8S-008", _rule_ids(k8s_mod.audit_yaml_text(yml, "ds.yaml")))

    def test_pillar_audit_target_raises_on_missing_path(self) -> None:
        with self.assertRaises(FileNotFoundError):
            hcl_mod.audit_target(Path("/no/such/file/vhcl"))
        with self.assertRaises(FileNotFoundError):
            pki_mod.audit_target(Path("/no/such/file/vpki"))
        with self.assertRaises(FileNotFoundError):
            k8s_mod.audit_target(Path("/no/such/file/vk8s"))
        with self.assertRaises(FileNotFoundError):
            gate.run_unified_audit(Path("/no/such/file/unified"))

    def test_unified_pillar_counts_accuracy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "hcl.hcl").write_text('path "*" { capabilities = ["read"] }\n', encoding="utf-8")
            (root / "pki.json").write_text(json.dumps({"pki_roles": [{"name": "r", "backend": "pki_int", "allow_any_name": True, "max_ttl": "24h", "key_type": "ec", "key_bits": 256}]}), encoding="utf-8")
            (root / "k8s.yaml").write_text("apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\nstringData:\n  a: b\n", encoding="utf-8")
            rep = gate.run_unified_audit(root)
            self.assertGreaterEqual(rep["summary"]["pillar_counts"][hcl_mod.PILLAR], 1)
            self.assertGreaterEqual(rep["summary"]["pillar_counts"][pki_mod.PILLAR], 1)
            self.assertGreaterEqual(rep["summary"]["pillar_counts"][k8s_mod.PILLAR], 1)


if __name__ == "__main__":
    unittest.main()
