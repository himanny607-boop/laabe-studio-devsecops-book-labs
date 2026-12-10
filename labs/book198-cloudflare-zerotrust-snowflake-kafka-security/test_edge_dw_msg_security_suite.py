#!/usr/bin/env python3
"""
Comprehensive Verification Suite for Book198_EN:
Cloudflare Zero Trust, Snowflake RBAC & Kafka/Redis Security Audit Suite.

Validates:
  - CFZT-001..CFZT-015 (LS-112 / tool_237) + Terraform HCL parser + CLI
  - SNWK-001..SNWK-015 (LS-113 / tool_238) + RBAC DAG Transitive Closure & Cycle Detection + SQL DDL parser + CLI
  - MSGK-001..MSGK-015 (LS-114 / tool_239) + redis.conf / users.acl / Kafka server.properties parsers + CLI
  - EZDM-001..EZDM-006 (LS-100 $699) + 5-Framework Compliance Scorecard + OASIS SARIF 2.1.0 + CLI Gate

Run cleanly without bytecode:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_edge_dw_msg_security_suite.py
"""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

import cloudflare_zerotrust_auditor as cf_mod
import kafka_redis_security_auditor as msg_mod
import snowflake_rbac_masking_auditor as snwk_mod
import unified_edge_dw_msg_sarif_gate as gate_mod

VALID_SHA256_HASH = "#" + ("a1b2c3d4" * 8)


def hardened_cloudflare_config() -> dict[str, Any]:
    return {
        "zone": {
            "name": "edge.acme-saas.example",
            "ssl_mode": "strict",
            "min_tls_version": "1.3",
            "always_use_https": True,
            "hsts": {
                "enabled": True,
                "max_age": 31536000,
                "include_subdomains": True,
                "preload": True,
            },
            "dnssec_status": "active",
        },
        "waf": {
            "managed_rulesets": [
                {"name": "Cloudflare Managed Ruleset", "enabled": True, "action": "block"},
                {"name": "Cloudflare OWASP Core Ruleset", "enabled": True, "action": "managed_challenge"},
            ],
            "rate_limiting_rules": [
                {
                    "name": "auth-login-rl",
                    "enabled": True,
                    "action": "block",
                    "requests_per_minute": 60,
                    "mitigation_timeout": 300,
                }
            ],
        },
        "access": {
            "applications": [
                {
                    "name": "admin-console",
                    "privileged": True,
                    "mtls_required": True,
                    "session_duration": "12h",
                    "allowed_idps": ["okta-saml-prod"],
                    "policies": [
                        {
                            "name": "corp-sre-mfa",
                            "decision": "allow",
                            "include_everyone": False,
                            "require_mfa": True,
                        }
                    ],
                }
            ],
            "origin_jwt_verification": {"enabled": True, "audience_checked": True},
            "service_tokens": [
                {"name": "ci-deploy-token", "duration_days": 90, "age_days": 30}
            ],
        },
        "mtls": {
            "enabled": True,
            "private_ca_configured": True,
            "protected_hostnames": ["admin.acme-saas.example", "api.acme-saas.example"],
        },
        "tunnels": [
            {
                "name": "prod-us-east-tunnel",
                "replicas": 3,
                "cloudflared_version": "2025.2.1",
                "origin_firewall_allows_public_ingress": False,
                "private_routes": ["10.20.0.0/16"],
                "ingress": [
                    {
                        "hostname": "api.acme-saas.example",
                        "service": "https://10.20.1.15:8443",
                        "no_tls_verify": False,
                    }
                ],
            }
        ],
        "dns_records": [
            {"name": "api.acme-saas.example", "type": "A", "value": "198.51.100.10", "proxied": True, "is_origin_host": True},
            {"name": "edge.acme-saas.example", "type": "CAA", "value": '0 issue "letsencrypt.org"', "proxied": False, "is_origin_host": False},
        ],
        "workers": [
            {
                "name": "edge-auth-router",
                "plain_vars": {"ENVIRONMENT": "production", "REGION": "us-east"},
                "secret_bindings": ["SNOWFLAKE_JWT_PRIVATE_KEY", "API_SIGNING_SECRET"],
                "code_snippet": "export default { async fetch(req, env) { return new Response('ok'); } };",
            }
        ],
        "r2_buckets": [
            {
                "name": "prod-audit-vault",
                "classification": "confidential",
                "public_access_enabled": False,
                "cors_allowed_origins": ["https://app.acme-saas.example"],
                "cors_allow_credentials": True,
                "lifecycle_configured": True,
            }
        ],
        "api_shield": {
            "enabled": True,
            "schema_validation_action": "block",
            "schemas": ["v2-payments-openapi.yaml"],
            "unmanaged_shadow_endpoints": [],
        },
        "bot_management": {
            "enabled": True,
            "definitely_automated": "block",
            "score_rules_active": True,
        },
        "logpush": {
            "jobs": [
                {"dataset": "http_requests", "enabled": True, "pii_redacted": True},
                {"dataset": "firewall_events", "enabled": True, "pii_redacted": True},
                {"dataset": "zero_trust_network_session", "enabled": True, "pii_redacted": True},
            ]
        },
    }


def hardened_snowflake_config() -> dict[str, Any]:
    return {
        "account": {
            "name": "ACME_PROD_US_EAST",
            "tier": "BUSINESS_CRITICAL",
            "tri_secret_secure": True,
            "privatelink_enabled": True,
            "block_public_access": True,
            "access_history_exported": True,
            "login_history_alerting": True,
            "password_policy": {"min_length": 16, "max_age_days": 60, "max_retries": 3},
        },
        "roles": [
            {"name": "DATA_ANALYST", "is_break_glass": False},
            {"name": "ETL_LOADER", "is_break_glass": False},
            {"name": "DATA_GOVERNANCE_ADMIN", "is_governance_role": True, "is_break_glass": False},
            {"name": "BREAK_GLASS_ADMIN", "is_break_glass": True},
        ],
        "role_grants": [
            {"role": "DATA_ANALYST", "granted_to_role": "SYSADMIN"},
            {"role": "ETL_LOADER", "granted_to_role": "SYSADMIN"},
        ],
        "privileges": [
            {"role": "DATA_ANALYST", "privilege": "SELECT", "object_type": "TABLE", "object_name": "PROD.CORE.CUSTOMERS"},
            {"role": "DATA_GOVERNANCE_ADMIN", "privilege": "APPLY MASKING POLICY", "object_type": "ACCOUNT", "object_name": "ACCOUNT"},
            {"role": "SECURITYADMIN", "privilege": "MANAGE GRANTS", "object_type": "ACCOUNT", "object_name": "ACCOUNT"},
        ],
        "users": [
            {
                "name": "ALICE_SRE",
                "type": "PERSON",
                "default_role": "SYSADMIN",
                "roles": ["SYSADMIN", "ACCOUNTADMIN"],
                "mfa_enrolled": True,
                "sso_enabled": True,
                "has_password": False,
            },
            {
                "name": "SVC_SNOWPIPE_KAFKA",
                "type": "SERVICE",
                "default_role": "ETL_LOADER",
                "roles": ["ETL_LOADER"],
                "has_password": False,
                "has_rsa_public_key": True,
                "oauth_enabled": False,
                "rsa_key_age_days": 30,
            },
        ],
        "network_policies": [
            {
                "name": "CORP_PRIVATELINK_ONLY",
                "scope": "ACCOUNT",
                "active": True,
                "allowed_ip_list": ["10.20.0.0/16", "198.51.100.24/32"],
            }
        ],
        "masking_policies": [
            {
                "name": "PII_EMAIL_MASK",
                "body": "CASE WHEN IS_ROLE_IN_SESSION('PII_UNMASKED_READER') THEN val ELSE CONCAT('***@', SPLIT_PART(val, '@', 2)) END",
            }
        ],
        "row_access_policies": [
            {
                "name": "TENANT_ISOLATION_RAP",
                "body": "EXISTS (SELECT 1 FROM GOV.TENANT_ENTITLEMENTS e WHERE e.tenant_id = tenant_id AND IS_ROLE_IN_SESSION(e.allowed_role))",
            }
        ],
        "tags": [
            {"name": "PII_CATEGORY", "masking_policy": "PII_EMAIL_MASK"},
        ],
        "tables": [
            {
                "name": "PROD.CORE.CUSTOMERS",
                "is_transient": False,
                "is_regulated": True,
                "is_multi_tenant": True,
                "retention_days": 30,
                "row_access_policy": "TENANT_ISOLATION_RAP",
                "tags": {"DATA_CLASSIFICATION": "CONFIDENTIAL"},
                "columns": [
                    {"name": "tenant_id", "masking_policy": None, "tags": {}},
                    {"name": "email", "masking_policy": "PII_EMAIL_MASK", "tags": {"PII_CATEGORY": "PII"}},
                    {"name": "ssn", "masking_policy": None, "tags": {"PII_CATEGORY": "PII"}},
                ],
            }
        ],
        "shares": [
            {
                "name": "PARTNER_ANALYTICS_SHARE",
                "objects": [{"type": "VIEW", "name": "PROD.SHARING.V_AGG_METRICS", "is_secure": True}],
                "unverified_consumer_accounts": [],
            }
        ],
        "reader_accounts": [
            {
                "name": "READER_PARTNER_A",
                "network_policy": "PARTNER_A_NP",
                "resource_monitor": "PARTNER_A_RM",
            }
        ],
        "storage_integrations": [
            {
                "name": "PROD_S3_LANDING_INT",
                "allowed_locations": ["s3://acme-prod-lake/snowpipe/events/"],
                "blocked_locations": ["s3://acme-prod-lake/secrets/"],
                "shared_across_envs": False,
            }
        ],
        "warehouses": [
            {"name": "PROD_BI_WH", "resource_monitor": "PROD_BI_RM", "auto_suspend_seconds": 120}
        ],
    }


def hardened_kafka_redis_config() -> dict[str, Any]:
    return {
        "redis": {
            "cluster_name": "prod-valkey-session",
            "protected_mode": True,
            "bind": ["10.20.4.10"],
            "port": 0,
            "tls_port": 6379,
            "tls_protocols": "TLSv1.3",
            "tls_auth_clients": "yes",
            "maxmemory": "8gb",
            "maxclients": 5000,
            "persistence_enabled": True,
            "disk_encryption_enabled": True,
            "aof_use_rdb_preamble": True,
            "acllog_max_len": 256,
            "slowlog_max_len": 256,
            "siem_forwarding": True,
            "acl_users": [
                {
                    "name": "default",
                    "enabled": False,
                    "nopass": True,
                    "passwords": [],
                    "commands": ["-@all"],
                    "keys": [],
                    "channels": [],
                },
                {
                    "name": "svc-checkout",
                    "enabled": True,
                    "nopass": False,
                    "passwords": [VALID_SHA256_HASH],
                    "commands": ["+@read", "+@write", "-@dangerous", "-@admin", "-@scripting"],
                    "keys": ["~checkout:*"],
                    "channels": ["&events:checkout:*"],
                },
            ],
        },
        "kafka": {
            "cluster_name": "prod-kraft-events",
            "zookeeper_connect": "",
            "process_roles": ["broker", "controller"],
            "controller_quorum_voters": "1@10.20.5.11:9093,2@10.20.5.12:9093,3@10.20.5.13:9093",
            "listeners": "CLIENT://10.20.5.11:9092,CONTROLLER://10.20.5.11:9093",
            "advertised_listeners": "CLIENT://broker1.internal:9092",
            "listener_security_protocol_map": "CLIENT:SASL_SSL,CONTROLLER:SSL",
            "inter_broker_protocol": "SASL_SSL",
            "controller_listener_names": ["CONTROLLER"],
            "sasl_enabled_mechanisms": ["SCRAM-SHA-512"],
            "authorizer_class_name": "org.apache.kafka.metadata.authorizer.StandardAuthorizer",
            "allow_everyone_if_no_acl_found": False,
            "super_users": ["User:CN=kafka-broker", "User:CN=kafka-controller"],
            "ssl_client_auth": "required",
            "ssl_enabled_protocols": ["TLSv1.3", "TLSv1.2"],
            "ssl_endpoint_identification_algorithm": "https",
            "auto_create_topics_enable": False,
            "unclean_leader_election_enable": False,
            "log_retention_ms": 604800000,
            "encryption_at_rest": True,
            "authorizer_audit_logging": True,
            "consumer_anomaly_monitoring": True,
            "acls": [
                {
                    "principal": "User:svc-payments",
                    "permission": "ALLOW",
                    "resource_type": "TOPIC",
                    "resource_name": "payments.v1.",
                    "operation": "WRITE",
                }
            ],
            "schema_registry": {
                "url": "https://sr.internal:8081",
                "mtls_enabled": True,
                "auth_enabled": True,
                "compatibility": "BACKWARD_TRANSITIVE",
            },
        },
    }


def _rule_ids(report: dict[str, Any]) -> set[str]:
    return {f["rule_id"] for f in report["findings"]}


# =============================================================================
# 1. CLOUDFLARE ZERO TRUST TESTS (CFZT-001..CFZT-015) — 54 tests
# =============================================================================
class TestCloudflareZeroTrustAuditor(unittest.TestCase):
    def test_cf_hardened_baseline_zero_findings(self) -> None:
        rep = cf_mod.audit_config(hardened_cloudflare_config())
        self.assertEqual(rep["finding_count"], 0, rep["findings"])
        self.assertEqual(rep["risk_score"], 0)
        self.assertEqual(rep["sku"], "LS-112")
        self.assertEqual(rep["tool_id"], "tool_237")

    def test_cfzt_001_flexible_ssl_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["zone"]["ssl_mode"] = "flexible"
        self.assertIn("CFZT-001", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_001_full_non_strict_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["zone"]["ssl_mode"] = "full"
        self.assertIn("CFZT-001", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_001_off_ssl_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["zone"]["ssl_mode"] = "off"
        self.assertIn("CFZT-001", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_001_full_strict_alias_passes(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["zone"]["ssl_mode"] = "full_strict"
        self.assertNotIn("CFZT-001", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_002_tls_1_0_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["zone"]["min_tls_version"] = "1.0"
        self.assertIn("CFZT-002", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_002_tls_1_1_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["zone"]["min_tls_version"] = "1.1"
        self.assertIn("CFZT-002", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_002_always_https_false_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["zone"]["always_use_https"] = False
        self.assertIn("CFZT-002", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_002_hsts_disabled_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["zone"]["hsts"]["enabled"] = False
        self.assertIn("CFZT-002", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_002_hsts_short_max_age_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["zone"]["hsts"]["max_age"] = 86400
        self.assertIn("CFZT-002", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_002_hsts_no_preload_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["zone"]["hsts"]["preload"] = False
        self.assertIn("CFZT-002", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_002_tls_1_2_with_full_hsts_passes(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["zone"]["min_tls_version"] = "1.2"
        self.assertNotIn("CFZT-002", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_003_no_managed_rulesets_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["waf"]["managed_rulesets"] = []
        self.assertIn("CFZT-003", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_003_log_only_ruleset_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["waf"]["managed_rulesets"][0]["action"] = "log"
        self.assertIn("CFZT-003", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_003_disabled_ruleset_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["waf"]["managed_rulesets"][1]["enabled"] = False
        self.assertIn("CFZT-003", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_003_missing_owasp_ruleset_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["waf"]["managed_rulesets"] = [cfg["waf"]["managed_rulesets"][0]]
        self.assertIn("CFZT-003", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_004_no_rate_limit_rules_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["waf"]["rate_limiting_rules"] = []
        self.assertIn("CFZT-004", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_004_rate_limit_excessive_rpm_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["waf"]["rate_limiting_rules"][0]["requests_per_minute"] = 5000
        self.assertIn("CFZT-004", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_004_rate_limit_log_action_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["waf"]["rate_limiting_rules"][0]["action"] = "log"
        self.assertIn("CFZT-004", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_004_rate_limit_short_timeout_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["waf"]["rate_limiting_rules"][0]["mitigation_timeout"] = 10
        self.assertIn("CFZT-004", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_005_no_access_apps_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["access"]["applications"] = []
        self.assertIn("CFZT-005", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_005_everyone_bypass_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["access"]["applications"][0]["policies"][0]["include_everyone"] = True
        cfg["access"]["applications"][0]["policies"][0]["decision"] = "bypass"
        self.assertIn("CFZT-005", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_005_missing_idp_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["access"]["applications"][0]["allowed_idps"] = []
        self.assertIn("CFZT-005", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_005_excessive_session_duration_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["access"]["applications"][0]["session_duration"] = "72h"
        self.assertIn("CFZT-005", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_005_missing_mfa_requirement_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["access"]["applications"][0]["policies"][0]["require_mfa"] = False
        self.assertIn("CFZT-005", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_006_origin_jwt_disabled_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["access"]["origin_jwt_verification"]["enabled"] = False
        self.assertIn("CFZT-006", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_006_origin_jwt_no_audience_check_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["access"]["origin_jwt_verification"]["audience_checked"] = False
        self.assertIn("CFZT-006", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_006_service_token_expired_rotation_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["access"]["service_tokens"][0]["age_days"] = 400
        self.assertIn("CFZT-006", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_006_service_token_unbounded_duration_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["access"]["service_tokens"][0]["duration_days"] = 730
        self.assertIn("CFZT-006", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_007_mtls_disabled_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["mtls"]["enabled"] = False
        self.assertIn("CFZT-007", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_007_mtls_no_private_ca_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["mtls"]["private_ca_configured"] = False
        self.assertIn("CFZT-007", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_007_privileged_app_without_mtls_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["access"]["applications"][0]["mtls_required"] = False
        self.assertIn("CFZT-007", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_008_unproxied_origin_dns_record_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["dns_records"][0]["proxied"] = False
        self.assertIn("CFZT-008", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_008_no_tunnels_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["tunnels"] = []
        self.assertIn("CFZT-008", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_008_tunnel_no_tls_verify_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["tunnels"][0]["ingress"][0]["no_tls_verify"] = True
        self.assertIn("CFZT-008", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_008_tunnel_remote_http_origin_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["tunnels"][0]["ingress"][0]["service"] = "http://10.20.1.15:8080"
        self.assertIn("CFZT-008", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_008_tunnel_localhost_http_passes(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["tunnels"][0]["ingress"][0]["service"] = "http://127.0.0.1:8080"
        self.assertNotIn("CFZT-008", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_008_origin_firewall_public_ingress_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["tunnels"][0]["origin_firewall_allows_public_ingress"] = True
        self.assertIn("CFZT-008", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_009_single_replica_tunnel_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["tunnels"][0]["replicas"] = 1
        self.assertIn("CFZT-009", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_009_old_cloudflared_version_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["tunnels"][0]["cloudflared_version"] = "2023.4.0"
        self.assertIn("CFZT-009", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_009_wildcard_warp_cidr_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["tunnels"][0]["private_routes"] = ["0.0.0.0/0"]
        self.assertIn("CFZT-009", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_010_dnssec_disabled_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["zone"]["dnssec_status"] = "disabled"
        self.assertIn("CFZT-010", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_010_missing_caa_records_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["dns_records"] = [cfg["dns_records"][0]]
        self.assertIn("CFZT-010", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_011_sensitive_plain_var_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["workers"][0]["plain_vars"]["SNOWFLAKE_PASSWORD"] = "supersecret123"
        self.assertIn("CFZT-011", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_011_hardcoded_stripe_key_in_code_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["workers"][0]["code_snippet"] = "const k = 'sk_" + "live_" + "1234567890abcdef123456';"
        self.assertIn("CFZT-011", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_012_confidential_r2_public_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["r2_buckets"][0]["public_access_enabled"] = True
        self.assertIn("CFZT-012", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_012_r2_wildcard_cors_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["r2_buckets"][0]["cors_allowed_origins"] = ["*"]
        self.assertIn("CFZT-012", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_012_r2_missing_lifecycle_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["r2_buckets"][0]["lifecycle_configured"] = False
        self.assertIn("CFZT-012", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_012_public_static_r2_bucket_passes(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["r2_buckets"][0]["classification"] = "public"
        cfg["r2_buckets"][0]["public_access_enabled"] = True
        cfg["r2_buckets"][0]["cors_allow_credentials"] = False
        self.assertNotIn("CFZT-012", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_013_api_shield_disabled_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["api_shield"]["enabled"] = False
        self.assertIn("CFZT-013", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_013_shadow_endpoints_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["api_shield"]["unmanaged_shadow_endpoints"] = ["POST /v1/internal/debug-export"]
        self.assertIn("CFZT-013", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_014_bot_management_disabled_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["bot_management"]["enabled"] = False
        self.assertIn("CFZT-014", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_014_bot_definitely_automated_allow_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["bot_management"]["definitely_automated"] = "allow"
        self.assertIn("CFZT-014", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_015_missing_logpush_dataset_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["logpush"]["jobs"] = [cfg["logpush"]["jobs"][0]]
        self.assertIn("CFZT-015", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cfzt_015_unredacted_logpush_pii_fails(self) -> None:
        cfg = hardened_cloudflare_config()
        cfg["logpush"]["jobs"][0]["pii_redacted"] = False
        self.assertIn("CFZT-015", _rule_ids(cf_mod.audit_config(cfg)))

    def test_cf_terraform_hcl_parser_detects_vulns(self) -> None:
        hcl = '''
resource "cloudflare_zone_settings_override" "prod" {
  settings {
    ssl = "flexible"
    min_tls_version = "1.0"
    always_use_https = "off"
  }
}
resource "cloudflare_record" "origin" {
  name = "origin.example.com"
  type = "A"
  value = "203.0.113.10"
  proxied = false
}
resource "cloudflare_worker_script" "api" {
  plain_text_binding {
    name = "KAFKA_API_SECRET"
    text = "plaintext_secret"
  }
}
resource "cloudflare_r2_bucket" "data" {
  name = "internal-dump"
  public_access_enabled = true
}
'''
        parsed = cf_mod.parse_terraform_hcl(hcl)
        rids = _rule_ids(cf_mod.audit_config(parsed))
        self.assertTrue({"CFZT-001", "CFZT-002", "CFZT-008", "CFZT-011", "CFZT-012"}.issubset(rids))

    def test_cf_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ok_path = Path(td) / "ok.json"
            bad_path = Path(td) / "bad.json"
            out_path = Path(td) / "out.json"
            ok_path.write_text(json.dumps(hardened_cloudflare_config()), encoding="utf-8")
            bad = hardened_cloudflare_config()
            bad["zone"]["ssl_mode"] = "off"
            bad_path.write_text(json.dumps(bad), encoding="utf-8")

            self.assertEqual(cf_mod.main(["--input", str(ok_path), "--json-out", str(out_path), "--fail-on", "HIGH"]), 0)
            self.assertEqual(cf_mod.main(["--input", str(bad_path), "--json-out", str(out_path), "--fail-on", "HIGH"]), 2)


# =============================================================================
# 2. SNOWFLAKE RBAC & MASKING TESTS (SNWK-001..SNWK-015) — 58 tests
# =============================================================================
class TestSnowflakeRBACMaskingAuditor(unittest.TestCase):
    def test_snwk_hardened_baseline_zero_findings(self) -> None:
        rep = snwk_mod.audit_config(hardened_snowflake_config())
        self.assertEqual(rep["finding_count"], 0, rep["findings"])
        self.assertEqual(rep["risk_score"], 0)
        self.assertEqual(rep["sku"], "LS-113")
        self.assertEqual(rep["tool_id"], "tool_238")

    def test_snwk_001_direct_escalation_to_accountadmin_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["role_grants"].append({"role": "ACCOUNTADMIN", "granted_to_role": "DATA_ANALYST"})
        self.assertIn("SNWK-001", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_001_multihop_dag_transitive_escalation_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["roles"].extend([{"name": "HOP_A"}, {"name": "HOP_B"}, {"name": "HOP_C"}])
        cfg["role_grants"].extend([
            {"role": "SECURITYADMIN", "granted_to_role": "HOP_A"},
            {"role": "HOP_A", "granted_to_role": "HOP_B"},
            {"role": "HOP_B", "granted_to_role": "HOP_C"},
            {"role": "HOP_C", "granted_to_role": "SYSADMIN"},
            {"role": "HOP_B", "granted_to_role": "SYSADMIN"},
            {"role": "HOP_A", "granted_to_role": "SYSADMIN"},
        ])
        rep = snwk_mod.audit_config(cfg)
        self.assertIn("SNWK-001", _rule_ids(rep))
        details = " ".join(f["detail"] for f in rep["findings"] if f["rule_id"] == "SNWK-001")
        self.assertIn("HOP_C -> HOP_B -> HOP_A -> SECURITYADMIN", details)

    def test_snwk_001_role_graph_cycle_detection(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["roles"].extend([{"name": "CYCLE_1"}, {"name": "CYCLE_2"}])
        cfg["role_grants"].extend([
            {"role": "CYCLE_1", "granted_to_role": "CYCLE_2"},
            {"role": "CYCLE_2", "granted_to_role": "CYCLE_1"},
            {"role": "CYCLE_1", "granted_to_role": "SYSADMIN"},
        ])
        rep = snwk_mod.audit_config(cfg)
        self.assertIn("SNWK-001", _rule_ids(rep))
        self.assertTrue(any("cycle" in f["detail"].lower() for f in rep["findings"]))

    def test_snwk_001_three_node_cycle_detection(self) -> None:
        g = snwk_mod.SnowflakeRBACGraph(
            [{"name": "R1"}, {"name": "R2"}, {"name": "R3"}],
            [
                {"role": "R2", "granted_to_role": "R1"},
                {"role": "R3", "granted_to_role": "R2"},
                {"role": "R1", "granted_to_role": "R3"},
            ],
        )
        cycles = g.detect_cycles()
        self.assertTrue(len(cycles) >= 1)

    def test_snwk_001_accountadmin_as_default_role_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["users"][0]["default_role"] = "ACCOUNTADMIN"
        self.assertIn("SNWK-001", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_001_accountadmin_user_sprawl_fails(self) -> None:
        cfg = hardened_snowflake_config()
        for idx in range(2):
            u = copy.deepcopy(cfg["users"][0])
            u["name"] = f"ADMIN_EXTRA_{idx}"
            cfg["users"].append(u)
        self.assertIn("SNWK-001", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_001_service_account_with_accountadmin_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["users"][1]["roles"].append("ACCOUNTADMIN")
        self.assertIn("SNWK-001", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_001_break_glass_role_exempt_from_custom_role_alert(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["role_grants"].append({"role": "ACCOUNTADMIN", "granted_to_role": "BREAK_GLASS_ADMIN"})
        self.assertNotIn("SNWK-001", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_002_manage_grants_on_custom_role_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["privileges"].append({
            "role": "ETL_LOADER",
            "privilege": "MANAGE GRANTS",
            "object_type": "ACCOUNT",
            "object_name": "ACCOUNT",
        })
        self.assertIn("SNWK-002", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_002_sod_masking_admin_and_table_select_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["privileges"].append({
            "role": "DATA_GOVERNANCE_ADMIN",
            "privilege": "SELECT",
            "object_type": "TABLE",
            "object_name": "PROD.CORE.CUSTOMERS",
        })
        self.assertIn("SNWK-002", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_003_public_role_select_grant_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["privileges"].append({
            "role": "PUBLIC",
            "privilege": "SELECT",
            "object_type": "TABLE",
            "object_name": "PROD.CORE.CUSTOMERS",
        })
        self.assertIn("SNWK-003", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_003_orphaned_custom_role_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["roles"].append({"name": "SHADOW_ANALYST"})
        self.assertIn("SNWK-003", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_003_transitive_rollup_to_sysadmin_passes(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["roles"].append({"name": "JUNIOR_ANALYST"})
        cfg["role_grants"].append({"role": "JUNIOR_ANALYST", "granted_to_role": "DATA_ANALYST"})
        self.assertNotIn("SNWK-003", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_004_missing_network_policy_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["network_policies"] = []
        self.assertIn("SNWK-004", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_004_inactive_network_policy_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["network_policies"][0]["active"] = False
        self.assertIn("SNWK-004", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_004_wildcard_cidr_ipv4_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["network_policies"][0]["allowed_ip_list"].append("0.0.0.0/0")
        self.assertIn("SNWK-004", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_004_wildcard_cidr_ipv6_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["network_policies"][0]["allowed_ip_list"].append("::/0")
        self.assertIn("SNWK-004", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_004_empty_allowed_ip_list_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["network_policies"][0]["allowed_ip_list"] = []
        self.assertIn("SNWK-004", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_005_privatelink_disabled_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["account"]["privatelink_enabled"] = False
        self.assertIn("SNWK-005", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_005_public_access_not_blocked_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["account"]["block_public_access"] = False
        self.assertIn("SNWK-005", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_006_human_no_mfa_no_sso_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["users"][0]["mfa_enrolled"] = False
        cfg["users"][0]["sso_enabled"] = False
        self.assertIn("SNWK-006", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_006_human_password_without_mfa_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["users"][0]["has_password"] = True
        cfg["users"][0]["mfa_enrolled"] = False
        self.assertIn("SNWK-006", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_006_weak_password_policy_length_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["account"]["password_policy"]["min_length"] = 8
        self.assertIn("SNWK-006", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_006_weak_password_policy_age_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["account"]["password_policy"]["max_age_days"] = 365
        self.assertIn("SNWK-006", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_006_weak_password_policy_retries_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["account"]["password_policy"]["max_retries"] = 10
        self.assertIn("SNWK-006", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_007_service_account_static_password_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["users"][1]["has_password"] = True
        self.assertIn("SNWK-007", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_007_service_account_no_rsa_or_oauth_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["users"][1]["has_rsa_public_key"] = False
        cfg["users"][1]["oauth_enabled"] = False
        self.assertIn("SNWK-007", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_007_service_account_stale_rsa_key_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["users"][1]["rsa_key_age_days"] = 180
        self.assertIn("SNWK-007", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_007_service_account_oauth2_passes(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["users"][1]["has_rsa_public_key"] = False
        cfg["users"][1]["oauth_enabled"] = True
        self.assertNotIn("SNWK-007", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_008_unmasked_pii_column_by_name_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["tables"][0]["columns"].append({"name": "credit_card", "masking_policy": None, "tags": {}})
        self.assertIn("SNWK-008", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_008_unmasked_pii_column_by_tag_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["tables"][0]["columns"].append({"name": "custom_attr", "masking_policy": None, "tags": {"SENSITIVITY": "PII"}})
        self.assertIn("SNWK-008", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_008_tag_based_masking_satisfies_ddm(self) -> None:
        cfg = hardened_snowflake_config()
        # 'ssn' has no direct masking_policy, only PII_CATEGORY tag mapped to PII_EMAIL_MASK
        self.assertNotIn("SNWK-008", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_009_ddm_brittle_current_role_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["masking_policies"][0]["body"] = "CASE WHEN CURRENT_ROLE() IN ('ANALYST') THEN val ELSE '***' END"
        self.assertIn("SNWK-009", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_009_ddm_references_public_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["masking_policies"][0]["body"] = "CASE WHEN IS_ROLE_IN_SESSION('PUBLIC') THEN val ELSE '***' END"
        self.assertIn("SNWK-009", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_009_ddm_missing_else_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["masking_policies"][0]["body"] = "CASE WHEN IS_ROLE_IN_SESSION('PII_READER') THEN val END"
        self.assertIn("SNWK-009", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_009_ddm_fail_open_else_val_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["masking_policies"][0]["body"] = "CASE WHEN IS_ROLE_IN_SESSION('RESTRICTED') THEN '***' ELSE val END"
        self.assertIn("SNWK-009", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_010_multitenant_table_missing_rap_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["tables"][0]["row_access_policy"] = None
        self.assertIn("SNWK-010", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_010_rap_fail_open_or_true_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["row_access_policies"][0]["body"] = "tenant_id = 'A' OR TRUE"
        self.assertIn("SNWK-010", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_010_rap_brittle_current_role_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["row_access_policies"][0]["body"] = "CURRENT_ROLE() = 'ADMIN'"
        self.assertIn("SNWK-010", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_011_missing_table_classification_tag_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["tables"][0]["tags"] = {}
        self.assertIn("SNWK-011", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_011_missing_tag_based_masking_policy_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["tags"] = []
        cfg["tables"][0]["columns"][2]["masking_policy"] = "PII_EMAIL_MASK"
        self.assertIn("SNWK-011", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_012_share_raw_base_table_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["shares"][0]["objects"] = [{"type": "TABLE", "name": "PROD.CORE.CUSTOMERS"}]
        self.assertIn("SNWK-012", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_012_share_non_secure_view_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["shares"][0]["objects"] = [{"type": "VIEW", "name": "PROD.V_RAW", "is_secure": False}]
        self.assertIn("SNWK-012", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_012_share_unverified_consumer_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["shares"][0]["unverified_consumer_accounts"] = ["ROGUE_ORG.EXT_ACCT"]
        self.assertIn("SNWK-012", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_012_reader_account_missing_network_policy_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["reader_accounts"][0]["network_policy"] = ""
        self.assertIn("SNWK-012", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_012_reader_account_missing_resource_monitor_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["reader_accounts"][0]["resource_monitor"] = ""
        self.assertIn("SNWK-012", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_013_storage_integration_bucket_root_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["storage_integrations"][0]["allowed_locations"] = ["s3://acme-prod-lake/"]
        self.assertIn("SNWK-013", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_013_storage_integration_wildcard_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["storage_integrations"][0]["allowed_locations"] = ["s3://*"]
        self.assertIn("SNWK-013", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_013_storage_integration_empty_blocked_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["storage_integrations"][0]["blocked_locations"] = []
        self.assertIn("SNWK-013", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_013_storage_integration_shared_env_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["storage_integrations"][0]["shared_across_envs"] = True
        self.assertIn("SNWK-013", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_014_tri_secret_secure_disabled_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["account"]["tri_secret_secure"] = False
        self.assertIn("SNWK-014", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_014_transient_regulated_table_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["tables"][0]["is_transient"] = True
        self.assertIn("SNWK-014", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_014_retention_below_7_days_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["tables"][0]["retention_days"] = 1
        self.assertIn("SNWK-014", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_014_retention_over_90_days_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["tables"][0]["retention_days"] = 120
        self.assertIn("SNWK-014", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_015_access_history_not_exported_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["account"]["access_history_exported"] = False
        self.assertIn("SNWK-015", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_015_warehouse_missing_resource_monitor_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["warehouses"][0]["resource_monitor"] = ""
        self.assertIn("SNWK-015", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_015_warehouse_auto_suspend_too_high_fails(self) -> None:
        cfg = hardened_snowflake_config()
        cfg["warehouses"][0]["auto_suspend_seconds"] = 3600
        self.assertIn("SNWK-015", _rule_ids(snwk_mod.audit_config(cfg)))

    def test_snwk_sql_ddl_parser_end_to_end(self) -> None:
        ddl = """
CREATE ROLE DEV_ANALYST;
GRANT ROLE ACCOUNTADMIN TO ROLE DEV_ANALYST;
GRANT MANAGE GRANTS ON ACCOUNT TO ROLE DEV_ANALYST;
GRANT SELECT ON TABLE PROD.USERS TO ROLE PUBLIC;
CREATE NETWORK POLICY OPEN_NP ALLOWED_IP_LIST = ('0.0.0.0/0');
CREATE MASKING POLICY BAD_DDM AS (val STRING) RETURNS STRING ->
    CASE WHEN CURRENT_ROLE() = 'DEV_ANALYST' THEN val ELSE val END;
CREATE TRANSIENT TABLE PROD.USERS (
    tenant_id VARCHAR,
    email VARCHAR,
    ssn VARCHAR
) DATA_RETENTION_TIME_IN_DAYS = 1;
CREATE STORAGE INTEGRATION BROAD_INT
    STORAGE_ALLOWED_LOCATIONS = ('s3://raw-bucket/');
"""
        parsed = snwk_mod.parse_snowflake_ddl(ddl)
        rids = _rule_ids(snwk_mod.audit_config(parsed))
        self.assertTrue({"SNWK-001", "SNWK-002", "SNWK-003", "SNWK-004", "SNWK-008", "SNWK-009", "SNWK-010", "SNWK-013", "SNWK-014"}.issubset(rids))

    def test_snwk_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ok_p = Path(td) / "ok.json"
            bad_p = Path(td) / "bad.json"
            out_p = Path(td) / "rep.json"
            ok_p.write_text(json.dumps(hardened_snowflake_config()), encoding="utf-8")
            bad = hardened_snowflake_config()
            bad["network_policies"] = []
            bad_p.write_text(json.dumps(bad), encoding="utf-8")

            self.assertEqual(snwk_mod.main(["--input", str(ok_p), "--json-out", str(out_p), "--fail-on", "HIGH"]), 0)
            self.assertEqual(snwk_mod.main(["--input", str(bad_p), "--json-out", str(out_p), "--fail-on", "HIGH"]), 2)


# =============================================================================
# 3. KAFKA KRAFT & REDIS/VALKEY TESTS (MSGK-001..MSGK-015) — 56 tests
# =============================================================================
class TestKafkaRedisSecurityAuditor(unittest.TestCase):
    def test_msgk_hardened_baseline_zero_findings(self) -> None:
        rep = msg_mod.audit_config(hardened_kafka_redis_config())
        self.assertEqual(rep["finding_count"], 0, rep["findings"])
        self.assertEqual(rep["risk_score"], 0)
        self.assertEqual(rep["sku"], "LS-114")
        self.assertEqual(rep["tool_id"], "tool_239")

    def test_msgk_001_redis_default_user_enabled_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"][0]["enabled"] = True
        self.assertIn("MSGK-001", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_001_redis_default_user_missing_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"] = [cfg["redis"]["acl_users"][1]]
        self.assertIn("MSGK-001", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_001_redis_default_user_all_commands_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"][0]["commands"] = ["+@all"]
        self.assertIn("MSGK-001", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_002_redis_flushall_allowed_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"][1]["commands"].append("+FLUSHALL")
        self.assertIn("MSGK-002", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_002_redis_config_command_allowed_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"][1]["commands"].append("+CONFIG")
        self.assertIn("MSGK-002", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_002_redis_eval_scripting_rce_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"][1]["commands"].append("+EVAL")
        self.assertIn("MSGK-002", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_002_redis_debug_module_allowed_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"][1]["commands"].extend(["+DEBUG", "+MODULE"])
        self.assertIn("MSGK-002", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_002_redis_plus_all_without_strip_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"][1]["commands"] = ["+@all"]
        self.assertIn("MSGK-002", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_002_break_glass_user_exempt(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"][1]["is_break_glass"] = True
        cfg["redis"]["acl_users"][1]["commands"] = ["+@all"]
        self.assertNotIn("MSGK-002", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_003_redis_protected_mode_no_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["protected_mode"] = False
        self.assertIn("MSGK-003", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_003_redis_wildcard_bind_ipv4_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["bind"] = ["0.0.0.0"]
        self.assertIn("MSGK-003", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_003_redis_wildcard_bind_ipv6_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["bind"] = ["::"]
        self.assertIn("MSGK-003", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_004_redis_plaintext_port_open_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["port"] = 6379
        self.assertIn("MSGK-004", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_004_redis_tls_port_disabled_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["tls_port"] = 0
        self.assertIn("MSGK-004", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_004_redis_tls_auth_clients_no_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["tls_auth_clients"] = "no"
        self.assertIn("MSGK-004", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_004_redis_tls_1_1_protocol_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["tls_protocols"] = "TLSv1.1 TLSv1.2"
        self.assertIn("MSGK-004", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_005_redis_cleartext_acl_password_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"][1]["passwords"] = [">plainpassword"]
        self.assertIn("MSGK-005", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_005_redis_nopass_service_user_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"][1]["nopass"] = True
        self.assertIn("MSGK-005", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_005_redis_global_key_wildcard_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"][1]["keys"] = ["~*"]
        self.assertIn("MSGK-005", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_005_redis_global_channel_wildcard_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"][1]["channels"] = ["&*"]
        self.assertIn("MSGK-005", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_005_redis_malformed_sha256_hash_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acl_users"][1]["passwords"] = ["#notvalidhex"]
        self.assertIn("MSGK-005", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_006_redis_unbounded_maxmemory_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["maxmemory"] = "0"
        self.assertIn("MSGK-006", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_006_redis_unencrypted_persistence_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["disk_encryption_enabled"] = False
        self.assertIn("MSGK-006", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_006_redis_missing_aof_rdb_preamble_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["aof_use_rdb_preamble"] = False
        self.assertIn("MSGK-006", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_007_redis_acllog_zero_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["acllog_max_len"] = 0
        self.assertIn("MSGK-007", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_007_redis_slowlog_zero_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["slowlog_max_len"] = 0
        self.assertIn("MSGK-007", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_007_redis_siem_forwarding_off_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["redis"]["siem_forwarding"] = False
        self.assertIn("MSGK-007", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_008_kafka_zookeeper_active_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["zookeeper_connect"] = "zk1.internal:2181,zk2.internal:2181"
        self.assertIn("MSGK-008", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_008_kafka_missing_process_roles_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["process_roles"] = []
        self.assertIn("MSGK-008", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_008_kafka_missing_quorum_voters_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["controller_quorum_voters"] = ""
        self.assertIn("MSGK-008", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_009_kafka_plaintext_listener_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["listeners"] = "PLAINTEXT://0.0.0.0:9092,CONTROLLER://10.20.5.11:9093"
        self.assertIn("MSGK-009", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_009_kafka_sasl_plaintext_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["listener_security_protocol_map"] = "CLIENT:SASL_PLAINTEXT,CONTROLLER:SSL"
        self.assertIn("MSGK-009", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_009_kafka_weak_sasl_plain_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["sasl_enabled_mechanisms"] = ["PLAIN"]
        self.assertIn("MSGK-009", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_009_kafka_oauthbearer_passes(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["sasl_enabled_mechanisms"] = ["OAUTHBEARER"]
        self.assertNotIn("MSGK-009", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_010_kafka_allow_everyone_true_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["allow_everyone_if_no_acl_found"] = True
        self.assertIn("MSGK-010", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_010_kafka_missing_authorizer_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["authorizer_class_name"] = ""
        self.assertIn("MSGK-010", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_010_kafka_wildcard_user_star_acl_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["acls"].append({
            "principal": "User:*",
            "permission": "ALLOW",
            "resource_type": "TOPIC",
            "resource_name": "events.public",
            "operation": "READ",
        })
        self.assertIn("MSGK-010", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_011_kafka_super_users_sprawl_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["super_users"] = ["User:broker1", "User:broker2", "User:ops3"]
        self.assertIn("MSGK-011", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_011_kafka_app_in_super_users_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["super_users"] = ["User:CN=kafka-broker", "User:svc-billing-producer"]
        self.assertIn("MSGK-011", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_011_kafka_wildcard_topic_all_acl_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["acls"].append({
            "principal": "User:svc-analytics",
            "permission": "ALLOW",
            "resource_type": "TOPIC",
            "resource_name": "*",
            "operation": "ALL",
        })
        self.assertIn("MSGK-011", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_011_kafka_cluster_all_non_super_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["acls"].append({
            "principal": "User:svc-analytics",
            "permission": "ALLOW",
            "resource_type": "CLUSTER",
            "resource_name": "kafka-cluster",
            "operation": "ALL",
        })
        self.assertIn("MSGK-011", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_012_kafka_controller_plaintext_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["listener_security_protocol_map"] = "CLIENT:SASL_SSL,CONTROLLER:PLAINTEXT"
        self.assertIn("MSGK-012", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_012_kafka_ssl_client_auth_none_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["ssl_client_auth"] = "none"
        self.assertIn("MSGK-012", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_012_kafka_hostname_verification_disabled_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["ssl_endpoint_identification_algorithm"] = ""
        self.assertIn("MSGK-012", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_012_kafka_deprecated_tls_1_0_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["ssl_enabled_protocols"] = ["TLSv1.0", "TLSv1.2"]
        self.assertIn("MSGK-012", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_013_schema_registry_http_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["schema_registry"]["url"] = "http://sr.internal:8081"
        self.assertIn("MSGK-013", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_013_schema_registry_no_mtls_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["schema_registry"]["mtls_enabled"] = False
        self.assertIn("MSGK-013", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_013_schema_registry_compat_none_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["schema_registry"]["compatibility"] = "NONE"
        self.assertIn("MSGK-013", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_014_kafka_auto_create_topics_true_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["auto_create_topics_enable"] = True
        self.assertIn("MSGK-014", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_014_kafka_unclean_election_true_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["unclean_leader_election_enable"] = True
        self.assertIn("MSGK-014", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_014_kafka_no_encryption_at_rest_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["encryption_at_rest"] = False
        self.assertIn("MSGK-014", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_014_kafka_unbounded_retention_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["log_retention_ms"] = -1
        self.assertIn("MSGK-014", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_015_kafka_authorizer_logging_disabled_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["authorizer_audit_logging"] = False
        self.assertIn("MSGK-015", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_015_kafka_consumer_monitoring_disabled_fails(self) -> None:
        cfg = hardened_kafka_redis_config()
        cfg["kafka"]["consumer_anomaly_monitoring"] = False
        self.assertIn("MSGK-015", _rule_ids(msg_mod.audit_config(cfg)))

    def test_msgk_redis_conf_and_acl_parsers(self) -> None:
        conf = """
protected-mode no
bind 0.0.0.0
port 6379
tls-port 0
tls-auth-clients no
maxmemory 0
acllog-max-len 0
slowlog-max-len 0
syslog-enabled no
"""
        acl = """
user default on nopass ~* +@all
user app1 on >weakpass ~* +@all +FLUSHALL +EVAL
"""
        r_cfg = msg_mod.parse_redis_conf_text(conf)
        r_cfg["acl_users"] = msg_mod.parse_redis_acl_text(acl)
        rids = _rule_ids(msg_mod.audit_config({"redis": r_cfg}))
        self.assertEqual(rids, {"MSGK-001", "MSGK-002", "MSGK-003", "MSGK-004", "MSGK-005", "MSGK-006", "MSGK-007"})

    def test_msgk_kafka_server_properties_parser(self) -> None:
        props = """
zookeeper.connect=zk1:2181
listeners=PLAINTEXT://0.0.0.0:9092
security.inter.broker.protocol=PLAINTEXT
sasl.enabled.mechanisms=PLAIN
allow.everyone.if.no.acl.found=true
super.users=User:app_service
ssl.client.auth=none
ssl.endpoint.identification.algorithm=
auto.create.topics.enable=true
log.retention.ms=-1
"""
        k_cfg = msg_mod.parse_kafka_properties_text(props)
        rids = _rule_ids(msg_mod.audit_config({"kafka": k_cfg}))
        self.assertTrue({"MSGK-008", "MSGK-009", "MSGK-010", "MSGK-011", "MSGK-012", "MSGK-014"}.issubset(rids))

    def test_msgk_cli_exit_codes_with_conf_and_acl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ok_p = Path(td) / "ok.json"
            bad_conf = Path(td) / "redis.conf"
            bad_acl = Path(td) / "users.acl"
            out_p = Path(td) / "out.json"
            ok_p.write_text(json.dumps(hardened_kafka_redis_config()), encoding="utf-8")
            bad_conf.write_text("protected-mode no\nbind 0.0.0.0\nport 6379\n", encoding="utf-8")
            bad_acl.write_text("user default on nopass ~* +@all\n", encoding="utf-8")

            self.assertEqual(msg_mod.main(["--input", str(ok_p), "--json-out", str(out_p), "--fail-on", "HIGH"]), 0)
            self.assertEqual(
                msg_mod.main(["--input", str(bad_conf), "--acl-file", str(bad_acl), "--json-out", str(out_p), "--fail-on", "HIGH"]),
                2,
            )


# =============================================================================
# 4. UNIFIED KILL-CHAIN CORRELATION, COMPLIANCE & SARIF 2.1.0 TESTS — 30 tests
# =============================================================================
class TestUnifiedEdgeDWMsgSarifGate(unittest.TestCase):
    def test_unified_hardened_all_planes_pass_grade_a(self) -> None:
        res = gate_mod.run_unified_audit(
            edge_config=hardened_cloudflare_config(),
            warehouse_config=hardened_snowflake_config(),
            messaging_config=hardened_kafka_redis_config(),
        )
        self.assertEqual(res["finding_counts"]["total"], 0)
        self.assertEqual(res["risk_score"], 0)
        self.assertEqual(res["posture_grade"], "A")
        self.assertEqual(res["gate_decision"], "PASSED")
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["sku"], "LS-100")

    def test_ezdm_001_edge_secret_to_snowflake_accountadmin_triggers(self) -> None:
        cf = hardened_cloudflare_config()
        cf["workers"][0]["plain_vars"]["SNOWFLAKE_PRIVATE_KEY"] = "leak"
        snwk = hardened_snowflake_config()
        snwk["role_grants"].append({"role": "ACCOUNTADMIN", "granted_to_role": "DATA_ANALYST"})
        res = gate_mod.run_unified_audit(cf, snwk, hardened_kafka_redis_config())
        self.assertIn("EZDM-001", _rule_ids(res))

    def test_ezdm_001_single_plane_only_does_not_trigger(self) -> None:
        cf = hardened_cloudflare_config()
        cf["workers"][0]["plain_vars"]["SNOWFLAKE_PRIVATE_KEY"] = "leak"
        res = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), hardened_kafka_redis_config())
        self.assertNotIn("EZDM-001", _rule_ids(res))

    def test_ezdm_002_origin_cloaking_to_redis_rce_triggers(self) -> None:
        cf = hardened_cloudflare_config()
        cf["dns_records"][0]["proxied"] = False
        msg = hardened_kafka_redis_config()
        msg["redis"]["acl_users"][1]["commands"].append("+EVAL")
        res = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), msg)
        self.assertIn("EZDM-002", _rule_ids(res))

    def test_ezdm_002_waf_gap_to_kafka_plaintext_triggers(self) -> None:
        cf = hardened_cloudflare_config()
        cf["waf"]["managed_rulesets"] = []
        msg = hardened_kafka_redis_config()
        msg["kafka"]["allow_everyone_if_no_acl_found"] = True
        res = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), msg)
        self.assertIn("EZDM-002", _rule_ids(res))

    def test_ezdm_002_single_plane_does_not_trigger(self) -> None:
        msg = hardened_kafka_redis_config()
        msg["redis"]["acl_users"][1]["commands"].append("+FLUSHALL")
        res = gate_mod.run_unified_audit(hardened_cloudflare_config(), hardened_snowflake_config(), msg)
        self.assertNotIn("EZDM-002", _rule_ids(res))

    def test_ezdm_003_kafka_poisoning_to_unmasked_snowflake_pii_triggers(self) -> None:
        msg = hardened_kafka_redis_config()
        msg["kafka"]["schema_registry"]["compatibility"] = "NONE"
        snwk = hardened_snowflake_config()
        snwk["tables"][0]["columns"].append({"name": "tax_id", "masking_policy": None, "tags": {}})
        res = gate_mod.run_unified_audit(hardened_cloudflare_config(), snwk, msg)
        self.assertIn("EZDM-003", _rule_ids(res))

    def test_ezdm_003_single_plane_does_not_trigger(self) -> None:
        snwk = hardened_snowflake_config()
        snwk["tables"][0]["columns"].append({"name": "tax_id", "masking_policy": None, "tags": {}})
        res = gate_mod.run_unified_audit(hardened_cloudflare_config(), snwk, hardened_kafka_redis_config())
        self.assertNotIn("EZDM-003", _rule_ids(res))

    def test_ezdm_004_public_r2_and_raw_snowflake_share_triggers(self) -> None:
        cf = hardened_cloudflare_config()
        cf["r2_buckets"][0]["public_access_enabled"] = True
        snwk = hardened_snowflake_config()
        snwk["shares"][0]["objects"] = [{"type": "TABLE", "name": "PROD.CORE.CUSTOMERS"}]
        res = gate_mod.run_unified_audit(cf, snwk, hardened_kafka_redis_config())
        self.assertIn("EZDM-004", _rule_ids(res))

    def test_ezdm_004_single_plane_does_not_trigger(self) -> None:
        cf = hardened_cloudflare_config()
        cf["r2_buckets"][0]["public_access_enabled"] = True
        res = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), hardened_kafka_redis_config())
        self.assertNotIn("EZDM-004", _rule_ids(res))

    def test_ezdm_005_telemetry_blinding_edge_and_warehouse_triggers(self) -> None:
        cf = hardened_cloudflare_config()
        cf["logpush"]["jobs"] = []
        snwk = hardened_snowflake_config()
        snwk["account"]["access_history_exported"] = False
        res = gate_mod.run_unified_audit(cf, snwk, hardened_kafka_redis_config())
        self.assertIn("EZDM-005", _rule_ids(res))

    def test_ezdm_005_telemetry_blinding_warehouse_and_messaging_triggers(self) -> None:
        snwk = hardened_snowflake_config()
        snwk["account"]["login_history_alerting"] = False
        msg = hardened_kafka_redis_config()
        msg["kafka"]["authorizer_audit_logging"] = False
        res = gate_mod.run_unified_audit(hardened_cloudflare_config(), snwk, msg)
        self.assertIn("EZDM-005", _rule_ids(res))

    def test_ezdm_005_single_plane_does_not_trigger(self) -> None:
        cf = hardened_cloudflare_config()
        cf["logpush"]["jobs"] = []
        res = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), hardened_kafka_redis_config())
        self.assertNotIn("EZDM-005", _rule_ids(res))

    def test_ezdm_006_crypto_downgrade_edge_and_messaging_triggers(self) -> None:
        cf = hardened_cloudflare_config()
        cf["zone"]["ssl_mode"] = "flexible"
        msg = hardened_kafka_redis_config()
        msg["redis"]["tls_auth_clients"] = "no"
        res = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), msg)
        self.assertIn("EZDM-006", _rule_ids(res))

    def test_ezdm_006_crypto_downgrade_warehouse_and_messaging_triggers(self) -> None:
        snwk = hardened_snowflake_config()
        snwk["account"]["privatelink_enabled"] = False
        msg = hardened_kafka_redis_config()
        msg["kafka"]["ssl_client_auth"] = "none"
        res = gate_mod.run_unified_audit(hardened_cloudflare_config(), snwk, msg)
        self.assertIn("EZDM-006", _rule_ids(res))

    def test_ezdm_006_single_plane_does_not_trigger(self) -> None:
        cf = hardened_cloudflare_config()
        cf["zone"]["dnssec_status"] = "disabled"
        res = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), hardened_kafka_redis_config())
        self.assertNotIn("EZDM-006", _rule_ids(res))

    def test_compliance_scorecard_all_pass_when_clean(self) -> None:
        res = gate_mod.run_unified_audit(
            hardened_cloudflare_config(),
            hardened_snowflake_config(),
            hardened_kafka_redis_config(),
        )
        sc = res["compliance_scorecard"]
        self.assertEqual(set(sc.keys()), {"SOC2", "ISO27001", "PCI-DSS-4.0", "NIST-SP-800-207", "GDPR"})
        for fw in sc.values():
            self.assertEqual(fw["status"], "PASS")
            self.assertEqual(fw["violating_rule_count"], 0)

    def test_compliance_scorecard_fails_on_critical_violation(self) -> None:
        cf = hardened_cloudflare_config()
        cf["zone"]["ssl_mode"] = "off"
        res = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), hardened_kafka_redis_config())
        sc = res["compliance_scorecard"]
        self.assertEqual(sc["PCI-DSS-4.0"]["status"], "FAIL")
        self.assertIn("CFZT-001", sc["PCI-DSS-4.0"]["violating_rules"])
        self.assertEqual(sc["NIST-SP-800-207"]["status"], "FAIL")
        self.assertEqual(sc["GDPR"]["status"], "FAIL")

    def test_compliance_scorecard_warn_on_medium_only(self) -> None:
        cf = hardened_cloudflare_config()
        cf["bot_management"]["enabled"] = False
        res = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), hardened_kafka_redis_config())
        sc = res["compliance_scorecard"]
        self.assertEqual(sc["SOC2"]["status"], "WARN")
        self.assertEqual(res["gate_decision"], "PASSED")

    def test_sarif_210_schema_and_structure(self) -> None:
        cf = hardened_cloudflare_config()
        cf["zone"]["ssl_mode"] = "flexible"
        snwk = hardened_snowflake_config()
        snwk["network_policies"] = []
        res = gate_mod.run_unified_audit(cf, snwk, hardened_kafka_redis_config())
        sarif = res["sarif"]

        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["properties"]["sku"], "LS-100")
        self.assertEqual(driver["properties"]["bundled_skus"], ["LS-112", "LS-113", "LS-114"])
        self.assertTrue(len(driver["rules"]) >= 2)
        self.assertTrue(len(run["results"]) >= 2)
        first = run["results"][0]
        self.assertIn("ruleId", first)
        self.assertIn("level", first)
        self.assertIn("primaryLocationLineHash", first["partialFingerprints"])
        self.assertEqual(run["invocations"][0]["exitCode"], 2)

    def test_sarif_fingerprints_are_deterministic(self) -> None:
        cf = hardened_cloudflare_config()
        cf["zone"]["ssl_mode"] = "off"
        r1 = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), hardened_kafka_redis_config())
        r2 = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), hardened_kafka_redis_config())
        self.assertEqual(r1["sarif"], r2["sarif"])

    def test_posture_grades_b_c_d_f_progression(self) -> None:
        _, g_a = gate_mod.calculate_posture_score_and_grade([])
        _, g_b = gate_mod.calculate_posture_score_and_grade([{"severity": "HIGH"}])
        _, g_c = gate_mod.calculate_posture_score_and_grade([{"severity": "CRITICAL"}, {"severity": "HIGH"}])
        _, g_d = gate_mod.calculate_posture_score_and_grade([{"severity": "CRITICAL"}] * 3)
        score_f, g_f = gate_mod.calculate_posture_score_and_grade([{"severity": "CRITICAL"}] * 10)
        self.assertEqual((g_a, g_b, g_c, g_d, g_f), ("A", "B", "C", "D", "F"))
        self.assertEqual(score_f, 100)

    def test_fail_on_none_always_exits_zero(self) -> None:
        cf = hardened_cloudflare_config()
        cf["zone"]["ssl_mode"] = "off"
        res = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), hardened_kafka_redis_config(), fail_on="NONE")
        self.assertEqual(res["exit_code"], 0)
        self.assertEqual(res["gate_decision"], "PASSED")

    def test_fail_on_critical_allows_high_only(self) -> None:
        cf = hardened_cloudflare_config()
        cf["zone"]["dnssec_status"] = "disabled"  # HIGH
        res = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), hardened_kafka_redis_config(), fail_on="CRITICAL")
        self.assertEqual(res["exit_code"], 0)

    def test_fail_on_medium_blocks_medium(self) -> None:
        cf = hardened_cloudflare_config()
        cf["bot_management"]["enabled"] = False  # MEDIUM
        res = gate_mod.run_unified_audit(cf, hardened_snowflake_config(), hardened_kafka_redis_config(), fail_on="MEDIUM")
        self.assertEqual(res["exit_code"], 2)

    def test_all_45_single_layer_rules_registered_in_catalogs(self) -> None:
        self.assertEqual(len(cf_mod.RULE_CATALOG), 15)
        self.assertEqual(len(snwk_mod.RULE_CATALOG), 15)
        self.assertEqual(len(msg_mod.RULE_CATALOG), 15)
        self.assertEqual(len(gate_mod.CORRELATION_RULES), 6)

    def test_all_51_rules_carry_cwe_and_compliance_tags(self) -> None:
        merged = {}
        merged.update(cf_mod.RULE_CATALOG)
        merged.update(snwk_mod.RULE_CATALOG)
        merged.update(msg_mod.RULE_CATALOG)
        merged.update(gate_mod.CORRELATION_RULES)
        self.assertEqual(len(merged), 51)
        for rid, spec in merged.items():
            self.assertTrue(spec["cwe"].startswith("CWE-"), rid)
            self.assertTrue(len(spec["compliance"]) >= 2, rid)

    def test_unified_cli_passes_and_writes_sarif_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cf_p = Path(td) / "cf.json"
            snwk_p = Path(td) / "snwk.json"
            msg_p = Path(td) / "msg.json"
            sarif_p = Path(td) / "gate.sarif"
            json_p = Path(td) / "gate.json"
            cf_p.write_text(json.dumps(hardened_cloudflare_config()), encoding="utf-8")
            snwk_p.write_text(json.dumps(hardened_snowflake_config()), encoding="utf-8")
            msg_p.write_text(json.dumps(hardened_kafka_redis_config()), encoding="utf-8")

            rc = gate_mod.main([
                "--cf-config", str(cf_p),
                "--snowflake-config", str(snwk_p),
                "--msg-config", str(msg_p),
                "--sarif", str(sarif_p),
                "--json-out", str(json_p),
                "--fail-on", "HIGH",
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(sarif_p.exists())
            self.assertTrue(json_p.exists())
            sarif_doc = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")

    def test_unified_cli_blocks_on_cross_layer_kill_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cf_p = Path(td) / "cf.json"
            snwk_p = Path(td) / "snwk.json"
            msg_p = Path(td) / "msg.json"
            sarif_p = Path(td) / "gate.sarif"
            json_p = Path(td) / "gate.json"
            cf = hardened_cloudflare_config()
            cf["workers"][0]["plain_vars"]["SNOWFLAKE_TOKEN"] = "leaked"
            snwk = hardened_snowflake_config()
            snwk["network_policies"] = []
            cf_p.write_text(json.dumps(cf), encoding="utf-8")
            snwk_p.write_text(json.dumps(snwk), encoding="utf-8")
            msg_p.write_text(json.dumps(hardened_kafka_redis_config()), encoding="utf-8")

            rc = gate_mod.main([
                "--cf-config", str(cf_p),
                "--snowflake-config", str(snwk_p),
                "--msg-config", str(msg_p),
                "--sarif", str(sarif_p),
                "--json-out", str(json_p),
                "--fail-on", "CRITICAL",
            ])
            self.assertEqual(rc, 2)
            summary = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertEqual(summary["gate_decision"], "BLOCKED")
            self.assertIn("EZDM-001", {f["rule_id"] for f in summary["findings"]})

    def test_unified_cli_supports_native_tf_sql_and_properties(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tf_p = Path(td) / "edge.tf"
            sql_p = Path(td) / "dw.sql"
            props_p = Path(td) / "server.properties"
            sarif_p = Path(td) / "mixed.sarif"
            tf_p.write_text('resource "cloudflare_zone_settings_override" "z" { settings { ssl = "flexible" } }\n', encoding="utf-8")
            sql_p.write_text("CREATE ROLE X; GRANT ROLE ACCOUNTADMIN TO ROLE X;\n", encoding="utf-8")
            props_p.write_text("zookeeper.connect=zk:2181\nlisteners=PLAINTEXT://0.0.0.0:9092\n", encoding="utf-8")

            rc = gate_mod.main([
                "--cf-config", str(tf_p),
                "--snowflake-config", str(sql_p),
                "--msg-config", str(props_p),
                "--sarif", str(sarif_p),
                "--fail-on", "HIGH",
            ])
            self.assertEqual(rc, 2)
            sarif_doc = json.loads(sarif_p.read_text(encoding="utf-8"))
            rule_ids = {r["ruleId"] for r in sarif_doc["runs"][0]["results"]}
            self.assertIn("CFZT-001", rule_ids)
            self.assertIn("SNWK-001", rule_ids)
            self.assertIn("MSGK-008", rule_ids)
            self.assertIn("EZDM-006", rule_ids)


if __name__ == "__main__":
    unittest.main()
