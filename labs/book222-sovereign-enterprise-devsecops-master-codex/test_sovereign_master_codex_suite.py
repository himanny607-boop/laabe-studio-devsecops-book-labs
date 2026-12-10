"""Comprehensive deterministic unit test suite (270+ independent tests) for the
1000-SKU Sovereign Enterprise DevSecOps, Cloudflare Edge, SLSA Level 3,
Post-Quantum CBOM & Seven-Framework SARIF 2.1.0 Audit Hub.

Run with:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_sovereign_master_codex_suite.py
"""

from __future__ import annotations

import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout

from cloudflare_edge_auditor import audit_cloudflare_edge
from core_engine import (
    ALL_SEVEN_FRAMEWORKS,
    ENGINE_NAME,
    ENGINE_VERSION,
    FW_EU_AI_ACT,
    FW_EU_DORA,
    FW_EU_NIS2,
    FW_HIPAA,
    FW_ISO27001,
    FW_PCI_DSS,
    FW_SOC2,
    SARIF_VERSION,
    Finding,
    FrameworkControl,
    KillChainMatch,
    Severity,
    build_seven_framework_matrix,
    compute_bundle_digest,
    compute_risk_score,
    evaluate_gate,
    sort_findings,
)
from github_oidc_slsa_auditor import audit_github_oidc_slsa
from pqc_cbom_auditor import audit_pqc_cbom
from seven_framework_compliance_auditor import audit_seven_frameworks
from unified_sovereign_sarif_hub import (
    KILL_CHAIN_DEFINITIONS,
    TOTAL_RULE_COUNT,
    build_hardened_baseline_config,
    build_vulnerable_demo_config,
    evaluate_kill_chains,
    format_executive_summary,
    main,
    run_unified_sovereign_audit,
)


def _rule_ids(findings: list[Finding] | tuple[Finding, ...]) -> set[str]:
    return {f.rule_id for f in findings}


def _chain_ids(chains: tuple[KillChainMatch, ...]) -> set[str]:
    return {c.chain_id for c in chains}


def _dummy_finding(rule_id: str, sev: Severity = Severity.HIGH, fw: str = FW_SOC2) -> Finding:
    return Finding(
        rule_id=rule_id,
        domain="TEST_DOMAIN",
        title=f"Rule {rule_id}",
        severity=sev,
        resource=f"res/{rule_id}",
        message="synthetic finding",
        remediation="fix it",
        frameworks=(FrameworkControl(fw, "C-1", "test control"),),
    )


class TestCoreEngineAndSarif(unittest.TestCase):
    """Core engine data models, scoring, sorting, gate evaluation, and SARIF 2.1.0 tests (28 tests)."""

    def test_001_severity_ranks_strictly_ordered(self) -> None:
        self.assertGreater(Severity.CRITICAL.rank, Severity.HIGH.rank)
        self.assertGreater(Severity.HIGH.rank, Severity.MEDIUM.rank)
        self.assertGreater(Severity.MEDIUM.rank, Severity.LOW.rank)
        self.assertGreater(Severity.LOW.rank, Severity.INFO.rank)

    def test_002_severity_weights_positive_for_actionable(self) -> None:
        self.assertEqual(Severity.CRITICAL.weight, 18)
        self.assertEqual(Severity.HIGH.weight, 10)
        self.assertEqual(Severity.MEDIUM.weight, 5)
        self.assertEqual(Severity.LOW.weight, 2)
        self.assertEqual(Severity.INFO.weight, 0)

    def test_003_severity_sarif_levels_valid(self) -> None:
        self.assertEqual(Severity.CRITICAL.sarif_level, "error")
        self.assertEqual(Severity.HIGH.sarif_level, "error")
        self.assertEqual(Severity.MEDIUM.sarif_level, "warning")
        self.assertEqual(Severity.LOW.sarif_level, "note")
        self.assertEqual(Severity.INFO.sarif_level, "note")

    def test_004_seven_frameworks_exact_count_and_names(self) -> None:
        self.assertEqual(len(ALL_SEVEN_FRAMEWORKS), 7)
        self.assertEqual(
            set(ALL_SEVEN_FRAMEWORKS),
            {FW_EU_DORA, FW_EU_NIS2, FW_SOC2, FW_ISO27001, FW_HIPAA, FW_PCI_DSS, FW_EU_AI_ACT},
        )

    def test_005_finding_fingerprint_deterministic(self) -> None:
        f1 = _dummy_finding("CF-EDGE-001")
        f2 = _dummy_finding("CF-EDGE-001")
        self.assertEqual(f1.fingerprint(), f2.fingerprint())
        self.assertEqual(len(f1.fingerprint()), 16)

    def test_006_finding_fingerprint_differs_on_rule_change(self) -> None:
        f1 = _dummy_finding("CF-EDGE-001")
        f2 = _dummy_finding("CF-EDGE-002")
        self.assertNotEqual(f1.fingerprint(), f2.fingerprint())

    def test_007_finding_to_dict_contains_expected_keys(self) -> None:
        d = _dummy_finding("PQ-CBOM-001").to_dict()
        for key in ("rule_id", "domain", "title", "severity", "resource", "fingerprint", "frameworks"):
            self.assertIn(key, d)

    def test_008_sort_findings_orders_by_severity_then_rule_id(self) -> None:
        items = [
            _dummy_finding("Z-002", Severity.LOW),
            _dummy_finding("A-001", Severity.CRITICAL),
            _dummy_finding("B-001", Severity.HIGH),
            _dummy_finding("A-002", Severity.CRITICAL),
        ]
        ordered = sort_findings(items)
        self.assertEqual([f.rule_id for f in ordered], ["A-001", "A-002", "B-001", "Z-002"])

    def test_009_compute_risk_score_zero_findings_compliant(self) -> None:
        score, tier = compute_risk_score((), ())
        self.assertEqual(score, 0)
        self.assertEqual(tier, "SOVEREIGN_COMPLIANT")

    def test_010_compute_risk_score_guarded_tier(self) -> None:
        score, tier = compute_risk_score((_dummy_finding("R1", Severity.LOW),), ())
        self.assertEqual(score, 2)
        self.assertEqual(tier, "GUARDED")

    def test_011_compute_risk_score_elevated_tier(self) -> None:
        fs = tuple(_dummy_finding(f"R{i}", Severity.HIGH) for i in range(3))
        score, tier = compute_risk_score(fs, ())
        self.assertEqual(score, 30)
        self.assertEqual(tier, "ELEVATED_RISK")

    def test_012_compute_risk_score_high_tier(self) -> None:
        fs = tuple(_dummy_finding(f"R{i}", Severity.HIGH) for i in range(5))
        score, tier = compute_risk_score(fs, ())
        self.assertEqual(score, 50)
        self.assertEqual(tier, "HIGH_RISK")

    def test_013_compute_risk_score_critical_capped_at_100(self) -> None:
        fs = tuple(_dummy_finding(f"R{i}", Severity.CRITICAL) for i in range(10))
        score, tier = compute_risk_score(fs, ())
        self.assertEqual(score, 100)
        self.assertEqual(tier, "CRITICAL_EXPOSURE")

    def test_014_compute_risk_score_kill_chain_bonus_applied(self) -> None:
        kc = KillChainMatch("SOV-KC-001", "kc", Severity.CRITICAL, ("CF-EDGE-004", "CF-EDGE-005"), ("D1",), "b", "p")
        score, _ = compute_risk_score((), (kc,))
        self.assertEqual(score, 20)

    def test_015_evaluate_gate_passes_empty(self) -> None:
        self.assertTrue(evaluate_gate((), (), fail_on="LOW"))

    def test_016_evaluate_gate_blocks_on_high(self) -> None:
        self.assertFalse(evaluate_gate((_dummy_finding("R1", Severity.HIGH),), (), fail_on="HIGH"))

    def test_017_evaluate_gate_allows_medium_when_fail_on_high(self) -> None:
        self.assertTrue(evaluate_gate((_dummy_finding("R1", Severity.MEDIUM),), (), fail_on="HIGH"))

    def test_018_evaluate_gate_none_never_blocks(self) -> None:
        self.assertTrue(evaluate_gate((_dummy_finding("R1", Severity.CRITICAL),), (), fail_on="NONE"))

    def test_019_evaluate_gate_blocks_on_kill_chain(self) -> None:
        kc = KillChainMatch("SOV-KC-001", "kc", Severity.HIGH, ("A", "B"), ("D1",), "b", "p")
        self.assertFalse(evaluate_gate((), (kc,), fail_on="HIGH"))

    def test_020_bundle_digest_is_sha256_hex(self) -> None:
        d = compute_bundle_digest("OrgA", (_dummy_finding("R1"),), ())
        self.assertEqual(len(d), 64)
        self.assertTrue(all(ch in "0123456789abcdef" for ch in d))

    def test_021_bundle_digest_idempotent(self) -> None:
        f = (_dummy_finding("R1"),)
        self.assertEqual(compute_bundle_digest("OrgA", f, ()), compute_bundle_digest("OrgA", f, ()))

    def test_022_bundle_digest_changes_on_org(self) -> None:
        f = (_dummy_finding("R1"),)
        self.assertNotEqual(compute_bundle_digest("OrgA", f, ()), compute_bundle_digest("OrgB", f, ()))

    def test_023_framework_matrix_all_compliant_on_empty(self) -> None:
        matrix = build_seven_framework_matrix(())
        self.assertEqual(len(matrix), 7)
        for fw in ALL_SEVEN_FRAMEWORKS:
            self.assertEqual(matrix[fw].status, "COMPLIANT")
            self.assertEqual(matrix[fw].compliance_score, 100.0)

    def test_024_framework_matrix_non_compliant_on_critical(self) -> None:
        matrix = build_seven_framework_matrix((_dummy_finding("R1", Severity.CRITICAL, FW_EU_DORA),))
        self.assertEqual(matrix[FW_EU_DORA].status, "NON_COMPLIANT")
        self.assertEqual(matrix[FW_EU_DORA].critical_count, 1)

    def test_025_framework_matrix_remediation_required_on_high(self) -> None:
        matrix = build_seven_framework_matrix((_dummy_finding("R1", Severity.HIGH, FW_EU_NIS2),))
        self.assertEqual(matrix[FW_EU_NIS2].status, "REMEDIATION_REQUIRED")
        self.assertEqual(matrix[FW_EU_NIS2].compliance_score, 90.0)

    def test_026_framework_matrix_audit_observation_on_medium(self) -> None:
        matrix = build_seven_framework_matrix((_dummy_finding("R1", Severity.MEDIUM, FW_ISO27001),))
        self.assertEqual(matrix[FW_ISO27001].status, "AUDIT_OBSERVATION")
        self.assertEqual(matrix[FW_ISO27001].compliance_score, 95.0)

    def test_027_sarif_schema_version_and_driver(self) -> None:
        report = run_unified_sovereign_audit(build_hardened_baseline_config())
        sarif = report.to_sarif()
        self.assertEqual(sarif["version"], SARIF_VERSION)
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], ENGINE_NAME)
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["version"], ENGINE_VERSION)

    def test_028_sarif_vulnerable_contains_all_rules_and_kill_chains(self) -> None:
        report = run_unified_sovereign_audit(build_vulnerable_demo_config())
        sarif = report.to_sarif()
        run = sarif["runs"][0]
        self.assertEqual(len(run["results"]), 58)
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 58)


class TestCloudflareEdgeAuditor(unittest.TestCase):
    """Domain 1: Cloudflare Workers, D1, R2, WAF, mTLS & Zero-Trust tests (CF-EDGE-001..012, 48 tests)."""

    def setUp(self) -> None:
        self.base = build_hardened_baseline_config()

    def test_029_hardened_cloudflare_zero_findings(self) -> None:
        self.assertEqual(audit_cloudflare_edge(self.base), [])

    def test_030_cf_edge_001_stale_compat_date_triggers(self) -> None:
        self.base["cloudflare_edge"]["workers"][0]["compatibility_date"] = "2024-01-01"
        self.assertIn("CF-EDGE-001", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_031_cf_edge_001_missing_compat_date_triggers(self) -> None:
        self.base["cloudflare_edge"]["workers"][0]["compatibility_date"] = ""
        self.assertIn("CF-EDGE-001", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_032_cf_edge_001_unsafe_eval_flag_triggers(self) -> None:
        self.base["cloudflare_edge"]["workers"][0]["compatibility_flags"] = ["unsafe_eval"]
        self.assertIn("CF-EDGE-001", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_033_cf_edge_001_exact_min_date_passes(self) -> None:
        self.base["cloudflare_edge"]["workers"][0]["compatibility_date"] = "2025-01-01"
        self.assertNotIn("CF-EDGE-001", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_034_cf_edge_002_secret_key_name_triggers(self) -> None:
        self.base["cloudflare_edge"]["workers"][0]["vars"]["JWT_SECRET"] = "abc"
        self.assertIn("CF-EDGE-002", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_035_cf_edge_002_stripe_live_value_triggers(self) -> None:
        self.base["cloudflare_edge"]["workers"][0]["vars"]["PAYMENT_CONF"] = "sk_live_99999"
        self.assertIn("CF-EDGE-002", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_036_cf_edge_002_github_pat_value_triggers(self) -> None:
        self.base["cloudflare_edge"]["workers"][0]["vars"]["SYNC_VAL"] = "github_pat_abcdef"
        self.assertIn("CF-EDGE-002", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_037_cf_edge_002_non_sensitive_vars_pass(self) -> None:
        self.base["cloudflare_edge"]["workers"][0]["vars"] = {"ENV": "prod", "REGION": "eu"}
        self.assertNotIn("CF-EDGE-002", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_038_cf_edge_003_cross_env_staging_binding_triggers(self) -> None:
        self.base["cloudflare_edge"]["workers"][0]["bindings"].append(
            {"type": "kv", "name": "CACHE", "target": "staging-cache-kv"}
        )
        self.assertIn("CF-EDGE-003", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_039_cf_edge_003_missing_cpu_limit_triggers(self) -> None:
        self.base["cloudflare_edge"]["workers"][0]["limits"] = {}
        self.assertIn("CF-EDGE-003", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_040_cf_edge_003_excessive_cpu_limit_triggers(self) -> None:
        self.base["cloudflare_edge"]["workers"][0]["limits"] = {"cpu_ms": 60000}
        self.assertIn("CF-EDGE-003", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_041_cf_edge_003_exact_cpu_ceiling_passes(self) -> None:
        self.base["cloudflare_edge"]["workers"][0]["limits"] = {"cpu_ms": 50000}
        self.assertNotIn("CF-EDGE-003", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_042_cf_edge_004_unparameterized_flag_false_triggers(self) -> None:
        self.base["cloudflare_edge"]["d1_databases"][0]["parameterized_queries_enforced"] = False
        self.assertIn("CF-EDGE-004", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_043_cf_edge_004_template_literal_sql_triggers(self) -> None:
        self.base["cloudflare_edge"]["d1_databases"][0]["sample_queries"] = [
            "SELECT * FROM orders WHERE id = '${orderId}'"
        ]
        self.assertIn("CF-EDGE-004", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_044_cf_edge_004_string_concat_sql_triggers(self) -> None:
        self.base["cloudflare_edge"]["d1_databases"][0]["sample_queries"] = [
            "SELECT * FROM orders WHERE id = ' + userInput + '"
        ]
        self.assertIn("CF-EDGE-004", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_045_cf_edge_004_bound_placeholder_query_passes(self) -> None:
        self.base["cloudflare_edge"]["d1_databases"][0]["sample_queries"] = [
            "SELECT id FROM orders WHERE tenant_id = ? AND id = ?"
        ]
        self.assertNotIn("CF-EDGE-004", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_046_cf_edge_005_shared_unscoped_multi_tenant_triggers(self) -> None:
        db = self.base["cloudflare_edge"]["d1_databases"][0]
        db["tenant_isolation_mode"] = "shared"
        db["tenant_id_guard_enforced"] = False
        self.assertIn("CF-EDGE-005", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_047_cf_edge_005_strict_views_passes(self) -> None:
        db = self.base["cloudflare_edge"]["d1_databases"][0]
        db["tenant_isolation_mode"] = "strict_tenant_scoped_views"
        db["tenant_id_guard_enforced"] = False
        self.assertNotIn("CF-EDGE-005", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_048_cf_edge_005_single_tenant_db_passes(self) -> None:
        db = self.base["cloudflare_edge"]["d1_databases"][0]
        db["multi_tenant"] = False
        db["tenant_isolation_mode"] = "none"
        db["tenant_id_guard_enforced"] = False
        self.assertNotIn("CF-EDGE-005", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_049_cf_edge_005_tenant_guard_enforced_passes(self) -> None:
        db = self.base["cloudflare_edge"]["d1_databases"][0]
        db["tenant_isolation_mode"] = "shared"
        db["tenant_id_guard_enforced"] = True
        self.assertNotIn("CF-EDGE-005", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_050_cf_edge_006_time_travel_disabled_triggers(self) -> None:
        self.base["cloudflare_edge"]["d1_databases"][0]["time_travel_enabled"] = False
        self.assertIn("CF-EDGE-006", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_051_cf_edge_006_global_jurisdiction_triggers(self) -> None:
        self.base["cloudflare_edge"]["d1_databases"][0]["jurisdiction"] = "global"
        self.assertIn("CF-EDGE-006", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_052_cf_edge_006_fedramp_jurisdiction_passes(self) -> None:
        self.base["cloudflare_edge"]["d1_databases"][0]["jurisdiction"] = "fedramp"
        self.assertNotIn("CF-EDGE-006", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_053_cf_edge_006_non_sovereign_flag_passes_with_time_travel(self) -> None:
        db = self.base["cloudflare_edge"]["d1_databases"][0]
        db["sovereign_residency_required"] = False
        db["jurisdiction"] = ""
        self.assertNotIn("CF-EDGE-006", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_054_cf_edge_007_r2_dev_subdomain_triggers(self) -> None:
        self.base["cloudflare_edge"]["r2_buckets"][0]["r2_dev_subdomain_enabled"] = True
        self.assertIn("CF-EDGE-007", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_055_cf_edge_007_public_anonymous_read_triggers(self) -> None:
        self.base["cloudflare_edge"]["r2_buckets"][0]["public_anonymous_read"] = True
        self.assertIn("CF-EDGE-007", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_056_cf_edge_007_private_r2_passes(self) -> None:
        self.assertNotIn("CF-EDGE-007", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_057_cf_edge_008_presigned_ttl_above_900_triggers(self) -> None:
        self.base["cloudflare_edge"]["r2_buckets"][0]["presigned_url_max_ttl_seconds"] = 901
        self.assertIn("CF-EDGE-008", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_058_cf_edge_008_presigned_ttl_900_passes(self) -> None:
        self.base["cloudflare_edge"]["r2_buckets"][0]["presigned_url_max_ttl_seconds"] = 900
        self.assertNotIn("CF-EDGE-008", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_059_cf_edge_008_wildcard_cors_put_triggers(self) -> None:
        self.base["cloudflare_edge"]["r2_buckets"][0]["cors_rules"] = [
            {"allowed_origins": ["*"], "allowed_methods": ["PUT"], "allow_credentials": False}
        ]
        self.assertIn("CF-EDGE-008", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_060_cf_edge_008_wildcard_cors_credentials_triggers(self) -> None:
        self.base["cloudflare_edge"]["r2_buckets"][0]["cors_rules"] = [
            {"allowed_origins": ["*"], "allowed_methods": ["GET"], "allow_credentials": True}
        ]
        self.assertIn("CF-EDGE-008", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_061_cf_edge_008_wildcard_cors_readonly_no_creds_passes(self) -> None:
        self.base["cloudflare_edge"]["r2_buckets"][0]["cors_rules"] = [
            {"allowed_origins": ["*"], "allowed_methods": ["GET"], "allow_credentials": False}
        ]
        self.assertNotIn("CF-EDGE-008", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_062_cf_edge_009_missing_logpush_triggers(self) -> None:
        self.base["cloudflare_edge"]["r2_buckets"][0]["event_audit_logpush_enabled"] = False
        self.assertIn("CF-EDGE-009", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_063_cf_edge_009_missing_object_lock_triggers(self) -> None:
        self.base["cloudflare_edge"]["r2_buckets"][0]["object_lock_retention_enabled"] = False
        self.assertIn("CF-EDGE-009", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_064_cf_edge_009_unpinned_jurisdiction_triggers(self) -> None:
        self.base["cloudflare_edge"]["r2_buckets"][0]["jurisdiction"] = "apac"
        self.assertIn("CF-EDGE-009", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_065_cf_edge_009_uk_sovereign_passes(self) -> None:
        self.base["cloudflare_edge"]["r2_buckets"][0]["jurisdiction"] = "uk-sovereign"
        self.assertNotIn("CF-EDGE-009", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_066_cf_edge_010_owasp_disabled_triggers(self) -> None:
        self.base["cloudflare_edge"]["waf"]["owasp_ruleset_enabled"] = False
        self.assertIn("CF-EDGE-010", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_067_cf_edge_010_log_mode_triggers(self) -> None:
        self.base["cloudflare_edge"]["waf"]["action_mode"] = "log"
        self.assertIn("CF-EDGE-010", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_068_cf_edge_010_rate_limiting_disabled_triggers(self) -> None:
        self.base["cloudflare_edge"]["waf"]["rate_limiting_enabled"] = False
        self.assertIn("CF-EDGE-010", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_069_cf_edge_010_block_mode_with_rate_limit_passes(self) -> None:
        self.assertNotIn("CF-EDGE-010", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_070_cf_edge_011_direct_ip_exposed_triggers(self) -> None:
        self.base["cloudflare_edge"]["origin_security"]["direct_origin_ip_exposed"] = True
        self.assertIn("CF-EDGE-011", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_071_cf_edge_011_neither_mtls_nor_tunnel_triggers(self) -> None:
        orig = self.base["cloudflare_edge"]["origin_security"]
        orig["authenticated_origin_pulls_mtls"] = False
        orig["cloudflare_tunnel_cloaking"] = False
        self.assertIn("CF-EDGE-011", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_072_cf_edge_011_mtls_only_without_direct_ip_passes(self) -> None:
        self.base["cloudflare_edge"]["origin_security"]["cloudflare_tunnel_cloaking"] = False
        self.assertNotIn("CF-EDGE-011", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_073_cf_edge_011_tunnel_only_without_direct_ip_passes(self) -> None:
        self.base["cloudflare_edge"]["origin_security"]["authenticated_origin_pulls_mtls"] = False
        self.assertNotIn("CF-EDGE-011", _rule_ids(audit_cloudflare_edge(self.base)))

    def test_074_cf_edge_012_bypass_everyone_triggers_critical(self) -> None:
        self.base["cloudflare_edge"]["zero_trust_access"][0]["allow_everyone_bypass"] = True
        fs = audit_cloudflare_edge(self.base)
        self.assertIn("CF-EDGE-012", _rule_ids(fs))
        self.assertEqual([f.severity for f in fs if f.rule_id == "CF-EDGE-012"][0], Severity.CRITICAL)

    def test_075_cf_edge_012_no_access_no_service_jwt_triggers_high(self) -> None:
        pol = self.base["cloudflare_edge"]["zero_trust_access"][0]
        pol["zero_trust_access_enforced"] = False
        pol["service_binding_jwt_verified"] = False
        fs = audit_cloudflare_edge(self.base)
        self.assertIn("CF-EDGE-012", _rule_ids(fs))
        self.assertEqual([f.severity for f in fs if f.rule_id == "CF-EDGE-012"][0], Severity.HIGH)

    def test_076_cf_edge_all_12_rules_triggered_in_vulnerable_demo(self) -> None:
        fs = audit_cloudflare_edge(build_vulnerable_demo_config())
        expected = {f"CF-EDGE-{i:03d}" for i in range(1, 13)}
        self.assertEqual(_rule_ids(fs), expected)


class TestGitHubOidcSlsaAuditor(unittest.TestCase):
    """Domain 2: GitHub Actions OIDC & SLSA Level 3 tests (SLSA-L3-001..012, 48 tests)."""

    def setUp(self) -> None:
        self.base = build_hardened_baseline_config()

    def test_077_hardened_github_slsa_zero_findings(self) -> None:
        self.assertEqual(audit_github_oidc_slsa(self.base), [])

    def test_078_slsa_001_static_aws_key_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["secrets_referenced"] = ["AWS_ACCESS_KEY_ID"]
        self.assertIn("SLSA-L3-001", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_079_slsa_001_static_gcp_sa_key_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["secrets_referenced"] = ["GCP_SA_KEY"]
        self.assertIn("SLSA-L3-001", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_080_slsa_001_deploy_without_oidc_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["uses_oidc_federation"] = False
        self.assertIn("SLSA-L3-001", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_081_slsa_001_non_deploy_workflow_without_oidc_passes(self) -> None:
        wf = self.base["github_oidc_slsa"]["workflows"][0]
        wf["deploys_to_cloud"] = False
        wf["uses_oidc_federation"] = False
        self.assertNotIn("SLSA-L3-001", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_082_slsa_002_wildcard_sub_claim_triggers(self) -> None:
        self.base["github_oidc_slsa"]["oidc_trust_policies"][0]["allowed_sub_claims"] = ["repo:org/*"]
        self.assertIn("SLSA-L3-002", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_083_slsa_002_repo_without_env_or_ref_triggers(self) -> None:
        self.base["github_oidc_slsa"]["oidc_trust_policies"][0]["allowed_sub_claims"] = ["repo:org/app:*"]
        self.assertIn("SLSA-L3-002", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_084_slsa_002_missing_audience_triggers(self) -> None:
        self.base["github_oidc_slsa"]["oidc_trust_policies"][0]["audience"] = ""
        self.assertIn("SLSA-L3-002", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_085_slsa_002_pinned_tag_ref_passes(self) -> None:
        self.base["github_oidc_slsa"]["oidc_trust_policies"][0]["allowed_sub_claims"] = [
            "repo:org/app:ref:refs/tags/v2.0.0"
        ]
        self.assertNotIn("SLSA-L3-002", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_086_slsa_003_write_all_string_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["permissions"] = "write-all"
        self.assertIn("SLSA-L3-003", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_087_slsa_003_empty_permissions_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["permissions"] = {}
        self.assertIn("SLSA-L3-003", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_088_slsa_003_three_write_scopes_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["permissions"] = {
            "id-token": "write",
            "packages": "write",
            "attestations": "write",
        }
        self.assertIn("SLSA-L3-003", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_089_slsa_003_top_level_contents_write_triggers(self) -> None:
        wf = self.base["github_oidc_slsa"]["workflows"][0]
        wf["top_level_permissions"] = True
        wf["permissions"] = {"contents": "write"}
        self.assertIn("SLSA-L3-003", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_090_slsa_004_major_tag_v4_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["uses"].append("actions/setup-python@v5")
        self.assertIn("SLSA-L3-004", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_091_slsa_004_main_branch_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["uses"].append("vendor/scanner@main")
        self.assertIn("SLSA-L3-004", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_092_slsa_004_short_sha_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["uses"].append("actions/checkout@b4ffde65")
        self.assertIn("SLSA-L3-004", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_093_slsa_004_local_action_passes(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["uses"].append("./.github/actions/local-audit")
        self.assertNotIn("SLSA-L3-004", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_094_slsa_005_pr_title_injection_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["run_scripts"] = [
            "echo ${{ github.event.pull_request.title }}"
        ]
        self.assertIn("SLSA-L3-005", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_095_slsa_005_issue_body_injection_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["run_scripts"] = [
            "python3 -c \"print('${{ github.event.issue.body }}')\""
        ]
        self.assertIn("SLSA-L3-005", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_096_slsa_005_head_ref_injection_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["run_scripts"] = [
            "git checkout ${{ github.head_ref }}"
        ]
        self.assertIn("SLSA-L3-005", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_097_slsa_005_env_quoted_script_passes(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["run_scripts"] = ["echo \"$PR_TITLE\""]
        self.assertNotIn("SLSA-L3-005", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_098_slsa_006_pull_request_target_checkout_triggers(self) -> None:
        wf = self.base["github_oidc_slsa"]["workflows"][0]
        wf["triggers"] = ["pull_request_target"]
        wf["checks_out_untrusted_pr_head"] = True
        self.assertIn("SLSA-L3-006", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_099_slsa_006_persistent_self_hosted_runner_triggers(self) -> None:
        wf = self.base["github_oidc_slsa"]["workflows"][0]
        wf["runner_type"] = "self-hosted"
        wf["runner_ephemeral"] = False
        self.assertIn("SLSA-L3-006", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_100_slsa_006_ephemeral_self_hosted_runner_passes(self) -> None:
        wf = self.base["github_oidc_slsa"]["workflows"][0]
        wf["runner_type"] = "self-hosted"
        wf["runner_ephemeral"] = True
        self.assertNotIn("SLSA-L3-006", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_101_slsa_007_slsa_level_2_triggers(self) -> None:
        self.base["github_oidc_slsa"]["slsa_release"]["slsa_build_level"] = 2
        self.assertIn("SLSA-L3-007", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_102_slsa_007_non_isolated_builder_triggers(self) -> None:
        self.base["github_oidc_slsa"]["slsa_release"]["isolated_reusable_builder"] = False
        self.assertIn("SLSA-L3-007", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_103_slsa_007_slsa_level_4_isolated_passes(self) -> None:
        self.base["github_oidc_slsa"]["slsa_release"]["slsa_build_level"] = 4
        self.assertNotIn("SLSA-L3-007", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_104_slsa_008_unsigned_provenance_triggers(self) -> None:
        self.base["github_oidc_slsa"]["slsa_release"]["in_toto_provenance_v1_signed"] = False
        self.assertIn("SLSA-L3-008", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_105_slsa_008_signed_provenance_passes(self) -> None:
        self.assertNotIn("SLSA-L3-008", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_106_slsa_009_cosign_keyless_disabled_triggers(self) -> None:
        self.base["github_oidc_slsa"]["slsa_release"]["sigstore_cosign_keyless"] = False
        self.assertIn("SLSA-L3-009", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_107_slsa_009_static_cosign_key_triggers(self) -> None:
        self.base["github_oidc_slsa"]["slsa_release"]["static_cosign_private_key_in_secret"] = True
        self.assertIn("SLSA-L3-009", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_108_slsa_009_keyless_no_static_key_passes(self) -> None:
        self.assertNotIn("SLSA-L3-009", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_109_slsa_010_rekor_disabled_triggers(self) -> None:
        self.base["github_oidc_slsa"]["slsa_release"]["rekor_transparency_log_verified"] = False
        self.assertIn("SLSA-L3-010", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_110_slsa_010_oidc_issuer_unpinned_triggers(self) -> None:
        self.base["github_oidc_slsa"]["slsa_release"]["cosign_certificate_oidc_issuer_pinned"] = False
        self.assertIn("SLSA-L3-010", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_111_slsa_010_rekor_and_issuer_pinned_passes(self) -> None:
        self.assertNotIn("SLSA-L3-010", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_112_slsa_011_latest_tag_triggers(self) -> None:
        self.base["github_oidc_slsa"]["registry_admission"]["deployed_images"] = ["ghcr.io/org/app:latest"]
        self.assertIn("SLSA-L3-011", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_113_slsa_011_enforce_digest_false_triggers(self) -> None:
        self.base["github_oidc_slsa"]["registry_admission"]["enforce_sha256_digest"] = False
        self.assertIn("SLSA-L3-011", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_114_slsa_011_short_sha256_digest_triggers(self) -> None:
        self.base["github_oidc_slsa"]["registry_admission"]["deployed_images"] = [
            "ghcr.io/org/app@sha256:12345"
        ]
        self.assertIn("SLSA-L3-011", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_115_slsa_011_full_64hex_digest_passes(self) -> None:
        self.base["github_oidc_slsa"]["registry_admission"]["deployed_images"] = [
            "ghcr.io/org/app@sha256:" + "f" * 64
        ]
        self.assertNotIn("SLSA-L3-011", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_116_slsa_012_missing_sbom_triggers_high(self) -> None:
        self.base["github_oidc_slsa"]["registry_admission"]["sbom_attestation_required"] = False
        fs = audit_github_oidc_slsa(self.base)
        self.assertIn("SLSA-L3-012", _rule_ids(fs))
        self.assertEqual([f.severity for f in fs if f.rule_id == "SLSA-L3-012"][0], Severity.HIGH)

    def test_117_slsa_012_missing_signed_commits_triggers_medium(self) -> None:
        self.base["github_oidc_slsa"]["registry_admission"]["branch_protection_signed_commits"] = False
        fs = audit_github_oidc_slsa(self.base)
        self.assertIn("SLSA-L3-012", _rule_ids(fs))
        self.assertEqual([f.severity for f in fs if f.rule_id == "SLSA-L3-012"][0], Severity.MEDIUM)

    def test_118_slsa_012_missing_dual_review_triggers(self) -> None:
        self.base["github_oidc_slsa"]["registry_admission"]["dual_reviewer_environment_gate"] = False
        self.assertIn("SLSA-L3-012", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_119_slsa_all_12_rules_triggered_in_vulnerable_demo(self) -> None:
        fs = audit_github_oidc_slsa(build_vulnerable_demo_config())
        expected = {f"SLSA-L3-{i:03d}" for i in range(1, 13)}
        self.assertEqual(_rule_ids(fs), expected)

    def test_120_slsa_comment_body_injection_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["run_scripts"] = [
            "echo ${{ github.event.comment.body }}"
        ]
        self.assertIn("SLSA-L3-005", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_121_slsa_docker_action_not_flagged_as_unpinned_github_action(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["uses"].append("docker://alpine:3.20")
        self.assertNotIn("SLSA-L3-004", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_122_slsa_empty_section_returns_zero_findings(self) -> None:
        self.assertEqual(audit_github_oidc_slsa({"github_oidc_slsa": {}}), [])

    def test_123_slsa_azure_static_credentials_triggers(self) -> None:
        self.base["github_oidc_slsa"]["workflows"][0]["secrets_referenced"] = ["AZURE_CREDENTIALS"]
        self.assertIn("SLSA-L3-001", _rule_ids(audit_github_oidc_slsa(self.base)))

    def test_124_slsa_oidc_heads_main_pinned_passes(self) -> None:
        self.base["github_oidc_slsa"]["oidc_trust_policies"][0]["allowed_sub_claims"] = [
            "repo:quantong/core:ref:refs/heads/main"
        ]
        self.assertNotIn("SLSA-L3-002", _rule_ids(audit_github_oidc_slsa(self.base)))


class TestPqcCbomAuditor(unittest.TestCase):
    """Domain 3: Post-Quantum Cryptography & CycloneDX 1.6 CBOM tests (PQ-CBOM-001..012, 48 tests)."""

    def setUp(self) -> None:
        self.base = build_hardened_baseline_config()

    def test_125_hardened_pqc_cbom_zero_findings(self) -> None:
        self.assertEqual(audit_pqc_cbom(self.base), [])

    def test_126_pq_001_tls_1_2_triggers(self) -> None:
        self.base["pqc_cbom"]["tls_endpoints"][0]["min_tls_version"] = "1.2"
        self.assertIn("PQ-CBOM-001", _rule_ids(audit_pqc_cbom(self.base)))

    def test_127_pq_001_tls_1_0_triggers(self) -> None:
        self.base["pqc_cbom"]["tls_endpoints"][0]["min_tls_version"] = "1.0"
        self.assertIn("PQ-CBOM-001", _rule_ids(audit_pqc_cbom(self.base)))

    def test_128_pq_001_legacy_fallback_true_triggers(self) -> None:
        self.base["pqc_cbom"]["tls_endpoints"][0]["allow_legacy_tls_fallback"] = True
        self.assertIn("PQ-CBOM-001", _rule_ids(audit_pqc_cbom(self.base)))

    def test_129_pq_001_tls_1_3_strict_passes(self) -> None:
        self.assertNotIn("PQ-CBOM-001", _rule_ids(audit_pqc_cbom(self.base)))

    def test_130_pq_002_classical_x25519_only_triggers(self) -> None:
        self.base["pqc_cbom"]["tls_endpoints"][0]["key_exchange_groups"] = ["X25519", "secp384r1"]
        self.assertIn("PQ-CBOM-002", _rule_ids(audit_pqc_cbom(self.base)))

    def test_131_pq_002_empty_kem_groups_triggers(self) -> None:
        self.base["pqc_cbom"]["tls_endpoints"][0]["key_exchange_groups"] = []
        self.assertIn("PQ-CBOM-002", _rule_ids(audit_pqc_cbom(self.base)))

    def test_132_pq_002_ml_kem_1024_passes(self) -> None:
        self.base["pqc_cbom"]["tls_endpoints"][0]["key_exchange_groups"] = ["SecP384r1MLKEM1024"]
        self.assertNotIn("PQ-CBOM-002", _rule_ids(audit_pqc_cbom(self.base)))

    def test_133_pq_003_long_retention_no_kem_triggers(self) -> None:
        self.base["pqc_cbom"]["hndl_data_assets"][0]["pqc_kem_or_hybrid_envelope"] = False
        self.assertIn("PQ-CBOM-003", _rule_ids(audit_pqc_cbom(self.base)))

    def test_134_pq_003_long_retention_aes128_triggers(self) -> None:
        self.base["pqc_cbom"]["hndl_data_assets"][0]["symmetric_key_bits"] = 128
        self.assertIn("PQ-CBOM-003", _rule_ids(audit_pqc_cbom(self.base)))

    def test_135_pq_003_short_retention_under_5y_passes(self) -> None:
        asset = self.base["pqc_cbom"]["hndl_data_assets"][0]
        asset["retention_years"] = 2
        asset["pqc_kem_or_hybrid_envelope"] = False
        asset["symmetric_key_bits"] = 128
        self.assertNotIn("PQ-CBOM-003", _rule_ids(audit_pqc_cbom(self.base)))

    def test_136_pq_003_exact_5y_boundary_triggers(self) -> None:
        asset = self.base["pqc_cbom"]["hndl_data_assets"][0]
        asset["retention_years"] = 5
        asset["pqc_kem_or_hybrid_envelope"] = False
        self.assertIn("PQ-CBOM-003", _rule_ids(audit_pqc_cbom(self.base)))

    def test_137_pq_004_classical_rsa_signing_only_triggers(self) -> None:
        self.base["pqc_cbom"]["pqc_signing"]["code_and_pki_algorithms"] = ["RSA-4096"]
        self.assertIn("PQ-CBOM-004", _rule_ids(audit_pqc_cbom(self.base)))

    def test_138_pq_004_ml_dsa_65_native_passes(self) -> None:
        self.base["pqc_cbom"]["pqc_signing"]["code_and_pki_algorithms"] = ["ML-DSA-65"]
        self.assertNotIn("PQ-CBOM-004", _rule_ids(audit_pqc_cbom(self.base)))

    def test_139_pq_004_ed25519_ml_dsa_composite_passes(self) -> None:
        self.base["pqc_cbom"]["pqc_signing"]["code_and_pki_algorithms"] = ["Ed25519+ML-DSA-65"]
        self.assertNotIn("PQ-CBOM-004", _rule_ids(audit_pqc_cbom(self.base)))

    def test_140_pq_005_missing_slh_dsa_backup_triggers(self) -> None:
        self.base["pqc_cbom"]["pqc_signing"]["backup_root_algorithms"] = []
        self.assertIn("PQ-CBOM-005", _rule_ids(audit_pqc_cbom(self.base)))

    def test_141_pq_005_untested_dual_root_failover_triggers(self) -> None:
        self.base["pqc_cbom"]["pqc_signing"]["dual_root_failover_tested"] = False
        self.assertIn("PQ-CBOM-005", _rule_ids(audit_pqc_cbom(self.base)))

    def test_142_pq_005_slh_dsa_shake_256s_passes(self) -> None:
        self.base["pqc_cbom"]["pqc_signing"]["backup_root_algorithms"] = ["SLH-DSA-SHAKE-256s"]
        self.assertNotIn("PQ-CBOM-005", _rule_ids(audit_pqc_cbom(self.base)))

    def test_143_pq_006_md5_component_triggers(self) -> None:
        self.base["pqc_cbom"]["cyclonedx_cbom"]["components"].append(
            {
                "name": "MD5",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.2.5",
                    "algorithmProperties": {"primitive_name": "MD5"},
                },
            }
        )
        self.assertIn("PQ-CBOM-006", _rule_ids(audit_pqc_cbom(self.base)))

    def test_144_pq_006_sha1_component_triggers(self) -> None:
        self.base["pqc_cbom"]["cyclonedx_cbom"]["components"].append(
            {
                "name": "SHA-1",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.3.14.3.2.26",
                    "algorithmProperties": {"primitive_name": "SHA-1"},
                },
            }
        )
        self.assertIn("PQ-CBOM-006", _rule_ids(audit_pqc_cbom(self.base)))

    def test_145_pq_006_rc4_component_triggers(self) -> None:
        self.base["pqc_cbom"]["cyclonedx_cbom"]["components"].append(
            {
                "name": "RC4-128",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.3.4",
                    "algorithmProperties": {"primitive_name": "RC4"},
                },
            }
        )
        self.assertIn("PQ-CBOM-006", _rule_ids(audit_pqc_cbom(self.base)))

    def test_146_pq_006_rsa1024_component_triggers(self) -> None:
        self.base["pqc_cbom"]["cyclonedx_cbom"]["components"].append(
            {
                "name": "RSA-1024",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.1",
                    "algorithmProperties": {"primitive_name": "RSA-1024"},
                },
            }
        )
        self.assertIn("PQ-CBOM-006", _rule_ids(audit_pqc_cbom(self.base)))

    def test_147_pq_007_spec_version_1_5_triggers(self) -> None:
        self.base["pqc_cbom"]["cyclonedx_cbom"]["specVersion"] = "1.5"
        self.assertIn("PQ-CBOM-007", _rule_ids(audit_pqc_cbom(self.base)))

    def test_148_pq_007_missing_oid_triggers(self) -> None:
        del self.base["pqc_cbom"]["cyclonedx_cbom"]["components"][0]["cryptoProperties"]["oid"]
        self.assertIn("PQ-CBOM-007", _rule_ids(audit_pqc_cbom(self.base)))

    def test_149_pq_007_empty_components_triggers(self) -> None:
        self.base["pqc_cbom"]["cyclonedx_cbom"]["components"] = []
        self.assertIn("PQ-CBOM-007", _rule_ids(audit_pqc_cbom(self.base)))

    def test_150_pq_007_spec_version_1_7_passes(self) -> None:
        self.base["pqc_cbom"]["cyclonedx_cbom"]["specVersion"] = "1.7"
        self.assertNotIn("PQ-CBOM-007", _rule_ids(audit_pqc_cbom(self.base)))

    def test_151_pq_008_coverage_94_9_triggers_medium(self) -> None:
        self.base["pqc_cbom"]["cyclonedx_cbom"]["asset_discovery_coverage_pct"] = 94.9
        fs = audit_pqc_cbom(self.base)
        self.assertIn("PQ-CBOM-008", _rule_ids(fs))
        self.assertEqual([f.severity for f in fs if f.rule_id == "PQ-CBOM-008"][0], Severity.MEDIUM)

    def test_152_pq_008_coverage_70_triggers_high(self) -> None:
        self.base["pqc_cbom"]["cyclonedx_cbom"]["asset_discovery_coverage_pct"] = 70.0
        fs = audit_pqc_cbom(self.base)
        self.assertIn("PQ-CBOM-008", _rule_ids(fs))
        self.assertEqual([f.severity for f in fs if f.rule_id == "PQ-CBOM-008"][0], Severity.HIGH)

    def test_153_pq_008_exact_95_passes(self) -> None:
        self.base["pqc_cbom"]["cyclonedx_cbom"]["asset_discovery_coverage_pct"] = 95.0
        self.assertNotIn("PQ-CBOM-008", _rule_ids(audit_pqc_cbom(self.base)))

    def test_154_pq_009_fips_unattested_triggers(self) -> None:
        self.base["pqc_cbom"]["hsm_agility"]["fips_140_3_level3_attested"] = False
        self.assertIn("PQ-CBOM-009", _rule_ids(audit_pqc_cbom(self.base)))

    def test_155_pq_009_software_only_root_keys_triggers(self) -> None:
        self.base["pqc_cbom"]["hsm_agility"]["software_only_root_keys"] = True
        self.assertIn("PQ-CBOM-009", _rule_ids(audit_pqc_cbom(self.base)))

    def test_156_pq_009_attested_hsm_passes(self) -> None:
        self.assertNotIn("PQ-CBOM-009", _rule_ids(audit_pqc_cbom(self.base)))

    def test_157_pq_010_no_policy_agility_triggers(self) -> None:
        self.base["pqc_cbom"]["hsm_agility"]["policy_driven_crypto_agility"] = False
        self.assertIn("PQ-CBOM-010", _rule_ids(audit_pqc_cbom(self.base)))

    def test_158_pq_010_hardcoded_oids_triggers(self) -> None:
        self.base["pqc_cbom"]["hsm_agility"]["hardcoded_algorithm_oids"] = True
        self.assertIn("PQ-CBOM-010", _rule_ids(audit_pqc_cbom(self.base)))

    def test_159_pq_010_agile_without_hardcoding_passes(self) -> None:
        self.assertNotIn("PQ-CBOM-010", _rule_ids(audit_pqc_cbom(self.base)))

    def test_160_pq_011_dek_rotation_91_triggers(self) -> None:
        self.base["pqc_cbom"]["hsm_agility"]["dek_rotation_days"] = 91
        self.assertIn("PQ-CBOM-011", _rule_ids(audit_pqc_cbom(self.base)))

    def test_161_pq_011_signing_rotation_181_triggers(self) -> None:
        self.base["pqc_cbom"]["hsm_agility"]["signing_key_rotation_days"] = 181
        self.assertIn("PQ-CBOM-011", _rule_ids(audit_pqc_cbom(self.base)))

    def test_162_pq_011_cert_validity_91_triggers(self) -> None:
        self.base["pqc_cbom"]["hsm_agility"]["cert_validity_days"] = 91
        self.assertIn("PQ-CBOM-011", _rule_ids(audit_pqc_cbom(self.base)))

    def test_163_pq_011_exact_rotation_ceilings_pass(self) -> None:
        hsm = self.base["pqc_cbom"]["hsm_agility"]
        hsm["dek_rotation_days"] = 90
        hsm["signing_key_rotation_days"] = 180
        hsm["cert_validity_days"] = 90
        self.assertNotIn("PQ-CBOM-011", _rule_ids(audit_pqc_cbom(self.base)))

    def test_164_pq_012_mtu_unvalidated_triggers(self) -> None:
        self.base["pqc_cbom"]["hsm_agility"]["pqc_handshake_mtu_validated"] = False
        self.assertIn("PQ-CBOM-012", _rule_ids(audit_pqc_cbom(self.base)))

    def test_165_pq_012_cutover_telemetry_disabled_triggers(self) -> None:
        self.base["pqc_cbom"]["hsm_agility"]["dual_stack_cutover_telemetry_enabled"] = False
        self.assertIn("PQ-CBOM-012", _rule_ids(audit_pqc_cbom(self.base)))

    def test_166_pq_012_both_cutover_checks_pass(self) -> None:
        self.assertNotIn("PQ-CBOM-012", _rule_ids(audit_pqc_cbom(self.base)))

    def test_167_pq_all_12_rules_triggered_in_vulnerable_demo(self) -> None:
        fs = audit_pqc_cbom(build_vulnerable_demo_config())
        expected = {f"PQ-CBOM-{i:03d}" for i in range(1, 13)}
        self.assertEqual(_rule_ids(fs), expected)

    def test_168_pq_empty_section_returns_zero_findings(self) -> None:
        self.assertEqual(audit_pqc_cbom({"pqc_cbom": {}}), [])

    def test_169_pq_006_3des_triggers(self) -> None:
        self.base["pqc_cbom"]["cyclonedx_cbom"]["components"].append(
            {
                "name": "3DES",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.3.7",
                    "algorithmProperties": {"primitive_name": "3DES"},
                },
            }
        )
        self.assertIn("PQ-CBOM-006", _rule_ids(audit_pqc_cbom(self.base)))

    def test_170_pq_007_missing_crypto_properties_dict_triggers(self) -> None:
        self.base["pqc_cbom"]["cyclonedx_cbom"]["components"].append({"name": "AES-256-GCM"})
        self.assertIn("PQ-CBOM-007", _rule_ids(audit_pqc_cbom(self.base)))

    def test_171_pq_002_native_ml_kem_768_passes(self) -> None:
        self.base["pqc_cbom"]["tls_endpoints"][0]["key_exchange_groups"] = ["ML-KEM-768"]
        self.assertNotIn("PQ-CBOM-002", _rule_ids(audit_pqc_cbom(self.base)))

    def test_172_pq_004_ml_dsa_44_passes(self) -> None:
        self.base["pqc_cbom"]["pqc_signing"]["code_and_pki_algorithms"] = ["ML-DSA-44"]
        self.assertNotIn("PQ-CBOM-004", _rule_ids(audit_pqc_cbom(self.base)))


class TestSevenFrameworkComplianceAuditor(unittest.TestCase):
    """Domain 4: Seven-Framework Converged Compliance tests (SOV-7FW-001..012, 48 tests)."""

    def setUp(self) -> None:
        self.base = build_hardened_baseline_config()

    def test_173_hardened_seven_frameworks_zero_findings(self) -> None:
        self.assertEqual(audit_seven_frameworks(self.base), [])

    def test_174_sov_001_dora_board_unapproved_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_dora"]["ict_risk_framework_board_approved"] = False
        self.assertIn("SOV-7FW-001", _rule_ids(audit_seven_frameworks(self.base)))

    def test_175_sov_001_dora_tlpt_366_days_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_dora"]["last_tlpt_days_ago"] = 366
        self.assertIn("SOV-7FW-001", _rule_ids(audit_seven_frameworks(self.base)))

    def test_176_sov_001_dora_rto_241_min_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_dora"]["critical_service_rto_minutes"] = 241
        self.assertIn("SOV-7FW-001", _rule_ids(audit_seven_frameworks(self.base)))

    def test_177_sov_001_dora_rpo_16_min_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_dora"]["critical_service_rpo_minutes"] = 16
        self.assertIn("SOV-7FW-001", _rule_ids(audit_seven_frameworks(self.base)))

    def test_178_sov_001_dora_exact_sla_boundaries_pass(self) -> None:
        d = self.base["seven_framework_compliance"]["eu_dora"]
        d["last_tlpt_days_ago"] = 365
        d["critical_service_rto_minutes"] = 240
        d["critical_service_rpo_minutes"] = 15
        self.assertNotIn("SOV-7FW-001", _rule_ids(audit_seven_frameworks(self.base)))

    def test_179_sov_002_dora_missing_roi_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_dora"]["tpp_register_of_information_complete"] = False
        self.assertIn("SOV-7FW-002", _rule_ids(audit_seven_frameworks(self.base)))

    def test_180_sov_002_dora_untested_exit_plan_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_dora"]["critical_tpp_exit_plan_tested"] = False
        self.assertIn("SOV-7FW-002", _rule_ids(audit_seven_frameworks(self.base)))

    def test_181_sov_002_dora_concentration_risk_missing_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_dora"]["vendor_concentration_risk_assessed"] = False
        self.assertIn("SOV-7FW-002", _rule_ids(audit_seven_frameworks(self.base)))

    def test_182_sov_003_dora_manual_classifier_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_dora"]["major_incident_classifier_automated"] = False
        self.assertIn("SOV-7FW-003", _rule_ids(audit_seven_frameworks(self.base)))

    def test_183_sov_003_dora_initial_notice_5h_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_dora"]["initial_notification_sla_hours"] = 5
        self.assertIn("SOV-7FW-003", _rule_ids(audit_seven_frameworks(self.base)))

    def test_184_sov_003_dora_exact_4h_passes(self) -> None:
        self.base["seven_framework_compliance"]["eu_dora"]["initial_notification_sla_hours"] = 4
        self.assertNotIn("SOV-7FW-003", _rule_ids(audit_seven_frameworks(self.base)))

    def test_185_sov_004_nis2_early_warning_25h_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_nis2"]["early_warning_sla_hours"] = 25
        self.assertIn("SOV-7FW-004", _rule_ids(audit_seven_frameworks(self.base)))

    def test_186_sov_004_nis2_full_notice_73h_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_nis2"]["incident_notification_sla_hours"] = 73
        self.assertIn("SOV-7FW-004", _rule_ids(audit_seven_frameworks(self.base)))

    def test_187_sov_004_nis2_csirt_unverified_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_nis2"]["csirt_escalation_runbook_verified"] = False
        self.assertIn("SOV-7FW-004", _rule_ids(audit_seven_frameworks(self.base)))

    def test_188_sov_004_nis2_exact_24h_72h_passes(self) -> None:
        n = self.base["seven_framework_compliance"]["eu_nis2"]
        n["early_warning_sla_hours"] = 24
        n["incident_notification_sla_hours"] = 72
        self.assertNotIn("SOV-7FW-004", _rule_ids(audit_seven_frameworks(self.base)))

    def test_189_sov_005_nis2_missing_cvd_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_nis2"]["cvd_policy_published"] = False
        self.assertIn("SOV-7FW-005", _rule_ids(audit_seven_frameworks(self.base)))

    def test_190_sov_005_nis2_cve_mttr_73h_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_nis2"]["critical_cve_mttr_hours"] = 73
        self.assertIn("SOV-7FW-005", _rule_ids(audit_seven_frameworks(self.base)))

    def test_191_sov_005_nis2_stale_supplier_audit_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_nis2"]["supply_chain_security_assessment_current"] = False
        self.assertIn("SOV-7FW-005", _rule_ids(audit_seven_frameworks(self.base)))

    def test_192_sov_006_retention_364d_triggers(self) -> None:
        self.base["seven_framework_compliance"]["immutable_audit_logs"]["retention_days"] = 364
        self.assertIn("SOV-7FW-006", _rule_ids(audit_seven_frameworks(self.base)))

    def test_193_sov_006_worm_disabled_triggers(self) -> None:
        self.base["seven_framework_compliance"]["immutable_audit_logs"]["worm_immutability_lock"] = False
        self.assertIn("SOV-7FW-006", _rule_ids(audit_seven_frameworks(self.base)))

    def test_194_sov_006_hash_chain_unverified_triggers(self) -> None:
        self.base["seven_framework_compliance"]["immutable_audit_logs"]["sha256_hash_chain_verified"] = False
        self.assertIn("SOV-7FW-006", _rule_ids(audit_seven_frameworks(self.base)))

    def test_195_sov_006_residency_false_triggers(self) -> None:
        self.base["seven_framework_compliance"]["immutable_audit_logs"]["sovereign_residency_enforced"] = False
        self.assertIn("SOV-7FW-006", _rule_ids(audit_seven_frameworks(self.base)))

    def test_196_sov_006_exact_365d_passes(self) -> None:
        self.base["seven_framework_compliance"]["immutable_audit_logs"]["retention_days"] = 365
        self.assertNotIn("SOV-7FW-006", _rule_ids(audit_seven_frameworks(self.base)))

    def test_197_sov_007_soc2_access_review_91d_triggers(self) -> None:
        self.base["seven_framework_compliance"]["soc2_type2"]["last_privileged_access_review_days_ago"] = 91
        self.assertIn("SOV-7FW-007", _rule_ids(audit_seven_frameworks(self.base)))

    def test_198_sov_007_soc2_pr_traceability_false_triggers(self) -> None:
        self.base["seven_framework_compliance"]["soc2_type2"]["ci_pr_approval_traceability_100pct"] = False
        self.assertIn("SOV-7FW-007", _rule_ids(audit_seven_frameworks(self.base)))

    def test_199_sov_007_soc2_ccm_disabled_triggers(self) -> None:
        self.base["seven_framework_compliance"]["soc2_type2"]["continuous_control_monitoring_enabled"] = False
        self.assertIn("SOV-7FW-007", _rule_ids(audit_seven_frameworks(self.base)))

    def test_200_sov_007_soc2_exact_90d_passes(self) -> None:
        self.base["seven_framework_compliance"]["soc2_type2"]["last_privileged_access_review_days_ago"] = 90
        self.assertNotIn("SOV-7FW-007", _rule_ids(audit_seven_frameworks(self.base)))

    def test_201_sov_008_iso_soa_incomplete_triggers(self) -> None:
        self.base["seven_framework_compliance"]["iso_27001_2022"]["statement_of_applicability_2022_complete"] = False
        self.assertIn("SOV-7FW-008", _rule_ids(audit_seven_frameworks(self.base)))

    def test_202_sov_008_iso_annex_a8_unmapped_triggers(self) -> None:
        self.base["seven_framework_compliance"]["iso_27001_2022"]["annex_a8_controls_automated"] = False
        self.assertIn("SOV-7FW-008", _rule_ids(audit_seven_frameworks(self.base)))

    def test_203_sov_008_iso_audit_366d_triggers(self) -> None:
        self.base["seven_framework_compliance"]["iso_27001_2022"]["last_internal_audit_days_ago"] = 366
        self.assertIn("SOV-7FW-008", _rule_ids(audit_seven_frameworks(self.base)))

    def test_204_sov_009_hipaa_missing_baa_triggers(self) -> None:
        self.base["seven_framework_compliance"]["hipaa_pci_converged"]["hipaa_baa_executed_all_subprocessors"] = False
        self.assertIn("SOV-7FW-009", _rule_ids(audit_seven_frameworks(self.base)))

    def test_205_sov_009_pci_script_integrity_missing_triggers(self) -> None:
        self.base["seven_framework_compliance"]["hipaa_pci_converged"]["pci_4_0_req_6_4_3_11_6_1_enforced"] = False
        self.assertIn("SOV-7FW-009", _rule_ids(audit_seven_frameworks(self.base)))

    def test_206_sov_009_pci_tra_missing_triggers(self) -> None:
        self.base["seven_framework_compliance"]["hipaa_pci_converged"]["pci_4_0_req_12_3_1_targeted_risk_analysis"] = False
        self.assertIn("SOV-7FW-009", _rule_ids(audit_seven_frameworks(self.base)))

    def test_207_sov_009_not_processing_phi_or_pan_passes(self) -> None:
        hp = self.base["seven_framework_compliance"]["hipaa_pci_converged"]
        hp["processes_ephi"] = False
        hp["hipaa_baa_executed_all_subprocessors"] = False
        hp["processes_cardholder_data"] = False
        hp["pci_4_0_req_6_4_3_11_6_1_enforced"] = False
        self.assertNotIn("SOV-7FW-009", _rule_ids(audit_seven_frameworks(self.base)))

    def test_208_sov_010_ai_act_annex_iv_missing_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_ai_act"]["annex_iv_technical_documentation_complete"] = False
        self.assertIn("SOV-7FW-010", _rule_ids(audit_seven_frameworks(self.base)))

    def test_209_sov_010_ai_act_art9_missing_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_ai_act"]["art9_risk_management_system_active"] = False
        self.assertIn("SOV-7FW-010", _rule_ids(audit_seven_frameworks(self.base)))

    def test_210_sov_010_no_high_risk_ai_passes(self) -> None:
        ai = self.base["seven_framework_compliance"]["eu_ai_act"]
        ai["deploys_high_risk_ai_systems"] = False
        ai["annex_iv_technical_documentation_complete"] = False
        self.assertNotIn("SOV-7FW-010", _rule_ids(audit_seven_frameworks(self.base)))

    def test_211_sov_011_ai_act_art12_logging_missing_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_ai_act"]["art12_automatic_event_logging_enabled"] = False
        self.assertIn("SOV-7FW-011", _rule_ids(audit_seven_frameworks(self.base)))

    def test_212_sov_011_ai_act_art14_oversight_missing_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_ai_act"]["art14_human_oversight_kill_switch_enabled"] = False
        self.assertIn("SOV-7FW-011", _rule_ids(audit_seven_frameworks(self.base)))

    def test_213_sov_011_ai_act_art10_lineage_missing_triggers(self) -> None:
        self.base["seven_framework_compliance"]["eu_ai_act"]["art10_dataset_lineage_and_bias_audited"] = False
        self.assertIn("SOV-7FW-011", _rule_ids(audit_seven_frameworks(self.base)))

    def test_214_sov_012_unsigned_bundle_triggers(self) -> None:
        self.base["seven_framework_compliance"]["unified_evidence_bundle"]["cryptographically_signed"] = False
        self.assertIn("SOV-7FW-012", _rule_ids(audit_seven_frameworks(self.base)))

    def test_215_sov_012_sarif_disabled_triggers(self) -> None:
        self.base["seven_framework_compliance"]["unified_evidence_bundle"]["sarif_2_1_0_export_enabled"] = False
        self.assertIn("SOV-7FW-012", _rule_ids(audit_seven_frameworks(self.base)))

    def test_216_sov_012_missing_one_framework_triggers(self) -> None:
        self.base["seven_framework_compliance"]["unified_evidence_bundle"]["mapped_frameworks"] = [
            fw for fw in ALL_SEVEN_FRAMEWORKS if fw != FW_EU_AI_ACT
        ]
        self.assertIn("SOV-7FW-012", _rule_ids(audit_seven_frameworks(self.base)))

    def test_217_sov_012_maps_to_all_seven_frameworks(self) -> None:
        self.base["seven_framework_compliance"]["unified_evidence_bundle"]["cryptographically_signed"] = False
        fs = audit_seven_frameworks(self.base)
        f12 = [f for f in fs if f.rule_id == "SOV-7FW-012"][0]
        self.assertEqual(set(f12.framework_names()), set(ALL_SEVEN_FRAMEWORKS))

    def test_218_sov_all_12_rules_triggered_in_vulnerable_demo(self) -> None:
        fs = audit_seven_frameworks(build_vulnerable_demo_config())
        expected = {f"SOV-7FW-{i:03d}" for i in range(1, 13)}
        self.assertEqual(_rule_ids(fs), expected)

    def test_219_sov_empty_section_returns_zero_findings(self) -> None:
        self.assertEqual(audit_seven_frameworks({"seven_framework_compliance": {}}), [])

    def test_220_sov_005_exact_72h_cve_mttr_passes(self) -> None:
        self.base["seven_framework_compliance"]["eu_nis2"]["critical_cve_mttr_hours"] = 72
        self.assertNotIn("SOV-7FW-005", _rule_ids(audit_seven_frameworks(self.base)))


class TestTenCrossDomainKillChains(unittest.TestCase):
    """All 10 Cross-Domain Sovereign Kill Chains (SOV-KC-001..010) trigger & non-trigger tests (32 tests)."""

    def test_221_exactly_ten_kill_chain_definitions(self) -> None:
        self.assertEqual(len(KILL_CHAIN_DEFINITIONS), 10)
        self.assertEqual(
            [kc["chain_id"] for kc in KILL_CHAIN_DEFINITIONS],
            [f"SOV-KC-{i:03d}" for i in range(1, 11)],
        )

    def test_222_kc_001_triggers_on_edge_004_and_005(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("CF-EDGE-004"), _dummy_finding("CF-EDGE-005")))
        self.assertIn("SOV-KC-001", _chain_ids(chains))

    def test_223_kc_001_triggers_on_edge_004_and_010(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("CF-EDGE-004"), _dummy_finding("CF-EDGE-010")))
        self.assertIn("SOV-KC-001", _chain_ids(chains))

    def test_224_kc_001_does_not_trigger_anchor_only(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("CF-EDGE-004"),))
        self.assertNotIn("SOV-KC-001", _chain_ids(chains))

    def test_225_kc_002_triggers_on_edge_011_and_007(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("CF-EDGE-011"), _dummy_finding("CF-EDGE-007")))
        self.assertIn("SOV-KC-002", _chain_ids(chains))

    def test_226_kc_002_triggers_on_edge_011_and_008(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("CF-EDGE-011"), _dummy_finding("CF-EDGE-008")))
        self.assertIn("SOV-KC-002", _chain_ids(chains))

    def test_227_kc_002_does_not_trigger_companion_only(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("CF-EDGE-007"), _dummy_finding("CF-EDGE-008")))
        self.assertNotIn("SOV-KC-002", _chain_ids(chains))

    def test_228_kc_003_triggers_on_slsa_005_and_001(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SLSA-L3-005"), _dummy_finding("SLSA-L3-001")))
        self.assertIn("SOV-KC-003", _chain_ids(chains))

    def test_229_kc_003_triggers_on_slsa_005_and_006(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SLSA-L3-005"), _dummy_finding("SLSA-L3-006")))
        self.assertIn("SOV-KC-003", _chain_ids(chains))

    def test_230_kc_003_does_not_trigger_anchor_only(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SLSA-L3-005"),))
        self.assertNotIn("SOV-KC-003", _chain_ids(chains))

    def test_231_kc_004_triggers_on_slsa_004_and_007(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SLSA-L3-004"), _dummy_finding("SLSA-L3-007")))
        self.assertIn("SOV-KC-004", _chain_ids(chains))

    def test_232_kc_004_triggers_on_slsa_004_and_011(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SLSA-L3-004"), _dummy_finding("SLSA-L3-011")))
        self.assertIn("SOV-KC-004", _chain_ids(chains))

    def test_233_kc_004_does_not_trigger_anchor_only(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SLSA-L3-004"),))
        self.assertNotIn("SOV-KC-004", _chain_ids(chains))

    def test_234_kc_005_triggers_cross_domain_slsa_002_and_cf_002(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SLSA-L3-002"), _dummy_finding("CF-EDGE-002")))
        self.assertIn("SOV-KC-005", _chain_ids(chains))

    def test_235_kc_005_triggers_cross_domain_slsa_002_and_cf_012(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SLSA-L3-002"), _dummy_finding("CF-EDGE-012")))
        self.assertIn("SOV-KC-005", _chain_ids(chains))

    def test_236_kc_005_does_not_trigger_without_oidc_anchor(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("CF-EDGE-002"), _dummy_finding("CF-EDGE-012")))
        self.assertNotIn("SOV-KC-005", _chain_ids(chains))

    def test_237_kc_006_triggers_hndl_pq_003_and_002(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("PQ-CBOM-003"), _dummy_finding("PQ-CBOM-002")))
        self.assertIn("SOV-KC-006", _chain_ids(chains))

    def test_238_kc_006_triggers_hndl_pq_003_and_006(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("PQ-CBOM-003"), _dummy_finding("PQ-CBOM-006")))
        self.assertIn("SOV-KC-006", _chain_ids(chains))

    def test_239_kc_006_does_not_trigger_anchor_only(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("PQ-CBOM-003"),))
        self.assertNotIn("SOV-KC-006", _chain_ids(chains))

    def test_240_kc_007_triggers_cross_domain_pq_004_and_slsa_010(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("PQ-CBOM-004"), _dummy_finding("SLSA-L3-010")))
        self.assertIn("SOV-KC-007", _chain_ids(chains))

    def test_241_kc_007_triggers_pq_004_and_009(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("PQ-CBOM-004"), _dummy_finding("PQ-CBOM-009")))
        self.assertIn("SOV-KC-007", _chain_ids(chains))

    def test_242_kc_007_does_not_trigger_anchor_only(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("PQ-CBOM-004"),))
        self.assertNotIn("SOV-KC-007", _chain_ids(chains))

    def test_243_kc_008_triggers_cross_domain_pq_010_and_sov_001(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("PQ-CBOM-010"), _dummy_finding("SOV-7FW-001")))
        self.assertIn("SOV-KC-008", _chain_ids(chains))

    def test_244_kc_008_triggers_pq_010_and_011(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("PQ-CBOM-010"), _dummy_finding("PQ-CBOM-011")))
        self.assertIn("SOV-KC-008", _chain_ids(chains))

    def test_245_kc_008_does_not_trigger_anchor_only(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("PQ-CBOM-010"),))
        self.assertNotIn("SOV-KC-008", _chain_ids(chains))

    def test_246_kc_009_triggers_sov_006_and_004(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SOV-7FW-006"), _dummy_finding("SOV-7FW-004")))
        self.assertIn("SOV-KC-009", _chain_ids(chains))

    def test_247_kc_009_triggers_cross_domain_sov_006_and_cf_009(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SOV-7FW-006"), _dummy_finding("CF-EDGE-009")))
        self.assertIn("SOV-KC-009", _chain_ids(chains))

    def test_248_kc_009_does_not_trigger_anchor_only(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SOV-7FW-006"),))
        self.assertNotIn("SOV-KC-009", _chain_ids(chains))

    def test_249_kc_010_triggers_sov_010_and_011(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SOV-7FW-010"), _dummy_finding("SOV-7FW-011")))
        self.assertIn("SOV-KC-010", _chain_ids(chains))

    def test_250_kc_010_triggers_cross_domain_sov_010_and_slsa_008(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SOV-7FW-010"), _dummy_finding("SLSA-L3-008")))
        self.assertIn("SOV-KC-010", _chain_ids(chains))

    def test_251_kc_010_does_not_trigger_anchor_only(self) -> None:
        chains = evaluate_kill_chains((_dummy_finding("SOV-7FW-010"),))
        self.assertNotIn("SOV-KC-010", _chain_ids(chains))

    def test_252_vulnerable_demo_triggers_all_10_kill_chains(self) -> None:
        report = run_unified_sovereign_audit(build_vulnerable_demo_config())
        self.assertEqual(len(report.kill_chains), 10)
        self.assertEqual(_chain_ids(report.kill_chains), {f"SOV-KC-{i:03d}" for i in range(1, 11)})


class TestUnifiedHubAndCli(unittest.TestCase):
    """End-to-end Unified Sovereign Hub, Determinism, Seven-Framework & CLI tests (20 tests)."""

    def test_253_hardened_baseline_passes_with_zero_findings(self) -> None:
        report = run_unified_sovereign_audit(build_hardened_baseline_config(), fail_on="LOW")
        self.assertEqual(report.rules_evaluated, TOTAL_RULE_COUNT)
        self.assertEqual(len(report.findings), 0)
        self.assertEqual(len(report.kill_chains), 0)
        self.assertEqual(report.risk_score, 0)
        self.assertEqual(report.risk_tier, "SOVEREIGN_COMPLIANT")
        self.assertTrue(report.gate_passed)

    def test_254_vulnerable_demo_hits_all_48_rules(self) -> None:
        report = run_unified_sovereign_audit(build_vulnerable_demo_config(), fail_on="HIGH")
        self.assertEqual(len(report.findings), 48)
        self.assertEqual(report.risk_score, 100)
        self.assertEqual(report.risk_tier, "CRITICAL_EXPOSURE")
        self.assertFalse(report.gate_passed)

    def test_255_vulnerable_demo_impacts_all_seven_frameworks(self) -> None:
        report = run_unified_sovereign_audit(build_vulnerable_demo_config())
        for fw in ALL_SEVEN_FRAMEWORKS:
            self.assertGreater(report.framework_matrix[fw].total_findings, 0)
            self.assertEqual(report.framework_matrix[fw].status, "NON_COMPLIANT")

    def test_256_deterministic_idempotent_json_output(self) -> None:
        cfg = build_vulnerable_demo_config()
        r1 = run_unified_sovereign_audit(cfg)
        r2 = run_unified_sovereign_audit(copy.deepcopy(cfg))
        self.assertEqual(r1.to_json(), r2.to_json())
        self.assertEqual(r1.bundle_digest, r2.bundle_digest)

    def test_257_deterministic_idempotent_sarif_output(self) -> None:
        cfg = build_vulnerable_demo_config()
        r1 = run_unified_sovereign_audit(cfg)
        r2 = run_unified_sovereign_audit(copy.deepcopy(cfg))
        self.assertEqual(r1.to_sarif_json(), r2.to_sarif_json())

    def test_258_executive_summary_contains_all_seven_frameworks(self) -> None:
        report = run_unified_sovereign_audit(build_hardened_baseline_config())
        summary = format_executive_summary(report)
        for fw in ALL_SEVEN_FRAMEWORKS:
            self.assertIn(fw, summary)

    def test_259_executive_summary_lists_kill_chains_when_vulnerable(self) -> None:
        report = run_unified_sovereign_audit(build_vulnerable_demo_config())
        summary = format_executive_summary(report)
        self.assertIn("SOV-KC-001", summary)
        self.assertIn("SOV-KC-010", summary)
        self.assertIn("FAIL (BLOCKED)", summary)

    def test_260_cli_demo_hardened_exits_zero(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--demo-hardened", "--format", "summary"])
        self.assertEqual(code, 0)
        self.assertIn("SOVEREIGN_COMPLIANT", buf.getvalue())

    def test_261_cli_demo_vulnerable_exits_two(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--demo-vulnerable", "--format", "summary", "--fail-on", "HIGH"])
        self.assertEqual(code, 2)
        self.assertIn("CRITICAL_EXPOSURE", buf.getvalue())

    def test_262_cli_demo_vulnerable_fail_on_none_exits_zero(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--demo-vulnerable", "--format", "json", "--fail-on", "NONE"])
        self.assertEqual(code, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["total_findings"], 48)

    def test_263_cli_format_sarif_outputs_valid_sarif_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--demo-vulnerable", "--format", "sarif", "--fail-on", "NONE"])
        self.assertEqual(code, 0)
        sarif = json.loads(buf.getvalue())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 58)

    def test_264_cli_writes_output_and_sarif_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_json = Path(tmpdir) / "report.json"
            out_sarif = Path(tmpdir) / "report.sarif.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(
                    [
                        "--demo-vulnerable",
                        "--output",
                        str(out_json),
                        "--sarif-out",
                        str(out_sarif),
                        "--fail-on",
                        "CRITICAL",
                    ]
                )
            self.assertEqual(code, 2)
            self.assertTrue(out_json.exists())
            self.assertTrue(out_sarif.exists())
            self.assertEqual(json.loads(out_json.read_text(encoding="utf-8"))["total_kill_chains"], 10)
            self.assertEqual(json.loads(out_sarif.read_text(encoding="utf-8"))["version"], "2.1.0")

    def test_265_cli_reads_custom_input_json_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = build_hardened_baseline_config()
            cfg["organization"] = "Custom Sovereign Bank AG"
            cfg["cloudflare_edge"]["waf"]["action_mode"] = "log"
            in_path = Path(tmpdir) / "custom.json"
            in_path.write_text(json.dumps(cfg), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["--input", str(in_path), "--format", "json", "--fail-on", "HIGH"])
            self.assertEqual(code, 2)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["organization"], "Custom Sovereign Bank AG")
            self.assertEqual(parsed["total_findings"], 1)
            self.assertEqual(parsed["findings"][0]["rule_id"], "CF-EDGE-010")

    def test_266_report_severity_counts_sum_matches_total_findings(self) -> None:
        report = run_unified_sovereign_audit(build_vulnerable_demo_config())
        counts = report.severity_counts()
        self.assertEqual(sum(counts.values()), len(report.findings))

    def test_267_every_finding_has_non_empty_remediation_and_frameworks(self) -> None:
        report = run_unified_sovereign_audit(build_vulnerable_demo_config())
        for finding in report.findings:
            self.assertTrue(finding.remediation.strip())
            self.assertGreaterEqual(len(finding.frameworks), 1)

    def test_268_sarif_invocations_carry_bundle_digest_and_gate_status(self) -> None:
        report = run_unified_sovereign_audit(build_hardened_baseline_config())
        inv = report.to_sarif()["runs"][0]["invocations"][0]
        self.assertTrue(inv["executionSuccessful"])
        self.assertEqual(inv["properties"]["bundle_digest"], report.bundle_digest)
        self.assertTrue(inv["properties"]["gate_passed"])

    def test_269_sarif_every_result_has_valid_physical_location(self) -> None:
        report = run_unified_sovereign_audit(build_vulnerable_demo_config())
        for res in report.to_sarif()["runs"][0]["results"]:
            loc = res["locations"][0]["physicalLocation"]
            self.assertTrue(loc["artifactLocation"]["uri"])
            self.assertGreaterEqual(loc["region"]["startLine"], 1)

    def test_270_partial_manifest_only_edge_domain_runs_cleanly(self) -> None:
        cfg = {
            "organization": "Edge Only Startup",
            "cloudflare_edge": build_vulnerable_demo_config()["cloudflare_edge"],
        }
        report = run_unified_sovereign_audit(cfg)
        self.assertEqual(len(report.findings), 12)
        self.assertEqual(_chain_ids(report.kill_chains), {"SOV-KC-001", "SOV-KC-002"})

    def test_271_partial_manifest_only_pqc_domain_runs_cleanly(self) -> None:
        cfg = {
            "organization": "PQC Migration Team",
            "pqc_cbom": build_vulnerable_demo_config()["pqc_cbom"],
        }
        report = run_unified_sovereign_audit(cfg)
        self.assertEqual(len(report.findings), 12)
        self.assertEqual(_chain_ids(report.kill_chains), {"SOV-KC-006", "SOV-KC-007", "SOV-KC-008"})

    def test_272_partial_manifest_only_slsa_domain_runs_cleanly(self) -> None:
        cfg = {
            "organization": "SLSA Platform Team",
            "github_oidc_slsa": build_vulnerable_demo_config()["github_oidc_slsa"],
        }
        report = run_unified_sovereign_audit(cfg)
        self.assertEqual(len(report.findings), 12)
        self.assertEqual(_chain_ids(report.kill_chains), {"SOV-KC-003", "SOV-KC-004"})


if __name__ == "__main__":
    unittest.main()
