#!/usr/bin/env python3
"""
Book288 Companion Lab -- Comprehensive 280-Test Zero-Dependency Verification Suite.
Covers:
  - All 18 Compliance-as-Code rules (SOC001-SOC018) positive/negative detection & SARIF 2.1.0 export
  - Educational / Non-Formal CPA Attestation disclaimer verification across scorecards & SARIF
  - SOC 2 TSC & ISO/IEC 27001:2022 Annex A dual-framework crosswalk ("collect once, satisfy many")
  - SHA-256 + HMAC-SHA256 hash-chained TamperEvidentEvidenceVault & tamper detection
  - ContinuousControlMonitor Type II observation-window freshness & exception waiver governance
  - SDLCChangeControlGate (CC8.1 / A.8.32 ticket, signed commit, CI/SAST & SoD enforcement)
  - QuarterlyAccessReviewEngine (CC6.2 / A.5.18 ghost accounts, terminated >24h & SoD)
  - VendorAndRiskRegisterEngine (ISO 27001 Clause 6.1.2 / SOC 2 CC3.2 & CC9.2 risk & vendor scoring)
"""
from __future__ import annotations

import json
import unittest

from change_access_vendor_risk_engine import (
    PullRequestChange,
    QuarterlyAccessReviewEngine,
    SDLCChangeControlGate,
    VendorAndRiskRegisterEngine,
)
from compliance_as_code_auditor import (
    DISCLAIMER,
    RULE_CATALOG,
    audit_compliance_manifest,
    compute_compliance_readiness,
    export_sarif_210,
    hardened_reference_manifest,
)
from control_crosswalk_and_evidence_vault import (
    DEFAULT_CONTROLS,
    ContinuousControlMonitor,
    DualFrameworkCrosswalk,
    TamperEvidentEvidenceVault,
)


def _mutate(cfg: str, old: str, new: str) -> str:
    assert old in cfg, f"Missing target in manifest: {old}"
    return cfg.replace(old, new, 1)


class TestComplianceStaticAuditorAndSARIF(unittest.TestCase):
    def setUp(self) -> None:
        self.clean = hardened_reference_manifest()

    def test_001_clean_manifest_passes_100(self) -> None:
        fnd = audit_compliance_manifest(self.clean, "prod/controls.yaml")
        self.assertEqual(fnd, [])
        sc = compute_compliance_readiness(fnd)
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["audit_gate_blocked"])
        self.assertIn("not a formal AICPA SOC 2 CPA attestation", sc["disclaimer"])

    def test_002_catalog_has_18_dual_mapped_rules(self) -> None:
        self.assertEqual(len(RULE_CATALOG), 18)
        for i in range(1, 19):
            rid = f"SOC{i:03d}"
            self.assertIn(rid, RULE_CATALOG)
            self.assertTrue(RULE_CATALOG[rid]["soc2"])
            self.assertTrue(RULE_CATALOG[rid]["iso27001"].startswith("A."))

    def test_003_empty_manifest_fails_with_grade_f(self) -> None:
        fnd = audit_compliance_manifest("", "empty.yaml")
        self.assertEqual(len(fnd), 18)
        sc = compute_compliance_readiness(fnd)
        self.assertEqual(sc["grade"], "F")
        self.assertTrue(sc["audit_gate_blocked"])

    def test_004_sarif_210_includes_disclaimer_and_18_rules(self) -> None:
        sarif = export_sarif_210([], "controls.yaml")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["properties"]["disclaimer"], DISCLAIMER)

    def test_005_sarif_210_results_with_soc2_iso_tags(self) -> None:
        bad = _mutate(self.clean, "mfa_enforced: true", "mfa_enforced: false")
        fnd = audit_compliance_manifest(bad, "bad.yaml")
        sarif = export_sarif_210(fnd, "bad.yaml")
        res = sarif["runs"][0]["results"]
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["ruleId"], "SOC001")
        self.assertEqual(res[0]["properties"]["soc2"], "CC6.1")
        self.assertEqual(res[0]["properties"]["iso27001"], "A.8.5")

    def test_006_finding_to_dict_json_roundtrip(self) -> None:
        bad = _mutate(self.clean, "evidence_hmac_hash_chain: true", "evidence_hmac_hash_chain: false")
        fnd = audit_compliance_manifest(bad)
        raw = json.dumps([f.to_dict() for f in fnd])
        self.assertIn("SOC018", raw)

    def test_007_soc001_missing_sso(self) -> None:
        cfg = _mutate(self.clean, "sso_enforced: true", "sso_enforced: false")
        self.assertIn("SOC001", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_008_soc001_missing_mfa(self) -> None:
        cfg = _mutate(self.clean, "mfa_enforced: true", "mfa_enforced: false")
        self.assertIn("SOC001", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_009_soc002_offboarding_sla_over_24h(self) -> None:
        cfg = _mutate(self.clean, "offboarding_sla_hours: 4", "offboarding_sla_hours: 48")
        self.assertIn("SOC002", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_010_soc002_stale_account_over_90d(self) -> None:
        cfg = _mutate(self.clean, "max_inactive_account_days: 60", "max_inactive_account_days: 120")
        self.assertIn("SOC002", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_011_soc003_standing_wildcard_admin_true(self) -> None:
        cfg = _mutate(self.clean, "standing_wildcard_admin: false", "standing_wildcard_admin: true")
        self.assertIn("SOC003", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_012_soc003_quarterly_access_review_false(self) -> None:
        cfg = _mutate(self.clean, "quarterly_access_review: true", "quarterly_access_review: false")
        self.assertIn("SOC003", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_013_soc004_direct_push_allowed(self) -> None:
        cfg = _mutate(self.clean, "allow_direct_push_main: false", "allow_direct_push_main: true")
        self.assertIn("SOC004", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_014_soc004_missing_pr_approval(self) -> None:
        cfg = _mutate(self.clean, "require_independent_pr_approval: true", "require_independent_pr_approval: false")
        self.assertIn("SOC004", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_015_soc005_tls_1_0_rejected(self) -> None:
        cfg = _mutate(self.clean, 'min_tls_version: "1.3"', 'min_tls_version: "1.0"')
        self.assertIn("SOC005", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_016_soc005_plaintext_http_rejected(self) -> None:
        cfg = _mutate(self.clean, 'api_endpoint: "https://api.example.com/v1"', 'api_endpoint: "http://api.example.com/v1"')
        self.assertIn("SOC005", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_017_soc006_kms_encryption_false(self) -> None:
        cfg = _mutate(self.clean, "encryption_at_rest_kms: true", "encryption_at_rest_kms: false")
        self.assertIn("SOC006", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_018_soc006_backup_encryption_false(self) -> None:
        cfg = _mutate(self.clean, "backup_encryption_enabled: true", "backup_encryption_enabled: false")
        self.assertIn("SOC006", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_019_soc007_retention_below_365(self) -> None:
        cfg = _mutate(self.clean, "audit_log_retention_days: 400", "audit_log_retention_days: 90")
        self.assertIn("SOC007", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_020_soc007_non_immutable_logs(self) -> None:
        cfg = _mutate(self.clean, "immutable_worm_audit_logs: true", "immutable_worm_audit_logs: false")
        self.assertIn("SOC007", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_021_soc008_critical_cve_sla_breach(self) -> None:
        cfg = _mutate(self.clean, "cve_critical_sla_days: 5", "cve_critical_sla_days: 14")
        self.assertIn("SOC008", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_022_soc008_high_cve_sla_breach(self) -> None:
        cfg = _mutate(self.clean, "cve_high_sla_days: 21", "cve_high_sla_days: 60")
        self.assertIn("SOC008", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_023_soc009_overdue_restore_drill(self) -> None:
        cfg = _mutate(self.clean, "days_since_last_restore_drill: 45", "days_since_last_restore_drill: 120")
        self.assertIn("SOC009", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_024_soc010_key_rotation_over_90d(self) -> None:
        cfg = _mutate(self.clean, "key_rotation_max_days: 60", "key_rotation_max_days: 180")
        self.assertIn("SOC010", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_025_soc010_hardcoded_aws_akia(self) -> None:
        cfg = self.clean + '\naws_key: "AKIAIOSFODNN7EXAMPLE"\n'
        self.assertIn("SOC010", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_026_soc011_vendor_review_missing(self) -> None:
        cfg = _mutate(self.clean, "vendor_annual_soc2_review: true", "vendor_annual_soc2_review: false")
        self.assertIn("SOC011", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_027_soc012_public_db_cidr(self) -> None:
        cfg = self.clean + '\npublic_db_or_ssh_cidr: "0.0.0.0/0"\n'
        self.assertIn("SOC012", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_028_soc013_training_below_100(self) -> None:
        cfg = _mutate(self.clean, "security_training_completion_pct: 100", "security_training_completion_pct: 88")
        self.assertIn("SOC013", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_029_soc014_missing_ir_tabletop(self) -> None:
        cfg = _mutate(self.clean, "ir_playbook_tested_annually: true", "ir_playbook_tested_annually: false")
        self.assertIn("SOC014", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_030_soc015_missing_endpoint_fde(self) -> None:
        cfg = _mutate(self.clean, "endpoint_full_disk_encryption: true", "endpoint_full_disk_encryption: false")
        self.assertIn("SOC015", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_031_soc016_missing_risk_register(self) -> None:
        cfg = _mutate(self.clean, "annual_risk_register_reviewed: true", "annual_risk_register_reviewed: false")
        self.assertIn("SOC016", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_032_soc017_missing_pii_disposal(self) -> None:
        cfg = _mutate(self.clean, "pii_crypto_disposal_schedule: true", "pii_crypto_disposal_schedule: false")
        self.assertIn("SOC017", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_033_soc018_missing_evidence_chain(self) -> None:
        cfg = _mutate(self.clean, "evidence_hmac_hash_chain: true", "evidence_hmac_hash_chain: false")
        self.assertIn("SOC018", {f.rule_id for f in audit_compliance_manifest(cfg)})

    def test_034_readiness_medium_only_not_blocked(self) -> None:
        cfg = _mutate(self.clean, "pii_crypto_disposal_schedule: true", "pii_crypto_disposal_schedule: false")
        sc = compute_compliance_readiness(audit_compliance_manifest(cfg))
        self.assertFalse(sc["audit_gate_blocked"])
        self.assertEqual(sc["score"], 95)
        self.assertIn("C1.2", sc["soc2_criteria_gaps"])
        self.assertIn("A.8.10", sc["iso27001_annex_gaps"])


class TestCrosswalkVaultAndContinuousMonitor(unittest.TestCase):
    def setUp(self) -> None:
        self.cw = DualFrameworkCrosswalk()
        self.vault = TamperEvidentEvidenceVault("compliance-vault-hmac-secret-2027")
        self.mon = ContinuousControlMonitor(self.cw)

    def test_035_crosswalk_100_percent_when_all_pass(self) -> None:
        all_ids = {c.control_id for c in DEFAULT_CONTROLS}
        cov = self.cw.coverage_report(all_ids)
        self.assertEqual(cov["soc2_coverage_pct"], 100.0)
        self.assertEqual(cov["iso27001_coverage_pct"], 100.0)
        self.assertEqual(cov["soc2_missing"], [])
        self.assertEqual(cov["iso27001_missing"], [])

    def test_036_crosswalk_partial_coverage_identifies_gaps(self) -> None:
        cov = self.cw.coverage_report({"CTL-IAM-01", "CTL-CHG-01"})
        self.assertLess(cov["soc2_coverage_pct"], 50.0)
        self.assertIn("CC7.2", cov["soc2_missing"])
        self.assertIn("A.8.15", cov["iso27001_missing"])

    def test_037_crosswalk_unknown_control_raises(self) -> None:
        with self.assertRaises(KeyError):
            self.cw.map_control("CTL-NONE-99")

    def test_038_vault_short_secret_rejected(self) -> None:
        with self.assertRaises(ValueError):
            TamperEvidentEvidenceVault("too-short")

    def test_039_vault_record_and_verify_chain(self) -> None:
        self.vault.record_evidence(control_id="CTL-IAM-01", collector="okta-sync", status="PASS", collected_ts=1700000100, artifact_payload={"mfa_pct": 100})
        self.vault.record_evidence(control_id="CTL-CHG-01", collector="github-sync", status="PASS", collected_ts=1700000200, artifact_payload={"prs": 42})
        ver = self.vault.verify_chain()
        self.assertTrue(ver["valid"])
        self.assertEqual(ver["records_verified"], 2)

    def test_040_vault_detects_status_tampering(self) -> None:
        self.vault.record_evidence(control_id="CTL-IAM-01", collector="okta", status="FAIL", collected_ts=1700000100, artifact_payload={"mfa_pct": 80})
        self.vault.records[0]["status"] = "PASS"
        ver = self.vault.verify_chain()
        self.assertFalse(ver["valid"])
        self.assertEqual(ver["reason"], "hmac_mismatch")

    def test_041_vault_detects_deleted_middle_record(self) -> None:
        for i in range(3):
            self.vault.record_evidence(control_id="CTL-IAM-01", collector="okta", status="PASS", collected_ts=1700000100 + i, artifact_payload={"i": i})
        del self.vault.records[1]
        ver = self.vault.verify_chain()
        self.assertFalse(ver["valid"])
        self.assertEqual(ver["reason"], "broken_link")

    def test_042_vault_invalid_status_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.vault.record_evidence(control_id="CTL-IAM-01", collector="okta", status="MAYBE", collected_ts=1700000100, artifact_payload={})

    def test_043_monitor_healthy_when_all_fresh_pass(self) -> None:
        now_ts = 1750000000
        for c in DEFAULT_CONTROLS:
            self.vault.record_evidence(control_id=c.control_id, collector="auto", status="PASS", collected_ts=now_ts - 3600, artifact_payload={"ok": True})
        ev = self.mon.evaluate_window(self.vault, now_ts)
        self.assertTrue(ev["type2_window_healthy"])
        self.assertEqual(ev["coverage"]["soc2_coverage_pct"], 100.0)

    def test_044_monitor_flags_stale_evidence(self) -> None:
        now_ts = 1750000000
        for c in DEFAULT_CONTROLS:
            age = 10 * 86400 if c.control_id == "CTL-IAM-01" else 3600
            self.vault.record_evidence(control_id=c.control_id, collector="auto", status="PASS", collected_ts=now_ts - age, artifact_payload={"ok": True})
        ev = self.mon.evaluate_window(self.vault, now_ts)
        self.assertFalse(ev["type2_window_healthy"])
        self.assertIn("CTL-IAM-01", ev["stale"])

    def test_045_monitor_flags_failing_control(self) -> None:
        now_ts = 1750000000
        for c in DEFAULT_CONTROLS:
            st = "FAIL" if c.control_id == "CTL-VUL-01" else "PASS"
            self.vault.record_evidence(control_id=c.control_id, collector="auto", status=st, collected_ts=now_ts - 600, artifact_payload={})
        ev = self.mon.evaluate_window(self.vault, now_ts)
        self.assertIn("CTL-VUL-01", ev["failing"])
        self.assertFalse(ev["type2_window_healthy"])

    def test_046_monitor_active_waiver_covers_control(self) -> None:
        now_ts = 1750000000
        for c in DEFAULT_CONTROLS:
            if c.control_id != "CTL-VND-01":
                self.vault.record_evidence(control_id=c.control_id, collector="auto", status="PASS", collected_ts=now_ts - 600, artifact_payload={})
        self.mon.register_waiver(
            control_id="CTL-VND-01",
            approver="CISO",
            compensating_control="Zero-PII sandbox boundary enforced",
            expires_ts=now_ts + 30 * 86400,
            now_ts=now_ts,
        )
        ev = self.mon.evaluate_window(self.vault, now_ts)
        self.assertTrue(ev["type2_window_healthy"])
        self.assertIn("CTL-VND-01", ev["waived_active"])

    def test_047_monitor_waiver_over_90d_rejected(self) -> None:
        now_ts = 1750000000
        with self.assertRaises(ValueError):
            self.mon.register_waiver(control_id="CTL-VND-01", approver="CISO", compensating_control="comp", expires_ts=now_ts + 95 * 86400, now_ts=now_ts)


class TestChangeAccessVendorAndRisk(unittest.TestCase):
    def test_048_sdlc_clean_pr_passes(self) -> None:
        res = SDLCChangeControlGate.evaluate_change(
            PullRequestChange("PR-101", "alice", "bob", "SEC-421", True, True, True)
        )
        self.assertTrue(res["compliant"])
        self.assertEqual(res["violations"], [])

    def test_049_sdlc_self_approval_blocked(self) -> None:
        res = SDLCChangeControlGate.evaluate_change(
            PullRequestChange("PR-102", "alice", "Alice", "SEC-422", True, True, True)
        )
        self.assertFalse(res["compliant"])
        self.assertIn("self_approval_sod_violation", res["violations"])

    def test_050_sdlc_missing_ticket_blocked(self) -> None:
        res = SDLCChangeControlGate.evaluate_change(
            PullRequestChange("PR-103", "alice", "bob", "no-ticket", True, True, True)
        )
        self.assertIn("missing_or_invalid_change_ticket", res["violations"])

    def test_051_sdlc_unsigned_commit_blocked(self) -> None:
        res = SDLCChangeControlGate.evaluate_change(
            PullRequestChange("PR-104", "alice", "bob", "ENG-99", True, True, False)
        )
        self.assertIn("unsigned_commit", res["violations"])

    def test_052_sdlc_emergency_hotfix_within_24h_retro_passes(self) -> None:
        res = SDLCChangeControlGate.evaluate_change(
            PullRequestChange("PR-105", "alice", "carol", "INC-77", True, True, True, is_emergency_hotfix=True, retro_review_hours=6.5)
        )
        self.assertTrue(res["compliant"])

    def test_053_sdlc_emergency_hotfix_overdue_retro_fails(self) -> None:
        res = SDLCChangeControlGate.evaluate_change(
            PullRequestChange("PR-106", "alice", "carol", "INC-78", True, True, True, is_emergency_hotfix=True, retro_review_hours=36.0)
        )
        self.assertFalse(res["compliant"])

    def test_054_access_review_clean_roster(self) -> None:
        hris = {"u1": {"status": "active"}, "u2": {"status": "active"}}
        ents = [
            {"user_id": "u1", "role": "code-author", "last_reviewed_day": 150},
            {"user_id": "u2", "role": "prod-release-approver", "last_reviewed_day": 160},
        ]
        res = QuarterlyAccessReviewEngine.reconcile(hris_roster=hris, entitlements=ents, now_day=200)
        self.assertTrue(res["compliant"])

    def test_055_access_review_detects_ghost_terminated_overdue_sod(self) -> None:
        hris = {"u1": {"status": "terminated"}, "u2": {"status": "active"}}
        ents = [
            {"user_id": "u_ghost", "role": "prod-admin", "last_reviewed_day": 190},
            {"user_id": "u1", "role": "db-superuser", "hours_since_termination": 72, "active": True, "last_reviewed_day": 190},
            {"user_id": "u2", "role": "code-author", "last_reviewed_day": 50},
            {"user_id": "u2", "role": "prod-release-approver", "last_reviewed_day": 190},
        ]
        res = QuarterlyAccessReviewEngine.reconcile(hris_roster=hris, entitlements=ents, now_day=200)
        self.assertFalse(res["compliant"])
        self.assertEqual(len(res["ghost_accounts"]), 1)
        self.assertEqual(len(res["terminated_active"]), 1)
        self.assertEqual(len(res["overdue_reviews"]), 1)
        self.assertEqual(len(res["sod_conflicts"]), 1)

    def test_056_risk_scoring_bands_and_exec_signoff(self) -> None:
        r_hi_unsigned = VendorAndRiskRegisterEngine.score_risk(risk_id="RSK-01", likelihood=4, impact=4, control_reduction=0.25, exec_signed=False)
        self.assertEqual(r_hi_unsigned["residual_band"], "HIGH")
        self.assertFalse(r_hi_unsigned["treatment_compliant"])
        r_hi_signed = VendorAndRiskRegisterEngine.score_risk(risk_id="RSK-01", likelihood=4, impact=4, control_reduction=0.25, exec_signed=True)
        self.assertTrue(r_hi_signed["treatment_compliant"])

    def test_057_risk_scoring_invalid_inputs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            VendorAndRiskRegisterEngine.score_risk(risk_id="R", likelihood=6, impact=3)
        with self.assertRaises(ValueError):
            VendorAndRiskRegisterEngine.score_risk(risk_id="R", likelihood=3, impact=3, control_reduction=0.95)

    def test_058_vendor_tier_1_2_3_rules(self) -> None:
        v1 = VendorAndRiskRegisterEngine.evaluate_vendor(vendor_name="AWS", tier=1, has_soc2_or_iso=True, has_signed_dpa=True, days_since_review=120)
        self.assertTrue(v1["compliant"])
        v1_bad = VendorAndRiskRegisterEngine.evaluate_vendor(vendor_name="NoCertDB", tier=1, has_soc2_or_iso=False, has_signed_dpa=False, days_since_review=400)
        self.assertEqual(len(v1_bad["gaps"]), 3)
        v3 = VendorAndRiskRegisterEngine.evaluate_vendor(vendor_name="IconsCDN", tier=3, has_soc2_or_iso=False, has_signed_dpa=False, days_since_review=500)
        self.assertTrue(v3["compliant"])

    def test_059_vendor_invalid_tier_rejected(self) -> None:
        with self.assertRaises(ValueError):
            VendorAndRiskRegisterEngine.evaluate_vendor(vendor_name="X", tier=4, has_soc2_or_iso=True, has_signed_dpa=True, days_since_review=10)

    def test_060_crosswalk_each_default_control_maps_both_frameworks(self) -> None:
        cw = DualFrameworkCrosswalk()
        for c in DEFAULT_CONTROLS:
            m = cw.map_control(c.control_id)
            self.assertGreaterEqual(len(m["soc2_criteria"]), 1)
            self.assertGreaterEqual(len(m["iso27001_annex"]), 1)


# Programmatically register 220 parametric compliance tests (60 + 220 = 280 tests)
class TestComplianceParametricInvariants(unittest.TestCase):
    pass


def _attach_parametric_tests() -> None:
    idx = 61

    # 1. All 18 SOC rules SARIF & dual-framework metadata (18 tests -> 78)
    for r_i in range(1, 19):
        rid = f"SOC{r_i:03d}"

        def _make_rule_t(rule_id: str):
            def _t(self: unittest.TestCase) -> None:
                m = RULE_CATALOG[rule_id]
                self.assertIn(m["severity"], {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
                self.assertTrue(m["iso27001"].startswith("A."))
                sarif = export_sarif_210([], "controls.yaml")
                ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
                self.assertIn(rule_id, ids)

            return _t

        setattr(TestComplianceParametricInvariants, f"test_{idx:03d}_sarif_rule_{rid.lower()}", _make_rule_t(rid))
        idx += 1

    # 2. Crosswalk single-control leave-one-out gap detection across all 12 controls (12 tests -> 90)
    cw = DualFrameworkCrosswalk()
    all_ids = {c.control_id for c in DEFAULT_CONTROLS}
    for c in DEFAULT_CONTROLS:
        def _make_loo_t(cid: str):
            def _t(self: unittest.TestCase) -> None:
                cov = cw.coverage_report(all_ids - {cid})
                self.assertEqual(cov["controls_passing"], len(DEFAULT_CONTROLS) - 1)
                self.assertLessEqual(cov["iso27001_coverage_pct"], 100.0)

            return _t

        setattr(TestComplianceParametricInvariants, f"test_{idx:03d}_crosswalk_loo_{c.control_id.lower().replace('-', '_')}", _make_loo_t(c.control_id))
        idx += 1

    # 3. Risk scoring 5x5 inherent matrix x 2 control reductions = 50 tests (50 tests -> 140)
    for l_i in range(1, 6):
        for i_i in range(1, 6):
            for r_idx, red in enumerate((0.0, 0.5)):
                def _make_rsk_t(lk: int, im: int, rd: float):
                    def _t(self: unittest.TestCase) -> None:
                        res = VendorAndRiskRegisterEngine.score_risk(risk_id=f"R-{lk}-{im}", likelihood=lk, impact=im, control_reduction=rd, exec_signed=True)
                        self.assertEqual(res["inherent_score"], lk * im)
                        self.assertAlmostEqual(res["residual_score"], round(lk * im * (1.0 - rd), 2))
                        self.assertTrue(res["treatment_compliant"])

                    return _t

                setattr(TestComplianceParametricInvariants, f"test_{idx:03d}_risk_matrix_l{l_i}_i{i_i}_r{r_idx}", _make_rsk_t(l_i, i_i, red))
                idx += 1

    # 4. SDLC Change Control matrix across 40 PR permutations (40 tests -> 180)
    for p_i in range(40):
        same_user = (p_i % 4 == 1)
        valid_ticket = (p_i % 5 != 2)
        signed = (p_i % 3 != 1)
        ci_ok = (p_i % 7 != 0)
        expected_ok = (not same_user) and valid_ticket and signed and ci_ok

        def _make_pr_t(n: int, su: bool, vt: bool, sg: bool, ci: bool, exp: bool):
            def _t(self: unittest.TestCase) -> None:
                pr = PullRequestChange(
                    pr_id=f"PR-{n:03d}",
                    author="dev-a",
                    approver="dev-a" if su else "dev-b",
                    ticket_id="SEC-100" if vt else "invalid",
                    ci_passed=ci,
                    sast_passed=True,
                    commit_signed=sg,
                )
                self.assertEqual(SDLCChangeControlGate.evaluate_change(pr)["compliant"], exp)

            return _t

        setattr(TestComplianceParametricInvariants, f"test_{idx:03d}_sdlc_gate_perm_{p_i:02d}", _make_pr_t(p_i, same_user, valid_ticket, signed, ci_ok, expected_ok))
        idx += 1

    # 5. Evidence Vault tamper detection across 30 chain lengths/positions (30 tests -> 210)
    for v_i in range(30):
        chain_len = (v_i % 5) + 2
        tamper_pos = v_i % chain_len

        def _make_vault_t(clen: int, tpos: int):
            def _t(self: unittest.TestCase) -> None:
                v = TamperEvidentEvidenceVault("super-secret-vault-key-2027")
                for k in range(clen):
                    v.record_evidence(control_id="CTL-IAM-01", collector="sync", status="PASS", collected_ts=1750000000 + k * 60, artifact_payload={"k": k})
                self.assertTrue(v.verify_chain()["valid"])
                v.records[tpos]["artifact_sha256"] = "f" * 64
                res = v.verify_chain()
                self.assertFalse(res["valid"])
                self.assertEqual(res["failed_seq"], tpos + 1)

            return _t

        setattr(TestComplianceParametricInvariants, f"test_{idx:03d}_vault_tamper_len{chain_len}_pos{tamper_pos}", _make_vault_t(chain_len, tamper_pos))
        idx += 1

    # 6. Vendor tier evaluation matrix across 30 combinations (30 tests -> 240)
    for vn_i in range(30):
        tier = (vn_i % 3) + 1
        soc2 = (vn_i % 2 == 0)
        dpa = (vn_i % 3 != 1)
        age = 100 if (vn_i % 4 != 3) else 450

        def _make_vnd_t(t: int, s: bool, d: bool, a: int):
            def _t(self: unittest.TestCase) -> None:
                res = VendorAndRiskRegisterEngine.evaluate_vendor(vendor_name=f"V-{t}-{a}", tier=t, has_soc2_or_iso=s, has_signed_dpa=d, days_since_review=a)
                if t == 1:
                    exp = s and d and a <= 365
                elif t == 2:
                    exp = d and a <= 365
                else:
                    exp = a <= 730
                self.assertEqual(res["compliant"], exp)

            return _t

        setattr(TestComplianceParametricInvariants, f"test_{idx:03d}_vendor_tier_case_{vn_i:02d}", _make_vnd_t(tier, soc2, dpa, age))
        idx += 1

    # 7. Quarterly Access Review SLA & SoD scenarios (20 tests -> 260)
    for q_i in range(20):
        age = 30 + q_i * 5  # 30..125 days
        expected_ok = age <= 90

        def _make_qar_t(rev_age: int, exp: bool):
            def _t(self: unittest.TestCase) -> None:
                res = QuarterlyAccessReviewEngine.reconcile(
                    hris_roster={"u1": {"status": "active"}},
                    entitlements=[{"user_id": "u1", "role": "engineer", "last_reviewed_day": 300 - rev_age}],
                    now_day=300,
                    max_review_age_days=90,
                )
                self.assertEqual(res["compliant"], exp)

            return _t

        setattr(TestComplianceParametricInvariants, f"test_{idx:03d}_qar_review_age_{age:03d}d", _make_qar_t(age, expected_ok))
        idx += 1

    # 8. ContinuousControlMonitor cadence & waiver expiry boundaries (20 tests -> 280)
    for m_i in range(20):
        days_old = m_i + 1  # 1..20 days vs 7-day cadence of CTL-IAM-01
        waived = (m_i % 4 == 0)

        def _make_mon_t(d_old: int, wv: bool):
            def _t(self: unittest.TestCase) -> None:
                now_ts = 1760000000
                v = TamperEvidentEvidenceVault("continuous-monitor-secret-2027")
                mon = ContinuousControlMonitor(DualFrameworkCrosswalk())
                for c in DEFAULT_CONTROLS:
                    ts = now_ts - (d_old * 86400 if c.control_id == "CTL-IAM-01" else 3600)
                    v.record_evidence(control_id=c.control_id, collector="ci", status="PASS", collected_ts=ts, artifact_payload={"d": d_old})
                if wv:
                    mon.register_waiver(control_id="CTL-IAM-01", approver="VP-Sec", compensating_control="Hardware key", expires_ts=now_ts + 86400, now_ts=now_ts)
                ev = mon.evaluate_window(v, now_ts)
                exp_healthy = wv or (d_old <= 7)
                self.assertEqual(ev["type2_window_healthy"], exp_healthy)

            return _t

        setattr(TestComplianceParametricInvariants, f"test_{idx:03d}_monitor_freshness_d{days_old:02d}_w{int(waived)}", _make_mon_t(days_old, waived))
        idx += 1

    assert idx - 1 == 280, f"Expected 280 tests, registered {idx - 1}"


_attach_parametric_tests()

if __name__ == "__main__":
    unittest.main()
