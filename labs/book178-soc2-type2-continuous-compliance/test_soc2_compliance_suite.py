"""Comprehensive Zero-Dependency Unit & Integration Test Suite for Book 178.

Covers >= 150 deterministic test cases across:
  - All 20 AICPA TSC continuous control rules (SOC2CC-001..SOC2CC-020) positive, negative & boundary cases
  - All 20 Automated Evidence Integrity rules (EVID-001..EVID-020) positive, negative & edge cases
  - SHA-256 Merkle tree computation, inclusion proofs, tamper detection & bundle verification
  - CPA stratified sampling determinism & AICPA minimum sample sizing
  - All 5 Cross-Layer Qualified-Opinion failure correlation rules (SOCE-X01..SOCE-X05)
  - Readiness scoring, opinion risk tier classification, SARIF 2.1.0 schema, CPA Manifest, Markdown & CLI gating

Run without bytecode generation:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_soc2_compliance_suite.py
"""

from __future__ import annotations

import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

from audit_evidence_collector import (
    AuditEvidenceCollectorAuditor,
    EVID_RULES,
    build_compliant_evidence_bundle,
    compute_artifact_digest,
    compute_merkle_root,
    generate_merkle_proof,
    required_aicpa_sample_size,
    scan_for_secrets_and_pii,
    sha256_hex,
    stratified_cpa_sample,
    verify_merkle_bundle,
    verify_merkle_proof,
)
from soc2_evidence_gate_cli import (
    ALL_RULES,
    CROSS_LAYER_RULES,
    SARIF_SCHEMA_URL,
    build_compliant_combined_bundle,
    build_cpa_auditor_manifest,
    build_markdown_summary,
    build_sarif_report,
    compute_audit_readiness_score,
    correlate_cross_layer_findings,
    main as cli_main,
    run_full_soc2_audit,
    should_fail_gate,
)
from soc2_tsc_control_auditor import (
    SOC2CC_RULES,
    SOC2TSCControlAuditor,
    build_compliant_control_snapshot,
)


def _reseal_bundle(ev: dict[str, Any]) -> dict[str, Any]:
    """Recompute all artifact SHA-256 digests and Merkle root after valid payload updates."""
    for art in ev["artifacts"]:
        art["sha256"] = compute_artifact_digest(art["payload"])
    ev["merkle_root"] = compute_merkle_root([a["sha256"] for a in ev["artifacts"]])
    return ev


class TestSOC2TSCControlAuditor(unittest.TestCase):
    """Positive, negative, and boundary unit tests for SOC2CC-001 through SOC2CC-020."""

    def setUp(self) -> None:
        self.auditor = SOC2TSCControlAuditor()
        self.clean = build_compliant_control_snapshot()

    def _rule_ids(self, snap: dict[str, Any]) -> set[str]:
        return {f.rule_id for f in self.auditor.audit(snap)}

    def test_001_catalog_has_exactly_20_tsc_rules(self) -> None:
        self.assertEqual(len(SOC2CC_RULES), 20)

    def test_002_compliant_snapshot_has_zero_findings(self) -> None:
        self.assertEqual(self.auditor.audit(self.clean), [])

    def test_003_empty_snapshot_triggers_all_20_rules(self) -> None:
        self.assertEqual(self._rule_ids({}), set(SOC2CC_RULES.keys()))

    # Positive & Negative pairs for SOC2CC-001..SOC2CC-020
    def test_004_soc2cc_001_pass(self) -> None:
        self.assertNotIn("SOC2CC-001", self._rule_ids(self.clean))

    def test_005_soc2cc_001_fail_non_phishing_resistant_mfa(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["identity"]["phishing_resistant_mfa"] = False
        self.assertIn("SOC2CC-001", self._rule_ids(snap))

    def test_006_soc2cc_001_fail_partial_mfa_coverage(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["identity"]["mfa_coverage_pct"] = 99.2
        self.assertIn("SOC2CC-001", self._rule_ids(snap))

    def test_007_soc2cc_002_pass_exact_90_days(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["access_review"]["days_since_last_review"] = 90
        self.assertNotIn("SOC2CC-002", self._rule_ids(snap))

    def test_008_soc2cc_002_fail_91_days_overdue(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["access_review"]["days_since_last_review"] = 91
        self.assertIn("SOC2CC-002", self._rule_ids(snap))

    def test_009_soc2cc_002_fail_missing_signoff(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["access_review"]["reviewer_signoff"] = False
        self.assertIn("SOC2CC-002", self._rule_ids(snap))

    def test_010_soc2cc_003_pass_exact_24_hours(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["offboarding"]["max_revocation_hours"] = 24.0
        self.assertNotIn("SOC2CC-003", self._rule_ids(snap))

    def test_011_soc2cc_003_fail_over_24_hours(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["offboarding"]["max_revocation_hours"] = 24.5
        self.assertIn("SOC2CC-003", self._rule_ids(snap))

    def test_012_soc2cc_003_fail_orphaned_account(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["offboarding"]["unrevoked_terminated_accounts"] = 1
        self.assertIn("SOC2CC-003", self._rule_ids(snap))

    def test_013_soc2cc_004_pass(self) -> None:
        self.assertNotIn("SOC2CC-004", self._rule_ids(self.clean))

    def test_014_soc2cc_004_fail_wildcard_admin(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["iam"]["wildcard_admin_policies"] = 2
        self.assertIn("SOC2CC-004", self._rule_ids(snap))

    def test_015_soc2cc_004_fail_root_usage(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["iam"]["direct_root_usage_count"] = 1
        self.assertIn("SOC2CC-004", self._rule_ids(snap))

    def test_016_soc2cc_005_pass(self) -> None:
        self.assertNotIn("SOC2CC-005", self._rule_ids(self.clean))

    def test_017_soc2cc_005_fail_self_approval_allowed(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["change_management"]["author_self_approval_blocked"] = False
        self.assertIn("SOC2CC-005", self._rule_ids(snap))

    def test_018_soc2cc_005_fail_unreviewed_deploy(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["change_management"]["unreviewed_prod_deploys"] = 1
        self.assertIn("SOC2CC-005", self._rule_ids(snap))

    def test_019_soc2cc_006_pass_exact_48_hours(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["change_management"]["emergency_retro_approval_sla_hours"] = 48.0
        self.assertNotIn("SOC2CC-006", self._rule_ids(snap))

    def test_020_soc2cc_006_fail_missing_emergency_ticket(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["change_management"]["emergency_changes_without_ticket"] = 1
        self.assertIn("SOC2CC-006", self._rule_ids(snap))

    def test_021_soc2cc_006_fail_overdue_retro_approval(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["change_management"]["overdue_emergency_retro_approvals"] = 1
        self.assertIn("SOC2CC-006", self._rule_ids(snap))

    def test_022_soc2cc_007_pass(self) -> None:
        self.assertNotIn("SOC2CC-007", self._rule_ids(self.clean))

    def test_023_soc2cc_007_fail_unsigned_prod_deploy(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["sdlc"]["unsigned_prod_deployments"] = 1
        self.assertIn("SOC2CC-007", self._rule_ids(snap))

    def test_024_soc2cc_007_fail_missing_provenance(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["sdlc"]["provenance_attestation_verified"] = False
        self.assertIn("SOC2CC-007", self._rule_ids(snap))

    def test_025_soc2cc_008_pass(self) -> None:
        self.assertNotIn("SOC2CC-008", self._rule_ids(self.clean))

    def test_026_soc2cc_008_fail_siem_gap(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["monitoring"]["siem_coverage_pct"] = 96.5
        self.assertIn("SOC2CC-008", self._rule_ids(snap))

    def test_027_soc2cc_008_fail_edr_gap(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["monitoring"]["edr_coverage_pct"] = 98.0
        self.assertIn("SOC2CC-008", self._rule_ids(snap))

    def test_028_soc2cc_009_pass_exact_14_day_sla(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["vulnerability_management"]["critical_cve_sla_days"] = 14
        self.assertNotIn("SOC2CC-009", self._rule_ids(snap))

    def test_029_soc2cc_009_fail_15_day_sla(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["vulnerability_management"]["critical_cve_sla_days"] = 15
        self.assertIn("SOC2CC-009", self._rule_ids(snap))

    def test_030_soc2cc_009_fail_open_critical_cve(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["vulnerability_management"]["open_critical_cves_past_sla"] = 1
        self.assertIn("SOC2CC-009", self._rule_ids(snap))

    def test_031_soc2cc_010_pass_exact_365_days(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["pentest"]["days_since_last_pentest"] = 365
        self.assertNotIn("SOC2CC-010", self._rule_ids(snap))

    def test_032_soc2cc_010_fail_stale_pentest(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["pentest"]["days_since_last_pentest"] = 366
        self.assertIn("SOC2CC-010", self._rule_ids(snap))

    def test_033_soc2cc_010_fail_open_pentest_finding(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["pentest"]["open_high_critical_findings"] = 1
        self.assertIn("SOC2CC-010", self._rule_ids(snap))

    def test_034_soc2cc_011_pass(self) -> None:
        self.assertNotIn("SOC2CC-011", self._rule_ids(self.clean))

    def test_035_soc2cc_011_fail_overdue_dr_drill(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["availability"]["days_since_dr_restore_drill"] = 120
        self.assertIn("SOC2CC-011", self._rule_ids(snap))

    def test_036_soc2cc_011_fail_rto_missed(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["availability"]["rto_met"] = False
        self.assertIn("SOC2CC-011", self._rule_ids(snap))

    def test_037_soc2cc_012_pass_tls_1_2_min_with_1_3_enabled(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["encryption"]["tls_min_version"] = "1.2"
        self.assertNotIn("SOC2CC-012", self._rule_ids(snap))

    def test_038_soc2cc_012_fail_legacy_tls_1_1(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["encryption"]["tls_min_version"] = "1.1"
        self.assertIn("SOC2CC-012", self._rule_ids(snap))

    def test_039_soc2cc_012_fail_kms_rotation_disabled(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["encryption"]["kms_auto_rotation_enabled"] = False
        self.assertIn("SOC2CC-012", self._rule_ids(snap))

    def test_040_soc2cc_013_pass(self) -> None:
        self.assertNotIn("SOC2CC-013", self._rule_ids(self.clean))

    def test_041_soc2cc_013_fail_missing_disposal_certs(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["confidentiality"]["disposal_certificates_verified"] = False
        self.assertIn("SOC2CC-013", self._rule_ids(snap))

    def test_042_soc2cc_014_pass(self) -> None:
        self.assertNotIn("SOC2CC-014", self._rule_ids(self.clean))

    def test_043_soc2cc_014_fail_expired_bridge_letter(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["vendor_risk"]["expired_bridge_letters"] = 1
        self.assertIn("SOC2CC-014", self._rule_ids(snap))

    def test_044_soc2cc_015_pass(self) -> None:
        self.assertNotIn("SOC2CC-015", self._rule_ids(self.clean))

    def test_045_soc2cc_015_fail_tabletop_overdue(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["incident_response"]["days_since_tabletop_drill"] = 400
        self.assertIn("SOC2CC-015", self._rule_ids(snap))

    def test_046_soc2cc_016_pass(self) -> None:
        self.assertNotIn("SOC2CC-016", self._rule_ids(self.clean))

    def test_047_soc2cc_016_fail_training_incomplete(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["workforce"]["security_training_completion_pct"] = 97.5
        self.assertIn("SOC2CC-016", self._rule_ids(snap))

    def test_048_soc2cc_017_pass(self) -> None:
        self.assertNotIn("SOC2CC-017", self._rule_ids(self.clean))

    def test_049_soc2cc_017_fail_missing_background_check(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["workforce"]["background_check_completion_pct"] = 99.0
        self.assertIn("SOC2CC-017", self._rule_ids(snap))

    def test_050_soc2cc_018_pass(self) -> None:
        self.assertNotIn("SOC2CC-018", self._rule_ids(self.clean))

    def test_051_soc2cc_018_fail_missing_fraud_risk(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["risk_management"]["fraud_risk_evaluated"] = False
        self.assertIn("SOC2CC-018", self._rule_ids(snap))

    def test_052_soc2cc_019_pass(self) -> None:
        self.assertNotIn("SOC2CC-019", self._rule_ids(self.clean))

    def test_053_soc2cc_019_fail_unreconciled_batch_errors(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["processing_integrity"]["unreconciled_batch_errors"] = 3
        self.assertIn("SOC2CC-019", self._rule_ids(snap))

    def test_054_soc2cc_020_pass(self) -> None:
        self.assertNotIn("SOC2CC-020", self._rule_ids(self.clean))

    def test_055_soc2cc_020_fail_dsar_sla_breach(self) -> None:
        snap = copy.deepcopy(self.clean)
        snap["privacy_governance"]["dsar_max_fulfillment_days"] = 45
        self.assertIn("SOC2CC-020", self._rule_ids(snap))


class TestAuditEvidenceCollectorAndMerkle(unittest.TestCase):
    """Positive, negative, cryptographic Merkle, and sampling tests for EVID-001..EVID-020."""

    def setUp(self) -> None:
        self.auditor = AuditEvidenceCollectorAuditor()
        self.clean = build_compliant_evidence_bundle()

    def _rule_ids(self, bundle: dict[str, Any]) -> set[str]:
        return {f.rule_id for f in self.auditor.audit(bundle)}

    def test_056_catalog_has_exactly_20_evid_rules(self) -> None:
        self.assertEqual(len(EVID_RULES), 20)

    def test_057_compliant_evidence_bundle_passes_all_20_rules(self) -> None:
        self.assertEqual(self.auditor.audit(self.clean), [])

    def test_058_empty_bundle_triggers_all_20_evid_rules(self) -> None:
        self.assertEqual(self._rule_ids({}), set(EVID_RULES.keys()))

    # Positive & Negative pairs for EVID-001..EVID-020
    def test_059_evid_001_pass(self) -> None:
        self.assertNotIn("EVID-001", self._rule_ids(self.clean))

    def test_060_evid_001_fail_payload_tampered(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["artifacts"][0]["payload"]["mfa_coverage_pct"] = 50.0
        self.assertIn("EVID-001", self._rule_ids(ev))

    def test_061_evid_001_fail_invalid_hex_format(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["artifacts"][0]["sha256"] = "not-a-valid-sha256"
        self.assertIn("EVID-001", self._rule_ids(ev))

    def test_062_evid_002_pass(self) -> None:
        self.assertNotIn("EVID-002", self._rule_ids(self.clean))

    def test_063_evid_002_fail_wrong_merkle_root(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["merkle_root"] = "0" * 64
        self.assertIn("EVID-002", self._rule_ids(ev))

    def test_064_evid_003_pass(self) -> None:
        self.assertNotIn("EVID-003", self._rule_ids(self.clean))

    def test_065_evid_003_fail_rfc3161_unverified(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["timestamping"]["rfc3161_timestamp_verified"] = False
        self.assertIn("EVID-003", self._rule_ids(ev))

    def test_066_evid_003_fail_non_monotonic_timestamps(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["artifacts"][2]["collected_at"] = "2026-01-01T00:00:00Z"
        self.assertIn("EVID-003", self._rule_ids(ev))

    def test_067_evid_004_pass_exact_30_day_gap(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["observation_window"]["max_gap_days"] = 30
        self.assertNotIn("EVID-004", self._rule_ids(ev))

    def test_068_evid_004_fail_35_day_dark_period(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["observation_window"]["max_gap_days"] = 35
        self.assertIn("EVID-004", self._rule_ids(ev))

    def test_069_evid_004_fail_short_coverage_window(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["observation_window"]["window_coverage_days"] = 300
        self.assertIn("EVID-004", self._rule_ids(ev))

    def test_070_evid_005_pass(self) -> None:
        self.assertNotIn("EVID-005", self._rule_ids(self.clean))

    def test_071_evid_005_fail_stale_artifact_past_ttl(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["artifacts"][1]["age_hours"] = 200.0
        self.assertIn("EVID-005", self._rule_ids(ev))

    def test_072_evid_006_pass(self) -> None:
        self.assertNotIn("EVID-006", self._rule_ids(self.clean))

    def test_073_evid_006_fail_git_pr_count_mismatch(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["populations"]["git_prs"]["exported_count"] = 315
        self.assertIn("EVID-006", self._rule_ids(ev))

    def test_074_evid_006_fail_hr_hash_unverified(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["populations"]["hr_terminations"]["population_hash_verified"] = False
        self.assertIn("EVID-006", self._rule_ids(ev))

    def test_075_evid_007_pass(self) -> None:
        self.assertNotIn("EVID-007", self._rule_ids(self.clean))

    def test_076_evid_007_fail_undersized_cpa_sample(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["cpa_sampling"]["sample_size"] = 10
        self.assertIn("EVID-007", self._rule_ids(ev))

    def test_077_evid_007_fail_missing_quarter(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["cpa_sampling"]["quarters_covered"] = 3
        self.assertIn("EVID-007", self._rule_ids(ev))

    def test_078_evid_008_pass(self) -> None:
        self.assertNotIn("EVID-008", self._rule_ids(self.clean))

    def test_079_evid_008_fail_aws_access_key_leaked(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["artifacts"][0]["payload"]["debug_note"] = "AKIA" + "IOSFODNN7EXAMPLE"
        _reseal_bundle(ev)
        self.assertIn("EVID-008", self._rule_ids(ev))

    def test_080_evid_008_fail_private_key_leaked(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["artifacts"][0]["payload"]["key"] = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE..."
        _reseal_bundle(ev)
        self.assertIn("EVID-008", self._rule_ids(ev))

    def test_081_evid_008_fail_github_pat_leaked(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["artifacts"][1]["payload"]["token"] = "ghp_" + "1234567890abcdefghijklmnop"
        _reseal_bundle(ev)
        self.assertIn("EVID-008", self._rule_ids(ev))

    def test_082_evid_008_fail_us_ssn_leaked(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["artifacts"][0]["payload"]["employee_ssn"] = "123-45-6789"
        _reseal_bundle(ev)
        self.assertIn("EVID-008", self._rule_ids(ev))

    def test_083_evid_009_pass_7_year_worm(self) -> None:
        self.assertNotIn("EVID-009", self._rule_ids(self.clean))

    def test_084_evid_009_fail_short_retention(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["storage"]["retention_days"] = 365
        self.assertIn("EVID-009", self._rule_ids(ev))

    def test_085_evid_009_fail_worm_disabled(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["storage"]["worm_object_lock_enabled"] = False
        self.assertIn("EVID-009", self._rule_ids(ev))

    def test_086_evid_010_pass(self) -> None:
        self.assertNotIn("EVID-010", self._rule_ids(self.clean))

    def test_087_evid_010_fail_write_scope_present(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["collector"]["write_scopes_detected"] = 1
        self.assertIn("EVID-010", self._rule_ids(ev))

    def test_088_evid_011_pass(self) -> None:
        self.assertNotIn("EVID-011", self._rule_ids(self.clean))

    def test_089_evid_011_fail_unlinked_exception(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["exceptions"]["unlinked_exceptions"] = 1
        self.assertIn("EVID-011", self._rule_ids(ev))

    def test_090_evid_011_fail_unsigned_compensating_control(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["exceptions"]["unsigned_compensating_controls"] = 2
        self.assertIn("EVID-011", self._rule_ids(ev))

    def test_091_evid_012_pass(self) -> None:
        self.assertNotIn("EVID-012", self._rule_ids(self.clean))

    def test_092_evid_012_fail_artifact_count_mismatch(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["manifest"]["artifact_count"] = 99
        self.assertIn("EVID-012", self._rule_ids(ev))

    def test_093_evid_012_fail_inverted_period_dates(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["manifest"]["period_start"] = "2026-04-01T00:00:00Z"
        ev["manifest"]["period_end"] = "2025-04-01T00:00:00Z"
        self.assertIn("EVID-012", self._rule_ids(ev))

    def test_094_evid_013_pass(self) -> None:
        self.assertNotIn("EVID-013", self._rule_ids(self.clean))

    def test_095_evid_013_fail_unsigned_bundle(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["auditor_delivery"]["bundle_signed"] = False
        self.assertIn("EVID-013", self._rule_ids(ev))

    def test_096_evid_014_pass(self) -> None:
        self.assertNotIn("EVID-014", self._rule_ids(self.clean))

    def test_097_evid_014_fail_missing_collector_query(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["artifacts"][0]["collector_query"] = ""
        self.assertIn("EVID-014", self._rule_ids(ev))

    def test_098_evid_015_pass(self) -> None:
        self.assertNotIn("EVID-015", self._rule_ids(self.clean))

    def test_099_evid_015_fail_ipe_date_filter_mismatch(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["ipe_controls"]["date_filter_matches_window"] = False
        self.assertIn("EVID-015", self._rule_ids(ev))

    def test_100_evid_016_pass_exact_1000ms_drift(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["timestamping"]["max_clock_drift_ms"] = 1000.0
        self.assertNotIn("EVID-016", self._rule_ids(ev))

    def test_101_evid_016_fail_excessive_clock_drift(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["timestamping"]["max_clock_drift_ms"] = 1500.0
        self.assertIn("EVID-016", self._rule_ids(ev))

    def test_102_evid_017_pass(self) -> None:
        self.assertNotIn("EVID-017", self._rule_ids(self.clean))

    def test_103_evid_017_fail_duplicate_artifact_ids(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["artifacts"][1]["artifact_id"] = ev["artifacts"][0]["artifact_id"]
        self.assertIn("EVID-017", self._rule_ids(ev))

    def test_104_evid_017_fail_unsorted_artifact_ids(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["artifacts"][0], ev["artifacts"][1] = ev["artifacts"][1], ev["artifacts"][0]
        self.assertIn("EVID-017", self._rule_ids(ev))

    def test_105_evid_018_pass(self) -> None:
        self.assertNotIn("EVID-018", self._rule_ids(self.clean))

    def test_106_evid_018_fail_unmapped_tsc_criterion(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["manifest"]["tsc_scope"].append("CC5.2")
        self.assertIn("EVID-018", self._rule_ids(ev))

    def test_107_evid_019_pass(self) -> None:
        self.assertNotIn("EVID-019", self._rule_ids(self.clean))

    def test_108_evid_019_fail_subservice_gap_days(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["subservice_continuity"]["coverage_gap_days"] = 12
        self.assertIn("EVID-019", self._rule_ids(ev))

    def test_109_evid_020_pass(self) -> None:
        self.assertNotIn("EVID-020", self._rule_ids(self.clean))

    def test_110_evid_020_fail_missing_description(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["artifacts"][0]["description"] = ""
        self.assertIn("EVID-020", self._rule_ids(ev))

    # Cryptographic Merkle tree & CPA sampling tests
    def test_111_merkle_root_single_leaf(self) -> None:
        h0 = sha256_hex("leaf-0")
        root = compute_merkle_root([h0])
        self.assertEqual(len(root), 64)
        proof = generate_merkle_proof([h0], 0)
        self.assertEqual(proof, [])
        self.assertTrue(verify_merkle_proof(h0, proof, root))

    def test_112_merkle_root_odd_number_of_leaves_and_all_proofs(self) -> None:
        leaves = [sha256_hex(f"art-{i}") for i in range(5)]
        root = compute_merkle_root(leaves)
        for idx, leaf in enumerate(leaves):
            proof = generate_merkle_proof(leaves, idx)
            self.assertTrue(verify_merkle_proof(leaf, proof, root))

    def test_113_merkle_proof_rejects_tampered_leaf(self) -> None:
        leaves = [sha256_hex(f"art-{i}") for i in range(4)]
        root = compute_merkle_root(leaves)
        proof = generate_merkle_proof(leaves, 2)
        tampered = sha256_hex("art-2-tampered")
        self.assertFalse(verify_merkle_proof(tampered, proof, root))

    def test_114_merkle_proof_rejects_invalid_position(self) -> None:
        leaves = [sha256_hex(f"art-{i}") for i in range(2)]
        root = compute_merkle_root(leaves)
        proof = [{"position": "middle", "hash": sha256_hex("x")}]
        self.assertFalse(verify_merkle_proof(leaves[0], proof, root))

    def test_115_merkle_root_raises_on_empty_leaves(self) -> None:
        with self.assertRaises(ValueError):
            compute_merkle_root([])

    def test_116_merkle_root_raises_on_invalid_hex(self) -> None:
        with self.assertRaises(ValueError):
            compute_merkle_root(["xyz"])

    def test_117_merkle_proof_raises_on_out_of_range_index(self) -> None:
        with self.assertRaises(IndexError):
            generate_merkle_proof([sha256_hex("a")], 5)

    def test_118_verify_merkle_bundle_passes_on_clean_bundle(self) -> None:
        ok, root, _ = verify_merkle_bundle(self.clean)
        self.assertTrue(ok)
        self.assertEqual(root, self.clean["merkle_root"])

    def test_119_verify_merkle_bundle_detects_tampered_payload(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["artifacts"][2]["payload"]["critical_cves_past_sla"] = 7
        ok, _, msg = verify_merkle_bundle(ev)
        self.assertFalse(ok)
        self.assertIn("digest mismatch", msg)

    def test_120_verify_merkle_bundle_detects_tampered_root(self) -> None:
        ev = copy.deepcopy(self.clean)
        ev["merkle_root"] = "a" * 64
        ok, _, msg = verify_merkle_bundle(ev)
        self.assertFalse(ok)
        self.assertIn("Merkle root mismatch", msg)

    def test_121_required_aicpa_sample_size_tiers(self) -> None:
        self.assertEqual(required_aicpa_sample_size(0), 0)
        self.assertEqual(required_aicpa_sample_size(4), 4)
        self.assertEqual(required_aicpa_sample_size(40), 10)
        self.assertEqual(required_aicpa_sample_size(180), 15)
        self.assertEqual(required_aicpa_sample_size(400), 25)

    def test_122_stratified_cpa_sample_deterministic_and_balanced(self) -> None:
        pop = [f"PR-{i:03d}" for i in range(1, 101)]
        strata = {pid: f"Q{(idx % 4) + 1}" for idx, pid in enumerate(pop)}
        s1 = stratified_cpa_sample(pop, 20, "FY2026-SOC2", strata_map=strata)
        s2 = stratified_cpa_sample(pop, 20, "FY2026-SOC2", strata_map=strata)
        self.assertEqual(s1, s2)
        self.assertEqual(len(s1), 20)
        q_counts = {q: sum(1 for x in s1 if strata[x] == q) for q in ("Q1", "Q2", "Q3", "Q4")}
        self.assertEqual(q_counts, {"Q1": 5, "Q2": 5, "Q3": 5, "Q4": 5})

    def test_123_secret_scanner_detects_slack_and_jwt(self) -> None:
        sample_obj = {
            "slack": "xoxb" + "-1234567890-abcdefghijkl",
            "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi",
        }
        hits = scan_for_secrets_and_pii(sample_obj)
        self.assertIn("slack_token", hits)
        self.assertIn("jwt_bearer", hits)


class TestCrossLayerGateAndCLI(unittest.TestCase):
    """Tests for SOCE-X01..SOCE-X05, scoring, SARIF 2.1.0, CPA Manifest, and CLI exit codes."""

    def setUp(self) -> None:
        self.clean = build_compliant_combined_bundle()

    def test_124_total_rule_catalog_is_45(self) -> None:
        self.assertEqual(len(ALL_RULES), 45)
        self.assertEqual(len(CROSS_LAYER_RULES), 5)

    def test_125_clean_combined_bundle_scores_100_unqualified_ready(self) -> None:
        res = run_full_soc2_audit(self.clean)
        self.assertEqual(res["summary"]["total_findings"], 0)
        self.assertEqual(res["readiness"]["score"], 100)
        self.assertEqual(res["readiness"]["opinion_risk_tier"], "UNQUALIFIED_READY")
        self.assertTrue(res["merkle_verification"]["verified"])

    def test_126_soce_x01_triggers_on_pr_bypass_plus_population_gap(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["change_management"]["unreviewed_prod_deploys"] = 2
        b["evidence"]["populations"]["git_prs"]["exported_count"] = 300
        res = run_full_soc2_audit(b)
        ids = {f.rule_id for f in res["findings"]}
        self.assertIn("SOCE-X01", ids)

    def test_127_soce_x01_does_not_trigger_on_pr_bypass_alone(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["change_management"]["unreviewed_prod_deploys"] = 1
        res = run_full_soc2_audit(b)
        ids = {f.rule_id for f in res["findings"]}
        self.assertNotIn("SOCE-X01", ids)

    def test_128_soce_x02_triggers_on_mfa_gap_plus_stale_review(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["identity"]["mfa_enforced"] = False
        b["controls"]["access_review"]["days_since_last_review"] = 120
        res = run_full_soc2_audit(b)
        ids = {f.rule_id for f in res["findings"]}
        self.assertIn("SOCE-X02", ids)

    def test_129_soce_x02_does_not_trigger_on_stale_review_alone(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["access_review"]["days_since_last_review"] = 120
        res = run_full_soc2_audit(b)
        ids = {f.rule_id for f in res["findings"]}
        self.assertNotIn("SOCE-X02", ids)

    def test_130_soce_x03_triggers_on_untested_dr_plus_hash_mismatch(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["availability"]["last_dr_drill_passed"] = False
        b["evidence"]["merkle_root"] = "f" * 64
        res = run_full_soc2_audit(b)
        ids = {f.rule_id for f in res["findings"]}
        self.assertIn("SOCE-X03", ids)

    def test_131_soce_x03_does_not_trigger_on_dr_gap_alone(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["availability"]["last_dr_drill_passed"] = False
        res = run_full_soc2_audit(b)
        ids = {f.rule_id for f in res["findings"]}
        self.assertNotIn("SOCE-X03", ids)

    def test_132_soce_x04_triggers_on_critical_cve_plus_unlogged_exception(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["vulnerability_management"]["open_critical_cves_past_sla"] = 1
        b["evidence"]["exceptions"]["unlinked_exceptions"] = 1
        res = run_full_soc2_audit(b)
        ids = {f.rule_id for f in res["findings"]}
        self.assertIn("SOCE-X04", ids)

    def test_133_soce_x04_does_not_trigger_on_cve_alone(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["vulnerability_management"]["open_critical_cves_past_sla"] = 1
        res = run_full_soc2_audit(b)
        ids = {f.rule_id for f in res["findings"]}
        self.assertNotIn("SOCE-X04", ids)

    def test_134_soce_x05_triggers_on_secret_leak_plus_unsigned_delivery(self) -> None:
        b = copy.deepcopy(self.clean)
        b["evidence"]["artifacts"][0]["payload"]["leaked"] = "AKIA" + "IOSFODNN7EXAMPLE"
        _reseal_bundle(b["evidence"])
        b["evidence"]["auditor_delivery"]["bundle_signed"] = False
        res = run_full_soc2_audit(b)
        ids = {f.rule_id for f in res["findings"]}
        self.assertIn("SOCE-X05", ids)

    def test_135_soce_x05_does_not_trigger_on_unsigned_delivery_alone(self) -> None:
        b = copy.deepcopy(self.clean)
        b["evidence"]["auditor_delivery"]["bundle_signed"] = False
        res = run_full_soc2_audit(b)
        ids = {f.rule_id for f in res["findings"]}
        self.assertNotIn("SOCE-X05", ids)

    def test_136_scoring_medium_only_yields_unqualified_ready_at_95(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["access_review"]["days_since_last_review"] = 95
        res = run_full_soc2_audit(b)
        self.assertEqual(res["readiness"]["score"], 95)
        self.assertEqual(res["readiness"]["opinion_risk_tier"], "UNQUALIFIED_READY")

    def test_137_scoring_high_finding_yields_qualified_risk_low(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["vulnerability_management"]["open_critical_cves_past_sla"] = 1
        res = run_full_soc2_audit(b)
        self.assertEqual(res["readiness"]["score"], 88)
        self.assertEqual(res["readiness"]["opinion_risk_tier"], "QUALIFIED_RISK_LOW")

    def test_138_scoring_critical_non_cross_layer_yields_qualified_risk_high(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["identity"]["mfa_enforced"] = False
        res = run_full_soc2_audit(b)
        self.assertEqual(res["readiness"]["score"], 75)
        self.assertEqual(res["readiness"]["opinion_risk_tier"], "QUALIFIED_RISK_HIGH")

    def test_139_scoring_cross_layer_yields_qualified_or_adverse_likely(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["identity"]["mfa_enforced"] = False
        b["controls"]["access_review"]["days_since_last_review"] = 130
        res = run_full_soc2_audit(b)
        self.assertEqual(res["readiness"]["opinion_risk_tier"], "QUALIFIED_OR_ADVERSE_LIKELY")

    def test_140_scoring_floors_at_zero(self) -> None:
        res = run_full_soc2_audit({"controls": {}, "evidence": {}})
        self.assertEqual(res["readiness"]["score"], 0)
        self.assertEqual(res["readiness"]["opinion_risk_tier"], "QUALIFIED_OR_ADVERSE_LIKELY")

    def test_141_sarif_report_conforms_to_oasis_2_1_0(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["identity"]["mfa_enforced"] = False
        res = run_full_soc2_audit(b, file_path="prod_bundle.json")
        sarif = build_sarif_report(res)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], SARIF_SCHEMA_URL)
        run = sarif["runs"][0]
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 45)
        self.assertEqual(len(run["results"]), 1)
        self.assertEqual(run["results"][0]["ruleId"], "SOC2CC-001")
        self.assertEqual(run["results"][0]["level"], "error")

    def test_142_cpa_auditor_manifest_contains_verifiable_merkle_proofs(self) -> None:
        res = run_full_soc2_audit(self.clean)
        manifest = build_cpa_auditor_manifest(self.clean, res)
        self.assertTrue(manifest["merkle_ledger"]["verified"])
        root = manifest["merkle_ledger"]["computed_merkle_root"]
        self.assertEqual(len(manifest["artifacts"]), 4)
        for item in manifest["artifacts"]:
            self.assertTrue(verify_merkle_proof(item["sha256"], item["merkle_proof"], root))

    def test_143_markdown_summary_pass_and_fail_formatting(self) -> None:
        md_pass = build_markdown_summary(run_full_soc2_audit(self.clean))
        self.assertIn("PASS — Unqualified Opinion Ready", md_pass)
        b = copy.deepcopy(self.clean)
        b["controls"]["offboarding"]["max_revocation_hours"] = 72
        md_fail = build_markdown_summary(run_full_soc2_audit(b))
        self.assertIn("SOC2CC-003", md_fail)
        self.assertIn("| Rule ID |", md_fail)

    def test_144_should_fail_gate_respects_thresholds(self) -> None:
        b = copy.deepcopy(self.clean)
        b["controls"]["access_review"]["days_since_last_review"] = 95  # medium
        findings = run_full_soc2_audit(b)["findings"]
        self.assertFalse(should_fail_gate(findings, "high"))
        self.assertTrue(should_fail_gate(findings, "medium"))
        self.assertFalse(should_fail_gate(findings, "none"))

    def test_145_cli_pass_exit_0_and_writes_all_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            bundle_file = t / "bundle.json"
            sarif_file = t / "out.sarif.json"
            cpa_file = t / "cpa_manifest.json"
            md_file = t / "summary.md"
            json_file = t / "raw.json"
            bundle_file.write_text(json.dumps(self.clean), encoding="utf-8")

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                rc = cli_main(
                    [
                        "--bundle",
                        str(bundle_file),
                        "--fail-on",
                        "high",
                        "--sarif-out",
                        str(sarif_file),
                        "--cpa-manifest-out",
                        str(cpa_file),
                        "--markdown-out",
                        str(md_file),
                        "--json-out",
                        str(json_file),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("score=100/100", stdout.getvalue())
            self.assertTrue(sarif_file.is_file())
            self.assertTrue(cpa_file.is_file())
            self.assertTrue(md_file.is_file())
            self.assertTrue(json_file.is_file())
            self.assertEqual(json.loads(sarif_file.read_text(encoding="utf-8"))["version"], "2.1.0")

    def test_146_cli_policy_block_exit_2_on_critical_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle_file = Path(tmp) / "bad.json"
            bad = copy.deepcopy(self.clean)
            bad["controls"]["iam"]["wildcard_admin_policies"] = 3
            bundle_file.write_text(json.dumps(bad), encoding="utf-8")

            stdout = io.StringIO()
            with redirect_stdout(stdout):
                rc = cli_main(["--bundle", str(bundle_file), "--fail-on", "high"])
            self.assertEqual(rc, 2)

    def test_147_cli_missing_file_returns_exit_1(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            rc = cli_main(["--bundle", "/nonexistent/path/bundle.json"])
        self.assertEqual(rc, 1)
        self.assertIn("not found", stderr.getvalue())

    def test_148_cli_invalid_json_returns_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_json = Path(tmp) / "corrupt.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                rc = cli_main(["--bundle", str(bad_json)])
            self.assertEqual(rc, 1)
            self.assertIn("Failed to parse JSON", stderr.getvalue())

    def test_149_cli_non_object_json_returns_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            arr_json = Path(tmp) / "array.json"
            arr_json.write_text("[1, 2, 3]", encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                rc = cli_main(["--bundle", str(arr_json)])
            self.assertEqual(rc, 1)
            self.assertIn("must be an object", stderr.getvalue())

    def test_150_correlate_empty_findings_returns_empty(self) -> None:
        self.assertEqual(correlate_cross_layer_findings([]), [])


if __name__ == "__main__":
    unittest.main()
