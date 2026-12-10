#!/usr/bin/env python3
"""Comprehensive 100+ Unit Test Suite for SOC 2 & ISO 27001 Automated Compliance Suite.

Run with:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_soc2_iso27001_suite.py
"""

from __future__ import annotations

import copy
import datetime
import json
import pathlib
import tempfile
import unittest

from compliance_evidence_gate_cli import (
    CMPCROSS_RULE_CATALOG,
    compute_readiness_score,
    evaluate_cross_standard_risks,
    export_merged_sarif,
    main as cli_main,
    render_auditor_markdown_package,
    run_unified_compliance_audit,
)
from iso27001_annex_a_auditor import (
    ANNEX_A_TOTAL_CONTROLS,
    ISO27001AnnexAAuditor,
    ISO27K_RULE_CATALOG,
    build_complete_soa_template,
)
from sarif_compliance_aggregator import (
    EVD_RULE_CATALOG,
    SarifComplianceAggregator,
    build_signed_evidence_chain,
    compute_file_sha256,
    map_controls_bidirectional,
    normalize_sarif_severity,
)
from soc2_control_auditor import (
    RULE_CATALOG as SOC2_RULE_CATALOG,
    SOC2ControlAuditor,
    load_evidence_document,
    parse_iso_datetime,
    parse_simple_yaml,
)

REF_TIME = datetime.datetime(2026, 6, 15, 12, 0, 0, tzinfo=datetime.timezone.utc)


def make_clean_soc2_bundle() -> dict:
    return {
        "logical_access": {
            "mfa_coverage_pct": 100.0,
            "sso_coverage_pct": 100.0,
            "standing_admin_accounts": 0,
            "root_hardware_mfa": True,
            "jit_max_session_hours": 2.0,
        },
        "offboarding": {
            "terminated_users": [
                {"user_id": "emp-101", "revocation_hours": 1.5, "active_sessions_remaining": 0},
                {"user_id": "emp-102", "revocation_hours": 18.0, "active_sessions_remaining": 0},
            ]
        },
        "access_reviews": {
            "last_completed_at": "2026-05-01T00:00:00Z",
            "open_revocations": 0,
        },
        "cryptography": {
            "min_tls_version": "1.3",
            "plaintext_endpoints": 0,
            "weak_ciphers_enabled": [],
            "unencrypted_datastores": 0,
            "at_rest_algorithm": "AES-256-GCM",
            "max_kms_key_age_days": 120,
            "max_service_key_age_days": 45,
            "expired_certificates": 0,
        },
        "malware_defense": {
            "edr_coverage_pct": 99.5,
            "container_image_scan_pct": 100.0,
        },
        "vulnerability_management": {
            "last_scan_at": "2026-06-10T08:00:00Z",
            "critical_cves_overdue_7d": 0,
            "high_cves_overdue_30d": 0,
        },
        "logging_monitoring": {
            "centralized_siem_enabled": True,
            "log_retention_days": 400,
            "security_alerting_active": True,
        },
        "incident_response": {
            "last_tabletop_drill_at": "2026-01-20T15:00:00Z",
            "open_high_severity_postmortems": 0,
            "missed_breach_notifications": 0,
            "untriaged_incidents_over_sla": 0,
        },
        "change_management": {
            "self_approved_prs": 0,
            "direct_pushes_to_main": 0,
            "ci_gate_bypassed_merges": 0,
            "untracked_prod_deployments": 0,
            "rollback_verified": True,
        },
        "risk_management": {
            "last_risk_assessment_at": "2026-02-15T00:00:00Z",
            "unmitigated_critical_risks": 0,
        },
        "vendor_management": {
            "critical_vendors": [
                {
                    "name": "CloudProvider-A",
                    "last_reviewed_at": "2026-03-01T00:00:00Z",
                    "dpa_signed": True,
                    "attestation_on_file": True,
                }
            ]
        },
        "availability": {
            "last_restore_test_at": "2026-04-01T00:00:00Z",
            "rto_target_minutes": 60,
            "rto_measured_minutes": 28,
            "rpo_target_minutes": 15,
            "rpo_measured_minutes": 5,
        },
        "confidentiality": {
            "data_classification_coverage_pct": 100.0,
            "expired_datasets_missing_disposal_proof": 0,
        },
        "processing_integrity": {
            "checksum_verification_enabled": True,
            "unresolved_reconciliation_variances": 0,
        },
        "privacy": {
            "privacy_notice_reviewed_at": "2026-03-10T00:00:00Z",
            "consent_ledger_active": True,
            "dsar_requests_overdue_30d": 0,
        },
    }


def make_clean_iso27k_bundle() -> dict:
    return {
        "statement_of_applicability": {
            "version": "2026.1",
            "controls": build_complete_soa_template(),
        },
        "security_policy": {
            "executive_approved": True,
            "last_approved_at": "2026-01-15T00:00:00Z",
        },
        "threat_intelligence": {
            "active_feeds": ["CISA-KEV", "NVD-CVE"],
            "last_triage_at": "2026-06-05T10:00:00Z",
        },
        "access_governance": {
            "last_privileged_audit_at": "2026-05-15T00:00:00Z",
            "unapproved_privileged_accounts": 0,
        },
        "cloud_security": {
            "cspm_posture_score_pct": 96.2,
            "shared_responsibility_documented": True,
            "public_sensitive_buckets": 0,
        },
        "incident_management": {
            "runbooks_verified": True,
            "triage_sla_breaches": 0,
            "incidents_missing_lessons_learned": 0,
        },
        "business_continuity": {
            "bia_updated_at": "2026-02-01T00:00:00Z",
            "last_ict_failover_test_at": "2026-03-15T00:00:00Z",
            "last_failover_passed": True,
        },
        "people_controls": {
            "security_training_completion_pct": 98.5,
            "training_campaign_completed_at": "2026-02-20T00:00:00Z",
            "background_screening_pct": 100.0,
            "signed_nda_pct": 100.0,
        },
        "physical_controls": {
            "cloud_inherited_only": False,
            "last_badge_log_review_at": "2026-05-01T00:00:00Z",
            "visitor_escort_logs_complete": True,
        },
        "technological_controls": {
            "authentication": {
                "mfa_enforced_all_users": True,
                "brute_force_lockout_enabled": True,
                "min_password_length": 16,
            },
            "vulnerability_and_malware": {
                "anti_malware_coverage_pct": 99.8,
                "cisa_kev_overdue": 0,
                "critical_patch_sla_breaches": 0,
            },
            "configuration_management": {
                "unapproved_drift_items": 0,
                "last_iac_drift_check_at": "2026-06-14T00:00:00Z",
            },
            "dlp": {
                "dlp_enforced": True,
                "unreviewed_high_dlp_alerts": 0,
            },
            "logging": {
                "worm_immutability_enabled": True,
                "retention_days": 365,
                "monitored_asset_coverage_pct": 99.4,
            },
            "clock_sync": {
                "ntp_synced_hosts_pct": 100.0,
                "max_clock_skew_ms": 18.5,
            },
            "cryptography": {
                "policy_approved": True,
                "detected_algorithms": ["AES-256-GCM", "SHA-256", "TLS1.3", "ED25519"],
            },
            "sdlc": {
                "sast_repo_coverage_pct": 100.0,
                "sca_repo_coverage_pct": 100.0,
                "secret_scanning_blocking": True,
            },
            "environment_separation": {
                "dev_test_prod_isolated": True,
                "prod_pii_in_nonprod": False,
                "developers_with_direct_prod_write": 0,
            },
        },
        "isms_governance": {
            "last_internal_audit_at": "2026-03-01T00:00:00Z",
            "last_management_review_at": "2026-03-15T00:00:00Z",
            "overdue_capa_count": 0,
        },
    }


def make_clean_sarif_doc(tool_name: str = "Semgrep", fp: str = "fp-001") -> dict:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": "1.75.0",
                        "rules": [
                            {
                                "id": "SEC-TLS-INFO",
                                "properties": {
                                    "security-severity": "3.0",
                                    "tags": ["SOC2:CC6.6", "ISO27001:A.8.24"],
                                },
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "SEC-TLS-INFO",
                        "level": "note",
                        "message": {"text": "Informational TLS cipher check passed."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "infra/tls.tf"},
                                    "region": {"startLine": 12},
                                }
                            }
                        ],
                        "partialFingerprints": {"primaryLocationLineHash": fp},
                    }
                ],
            }
        ],
    }


class TestCatalogIntegrity(unittest.TestCase):
    def test_001_total_rule_count_is_exactly_60(self) -> None:
        self.assertEqual(len(SOC2_RULE_CATALOG), 20)
        self.assertEqual(len(ISO27K_RULE_CATALOG), 20)
        self.assertEqual(len(EVD_RULE_CATALOG), 15)
        self.assertEqual(len(CMPCROSS_RULE_CATALOG), 5)
        total = (
            len(SOC2_RULE_CATALOG)
            + len(ISO27K_RULE_CATALOG)
            + len(EVD_RULE_CATALOG)
            + len(CMPCROSS_RULE_CATALOG)
        )
        self.assertEqual(total, 60)

    def test_002_all_rule_ids_unique(self) -> None:
        all_ids = (
            list(SOC2_RULE_CATALOG)
            + list(ISO27K_RULE_CATALOG)
            + list(EVD_RULE_CATALOG)
            + list(CMPCROSS_RULE_CATALOG)
        )
        self.assertEqual(len(all_ids), len(set(all_ids)))

    def test_003_soa_template_has_93_controls(self) -> None:
        soa = build_complete_soa_template()
        self.assertEqual(len(soa), ANNEX_A_TOTAL_CONTROLS)
        self.assertEqual(len(soa), 93)


class TestSOC2Rules(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = SOC2ControlAuditor(reference_time=REF_TIME)

    def _rule_ids(self, bundle: dict) -> set[str]:
        return {f.rule_id for f in self.auditor.audit(bundle)}

    def test_004_clean_soc2_bundle_zero_findings(self) -> None:
        self.assertEqual(self._rule_ids(make_clean_soc2_bundle()), set())

    def test_005_soc2_001_mfa_below_100(self) -> None:
        b = make_clean_soc2_bundle()
        b["logical_access"]["mfa_coverage_pct"] = 94.5
        self.assertIn("SOC2-001", self._rule_ids(b))

    def test_006_soc2_001_sso_below_100(self) -> None:
        b = make_clean_soc2_bundle()
        b["logical_access"]["sso_coverage_pct"] = 80.0
        self.assertIn("SOC2-001", self._rule_ids(b))

    def test_007_soc2_002_standing_admins_present(self) -> None:
        b = make_clean_soc2_bundle()
        b["logical_access"]["standing_admin_accounts"] = 3
        self.assertIn("SOC2-002", self._rule_ids(b))

    def test_008_soc2_002_jit_ttl_exceeded(self) -> None:
        b = make_clean_soc2_bundle()
        b["logical_access"]["jit_max_session_hours"] = 12.0
        self.assertIn("SOC2-002", self._rule_ids(b))

    def test_009_soc2_003_offboarding_over_24h(self) -> None:
        b = make_clean_soc2_bundle()
        b["offboarding"]["terminated_users"].append(
            {"user_id": "emp-999", "revocation_hours": 36.5, "active_sessions_remaining": 0}
        )
        self.assertIn("SOC2-003", self._rule_ids(b))

    def test_010_soc2_003_active_session_post_termination(self) -> None:
        b = make_clean_soc2_bundle()
        b["offboarding"]["terminated_users"][0]["active_sessions_remaining"] = 1
        self.assertIn("SOC2-003", self._rule_ids(b))

    def test_011_soc2_004_uar_overdue_90_days(self) -> None:
        b = make_clean_soc2_bundle()
        b["access_reviews"]["last_completed_at"] = "2026-01-01T00:00:00Z"
        self.assertIn("SOC2-004", self._rule_ids(b))

    def test_012_soc2_004_open_revocations(self) -> None:
        b = make_clean_soc2_bundle()
        b["access_reviews"]["open_revocations"] = 2
        self.assertIn("SOC2-004", self._rule_ids(b))

    def test_013_soc2_005_tls_1_1_detected(self) -> None:
        b = make_clean_soc2_bundle()
        b["cryptography"]["min_tls_version"] = "1.1"
        self.assertIn("SOC2-005", self._rule_ids(b))

    def test_014_soc2_005_plaintext_endpoint_detected(self) -> None:
        b = make_clean_soc2_bundle()
        b["cryptography"]["plaintext_endpoints"] = 1
        self.assertIn("SOC2-005", self._rule_ids(b))

    def test_015_soc2_006_unencrypted_datastore(self) -> None:
        b = make_clean_soc2_bundle()
        b["cryptography"]["unencrypted_datastores"] = 2
        self.assertIn("SOC2-006", self._rule_ids(b))

    def test_016_soc2_006_weak_at_rest_algorithm(self) -> None:
        b = make_clean_soc2_bundle()
        b["cryptography"]["at_rest_algorithm"] = "DES-CBC"
        self.assertIn("SOC2-006", self._rule_ids(b))

    def test_017_soc2_007_kms_key_age_exceeded(self) -> None:
        b = make_clean_soc2_bundle()
        b["cryptography"]["max_kms_key_age_days"] = 410
        self.assertIn("SOC2-007", self._rule_ids(b))

    def test_018_soc2_007_expired_certificates(self) -> None:
        b = make_clean_soc2_bundle()
        b["cryptography"]["expired_certificates"] = 1
        self.assertIn("SOC2-007", self._rule_ids(b))

    def test_019_soc2_008_edr_coverage_low(self) -> None:
        b = make_clean_soc2_bundle()
        b["malware_defense"]["edr_coverage_pct"] = 91.0
        self.assertIn("SOC2-008", self._rule_ids(b))

    def test_020_soc2_008_container_scan_incomplete(self) -> None:
        b = make_clean_soc2_bundle()
        b["malware_defense"]["container_image_scan_pct"] = 88.0
        self.assertIn("SOC2-008", self._rule_ids(b))

    def test_021_soc2_009_vuln_scan_stale(self) -> None:
        b = make_clean_soc2_bundle()
        b["vulnerability_management"]["last_scan_at"] = "2026-05-01T00:00:00Z"
        self.assertIn("SOC2-009", self._rule_ids(b))

    def test_022_soc2_009_critical_cve_overdue(self) -> None:
        b = make_clean_soc2_bundle()
        b["vulnerability_management"]["critical_cves_overdue_7d"] = 1
        self.assertIn("SOC2-009", self._rule_ids(b))

    def test_023_soc2_010_log_retention_under_365(self) -> None:
        b = make_clean_soc2_bundle()
        b["logging_monitoring"]["log_retention_days"] = 90
        self.assertIn("SOC2-010", self._rule_ids(b))

    def test_024_soc2_010_siem_disabled(self) -> None:
        b = make_clean_soc2_bundle()
        b["logging_monitoring"]["centralized_siem_enabled"] = False
        self.assertIn("SOC2-010", self._rule_ids(b))

    def test_025_soc2_011_tabletop_drill_overdue(self) -> None:
        b = make_clean_soc2_bundle()
        b["incident_response"]["last_tabletop_drill_at"] = "2024-12-01T00:00:00Z"
        self.assertIn("SOC2-011", self._rule_ids(b))

    def test_026_soc2_012_missed_breach_notification(self) -> None:
        b = make_clean_soc2_bundle()
        b["incident_response"]["missed_breach_notifications"] = 1
        self.assertIn("SOC2-012", self._rule_ids(b))

    def test_027_soc2_013_self_approved_pr(self) -> None:
        b = make_clean_soc2_bundle()
        b["change_management"]["self_approved_prs"] = 2
        self.assertIn("SOC2-013", self._rule_ids(b))

    def test_028_soc2_013_direct_push_to_main(self) -> None:
        b = make_clean_soc2_bundle()
        b["change_management"]["direct_pushes_to_main"] = 1
        self.assertIn("SOC2-013", self._rule_ids(b))

    def test_029_soc2_014_untracked_prod_deployments(self) -> None:
        b = make_clean_soc2_bundle()
        b["change_management"]["untracked_prod_deployments"] = 1
        self.assertIn("SOC2-014", self._rule_ids(b))

    def test_030_soc2_015_risk_assessment_stale(self) -> None:
        b = make_clean_soc2_bundle()
        b["risk_management"]["last_risk_assessment_at"] = "2024-01-01T00:00:00Z"
        self.assertIn("SOC2-015", self._rule_ids(b))

    def test_031_soc2_016_vendor_missing_dpa(self) -> None:
        b = make_clean_soc2_bundle()
        b["vendor_management"]["critical_vendors"][0]["dpa_signed"] = False
        self.assertIn("SOC2-016", self._rule_ids(b))

    def test_032_soc2_016_empty_vendor_register(self) -> None:
        b = make_clean_soc2_bundle()
        b["vendor_management"]["critical_vendors"] = []
        self.assertIn("SOC2-016", self._rule_ids(b))

    def test_033_soc2_017_restore_drill_overdue(self) -> None:
        b = make_clean_soc2_bundle()
        b["availability"]["last_restore_test_at"] = "2025-10-01T00:00:00Z"
        self.assertIn("SOC2-017", self._rule_ids(b))

    def test_034_soc2_017_rto_breach(self) -> None:
        b = make_clean_soc2_bundle()
        b["availability"]["rto_measured_minutes"] = 95
        self.assertIn("SOC2-017", self._rule_ids(b))

    def test_035_soc2_018_missing_disposal_proof(self) -> None:
        b = make_clean_soc2_bundle()
        b["confidentiality"]["expired_datasets_missing_disposal_proof"] = 3
        self.assertIn("SOC2-018", self._rule_ids(b))

    def test_036_soc2_019_reconciliation_variance(self) -> None:
        b = make_clean_soc2_bundle()
        b["processing_integrity"]["unresolved_reconciliation_variances"] = 4
        self.assertIn("SOC2-019", self._rule_ids(b))

    def test_037_soc2_020_dsar_overdue_30d(self) -> None:
        b = make_clean_soc2_bundle()
        b["privacy"]["dsar_requests_overdue_30d"] = 1
        self.assertIn("SOC2-020", self._rule_ids(b))

    def test_038_yaml_subset_parser_loads_soc2_bundle(self) -> None:
        yaml_text = """
# Sample SOC 2 YAML evidence snippet
logical_access:
  mfa_coverage_pct: 100.0
  sso_coverage_pct: 100.0
  standing_admin_accounts: 0
  root_hardware_mfa: true
  jit_max_session_hours: 2.0
offboarding:
  terminated_users:
    - user_id: emp-501
      revocation_hours: 4.0
      active_sessions_remaining: 0
"""
        parsed = parse_simple_yaml(yaml_text)
        self.assertEqual(parsed["logical_access"]["mfa_coverage_pct"], 100.0)
        self.assertTrue(parsed["logical_access"]["root_hardware_mfa"])
        self.assertEqual(parsed["offboarding"]["terminated_users"][0]["user_id"], "emp-501")

    def test_039_load_evidence_document_yaml_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "soc2.yaml"
            p.write_text("logical_access:\n  mfa_coverage_pct: 99.0\n", encoding="utf-8")
            doc = load_evidence_document(p)
            self.assertEqual(doc["logical_access"]["mfa_coverage_pct"], 99.0)


class TestISO27001Rules(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = ISO27001AnnexAAuditor(reference_time=REF_TIME)

    def _rule_ids(self, bundle: dict) -> set[str]:
        return {f.rule_id for f in self.auditor.audit(bundle)}

    def test_040_clean_iso27k_bundle_zero_findings(self) -> None:
        self.assertEqual(self._rule_ids(make_clean_iso27k_bundle()), set())

    def test_041_iso27k_001_soa_missing_control(self) -> None:
        b = make_clean_iso27k_bundle()
        b["statement_of_applicability"]["controls"].pop()
        self.assertIn("ISO27K-001", self._rule_ids(b))

    def test_042_iso27k_001_soa_unjustified_exclusion(self) -> None:
        b = make_clean_iso27k_bundle()
        b["statement_of_applicability"]["controls"][0]["applicable"] = False
        b["statement_of_applicability"]["controls"][0]["justification"] = "N/A"
        self.assertIn("ISO27K-001", self._rule_ids(b))

    def test_043_iso27k_001_soa_valid_justified_exclusion_passes(self) -> None:
        b = make_clean_iso27k_bundle()
        b["statement_of_applicability"]["controls"][45]["applicable"] = False
        b["statement_of_applicability"]["controls"][45][
            "justification"
        ] = "Organization operates 100% cloud-native with no on-premise server rooms."
        self.assertNotIn("ISO27K-001", self._rule_ids(b))

    def test_044_iso27k_002_policy_unapproved(self) -> None:
        b = make_clean_iso27k_bundle()
        b["security_policy"]["executive_approved"] = False
        self.assertIn("ISO27K-002", self._rule_ids(b))

    def test_045_iso27k_002_policy_stale(self) -> None:
        b = make_clean_iso27k_bundle()
        b["security_policy"]["last_approved_at"] = "2024-06-01T00:00:00Z"
        self.assertIn("ISO27K-002", self._rule_ids(b))

    def test_046_iso27k_003_threat_intel_stale(self) -> None:
        b = make_clean_iso27k_bundle()
        b["threat_intelligence"]["last_triage_at"] = "2026-04-01T00:00:00Z"
        self.assertIn("ISO27K-003", self._rule_ids(b))

    def test_047_iso27k_003_no_feeds(self) -> None:
        b = make_clean_iso27k_bundle()
        b["threat_intelligence"]["active_feeds"] = []
        self.assertIn("ISO27K-003", self._rule_ids(b))

    def test_048_iso27k_004_privileged_audit_overdue(self) -> None:
        b = make_clean_iso27k_bundle()
        b["access_governance"]["last_privileged_audit_at"] = "2026-01-01T00:00:00Z"
        self.assertIn("ISO27K-004", self._rule_ids(b))

    def test_049_iso27k_004_unapproved_privileged_accounts(self) -> None:
        b = make_clean_iso27k_bundle()
        b["access_governance"]["unapproved_privileged_accounts"] = 1
        self.assertIn("ISO27K-004", self._rule_ids(b))

    def test_050_iso27k_005_cspm_low_score(self) -> None:
        b = make_clean_iso27k_bundle()
        b["cloud_security"]["cspm_posture_score_pct"] = 82.0
        self.assertIn("ISO27K-005", self._rule_ids(b))

    def test_051_iso27k_005_public_sensitive_bucket(self) -> None:
        b = make_clean_iso27k_bundle()
        b["cloud_security"]["public_sensitive_buckets"] = 1
        self.assertIn("ISO27K-005", self._rule_ids(b))

    def test_052_iso27k_006_incident_missing_rca(self) -> None:
        b = make_clean_iso27k_bundle()
        b["incident_management"]["incidents_missing_lessons_learned"] = 1
        self.assertIn("ISO27K-006", self._rule_ids(b))

    def test_053_iso27k_007_ict_failover_failed(self) -> None:
        b = make_clean_iso27k_bundle()
        b["business_continuity"]["last_failover_passed"] = False
        self.assertIn("ISO27K-007", self._rule_ids(b))

    def test_054_iso27k_008_training_under_95_pct(self) -> None:
        b = make_clean_iso27k_bundle()
        b["people_controls"]["security_training_completion_pct"] = 91.2
        self.assertIn("ISO27K-008", self._rule_ids(b))

    def test_055_iso27k_009_missing_nda(self) -> None:
        b = make_clean_iso27k_bundle()
        b["people_controls"]["signed_nda_pct"] = 96.0
        self.assertIn("ISO27K-009", self._rule_ids(b))

    def test_056_iso27k_010_badge_review_overdue(self) -> None:
        b = make_clean_iso27k_bundle()
        b["physical_controls"]["last_badge_log_review_at"] = "2026-01-01T00:00:00Z"
        self.assertIn("ISO27K-010", self._rule_ids(b))

    def test_057_iso27k_010_cloud_inherited_missing_attestation(self) -> None:
        b = make_clean_iso27k_bundle()
        b["physical_controls"] = {
            "cloud_inherited_only": True,
            "datacenter_attestations_current": False,
        }
        self.assertIn("ISO27K-010", self._rule_ids(b))

    def test_058_iso27k_010_cloud_inherited_with_attestation_passes(self) -> None:
        b = make_clean_iso27k_bundle()
        b["physical_controls"] = {
            "cloud_inherited_only": True,
            "datacenter_attestations_current": True,
        }
        self.assertNotIn("ISO27K-010", self._rule_ids(b))

    def test_059_iso27k_011_short_password_policy(self) -> None:
        b = make_clean_iso27k_bundle()
        b["technological_controls"]["authentication"]["min_password_length"] = 8
        self.assertIn("ISO27K-011", self._rule_ids(b))

    def test_060_iso27k_012_kev_overdue(self) -> None:
        b = make_clean_iso27k_bundle()
        b["technological_controls"]["vulnerability_and_malware"]["cisa_kev_overdue"] = 2
        self.assertIn("ISO27K-012", self._rule_ids(b))

    def test_061_iso27k_013_unapproved_config_drift(self) -> None:
        b = make_clean_iso27k_bundle()
        b["technological_controls"]["configuration_management"]["unapproved_drift_items"] = 3
        self.assertIn("ISO27K-013", self._rule_ids(b))

    def test_062_iso27k_014_dlp_disabled(self) -> None:
        b = make_clean_iso27k_bundle()
        b["technological_controls"]["dlp"]["dlp_enforced"] = False
        self.assertIn("ISO27K-014", self._rule_ids(b))

    def test_063_iso27k_015_worm_disabled(self) -> None:
        b = make_clean_iso27k_bundle()
        b["technological_controls"]["logging"]["worm_immutability_enabled"] = False
        self.assertIn("ISO27K-015", self._rule_ids(b))

    def test_064_iso27k_016_clock_skew_excessive(self) -> None:
        b = make_clean_iso27k_bundle()
        b["technological_controls"]["clock_sync"]["max_clock_skew_ms"] = 1250.0
        self.assertIn("ISO27K-016", self._rule_ids(b))

    def test_065_iso27k_017_forbidden_crypto_md5_sha1(self) -> None:
        b = make_clean_iso27k_bundle()
        b["technological_controls"]["cryptography"]["detected_algorithms"].append("SHA-1")
        self.assertIn("ISO27K-017", self._rule_ids(b))

    def test_066_iso27k_018_secret_scanning_non_blocking(self) -> None:
        b = make_clean_iso27k_bundle()
        b["technological_controls"]["sdlc"]["secret_scanning_blocking"] = False
        self.assertIn("ISO27K-018", self._rule_ids(b))

    def test_067_iso27k_019_prod_pii_in_nonprod(self) -> None:
        b = make_clean_iso27k_bundle()
        b["technological_controls"]["environment_separation"]["prod_pii_in_nonprod"] = True
        self.assertIn("ISO27K-019", self._rule_ids(b))

    def test_068_iso27k_020_internal_audit_overdue(self) -> None:
        b = make_clean_iso27k_bundle()
        b["isms_governance"]["last_internal_audit_at"] = "2024-11-01T00:00:00Z"
        self.assertIn("ISO27K-020", self._rule_ids(b))

    def test_069_iso27k_020_overdue_capa(self) -> None:
        b = make_clean_iso27k_bundle()
        b["isms_governance"]["overdue_capa_count"] = 2
        self.assertIn("ISO27K-020", self._rule_ids(b))


class TestSarifAndEvidenceChainRules(unittest.TestCase):
    def setUp(self) -> None:
        self.agg = SarifComplianceAggregator(reference_time=REF_TIME)

    def test_070_clean_sarif_zero_findings(self) -> None:
        res, findings = self.agg.aggregate_sarif_documents([("semgrep.sarif", make_clean_sarif_doc())])
        self.assertEqual(len(res), 1)
        self.assertEqual(findings, [])

    def test_071_evd_001_invalid_sarif_version(self) -> None:
        bad = {"version": "1.0.0", "runs": []}
        _, findings = self.agg.aggregate_sarif_documents([("bad.sarif", bad)])
        self.assertIn("EVD-001", {f.rule_id for f in findings})

    def test_072_evd_002_missing_tool_driver_version(self) -> None:
        doc = make_clean_sarif_doc()
        doc["runs"][0]["tool"]["driver"]["version"] = ""
        _, findings = self.agg.aggregate_sarif_documents([("missing_ver.sarif", doc)])
        self.assertIn("EVD-002", {f.rule_id for f in findings})

    def test_073_evd_003_open_high_critical_finding(self) -> None:
        doc = make_clean_sarif_doc()
        doc["runs"][0]["results"][0]["level"] = "error"
        doc["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"] = "9.2"
        res, findings = self.agg.aggregate_sarif_documents([("crit.sarif", doc)])
        self.assertEqual(res[0].severity, "CRITICAL")
        self.assertIn("EVD-003", {f.rule_id for f in findings})

    def test_074_evd_004_unmapped_finding_triggers(self) -> None:
        doc = make_clean_sarif_doc()
        doc["runs"][0]["tool"]["driver"]["rules"][0]["id"] = "CUSTOM-XYZ-99"
        doc["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["tags"] = []
        doc["runs"][0]["results"][0]["ruleId"] = "CUSTOM-XYZ-99"
        doc["runs"][0]["results"][0]["message"]["text"] = "Generic lint check"
        _, findings = self.agg.aggregate_sarif_documents([("unmapped.sarif", doc)])
        self.assertIn("EVD-004", {f.rule_id for f in findings})

    def test_075_evd_005_missing_partial_fingerprint(self) -> None:
        doc = make_clean_sarif_doc()
        del doc["runs"][0]["results"][0]["partialFingerprints"]
        res, findings = self.agg.aggregate_sarif_documents([("nofp.sarif", doc)])
        self.assertEqual(len(res), 1)
        self.assertEqual(len(res[0].fingerprint), 24)
        self.assertIn("EVD-005", {f.rule_id for f in findings})

    def test_076_evd_006_suppressed_without_justification(self) -> None:
        doc = make_clean_sarif_doc()
        doc["runs"][0]["results"][0]["suppressions"] = [{"kind": "inSource", "justification": "ok"}]
        _, findings = self.agg.aggregate_sarif_documents([("bad_sup.sarif", doc)])
        self.assertIn("EVD-006", {f.rule_id for f in findings})

    def test_077_suppressed_critical_with_justification_avoids_evd_003_and_006(self) -> None:
        doc = make_clean_sarif_doc()
        doc["runs"][0]["results"][0]["level"] = "error"
        doc["runs"][0]["results"][0]["suppressions"] = [
            {"kind": "external", "justification": "Compensating WAF rule approved by CISO-2026-04"}
        ]
        _, findings = self.agg.aggregate_sarif_documents([("ok_sup.sarif", doc)])
        ids = {f.rule_id for f in findings}
        self.assertNotIn("EVD-003", ids)
        self.assertNotIn("EVD-006", ids)

    def test_078_multi_scanner_deduplication_merges_tools_and_escalates_severity(self) -> None:
        doc1 = make_clean_sarif_doc(tool_name="Trivy", fp="shared-fp-42")
        doc2 = make_clean_sarif_doc(tool_name="CodeQL", fp="shared-fp-42")
        doc2["runs"][0]["results"][0]["level"] = "warning"
        doc2["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"] = "5.5"
        res, _ = self.agg.aggregate_sarif_documents([("trivy.sarif", doc1), ("codeql.sarif", doc2)])
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0].source_tools, ("CodeQL", "Trivy"))
        self.assertEqual(res[0].severity, "MEDIUM")

    def test_079_bidirectional_crosswalk_expansion(self) -> None:
        soc2_out, iso_out = map_controls_bidirectional({"CC6.1"}, set())
        self.assertIn("A.8.5", iso_out)
        self.assertIn("A.5.15", iso_out)
        self.assertIn("CC6.1", soc2_out)

    def test_080_normalize_sarif_severity_levels(self) -> None:
        self.assertEqual(normalize_sarif_severity("error", 9.8), "CRITICAL")
        self.assertEqual(normalize_sarif_severity("warning", 7.5), "HIGH")
        self.assertEqual(normalize_sarif_severity("note", 5.0), "MEDIUM")
        self.assertEqual(normalize_sarif_severity("note", 1.2), "LOW")
        self.assertEqual(normalize_sarif_severity("error", None), "HIGH")

    def _build_valid_manifest(self, tmpdir: pathlib.Path, hmac_key: str = "secret-k1") -> dict:
        art1 = tmpdir / "cc6_mfa.json"
        art2 = tmpdir / "cc8_prs.json"
        art1.write_text('{"mfa": 100}', encoding="utf-8")
        art2.write_text('{"self_approved": 0}', encoding="utf-8")
        raw_entries = [
            {
                "entry_id": "ev-001",
                "control_id": "CC6.1",
                "artifact_path": "cc6_mfa.json",
                "sha256": compute_file_sha256(art1),
                "collected_at": "2026-05-20T00:00:00Z",
                "max_age_days": 90,
                "collector_id": "github-actions-ccm",
                "source_system": "Okta-API",
                "environment": "production",
            },
            {
                "entry_id": "ev-002",
                "control_id": "CC8.1",
                "artifact_path": "cc8_prs.json",
                "sha256": compute_file_sha256(art2),
                "collected_at": "2026-06-10T00:00:00Z",
                "max_age_days": 90,
                "collector_id": "github-actions-ccm",
                "source_system": "GitHub-API",
                "environment": "production",
            },
        ]
        chained = build_signed_evidence_chain(raw_entries, hmac_key=hmac_key)
        return {
            "observation_window": {
                "start_at": "2026-05-01T00:00:00Z",
                "end_at": "2026-06-15T00:00:00Z",
                "max_gap_days": 30,
            },
            "baseline_snapshot": {"mfa_enforced": True, "worm_logs": True},
            "current_snapshot": {"mfa_enforced": True, "worm_logs": True},
            "entries": chained,
        }

    def test_081_valid_signed_evidence_chain_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            manifest = self._build_valid_manifest(p, hmac_key="audit-key")
            findings = self.agg.verify_evidence_manifest(manifest, base_dir=p, hmac_key="audit-key")
            self.assertEqual(findings, [])

    def test_082_evd_007_missing_sha256_in_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            manifest = self._build_valid_manifest(p)
            manifest["entries"][0]["sha256"] = "not-a-valid-sha256"
            findings = self.agg.verify_evidence_manifest(manifest, base_dir=p)
            self.assertIn("EVD-007", {f.rule_id for f in findings})

    def test_083_evd_008_file_tampering_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            manifest = self._build_valid_manifest(p)
            (p / "cc6_mfa.json").write_text('{"mfa": 42}', encoding="utf-8")
            findings = self.agg.verify_evidence_manifest(manifest, base_dir=p)
            self.assertIn("EVD-008", {f.rule_id for f in findings})

    def test_084_evd_008_missing_artifact_file_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            manifest = self._build_valid_manifest(p)
            (p / "cc8_prs.json").unlink()
            findings = self.agg.verify_evidence_manifest(manifest, base_dir=p)
            self.assertIn("EVD-008", {f.rule_id for f in findings})

    def test_085_evd_009_hash_chain_tampering_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            manifest = self._build_valid_manifest(p)
            manifest["entries"][1]["prev_hash"] = "f" * 64
            findings = self.agg.verify_evidence_manifest(manifest, base_dir=p)
            self.assertIn("EVD-009", {f.rule_id for f in findings})

    def test_086_evd_010_hmac_wrong_key_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            manifest = self._build_valid_manifest(p, hmac_key="real-key")
            findings = self.agg.verify_evidence_manifest(manifest, base_dir=p, hmac_key="wrong-key")
            self.assertIn("EVD-010", {f.rule_id for f in findings})

    def test_087_evd_011_evidence_freshness_ttl_expired(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            manifest = self._build_valid_manifest(p)
            manifest["entries"][0]["max_age_days"] = 5
            findings = self.agg.verify_evidence_manifest(manifest, base_dir=p)
            self.assertIn("EVD-011", {f.rule_id for f in findings})

    def test_088_evd_012_future_dated_timestamp_anomaly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            manifest = self._build_valid_manifest(p)
            manifest["entries"][0]["collected_at"] = "2026-06-20T00:00:00Z"
            findings = self.agg.verify_evidence_manifest(manifest, base_dir=p)
            self.assertIn("EVD-012", {f.rule_id for f in findings})

    def test_089_evd_013_missing_collector_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            manifest = self._build_valid_manifest(p)
            manifest["entries"][0]["source_system"] = ""
            findings = self.agg.verify_evidence_manifest(manifest, base_dir=p)
            self.assertIn("EVD-013", {f.rule_id for f in findings})

    def test_090_evd_014_observation_window_blind_spot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            manifest = self._build_valid_manifest(p)
            manifest["observation_window"]["start_at"] = "2026-01-01T00:00:00Z"
            findings = self.agg.verify_evidence_manifest(manifest, base_dir=p)
            self.assertIn("EVD-014", {f.rule_id for f in findings})

    def test_091_evd_015_baseline_drift_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            manifest = self._build_valid_manifest(p)
            manifest["current_snapshot"]["worm_logs"] = False
            findings = self.agg.verify_evidence_manifest(manifest, base_dir=p)
            self.assertIn("EVD-015", {f.rule_id for f in findings})


class TestCrossStandardAndUnifiedCLI(unittest.TestCase):
    def test_092_cmpcross_001_iam_collapse_cascade(self) -> None:
        s = make_clean_soc2_bundle()
        i = make_clean_iso27k_bundle()
        s["logical_access"]["mfa_coverage_pct"] = 70.0
        i["technological_controls"]["authentication"]["mfa_enforced_all_users"] = False
        summary = run_unified_compliance_audit(s, i, reference_time=REF_TIME)
        self.assertIn("CMPCROSS-001", {f.rule_id for f in summary.findings})

    def test_093_cmpcross_002_change_sdlc_cascade(self) -> None:
        s = make_clean_soc2_bundle()
        i = make_clean_iso27k_bundle()
        s["change_management"]["self_approved_prs"] = 1
        i["technological_controls"]["sdlc"]["sast_repo_coverage_pct"] = 50.0
        summary = run_unified_compliance_audit(s, i, reference_time=REF_TIME)
        self.assertIn("CMPCROSS-002", {f.rule_id for f in summary.findings})

    def test_094_cmpcross_003_logging_forensic_cascade(self) -> None:
        s = make_clean_soc2_bundle()
        i = make_clean_iso27k_bundle()
        s["logging_monitoring"]["log_retention_days"] = 30
        i["technological_controls"]["logging"]["worm_immutability_enabled"] = False
        summary = run_unified_compliance_audit(s, i, reference_time=REF_TIME)
        self.assertIn("CMPCROSS-003", {f.rule_id for f in summary.findings})

    def test_095_cmpcross_004_crypto_confidentiality_cascade(self) -> None:
        s = make_clean_soc2_bundle()
        i = make_clean_iso27k_bundle()
        s["cryptography"]["min_tls_version"] = "1.0"
        i["technological_controls"]["cryptography"]["detected_algorithms"].append("MD5")
        summary = run_unified_compliance_audit(s, i, reference_time=REF_TIME)
        self.assertIn("CMPCROSS-004", {f.rule_id for f in summary.findings})

    def test_096_cmpcross_005_resilience_vuln_cascade(self) -> None:
        s = make_clean_soc2_bundle()
        i = make_clean_iso27k_bundle()
        s["availability"]["rto_measured_minutes"] = 240
        i["business_continuity"]["last_failover_passed"] = False
        summary = run_unified_compliance_audit(s, i, reference_time=REF_TIME)
        self.assertIn("CMPCROSS-005", {f.rule_id for f in summary.findings})

    def test_097_clean_unified_audit_scores_100_grade_A_pass(self) -> None:
        summary = run_unified_compliance_audit(
            soc2_bundle=make_clean_soc2_bundle(),
            iso27k_bundle=make_clean_iso27k_bundle(),
            sarif_documents=[("semgrep.sarif", make_clean_sarif_doc())],
            reference_time=REF_TIME,
        )
        self.assertEqual(summary.readiness_score, 100)
        self.assertEqual(summary.grade, "A")
        self.assertEqual(summary.gate_status, "PASS")
        self.assertEqual(summary.total_rules_evaluated, 60)

    def test_098_merged_sarif_export_valid_2_1_0_schema(self) -> None:
        s = make_clean_soc2_bundle()
        s["privacy"]["dsar_requests_overdue_30d"] = 1
        summary = run_unified_compliance_audit(
            soc2_bundle=s,
            iso27k_bundle=make_clean_iso27k_bundle(),
            sarif_documents=[("semgrep.sarif", make_clean_sarif_doc())],
            reference_time=REF_TIME,
        )
        sarif = export_merged_sarif(summary)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "ComplianceEvidenceGate")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 2)

    def test_099_markdown_auditor_package_rendering(self) -> None:
        s = make_clean_soc2_bundle()
        s["privacy"]["dsar_requests_overdue_30d"] = 2
        summary = run_unified_compliance_audit(s, make_clean_iso27k_bundle(), reference_time=REF_TIME)
        md = render_auditor_markdown_package(summary)
        self.assertIn("SOC 2 Type II & ISO/IEC 27001:2022 Automated Audit Readiness Package", md)
        self.assertIn("SOC2-020", md)

    def test_100_cli_end_to_end_pass_and_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            soc2_p = p / "soc2.json"
            iso_p = p / "iso.json"
            sarif_p = p / "scan.sarif"
            out_json = p / "report.json"
            out_md = p / "report.md"
            out_sarif = p / "merged.sarif"

            soc2_p.write_text(json.dumps(make_clean_soc2_bundle()), encoding="utf-8")
            iso_p.write_text(json.dumps(make_clean_iso27k_bundle()), encoding="utf-8")
            sarif_p.write_text(json.dumps(make_clean_sarif_doc()), encoding="utf-8")

            rc = cli_main(
                [
                    "--soc2",
                    str(soc2_p),
                    "--iso27k",
                    str(iso_p),
                    "--sarif",
                    str(sarif_p),
                    "--reference-time",
                    "2026-06-15T12:00:00Z",
                    "--out-json",
                    str(out_json),
                    "--out-md",
                    str(out_md),
                    "--out-sarif",
                    str(out_sarif),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_json.exists())
            self.assertTrue(out_md.exists())
            self.assertTrue(out_sarif.exists())
            parsed_json = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed_json["readiness_score"], 100)

    def test_101_cli_returns_nonzero_on_critical_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            bad_soc2 = make_clean_soc2_bundle()
            bad_soc2["logical_access"]["mfa_coverage_pct"] = 50.0
            soc2_p = p / "soc2_bad.json"
            soc2_p.write_text(json.dumps(bad_soc2), encoding="utf-8")
            rc = cli_main(
                [
                    "--soc2",
                    str(soc2_p),
                    "--reference-time",
                    "2026-06-15T12:00:00Z",
                ]
            )
            self.assertEqual(rc, 1)

    def test_102_readiness_score_warn_band_and_datetime_parser_edge_cases(self) -> None:
        self.assertIsNotNone(parse_iso_datetime("2026-06-15"))
        self.assertIsNone(parse_iso_datetime("invalid-date"))
        self.assertEqual(evaluate_cross_standard_risks([]), [])
        # Score 85 with no CRITICAL should yield Grade B and WARN
        s = make_clean_soc2_bundle()
        s["incident_response"]["last_tabletop_drill_at"] = "2024-01-01T00:00:00Z"  # MEDIUM (-5)
        s["risk_management"]["last_risk_assessment_at"] = "2024-01-01T00:00:00Z"  # MEDIUM (-5)
        s["privacy"]["dsar_requests_overdue_30d"] = 1  # MEDIUM (-5)
        findings = SOC2ControlAuditor(REF_TIME).audit(s)
        score, grade, gate = compute_readiness_score(findings, min_pass_score=80)
        self.assertEqual(score, 85)
        self.assertEqual(grade, "B")
        self.assertEqual(gate, "WARN")


if __name__ == "__main__":
    unittest.main()
