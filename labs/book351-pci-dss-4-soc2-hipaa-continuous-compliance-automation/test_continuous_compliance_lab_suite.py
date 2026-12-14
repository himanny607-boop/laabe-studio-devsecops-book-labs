#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 351 Companion Lab (Lab #128) — Comprehensive 520+ Offline Unit Test Suite
PCI-DSS 4.0, SOC2 & HIPAA Continuous Compliance Automation (Evidence-as-Code Playbook).

Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from typing import Any, Callable, Dict, List

from compliance_evidence_policy_auditor import (
    RULE_CATALOG,
    audit_compliance_policy,
    build_hardened_reference_policy,
    clone_policy,
)
from cross_framework_control_mapper import (
    CrossFrameworkControlMapper,
    EvidenceArtifactValidator,
    REQUIRED_EVIDENCE_FIELDS,
    UNIFIED_CONTROL_MATRIX,
    detect_sensitive_data,
    passes_luhn,
)
from evidence_ledger_and_release_gate import (
    ComplianceReleaseGate,
    ContinuousDriftMonitor,
    EvidenceLedgerSecurityError,
    TamperEvidentEvidenceLedger,
)


def _mut_cshp001(p: Dict[str, Any]) -> None:
    p["pci_dss"]["cde_segmentation_verified"] = False


def _mut_cshp002(p: Dict[str, Any]) -> None:
    p["pci_dss"]["sad_cvv_stored_post_auth"] = True


def _mut_cshp003(p: Dict[str, Any]) -> None:
    p["pci_dss"]["tls_versions_enabled"] = ["1.0", "1.2"]


def _mut_cshp004(p: Dict[str, Any]) -> None:
    p["pci_dss"]["tamper_detection_interval_days"] = 14


def _mut_cshp005(p: Dict[str, Any]) -> None:
    p["pci_dss"]["password_min_length"] = 8


def _mut_cshp006(p: Dict[str, Any]) -> None:
    p["pci_dss"]["audit_log_retention_days"] = 180


def _mut_cshp007(p: Dict[str, Any]) -> None:
    p["pci_dss"]["asv_scan_days_ago"] = 120


def _mut_cshp008(p: Dict[str, Any]) -> None:
    p["pci_dss"]["tra_last_reviewed_days_ago"] = 400


def _mut_cshp009(p: Dict[str, Any]) -> None:
    p["soc2"]["termination_revocation_hours"] = 12.0


def _mut_cshp010(p: Dict[str, Any]) -> None:
    p["soc2"]["incident_mtta_minutes"] = 45


def _mut_cshp011(p: Dict[str, Any]) -> None:
    p["soc2"]["direct_prod_pushes_blocked"] = False


def _mut_cshp012(p: Dict[str, Any]) -> None:
    p["soc2"]["dr_restore_drill_days_ago"] = 150


def _mut_cshp013(p: Dict[str, Any]) -> None:
    p["hipaa"]["unverified_baa_vendors"] = ["legacy-transcription-saas"]


def _mut_cshp014(p: Dict[str, Any]) -> None:
    p["hipaa"]["policy_retention_days"] = 1095


def _mut_cshp015(p: Dict[str, Any]) -> None:
    p["hipaa"]["shared_ephi_accounts"] = 2


def _mut_cshp016(p: Dict[str, Any]) -> None:
    p["hipaa"]["breach_notification_sla_days"] = 90


def _mut_cshp017(p: Dict[str, Any]) -> None:
    p["evidence_as_code"]["max_evidence_age_hours"] = 48.0


def _mut_cshp018(p: Dict[str, Any]) -> None:
    p["evidence_as_code"]["artifact_sha256"] = "not-a-valid-sha256"


RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "CSHP001": _mut_cshp001,
    "CSHP002": _mut_cshp002,
    "CSHP003": _mut_cshp003,
    "CSHP004": _mut_cshp004,
    "CSHP005": _mut_cshp005,
    "CSHP006": _mut_cshp006,
    "CSHP007": _mut_cshp007,
    "CSHP008": _mut_cshp008,
    "CSHP009": _mut_cshp009,
    "CSHP010": _mut_cshp010,
    "CSHP011": _mut_cshp011,
    "CSHP012": _mut_cshp012,
    "CSHP013": _mut_cshp013,
    "CSHP014": _mut_cshp014,
    "CSHP015": _mut_cshp015,
    "CSHP016": _mut_cshp016,
    "CSHP017": _mut_cshp017,
    "CSHP018": _mut_cshp018,
}

# Secondary independent failure modes for every rule (36 more deterministic checks)
ALT_MUTATIONS: List[tuple[str, str, Callable[[Dict[str, Any]], None]]] = [
    ("CSHP001", "default_deny_off", lambda p: p["pci_dss"].__setitem__("default_deny_firewall", False)),
    ("CSHP001", "default_creds_on", lambda p: p["pci_dss"].__setitem__("default_credentials_present", True)),
    ("CSHP001", "egress_allowlist_off", lambda p: p["pci_dss"].__setitem__("egress_allowlist_enforced", False)),
    ("CSHP002", "pan_unencrypted", lambda p: p["pci_dss"].__setitem__("pan_encrypted_or_tokenized", False)),
    ("CSHP002", "kms_rotation_overdue", lambda p: p["pci_dss"].__setitem__("kms_key_rotation_days", 400)),
    ("CSHP003", "weak_ciphers_on", lambda p: p["pci_dss"].__setitem__("weak_ciphers_enabled", True)),
    ("CSHP003", "hsts_short", lambda p: p["pci_dss"].__setitem__("hsts_max_age_seconds", 3600)),
    ("CSHP003", "tls_empty", lambda p: p["pci_dss"].__setitem__("tls_versions_enabled", [])),
    ("CSHP004", "scripts_unauth", lambda p: p["pci_dss"].__setitem__("payment_page_scripts_authorized", False)),
    ("CSHP004", "csp_sri_off", lambda p: p["pci_dss"].__setitem__("csp_sri_enforced", False)),
    ("CSHP004", "anti_malware_off", lambda p: p["pci_dss"].__setitem__("anti_malware_active", False)),
    ("CSHP005", "cde_mfa_off", lambda p: p["pci_dss"].__setitem__("cde_mfa_enforced", False)),
    ("CSHP005", "phish_mfa_off", lambda p: p["pci_dss"].__setitem__("phishing_resistant_mfa", False)),
    ("CSHP005", "idle_timeout_high", lambda p: p["pci_dss"].__setitem__("idle_session_timeout_minutes", 30)),
    ("CSHP005", "rbac_off", lambda p: p["pci_dss"].__setitem__("least_privilege_rbac", False)),
    ("CSHP006", "logs_mutable", lambda p: p["pci_dss"].__setitem__("immutable_audit_logs", False)),
    ("CSHP006", "online_days_short", lambda p: p["pci_dss"].__setitem__("audit_log_online_days", 30)),
    ("CSHP006", "ntp_unauth", lambda p: p["pci_dss"].__setitem__("ntp_time_sync_authenticated", False)),
    ("CSHP006", "daily_review_off", lambda p: p["pci_dss"].__setitem__("daily_automated_log_review", False)),
    ("CSHP007", "asv_failing", lambda p: p["pci_dss"].__setitem__("asv_scan_passing", False)),
    ("CSHP007", "pentest_overdue", lambda p: p["pci_dss"].__setitem__("pentest_days_ago", 400)),
    ("CSHP007", "seg_test_overdue", lambda p: p["pci_dss"].__setitem__("segmentation_test_days_ago", 210)),
    ("CSHP008", "tpsp_outdated", lambda p: p["pci_dss"].__setitem__("tpsp_responsibility_matrix_current", False)),
    ("CSHP008", "ir_drill_overdue", lambda p: p["pci_dss"].__setitem__("ir_tabletop_days_ago", 410)),
    ("CSHP009", "sso_off", lambda p: p["soc2"].__setitem__("sso_enforced", False)),
    ("CSHP009", "access_review_overdue", lambda p: p["soc2"].__setitem__("access_review_days_ago", 120)),
    ("CSHP010", "siem_cov_low", lambda p: p["soc2"].__setitem__("siem_coverage_ratio", 0.85)),
    ("CSHP010", "siem_24x7_off", lambda p: p["soc2"].__setitem__("siem_alerting_24x7", False)),
    ("CSHP011", "peer_review_off", lambda p: p["soc2"].__setitem__("peer_review_required", False)),
    ("CSHP011", "signed_commits_off", lambda p: p["soc2"].__setitem__("signed_commits_required", False)),
    ("CSHP011", "ci_gates_off", lambda p: p["soc2"].__setitem__("ci_security_gates_enforced", False)),
    ("CSHP012", "backups_single_az", lambda p: p["soc2"].__setitem__("multi_az_encrypted_backups", False)),
    ("CSHP012", "rto_breach", lambda p: p["soc2"].__setitem__("rto_minutes", 120)),
    ("CSHP012", "rpo_breach", lambda p: p["soc2"].__setitem__("rpo_minutes", 30)),
    ("CSHP013", "sra_overdue", lambda p: p["hipaa"].__setitem__("sra_days_ago", 400)),
    ("CSHP013", "training_low", lambda p: p["hipaa"].__setitem__("workforce_training_ratio", 0.91)),
    ("CSHP013", "sanction_off", lambda p: p["hipaa"].__setitem__("sanction_policy_active", False)),
    ("CSHP014", "fde_incomplete", lambda p: p["hipaa"].__setitem__("workstation_fde_ratio", 0.95)),
    ("CSHP014", "disposal_unverified", lambda p: p["hipaa"].__setitem__("nist_800_88_disposal_verified", False)),
    ("CSHP015", "unique_ids_off", lambda p: p["hipaa"].__setitem__("unique_user_ids_enforced", False)),
    ("CSHP015", "ephi_rest_unenc", lambda p: p["hipaa"].__setitem__("ephi_encrypted_at_rest", False)),
    ("CSHP015", "ephi_transit_unenc", lambda p: p["hipaa"].__setitem__("ephi_encrypted_in_transit", False)),
    ("CSHP015", "break_glass_unaudited", lambda p: p["hipaa"].__setitem__("break_glass_audited", False)),
    ("CSHP015", "ephi_logoff_high", lambda p: p["hipaa"].__setitem__("ephi_auto_logoff_minutes", 45)),
    ("CSHP016", "forensic_hold_off", lambda p: p["hipaa"].__setitem__("forensic_log_hold_enabled", False)),
    ("CSHP017", "automation_low", lambda p: p["evidence_as_code"].__setitem__("automated_collection_ratio", 0.60)),
    ("CSHP017", "orphaned_controls", lambda p: p["evidence_as_code"].__setitem__("orphaned_controls_count", 3)),
    ("CSHP018", "unsigned_attestation", lambda p: p["evidence_as_code"].__setitem__("attestation_signed", False)),
    ("CSHP018", "raw_sensitive_flag", lambda p: p["evidence_as_code"].__setitem__("raw_sensitive_data_detected", True)),
]


class TestBaselineAndSarif(unittest.TestCase):
    def test_hardened_reference_policy_passes_with_score_100(self) -> None:
        report = audit_compliance_policy(build_hardened_reference_policy())
        self.assertTrue(report["passed"])
        self.assertEqual(report["finding_count"], 0)
        self.assertEqual(report["compliance_score"], 100)
        self.assertEqual(report["total_rules"], 18)

    def test_sarif_210_structure_clean(self) -> None:
        report = audit_compliance_policy(build_hardened_reference_policy())
        sarif = report["sarif"]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(len(sarif["runs"][0]["results"]), 0)

    def test_all_18_mutations_combined_triggers_all_rules(self) -> None:
        pol = build_hardened_reference_policy()
        for fn in RULE_MUTATIONS.values():
            fn(pol)
        report = audit_compliance_policy(pol)
        self.assertFalse(report["passed"])
        self.assertEqual(report["finding_count"], 18)
        self.assertEqual(report["compliance_score"], 0)
        self.assertEqual(len(report["sarif"]["runs"][0]["results"]), 18)

    def test_exact_boundary_values_pass(self) -> None:
        pol = build_hardened_reference_policy()
        pol["pci_dss"]["kms_key_rotation_days"] = 365
        pol["pci_dss"]["hsts_max_age_seconds"] = 15552000
        pol["pci_dss"]["tamper_detection_interval_days"] = 7
        pol["pci_dss"]["password_min_length"] = 12
        pol["pci_dss"]["idle_session_timeout_minutes"] = 15
        pol["pci_dss"]["audit_log_retention_days"] = 365
        pol["pci_dss"]["audit_log_online_days"] = 90
        pol["pci_dss"]["asv_scan_days_ago"] = 90
        pol["pci_dss"]["pentest_days_ago"] = 365
        pol["pci_dss"]["segmentation_test_days_ago"] = 180
        pol["pci_dss"]["tra_last_reviewed_days_ago"] = 365
        pol["pci_dss"]["ir_tabletop_days_ago"] = 365
        pol["soc2"]["access_review_days_ago"] = 90
        pol["soc2"]["termination_revocation_hours"] = 4.0
        pol["soc2"]["siem_coverage_ratio"] = 0.98
        pol["soc2"]["incident_mtta_minutes"] = 15
        pol["soc2"]["rto_minutes"] = 60
        pol["soc2"]["rpo_minutes"] = 15
        pol["soc2"]["dr_restore_drill_days_ago"] = 90
        pol["hipaa"]["sra_days_ago"] = 365
        pol["hipaa"]["workforce_training_ratio"] = 0.98
        pol["hipaa"]["workstation_fde_ratio"] = 1.0
        pol["hipaa"]["policy_retention_days"] = 2190
        pol["hipaa"]["ephi_auto_logoff_minutes"] = 15
        pol["hipaa"]["breach_notification_sla_days"] = 60
        pol["evidence_as_code"]["automated_collection_ratio"] = 0.85
        pol["evidence_as_code"]["max_evidence_age_hours"] = 24.0
        report = audit_compliance_policy(pol)
        self.assertTrue(report["passed"], f"Boundary failed: {report['findings']}")


class TestSingleRuleMutations(unittest.TestCase):
    pass


def _make_single_test(rule_id: str, mutator: Callable[[Dict[str, Any]], None]) -> Callable[[unittest.TestCase], None]:
    def test_fn(self: unittest.TestCase) -> None:
        pol = build_hardened_reference_policy()
        mutator(pol)
        report = audit_compliance_policy(pol)
        self.assertFalse(report["passed"])
        self.assertEqual([f["rule_id"] for f in report["findings"]], [rule_id])
        self.assertEqual(report["sarif"]["runs"][0]["results"][0]["ruleId"], rule_id)
    return test_fn


for _rid, _mut in RULE_MUTATIONS.items():
    setattr(TestSingleRuleMutations, f"test_single_mutation_{_rid.lower()}", _make_single_test(_rid, _mut))


class TestAlternateSubruleMutations(unittest.TestCase):
    pass


for _idx, (_rid, _label, _mut) in enumerate(ALT_MUTATIONS, start=1):
    setattr(
        TestAlternateSubruleMutations,
        f"test_alt_{_idx:02d}_{_rid.lower()}_{_label}",
        _make_single_test(_rid, _mut),
    )


class TestPairwiseRuleCombinations(unittest.TestCase):
    """Exhaustive C(18, 2) = 153 pairwise independent mutation interactions."""
    pass


def _make_pair_test(r1: str, r2: str) -> Callable[[unittest.TestCase], None]:
    def test_fn(self: unittest.TestCase) -> None:
        pol = build_hardened_reference_policy()
        RULE_MUTATIONS[r1](pol)
        RULE_MUTATIONS[r2](pol)
        report = audit_compliance_policy(pol)
        self.assertFalse(report["passed"])
        found_ids = sorted(f["rule_id"] for f in report["findings"])
        self.assertEqual(found_ids, sorted([r1, r2]))
        self.assertEqual(len(report["sarif"]["runs"][0]["results"]), 2)
    return test_fn


for _r1, _r2 in itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2):
    setattr(
        TestPairwiseRuleCombinations,
        f"test_pair_{_r1.lower()}_{_r2.lower()}",
        _make_pair_test(_r1, _r2),
    )


class TestTripleRuleSampling(unittest.TestCase):
    """120 deterministic cross-framework 3-rule combinations across PCI + SOC2 + HIPAA."""
    pass


def _make_triple_test(r1: str, r2: str, r3: str) -> Callable[[unittest.TestCase], None]:
    def test_fn(self: unittest.TestCase) -> None:
        pol = build_hardened_reference_policy()
        RULE_MUTATIONS[r1](pol)
        RULE_MUTATIONS[r2](pol)
        RULE_MUTATIONS[r3](pol)
        report = audit_compliance_policy(pol)
        self.assertEqual(sorted(f["rule_id"] for f in report["findings"]), sorted([r1, r2, r3]))
    return test_fn


_pci_rules = [f"CSHP00{i}" for i in range(1, 9)]
_soc2_rules = ["CSHP009", "CSHP010", "CSHP011", "CSHP012"]
_hipaa_eac_rules = ["CSHP013", "CSHP014", "CSHP015", "CSHP016", "CSHP017", "CSHP018"]
_triple_idx = 0
for _p in _pci_rules[:5]:
    for _s in _soc2_rules:
        for _h in _hipaa_eac_rules:
            _triple_idx += 1
            setattr(
                TestTripleRuleSampling,
                f"test_triple_{_triple_idx:03d}_{_p.lower()}_{_s.lower()}_{_h.lower()}",
                _make_triple_test(_p, _s, _h),
            )


class TestCrossFrameworkMapperAndScope(unittest.TestCase):
    def setUp(self) -> None:
        self.mapper = CrossFrameworkControlMapper()

    def test_deduplication_metrics_over_70_percent_effort_reduction(self) -> None:
        m = self.mapper.calculate_deduplication_metrics()
        self.assertEqual(m["unified_control_count"], 10)
        self.assertGreaterEqual(m["total_framework_mappings"], 40)
        self.assertGreater(m["collection_effort_reduction_ratio"], 0.70)

    def test_full_coverage_audit_ready(self) -> None:
        all_ids = [c.unified_id for c in UNIFIED_CONTROL_MATRIX]
        gap = self.mapper.analyze_coverage_gaps(all_ids)
        self.assertTrue(gap["audit_ready"])
        self.assertEqual(gap["coverage_ratio"], 1.0)
        self.assertEqual(gap["missing_unified_ids"], [])

    def test_unknown_control_raises_key_error(self) -> None:
        with self.assertRaises(KeyError):
            self.mapper.get_control("UCF-999")

    def test_scope_reduction_tokenization_and_segmentation(self) -> None:
        services = [
            {"name": "vault-tokenizer", "handles_pan": True, "tokenized_only": False, "handles_ephi": False, "network_segmented": True},
            {"name": "checkout-bff", "handles_pan": True, "tokenized_only": True, "handles_ephi": False, "network_segmented": True},
            {"name": "ehr-api", "handles_pan": False, "tokenized_only": False, "handles_ephi": True, "network_segmented": True},
            {"name": "patient-billing-bridge", "handles_pan": True, "tokenized_only": False, "handles_ephi": True, "network_segmented": True},
            {"name": "marketing-cms", "handles_pan": False, "tokenized_only": False, "handles_ephi": False, "network_segmented": True},
            {"name": "analytics-lake", "handles_pan": False, "tokenized_only": False, "handles_ephi": False, "network_segmented": True},
        ]
        res = self.mapper.analyze_scope_reduction(services)
        self.assertEqual(res["total_services"], 6)
        self.assertEqual(res["out_of_scope_count"], 3)
        self.assertEqual(res["scope_reduction_ratio"], 0.5)
        self.assertEqual(res["dual_pci_hipaa"], ["patient-billing-bridge"])


class TestUnifiedControlGapPermutations(unittest.TestCase):
    """Per-control single drop (10) + pairwise drop (45) = 55 deterministic crosswalk tests."""
    pass


def _make_gap_test(drop_ids: tuple[str, ...]) -> Callable[[unittest.TestCase], None]:
    def test_fn(self: unittest.TestCase) -> None:
        mapper = CrossFrameworkControlMapper()
        remaining = [c.unified_id for c in UNIFIED_CONTROL_MATRIX if c.unified_id not in drop_ids]
        gap = mapper.analyze_coverage_gaps(remaining)
        self.assertFalse(gap["audit_ready"])
        self.assertEqual(sorted(gap["missing_unified_ids"]), sorted(drop_ids))
        self.assertGreater(len(gap["impacted_pci_refs"]), 0)
        self.assertGreater(len(gap["impacted_soc2_refs"]), 0)
        self.assertGreater(len(gap["impacted_hipaa_refs"]), 0)
    return test_fn


_all_ucf = [c.unified_id for c in UNIFIED_CONTROL_MATRIX]
for _u in _all_ucf:
    setattr(TestUnifiedControlGapPermutations, f"test_drop_single_{_u.lower().replace('-', '_')}", _make_gap_test((_u,)))
for _u1, _u2 in itertools.combinations(_all_ucf, 2):
    setattr(
        TestUnifiedControlGapPermutations,
        f"test_drop_pair_{_u1.lower().replace('-', '_')}_{_u2.lower().replace('-', '_')}",
        _make_gap_test((_u1, _u2)),
    )


class TestEvidenceValidatorAndSensitiveData(unittest.TestCase):
    def setUp(self) -> None:
        self.validator = EvidenceArtifactValidator()
        self.now = 1800000000
        self.valid_artifact = {
            "evidence_id": "ev-2027-0001",
            "unified_control_id": "UCF-03",
            "collector_source": "kms_hsm_policy_collector",
            "collected_at_epoch": self.now - 3600,
            "ttl_hours": 24,
            "artifact_sha256": EvidenceArtifactValidator.compute_canonical_sha256({"kms": "ok"}),
            "status": "pass",
            "summary": "All production KMS keys rotated within 180 days.",
        }

    def test_valid_evidence_passes(self) -> None:
        res = self.validator.validate(self.valid_artifact, self.now)
        self.assertTrue(res["valid"])
        self.assertEqual(res["age_hours"], 1.0)

    def test_stale_evidence_rejected(self) -> None:
        art = dict(self.valid_artifact)
        art["collected_at_epoch"] = self.now - 30 * 3600
        res = self.validator.validate(art, self.now)
        self.assertFalse(res["valid"])
        self.assertIn("STALE_EVIDENCE", res["errors"])

    def test_future_timestamp_skew_rejected(self) -> None:
        art = dict(self.valid_artifact)
        art["collected_at_epoch"] = self.now + 7200
        res = self.validator.validate(art, self.now)
        self.assertFalse(res["valid"])
        self.assertIn("FUTURE_TIMESTAMP_SKEW", res["errors"])

    def test_luhn_validator_known_vectors(self) -> None:
        self.assertTrue(passes_luhn("4111111111111111"))
        self.assertTrue(passes_luhn("4242424242424242"))
        self.assertFalse(passes_luhn("4111111111111112"))
        self.assertFalse(passes_luhn("12345"))

    def test_raw_pan_rejected_in_evidence(self) -> None:
        art = dict(self.valid_artifact)
        art["summary"] = "Card test 4111-1111-1111-1111 leaked in log"
        res = self.validator.validate(art, self.now)
        self.assertFalse(res["valid"])
        self.assertIn("SENSITIVE_DATA_LEAK:RAW_PAN_LUHN", res["errors"])

    def test_raw_ssn_rejected_in_evidence(self) -> None:
        art = dict(self.valid_artifact)
        art["summary"] = "Patient SSN 123-45-6789 accidentally captured"
        res = self.validator.validate(art, self.now)
        self.assertFalse(res["valid"])
        self.assertIn("SENSITIVE_DATA_LEAK:RAW_SSN", res["errors"])

    def test_raw_aws_key_rejected_in_evidence(self) -> None:
        art = dict(self.valid_artifact)
        art["summary"] = "Found AKIAIOSFODNN7EXAMPLE in terraform state"
        res = self.validator.validate(art, self.now)
        self.assertFalse(res["valid"])
        self.assertIn("SENSITIVE_DATA_LEAK:RAW_SECRET_CREDENTIAL", res["errors"])

    def test_invalid_status_and_sha256_rejected(self) -> None:
        art = dict(self.valid_artifact)
        art["status"] = "unknown"
        art["artifact_sha256"] = "xyz"
        res = self.validator.validate(art, self.now)
        self.assertFalse(res["valid"])
        self.assertIn("INVALID_STATUS", res["errors"])
        self.assertIn("INVALID_SHA256_FORMAT", res["errors"])


for _req_field in REQUIRED_EVIDENCE_FIELDS:
    def _make_missing_field_test(fld: str) -> Callable[[unittest.TestCase], None]:
        def test_fn(self: TestEvidenceValidatorAndSensitiveData) -> None:
            art = dict(self.valid_artifact)
            del art[fld]
            res = self.validator.validate(art, self.now)
            self.assertFalse(res["valid"])
            self.assertIn(f"MISSING_FIELD:{fld}", res["errors"])
        return test_fn
    setattr(TestEvidenceValidatorAndSensitiveData, f"test_missing_required_{_req_field}", _make_missing_field_test(_req_field))


class TestTamperEvidentLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "laabe-studio-2027-hmac-compliance-secret-key"
        self.ledger = TamperEvidentEvidenceLedger(self.secret)
        self.clean_drift = {
            "public_s3_buckets_in_cde": 0,
            "unencrypted_ephi_volumes": 0,
            "mfa_disabled_privileged_users": 0,
            "unauthorized_payment_scripts": 0,
            "oldest_evidence_hours": 4.0,
            "siem_ingest_lag_minutes": 3,
            "expiring_tls_cert_days": 65,
        }

    def _populate_ledger(self, count: int = 5) -> None:
        for i in range(count):
            self.ledger.append(
                timestamp_epoch=1800000000 + i * 60,
                unified_control_id=f"UCF-{(i % 10) + 1:02d}",
                framework_tags=["PCI-DSS-4.0", "SOC2", "HIPAA"],
                collector="automated_evidence_worker",
                artifact_sha256=f"{i:064x}",
                status="pass",
                summary=f"Automated verification cycle {i} passed",
            )

    def test_short_hmac_secret_rejected(self) -> None:
        with self.assertRaises(EvidenceLedgerSecurityError):
            TamperEvidentEvidenceLedger("too-short")

    def test_chain_append_and_verify(self) -> None:
        self._populate_ledger(12)
        ver = self.ledger.verify_chain()
        self.assertTrue(ver["valid"])
        self.assertEqual(ver["entry_count"], 12)
        bundle = self.ledger.export_auditor_bundle()
        self.assertTrue(bundle["chain_verified"])
        self.assertEqual(len(bundle["entries"]), 12)

    def test_tampering_summary_breaks_hmac_chain(self) -> None:
        self._populate_ledger(6)
        self.ledger._entries[2].summary = "FORGED_PASS_AFTER_AUDIT"
        ver = self.ledger.verify_chain()
        self.assertFalse(ver["valid"])
        self.assertEqual(ver["broken_at_sequence"], 3)
        self.assertEqual(ver["reason"], "HMAC_MISMATCH")

    def test_tampering_prev_hash_breaks_chain(self) -> None:
        self._populate_ledger(4)
        self.ledger._entries[2].prev_hash = "f" * 64
        ver = self.ledger.verify_chain()
        self.assertFalse(ver["valid"])
        self.assertEqual(ver["broken_at_sequence"], 3)
        self.assertEqual(ver["reason"], "PREV_HASH_BROKEN")

    def test_non_monotonic_timestamp_rejected(self) -> None:
        self._populate_ledger(2)
        with self.assertRaises(EvidenceLedgerSecurityError):
            self.ledger.append(
                timestamp_epoch=1799999000,
                unified_control_id="UCF-01",
                framework_tags=["PCI-DSS-4.0"],
                collector="worker",
                artifact_sha256="a" * 64,
                status="pass",
                summary="Backdated entry",
            )

    def test_ledger_rejects_raw_pan_ssn_and_private_key(self) -> None:
        for bad in [
            "PAN 4242 4242 4242 4242 in dump",
            "Patient 987-65-4321 debug",
            "-----BEGIN RSA PRIVATE KEY-----",
            "ghp_1234567890abcdefghij123456",
        ]:
            with self.assertRaises(EvidenceLedgerSecurityError):
                self.ledger.append(
                    timestamp_epoch=1800001000,
                    unified_control_id="UCF-02",
                    framework_tags=["HIPAA"],
                    collector="worker",
                    artifact_sha256="b" * 64,
                    status="pass",
                    summary=bad,
                )

    def test_release_gate_allows_clean_posture(self) -> None:
        self._populate_ledger(3)
        gate = ComplianceReleaseGate()
        res = gate.evaluate_release(build_hardened_reference_policy(), self.ledger, self.clean_drift)
        self.assertEqual(res["decision"], "ALLOW")
        self.assertEqual(res["blocking_reasons"], [])

    def test_release_gate_blocks_empty_ledger(self) -> None:
        gate = ComplianceReleaseGate()
        res = gate.evaluate_release(build_hardened_reference_policy(), self.ledger, self.clean_drift)
        self.assertEqual(res["decision"], "BLOCK")
        self.assertIn("EMPTY_EVIDENCE_LEDGER", res["blocking_reasons"])

    def test_release_gate_allows_waived_warning_but_never_waives_error(self) -> None:
        self._populate_ledger(2)
        gate = ComplianceReleaseGate()
        # CSHP008 is warning -> valid waiver allows release
        pol_warn = build_hardened_reference_policy()
        _mut_cshp008(pol_warn)
        res_allow = gate.evaluate_release(
            pol_warn,
            self.ledger,
            self.clean_drift,
            waivers=[{"rule_id": "CSHP008", "expires_at_epoch": 1800099999, "approved_by": "CISO"}],
            now_epoch=1800000000,
        )
        self.assertEqual(res_allow["decision"], "ALLOW")

        # Expired waiver blocks
        res_exp = gate.evaluate_release(
            pol_warn,
            self.ledger,
            self.clean_drift,
            waivers=[{"rule_id": "CSHP008", "expires_at_epoch": 1799999000, "approved_by": "CISO"}],
            now_epoch=1800000000,
        )
        self.assertEqual(res_exp["decision"], "BLOCK")

        # CSHP002 is error -> waiver must NOT bypass it
        pol_err = build_hardened_reference_policy()
        _mut_cshp002(pol_err)
        res_err = gate.evaluate_release(
            pol_err,
            self.ledger,
            self.clean_drift,
            waivers=[{"rule_id": "CSHP002", "expires_at_epoch": 1800099999, "approved_by": "CISO"}],
            now_epoch=1800000000,
        )
        self.assertEqual(res_err["decision"], "BLOCK")


# Parameterized drift scenarios (127 combinations of the 7 drift signals!)
class TestContinuousDriftMatrix(unittest.TestCase):
    pass


_DRIFT_SIGNALS = [
    ("public_s3_buckets_in_cde", 1, "DRIFT_PUBLIC_CDE_STORAGE", True),
    ("unencrypted_ephi_volumes", 2, "DRIFT_UNENCRYPTED_EPHI", True),
    ("mfa_disabled_privileged_users", 1, "DRIFT_MFA_DISABLED", True),
    ("unauthorized_payment_scripts", 1, "DRIFT_PAYMENT_SCRIPT_TAMPER", True),
    ("oldest_evidence_hours", 36.0, "DRIFT_STALE_EVIDENCE", False),
    ("siem_ingest_lag_minutes", 30, "DRIFT_SIEM_LAG", False),
    ("expiring_tls_cert_days", 5, "DRIFT_TLS_CERT_EXPIRING", False),
]


def _make_drift_combo_test(mask: int) -> Callable[[unittest.TestCase], None]:
    def test_fn(self: unittest.TestCase) -> None:
        snap: Dict[str, Any] = {
            "public_s3_buckets_in_cde": 0,
            "unencrypted_ephi_volumes": 0,
            "mfa_disabled_privileged_users": 0,
            "unauthorized_payment_scripts": 0,
            "oldest_evidence_hours": 2.0,
            "siem_ingest_lag_minutes": 2,
            "expiring_tls_cert_days": 60,
        }
        expected_codes = []
        expected_crit = 0
        for bit, (key, bad_val, code, is_crit) in enumerate(_DRIFT_SIGNALS):
            if mask & (1 << bit):
                snap[key] = bad_val
                expected_codes.append(code)
                if is_crit:
                    expected_crit += 1
        res = ContinuousDriftMonitor().evaluate_snapshot(snap)
        self.assertEqual(res["drifted"], mask > 0)
        self.assertEqual(res["critical_count"], expected_crit)
        self.assertEqual(sorted(a["code"] for a in res["alerts"]), sorted(expected_codes))
        if expected_crit > 0:
            self.assertEqual(res["recommended_action"], "PAGE_INCIDENT_COMMANDER_AND_BLOCK")
        elif expected_codes:
            self.assertEqual(res["recommended_action"], "ALERT_COMPLIANCE_OPS")
        else:
            self.assertEqual(res["recommended_action"], "NOMINAL")
    return test_fn


for _mask in range(0, 128):
    setattr(TestContinuousDriftMatrix, f"test_drift_bitmask_{_mask:03d}", _make_drift_combo_test(_mask))


if __name__ == "__main__":
    unittest.main()
