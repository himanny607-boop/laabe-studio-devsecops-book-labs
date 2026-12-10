#!/usr/bin/env python3
"""Comprehensive Unit & Integration Test Suite for Book177 Sovereign Cloud GDPR & HIPAA Audit Suite.

Executes >= 145 deterministic unit tests covering positive & negative cases for all
45 rules (SCGDPR-001..020, HIPAA-001..020, SCHP-X01..X05), boundary conditions,
structured JSON/FHIR/HL7 parsing, compliance scoring & letter grading, OASIS SARIF 2.1.0
schema validation, Markdown executive reporting, and CLI exit-code gating.

Run cleanly without bytecode generation:
  PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_sovereign_gdpr_hipaa_suite.py
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from sovereign_gdpr_auditor import (
    AuditFinding,
    SCGDPR_RULES,
    audit_sovereign_gdpr_content,
    audit_sovereign_gdpr_file,
    sort_findings,
)
from hipaa_baa_auditor import (
    HIPAA_RULES,
    audit_hipaa_baa_content,
    audit_hipaa_baa_file,
)
from sovereign_health_gate_cli import (
    ALL_RULES,
    CROSS_LAYER_RULES,
    SARIF_SCHEMA,
    audit_content_unified,
    audit_targets,
    build_sarif_report,
    compute_compliance_score,
    correlate_cross_layer_findings,
    discover_files,
    format_rule_catalog,
    main as cli_main,
    render_markdown_report,
    should_fail_gate,
)


def _rule_ids(findings: list[AuditFinding]) -> set[str]:
    return {f.rule_id for f in findings}


class TestSCGDPRRules(unittest.TestCase):
    """Positive, negative, and boundary tests for SCGDPR-001 through SCGDPR-020."""

    # SCGDPR-001
    def test_scgdpr_001_detects_non_eea_aws_region(self) -> None:
        cfg = 'provider "aws" {\n  region = "us-east-1"\n}\n'
        self.assertIn("SCGDPR-001", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_001_allows_approved_eea_and_swiss_regions(self) -> None:
        cfg = 'region = "eu-central-2"\ngcp_region = "europe-west3"\nazure_location = "germanywestcentral"\n'
        self.assertNotIn("SCGDPR-001", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_001_detects_azure_and_gcp_us_regions(self) -> None:
        cfg = 'azure_location: eastus2\ngcp_region: us-central1\n'
        findings = audit_sovereign_gdpr_content(cfg)
        self.assertEqual(sum(1 for f in findings if f.rule_id == "SCGDPR-001"), 2)

    def test_scgdpr_001_allows_aws_european_sovereign_cloud_region(self) -> None:
        cfg = 'aws_region = "eusc-de-east-1"\n'
        self.assertNotIn("SCGDPR-001", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-002
    def test_scgdpr_002_detects_cross_border_without_scc_or_tia(self) -> None:
        cfg = "cross_border_transfer: true\nscc_version: none\ntia_status: pending\n"
        self.assertIn("SCGDPR-002", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_002_allows_cross_border_with_valid_scc_and_tia(self) -> None:
        cfg = 'cross_border_transfer: true\nscc_version: "2021/914"\ntia_status: "approved"\n'
        self.assertNotIn("SCGDPR-002", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_002_detects_json_cross_border_missing_tia(self) -> None:
        payload = json.dumps({"cross_border_transfer": True, "scc_version": "2021/914", "tia_status": "missing"})
        self.assertIn("SCGDPR-002", _rule_ids(audit_sovereign_gdpr_content(payload)))

    # SCGDPR-003
    def test_scgdpr_003_detects_missing_art48_subpoena_isolation(self) -> None:
        cfg = "art48_subpoena_isolation: false\n"
        self.assertIn("SCGDPR-003", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_003_allows_art48_isolation_and_eu_operator(self) -> None:
        cfg = "art48_subpoena_isolation: true\ncloud_act_shield: true\neu_operator_only: true\n"
        self.assertNotIn("SCGDPR-003", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_003_detects_non_eea_law_enforcement_access(self) -> None:
        cfg = "non_eea_law_enforcement_access: true\n"
        self.assertIn("SCGDPR-003", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-004
    def test_scgdpr_004_detects_cloud_managed_key(self) -> None:
        cfg = 'key_management: "cloud_managed"\nhyok_enabled: false\n'
        self.assertIn("SCGDPR-004", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_004_allows_hyok_customer_hsm_key(self) -> None:
        cfg = 'key_management: "HYOK"\nhyok_enabled: true\ncustomer_managed_key: true\n'
        self.assertNotIn("SCGDPR-004", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_004_detects_aws_s3_aes256_managed_sse(self) -> None:
        cfg = 'sse_algorithm = "AES256"\n'
        self.assertIn("SCGDPR-004", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-005
    def test_scgdpr_005_detects_software_hsm_or_fips_level_2(self) -> None:
        cfg = 'protection_level = "SOFTWARE"\nfips_level = 2\n'
        self.assertIn("SCGDPR-005", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_005_allows_fips_140_3_level_3_and_4(self) -> None:
        cfg = 'hsm_backed: true\nprotection_level: "HSM"\nfips_level: 3\n'
        self.assertNotIn("SCGDPR-005", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-006
    def test_scgdpr_006_detects_missing_confidential_compute_attestation(self) -> None:
        cfg = 'confidential_compute: false\ntee_type: "none"\n'
        self.assertIn("SCGDPR-006", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_006_allows_amd_sev_snp_and_intel_tdx(self) -> None:
        cfg = 'confidential_compute: true\nattestation_required: true\ntee_type: "amd_sev_snp"\n'
        self.assertNotIn("SCGDPR-006", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-007
    def test_scgdpr_007_detects_tls_1_2_and_weak_cipher(self) -> None:
        cfg = 'min_tls_version: "TLSv1.2"\ncipher: "TLS_ECDHE_RSA_WITH_AES_128_CBC"\n'
        self.assertIn("SCGDPR-007", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_007_allows_tls_1_3_aead(self) -> None:
        cfg = 'min_tls_version: "TLSv1.3"\ncipher: "TLS_AES_256_GCM_SHA384"\n'
        self.assertNotIn("SCGDPR-007", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-008
    def test_scgdpr_008_detects_disabled_crypto_shredding(self) -> None:
        cfg = "crypto_shredding_enabled: false\nshared_tenant_dek: true\n"
        self.assertIn("SCGDPR-008", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_008_allows_per_tenant_dek_and_30d_sla(self) -> None:
        cfg = "crypto_shredding_enabled: true\nper_tenant_dek: true\nerasure_sla_days: 30\n"
        self.assertNotIn("SCGDPR-008", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_008_detects_erasure_sla_over_30_days(self) -> None:
        cfg = "erasure_sla_days: 45\n"
        self.assertIn("SCGDPR-008", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-009
    def test_scgdpr_009_detects_indefinite_retention(self) -> None:
        cfg = 'retention_policy: "indefinite"\nauto_purge: false\n'
        self.assertIn("SCGDPR-009", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_009_allows_bounded_retention_within_ceiling(self) -> None:
        cfg = 'retention_policy: "statutory_bounded"\nauto_purge: true\ndata_retention_days: 365\n'
        self.assertNotIn("SCGDPR-009", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_009_detects_zero_and_excessive_retention_days(self) -> None:
        self.assertIn("SCGDPR-009", _rule_ids(audit_sovereign_gdpr_content("data_retention_days: 0\n")))
        self.assertIn("SCGDPR-009", _rule_ids(audit_sovereign_gdpr_content("pii_retention_days: 3650\n")))

    # SCGDPR-010
    def test_scgdpr_010_detects_incomplete_json_ropa(self) -> None:
        payload = json.dumps({"ropa": {"controller_contact": "privacy@acme.eu", "lawful_basis": "consent"}})
        self.assertIn("SCGDPR-010", _rule_ids(audit_sovereign_gdpr_content(payload)))

    def test_scgdpr_010_allows_complete_json_ropa(self) -> None:
        payload = json.dumps(
            {
                "ropa": {
                    "controller_contact": "privacy@acme.eu",
                    "dpo_email": "dpo@acme.eu",
                    "lawful_basis": "Art.6(1)(b) Contract",
                    "data_categories": ["identity", "billing"],
                    "retention_schedule": "365d",
                }
            }
        )
        self.assertNotIn("SCGDPR-010", _rule_ids(audit_sovereign_gdpr_content(payload)))

    def test_scgdpr_010_detects_flat_ropa_incomplete_flag(self) -> None:
        cfg = "ropa_complete: false\n"
        self.assertIn("SCGDPR-010", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-011
    def test_scgdpr_011_detects_breach_sla_exceeding_72_hours(self) -> None:
        cfg = "breach_notification_hours: 96\n"
        self.assertIn("SCGDPR-011", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_011_allows_72_hour_breach_sla(self) -> None:
        cfg = "breach_notification_hours: 72\nart33_alerting_enabled: true\n"
        self.assertNotIn("SCGDPR-011", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_011_detects_disabled_art33_alerting(self) -> None:
        cfg = "art33_alerting_enabled: false\n"
        self.assertIn("SCGDPR-011", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-012
    def test_scgdpr_012_detects_unredacted_pii_in_logs(self) -> None:
        cfg = "log_pii_redaction: false\nlog_fields: [request_id, iban, passport_number]\n"
        self.assertIn("SCGDPR-012", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_012_allows_pii_redacted_telemetry(self) -> None:
        cfg = "log_pii_redaction: true\nredact_pii: true\nlog_raw_payloads: false\n"
        self.assertNotIn("SCGDPR-012", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-013
    def test_scgdpr_013_detects_unrestricted_vpc_egress(self) -> None:
        cfg = 'egress_policy: "ALLOW_ANY"\negress_cidr: "0.0.0.0/0"\n'
        self.assertIn("SCGDPR-013", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_013_allows_sovereign_egress_allowlist(self) -> None:
        cfg = 'egress_policy: "REGISTRY_ONLY"\negress_allowlist: ["hsm.eu-central-1.internal"]\n'
        self.assertNotIn("SCGDPR-013", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-014
    def test_scgdpr_014_detects_unapproved_subprocessor_json(self) -> None:
        payload = json.dumps(
            {"subprocessors": [{"name": "ShadowAnalytics", "approved": False, "dpa_signed": False}]}
        )
        self.assertIn("SCGDPR-014", _rule_ids(audit_sovereign_gdpr_content(payload)))

    def test_scgdpr_014_allows_approved_subprocessor_with_dpa(self) -> None:
        payload = json.dumps(
            {"subprocessors": [{"name": "EuroVaultHSM", "approved": True, "dpa_signed": True, "art28_dpa_status": "active"}]}
        )
        self.assertNotIn("SCGDPR-014", _rule_ids(audit_sovereign_gdpr_content(payload)))

    def test_scgdpr_014_detects_flat_expired_dpa_flag(self) -> None:
        cfg = 'art28_dpa_status: "expired"\n'
        self.assertIn("SCGDPR-014", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-015
    def test_scgdpr_015_detects_high_risk_processing_without_dpia(self) -> None:
        cfg = "biometric_data: true\ndpia_status: pending\n"
        self.assertIn("SCGDPR-015", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_015_allows_high_risk_processing_with_approved_dpia(self) -> None:
        cfg = 'high_risk_processing: true\ndpia_status: "approved"\ndpia_completed: true\n'
        self.assertNotIn("SCGDPR-015", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_015_detects_json_profiling_missing_dpia(self) -> None:
        payload = json.dumps({"automated_profiling": True, "dpia_completed": False, "dpia_status": "missing"})
        self.assertIn("SCGDPR-015", _rule_ids(audit_sovereign_gdpr_content(payload)))

    # SCGDPR-016
    def test_scgdpr_016_detects_prechecked_and_bundled_consent(self) -> None:
        cfg = "pre_checked_consent: true\nbundled_consent: true\n"
        self.assertIn("SCGDPR-016", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_016_allows_granular_opt_in_consent(self) -> None:
        cfg = "pre_checked_consent: false\nbundled_consent: false\nwithdrawal_mechanism: true\n"
        self.assertNotIn("SCGDPR-016", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-017
    def test_scgdpr_017_detects_cloud_operator_standing_access(self) -> None:
        cfg = 'provider_support_access: "always_on"\ncloud_operator_key_access: true\n'
        self.assertIn("SCGDPR-017", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_017_allows_customer_lockbox_access_transparency(self) -> None:
        cfg = 'provider_support_access: "jit_customer_approved"\naccess_transparency_lock: true\ncloud_operator_key_access: false\n'
        self.assertNotIn("SCGDPR-017", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-018
    def test_scgdpr_018_detects_disabled_pseudonymization_and_minimization(self) -> None:
        cfg = "pseudonymization_enabled: false\ncollect_all_fields: true\n"
        self.assertIn("SCGDPR-018", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_018_allows_privacy_by_default_controls(self) -> None:
        cfg = "pseudonymization_enabled: true\ndata_minimization: true\nprivacy_by_default: true\n"
        self.assertNotIn("SCGDPR-018", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-019
    def test_scgdpr_019_detects_unencrypted_or_non_eea_backup_replication(self) -> None:
        cfg = 'backup_encrypted: false\nbackup_replication_region: "us-west-2"\n'
        findings = audit_sovereign_gdpr_content(cfg)
        self.assertEqual(sum(1 for f in findings if f.rule_id == "SCGDPR-019"), 2)

    def test_scgdpr_019_allows_encrypted_eea_backup_replication(self) -> None:
        cfg = 'backup_encrypted: true\nbackup_replication_region: "eu-central-2"\ncross_border_backup: false\n'
        self.assertNotIn("SCGDPR-019", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    # SCGDPR-020
    def test_scgdpr_020_detects_missing_classification_and_owner(self) -> None:
        cfg = 'gdpr_classification: "unclassified"\ndata_owner: "unknown"\n'
        self.assertIn("SCGDPR-020", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_020_allows_explicit_sovereign_metadata(self) -> None:
        cfg = 'gdpr_classification: "special_category_health"\ndata_owner: "dpo-team@acme.eu"\nsovereign_tier: "tier-1-eu"\n'
        self.assertNotIn("SCGDPR-020", _rule_ids(audit_sovereign_gdpr_content(cfg)))

    def test_scgdpr_ignores_comment_lines(self) -> None:
        cfg = '# region = "us-east-1"\n// hyok_enabled: false\nregion = "eu-central-1"\n'
        self.assertEqual(audit_sovereign_gdpr_content(cfg), [])


class TestHIPAABAARules(unittest.TestCase):
    """Positive, negative, and boundary tests for HIPAA-001 through HIPAA-020."""

    # HIPAA-001
    def test_hipaa_001_detects_missing_baa_flag(self) -> None:
        cfg = 'baa_executed: false\nbaa_status: "pending"\n'
        self.assertIn("HIPAA-001", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_001_allows_executed_active_baa(self) -> None:
        cfg = 'baa_executed: true\nbaa_status: "active"\n'
        self.assertNotIn("HIPAA-001", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_001_detects_json_business_associate_without_baa(self) -> None:
        payload = json.dumps(
            {"business_associates": [{"name": "UnvettedFaxCloud", "handles_ephi": True, "baa_executed": False}]}
        )
        self.assertIn("HIPAA-001", _rule_ids(audit_hipaa_baa_content(payload)))

    def test_hipaa_001_ignores_non_ephi_vendor_in_json(self) -> None:
        payload = json.dumps(
            {"business_associates": [{"name": "PublicCDN", "handles_ephi": False, "baa_executed": False}]}
        )
        self.assertNotIn("HIPAA-001", _rule_ids(audit_hipaa_baa_content(payload)))

    # HIPAA-002
    def test_hipaa_002_detects_ephi_to_non_baa_llm(self) -> None:
        cfg = "ephi_to_external_llm: true\nllm_baa_covered: false\n"
        self.assertIn("HIPAA-002", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_002_allows_baa_covered_zdr_llm(self) -> None:
        cfg = "ephi_to_external_llm: false\nllm_baa_covered: true\nai_training_opt_out: true\n"
        self.assertNotIn("HIPAA-002", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_002_detects_consumer_llm_url_with_ephi_context(self) -> None:
        cfg = 'dataset: "fhir_ephi"\nllm_endpoint: "https://consumer-ai.example/v1/chat"\n'
        self.assertIn("HIPAA-002", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-003
    def test_hipaa_003_detects_unencrypted_ephi_or_disabled_rotation(self) -> None:
        cfg = 'ephi_encryption_at_rest: false\nkms_key_rotation: false\n'
        self.assertIn("HIPAA-003", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_003_allows_aes256_gcm_with_annual_rotation(self) -> None:
        cfg = 'ephi_encryption_at_rest: true\nencryption_algorithm: "AES-256-GCM"\nkms_key_rotation: true\nkms_rotation_days: 90\n'
        self.assertNotIn("HIPAA-003", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_003_detects_kms_rotation_exceeding_365_days(self) -> None:
        cfg = "kms_rotation_days: 730\n"
        self.assertIn("HIPAA-003", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-004
    def test_hipaa_004_detects_plaintext_fhir_http_and_disabled_mtls(self) -> None:
        cfg = 'endpoint: "http://fhir.hospital.local/r4/Patient"\nmtls_enabled: false\n'
        self.assertIn("HIPAA-004", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_004_allows_https_tls13_mtls(self) -> None:
        cfg = 'endpoint: "https://fhir.hospital.local/r4/Patient"\nephi_transit_tls: true\nmtls_enabled: true\nephi_min_tls: "TLSv1.3"\n'
        self.assertNotIn("HIPAA-004", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_004_detects_insecure_skip_verify(self) -> None:
        cfg = "insecure_skip_verify: true\n"
        self.assertIn("HIPAA-004", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-005
    def test_hipaa_005_detects_wildcard_fhir_scopes(self) -> None:
        cfg = 'fhir_scopes: ["system/*.*"]\nminimum_necessary_rbac: false\n'
        self.assertIn("HIPAA-005", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_005_allows_scoped_minimum_necessary_rbac(self) -> None:
        cfg = 'fhir_scopes: ["patient/Observation.read"]\nminimum_necessary_rbac: true\n'
        self.assertNotIn("HIPAA-005", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-006
    def test_hipaa_006_detects_sms_or_disabled_mfa(self) -> None:
        cfg = 'mfa_type: "sms"\nphishing_resistant_mfa: false\n'
        self.assertIn("HIPAA-006", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_006_allows_fido2_webauthn_mfa(self) -> None:
        cfg = 'mfa_enabled: true\nmfa_type: "fido2_webauthn"\nphishing_resistant_mfa: true\n'
        self.assertNotIn("HIPAA-006", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-007
    def test_hipaa_007_detects_raw_ssn_and_hl7_pid_ssn(self) -> None:
        hl7 = "MSH|^~\\&|EHR|HOSP|BI|EXT|20261210||ADT^A01|1|P|2.5\nPID|1||MRN9981||DOE^JANE||19840219|F|||123 MAIN||555-0100||||||123-45-6789\n"
        self.assertIn("HIPAA-007", _rule_ids(audit_hipaa_baa_content(hl7)))

    def test_hipaa_007_allows_safe_harbor_scrubbed_pipeline(self) -> None:
        cfg = 'safe_harbor_scrubbing: true\ndeidentification_mode: "safe_harbor_18"\n'
        self.assertNotIn("HIPAA-007", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_007_detects_fhir_patient_analytics_export_with_dob_and_name(self) -> None:
        fhir = json.dumps(
            {
                "resourceType": "Patient",
                "export_tier": "analytics",
                "name": [{"family": "Smith"}],
                "birthDate": "1979-05-14",
            }
        )
        self.assertIn("HIPAA-007", _rule_ids(audit_hipaa_baa_content(fhir)))

    def test_hipaa_007_allows_deidentified_fhir_patient_year_only(self) -> None:
        fhir = json.dumps(
            {
                "resourceType": "Patient",
                "deidentified": True,
                "birthDate": "1979",
                "id": "anon-88412",
            }
        )
        self.assertNotIn("HIPAA-007", _rule_ids(audit_hipaa_baa_content(fhir)))

    # HIPAA-008
    def test_hipaa_008_detects_sub_6_year_audit_retention_and_governance_lock(self) -> None:
        cfg = 'audit_retention_days: 365\nobject_lock_mode: "GOVERNANCE"\n'
        findings = audit_hipaa_baa_content(cfg)
        self.assertEqual(sum(1 for f in findings if f.rule_id == "HIPAA-008"), 2)

    def test_hipaa_008_allows_2190_day_compliance_worm_retention(self) -> None:
        cfg = 'audit_logging_enabled: true\nworm_immutable: true\nobject_lock_mode: "COMPLIANCE"\naudit_retention_days: 2190\n'
        self.assertNotIn("HIPAA-008", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-009
    def test_hipaa_009_detects_unalerted_or_excessive_break_glass(self) -> None:
        cfg = "break_glass_alerting: false\nbreak_glass_ttl_minutes: 180\n"
        self.assertIn("HIPAA-009", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_009_allows_audited_30min_break_glass(self) -> None:
        cfg = "break_glass_alerting: true\nemergency_access_audit: true\nbreak_glass_approval_review: true\nbreak_glass_ttl_minutes: 30\n"
        self.assertNotIn("HIPAA-009", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-010
    def test_hipaa_010_detects_session_timeout_over_15_minutes(self) -> None:
        cfg = "session_idle_timeout_minutes: 30\n"
        self.assertIn("HIPAA-010", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_010_allows_15_minute_and_900_second_timeout(self) -> None:
        cfg = "automatic_logoff: true\nsession_idle_timeout_minutes: 15\nidle_timeout_seconds: 900\n"
        self.assertNotIn("HIPAA-010", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_010_detects_idle_timeout_seconds_over_900(self) -> None:
        cfg = "idle_timeout_seconds: 1200\n"
        self.assertIn("HIPAA-010", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-011
    def test_hipaa_011_detects_unencrypted_dr_or_stale_restore_test(self) -> None:
        cfg = "dr_backup_encrypted: false\nlast_restore_test_days_ago: 180\n"
        self.assertIn("HIPAA-011", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_011_allows_encrypted_recently_tested_dr(self) -> None:
        cfg = "dr_backup_encrypted: true\ndr_restore_tested: true\nlast_restore_test_days_ago: 30\n"
        self.assertNotIn("HIPAA-011", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-012
    def test_hipaa_012_detects_breach_sla_over_60_days(self) -> None:
        cfg = "hipaa_breach_sla_days: 90\nhhs_ocr_notification_enabled: false\n"
        self.assertIn("HIPAA-012", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_012_allows_60_day_breach_sla(self) -> None:
        cfg = "hipaa_breach_sla_days: 60\nhhs_ocr_notification_enabled: true\nbreach_risk_assessment_workflow: true\n"
        self.assertNotIn("HIPAA-012", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-013
    def test_hipaa_013_detects_stale_or_missing_workforce_training(self) -> None:
        cfg = "workforce_training_completed: false\nlast_hipaa_training_days_ago: 410\n"
        self.assertIn("HIPAA-013", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_013_allows_current_annual_training(self) -> None:
        cfg = "workforce_training_completed: true\ntraining_interval_days: 365\nlast_hipaa_training_days_ago: 120\n"
        self.assertNotIn("HIPAA-013", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-014
    def test_hipaa_014_detects_shared_clinical_account(self) -> None:
        cfg = "shared_account: true\nunique_user_id_enforced: false\n"
        self.assertIn("HIPAA-014", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_014_allows_unique_user_identification(self) -> None:
        cfg = "shared_account: false\nunique_user_id_enforced: true\ngeneric_clinician_login: false\n"
        self.assertNotIn("HIPAA-014", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-015
    def test_hipaa_015_detects_unverified_media_disposal(self) -> None:
        cfg = 'media_disposal_verified: false\nsanitization_standard: "quick_format"\n'
        self.assertIn("HIPAA-015", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_015_allows_nist_800_88_disposal(self) -> None:
        cfg = 'media_disposal_verified: true\nsanitization_standard: "NIST-SP-800-88-Purge"\nendpoint_wipe_policy: true\n'
        self.assertNotIn("HIPAA-015", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-016
    def test_hipaa_016_detects_public_unauthenticated_fhir_endpoint(self) -> None:
        cfg = "fhir_public_access: true\nsmart_on_fhir_auth: false\n"
        self.assertIn("HIPAA-016", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_016_allows_private_smart_on_fhir_authenticated_endpoint(self) -> None:
        cfg = "fhir_public_access: false\nhl7_unauthenticated: false\nsmart_on_fhir_auth: true\nfhir_auth_required: true\n"
        self.assertNotIn("HIPAA-016", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-017
    def test_hipaa_017_detects_disabled_ephi_integrity_and_hash_chain(self) -> None:
        cfg = "ephi_integrity_check: false\naudit_hash_chain: false\n"
        self.assertIn("HIPAA-017", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_017_allows_signed_provenance_and_hash_chain(self) -> None:
        cfg = "ephi_integrity_check: true\nchecksum_verification: true\naudit_hash_chain: true\nfhir_provenance_signed: true\n"
        self.assertNotIn("HIPAA-017", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-018
    def test_hipaa_018_detects_phi_in_application_logs(self) -> None:
        cfg = "log_phi_scrubbing: false\nlog_clinical_fields: [patient_name, icd10]\n"
        self.assertIn("HIPAA-018", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_018_allows_scrubbed_clinical_logs(self) -> None:
        cfg = "log_phi_scrubbing: true\nphi_in_logs_allowed: false\ninclude_stack_payloads: false\n"
        self.assertNotIn("HIPAA-018", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-019
    def test_hipaa_019_detects_overdue_sra(self) -> None:
        cfg = "annual_sra_completed: false\nlast_sra_days_ago: 450\n"
        self.assertIn("HIPAA-019", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_019_allows_current_annual_sra(self) -> None:
        cfg = "annual_sra_completed: true\nlast_sra_days_ago: 180\nrisk_management_plan_active: true\n"
        self.assertNotIn("HIPAA-019", _rule_ids(audit_hipaa_baa_content(cfg)))

    # HIPAA-020
    def test_hipaa_020_detects_missing_privacy_officer_and_overdue_policy(self) -> None:
        cfg = "privacy_officer_assigned: false\npolicy_review_overdue: true\n"
        self.assertIn("HIPAA-020", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_020_allows_assigned_officers_and_facility_logs(self) -> None:
        cfg = "privacy_officer_assigned: true\nsecurity_officer_assigned: true\nfacility_access_log: true\npolicy_review_overdue: false\n"
        self.assertNotIn("HIPAA-020", _rule_ids(audit_hipaa_baa_content(cfg)))

    def test_hipaa_ignores_comments(self) -> None:
        cfg = "# baa_executed: false\n// fhir_public_access: true\nbaa_executed: true\n"
        self.assertEqual(audit_hipaa_baa_content(cfg), [])


class TestCrossLayerCompoundRules(unittest.TestCase):
    """Positive and negative correlation tests for SCHP-X01 through SCHP-X05."""

    def test_schp_x01_triggers_on_non_eea_plus_missing_baa(self) -> None:
        cfg = 'region: "us-east-1"\nbaa_executed: false\n'
        ids = _rule_ids(audit_content_unified(cfg))
        self.assertTrue({"SCGDPR-001", "HIPAA-001", "SCHP-X01"}.issubset(ids))

    def test_schp_x01_does_not_trigger_with_only_one_plane(self) -> None:
        cfg = 'region: "us-east-1"\nbaa_executed: true\n'
        self.assertNotIn("SCHP-X01", _rule_ids(audit_content_unified(cfg)))

    def test_schp_x01_triggers_on_egress_plus_external_llm(self) -> None:
        cfg = 'egress_policy: "ALLOW_ANY"\nephi_to_external_llm: true\n'
        self.assertIn("SCHP-X01", _rule_ids(audit_content_unified(cfg)))

    def test_schp_x02_triggers_on_missing_hyok_plus_unencrypted_ephi(self) -> None:
        cfg = "hyok_enabled: false\nephi_encryption_at_rest: false\n"
        ids = _rule_ids(audit_content_unified(cfg))
        self.assertTrue({"SCGDPR-004", "HIPAA-003", "SCHP-X02"}.issubset(ids))

    def test_schp_x02_does_not_trigger_when_ephi_encrypted(self) -> None:
        cfg = "hyok_enabled: false\nephi_encryption_at_rest: true\n"
        self.assertNotIn("SCHP-X02", _rule_ids(audit_content_unified(cfg)))

    def test_schp_x02_triggers_on_missing_sev_snp_plus_missing_mtls(self) -> None:
        cfg = "confidential_compute: false\nmtls_enabled: false\n"
        self.assertIn("SCHP-X02", _rule_ids(audit_content_unified(cfg)))

    def test_schp_x03_triggers_on_pii_log_leak_plus_phi_log_leak(self) -> None:
        cfg = "log_pii_redaction: false\nlog_phi_scrubbing: false\n"
        ids = _rule_ids(audit_content_unified(cfg))
        self.assertTrue({"SCGDPR-012", "HIPAA-018", "SCHP-X03"}.issubset(ids))

    def test_schp_x03_triggers_on_pii_log_leak_plus_safe_harbor_leak(self) -> None:
        cfg = "redact_pii: false\nsafe_harbor_scrubbing: false\n"
        self.assertIn("SCHP-X03", _rule_ids(audit_content_unified(cfg)))

    def test_schp_x03_does_not_trigger_with_only_gdpr_log_finding(self) -> None:
        cfg = "log_pii_redaction: false\nlog_phi_scrubbing: true\n"
        self.assertNotIn("SCHP-X03", _rule_ids(audit_content_unified(cfg)))

    def test_schp_x04_triggers_on_no_crypto_shredding_plus_sub_6yr_audit(self) -> None:
        cfg = "crypto_shredding_enabled: false\naudit_retention_days: 180\n"
        ids = _rule_ids(audit_content_unified(cfg))
        self.assertTrue({"SCGDPR-008", "HIPAA-008", "SCHP-X04"}.issubset(ids))

    def test_schp_x04_does_not_trigger_with_6yr_worm_logs(self) -> None:
        cfg = "crypto_shredding_enabled: false\naudit_retention_days: 2190\nworm_immutable: true\n"
        self.assertNotIn("SCHP-X04", _rule_ids(audit_content_unified(cfg)))

    def test_schp_x04_triggers_on_indefinite_retention_plus_disabled_hash_chain(self) -> None:
        cfg = 'retention_policy: "indefinite"\naudit_hash_chain: false\n'
        self.assertIn("SCHP-X04", _rule_ids(audit_content_unified(cfg)))

    def test_schp_x05_triggers_on_public_fhir_plus_72h_breach_sla_violation(self) -> None:
        cfg = "fhir_public_access: true\nbreach_notification_hours: 120\n"
        ids = _rule_ids(audit_content_unified(cfg))
        self.assertTrue({"HIPAA-016", "SCGDPR-011", "SCHP-X05"}.issubset(ids))

    def test_schp_x05_triggers_on_missing_mfa_plus_hipaa_breach_sla_violation(self) -> None:
        cfg = "mfa_enabled: false\nhipaa_breach_sla_days: 90\n"
        self.assertIn("SCHP-X05", _rule_ids(audit_content_unified(cfg)))

    def test_schp_x05_does_not_trigger_when_breach_slas_compliant(self) -> None:
        cfg = "fhir_public_access: true\nbreach_notification_hours: 48\nhipaa_breach_sla_days: 30\n"
        self.assertNotIn("SCHP-X05", _rule_ids(audit_content_unified(cfg)))

    def test_cross_file_correlation_across_directory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "gdpr.tf").write_text('region = "us-east-1"\n', encoding="utf-8")
            (root / "hipaa.yaml").write_text("baa_executed: false\n", encoding="utf-8")
            files, findings = audit_targets([root])
            self.assertEqual(len(files), 2)
            self.assertIn("SCHP-X01", _rule_ids(findings))


class TestScoringSarifMarkdownAndCLI(unittest.TestCase):
    """Catalog, scoring, SARIF 2.1.0, Markdown, file discovery, and CLI gate tests."""

    def test_catalog_contains_exact_45_rules(self) -> None:
        self.assertEqual(len(SCGDPR_RULES), 20)
        self.assertEqual(len(HIPAA_RULES), 20)
        self.assertEqual(len(CROSS_LAYER_RULES), 5)
        self.assertEqual(len(ALL_RULES), 45)

    def test_all_rules_have_non_empty_metadata(self) -> None:
        for rid, rule in ALL_RULES.items():
            self.assertEqual(rid, rule.rule_id)
            self.assertTrue(rule.title)
            self.assertTrue(rule.regulation)
            self.assertTrue(rule.description)
            self.assertTrue(rule.remediation)
            self.assertIn(rule.severity, {"CRITICAL", "HIGH", "MEDIUM", "LOW"})

    def test_compliance_score_100_and_a_plus_when_clean(self) -> None:
        self.assertEqual(compute_compliance_score([]), (100, "A+"))

    def test_compliance_score_grade_a(self) -> None:
        f = audit_sovereign_gdpr_content("auto_purge: false\n")  # MEDIUM (-5) -> 95
        self.assertEqual(compute_compliance_score(f), (95, "A"))

    def test_compliance_score_grade_b(self) -> None:
        f = audit_sovereign_gdpr_content("hyok_enabled: false\n")  # HIGH (-12) -> 88
        self.assertEqual(compute_compliance_score(f), (88, "B"))

    def test_compliance_score_grade_c(self) -> None:
        f = audit_sovereign_gdpr_content('region = "us-east-1"\n')  # CRITICAL (-25) -> 75
        self.assertEqual(compute_compliance_score(f), (75, "C"))

    def test_compliance_score_grade_d(self) -> None:
        cfg = 'region = "us-east-1"\nhyok_enabled: false\n'  # -25 -12 = 63
        f = audit_sovereign_gdpr_content(cfg)
        self.assertEqual(compute_compliance_score(f), (63, "D"))

    def test_compliance_score_grade_f_and_clamped_at_zero(self) -> None:
        cfg = (
            'region = "us-east-1"\nbaa_executed: false\nhyok_enabled: false\n'
            'ephi_encryption_at_rest: false\nlog_pii_redaction: false\nlog_phi_scrubbing: false\n'
        )
        f = audit_content_unified(cfg)
        score, grade = compute_compliance_score(f)
        self.assertEqual(score, 0)
        self.assertEqual(grade, "F")

    def test_sarif_2_1_0_schema_and_45_driver_rules(self) -> None:
        findings = audit_content_unified('region: "us-east-1"\nbaa_executed: false\n', "deploy/stack.yaml")
        sarif = build_sarif_report(findings, ["deploy/stack.yaml"])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], SARIF_SCHEMA)
        runs = sarif["runs"]
        self.assertEqual(len(runs), 1)
        driver = runs[0]["tool"]["driver"]
        self.assertEqual(len(driver["rules"]), 45)
        self.assertEqual(len(runs[0]["results"]), 3)  # SCGDPR-001, HIPAA-001, SCHP-X01

    def test_sarif_results_include_fingerprints_and_locations(self) -> None:
        findings = audit_hipaa_baa_content("fhir_public_access: true\n", "k8s/fhir.yaml")
        sarif = build_sarif_report(findings, ["k8s/fhir.yaml"])
        res = sarif["runs"][0]["results"][0]
        self.assertEqual(res["ruleId"], "HIPAA-016")
        self.assertEqual(res["level"], "error")
        self.assertEqual(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "k8s/fhir.yaml")
        self.assertEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        self.assertEqual(len(res["partialFingerprints"]["primaryLocationLineHash"]), 32)

    def test_sarif_maps_medium_to_warning_and_low_to_note(self) -> None:
        findings = audit_sovereign_gdpr_content('auto_purge: false\ngdpr_classification: "unclassified"\n')
        sarif = build_sarif_report(findings, ["a.yaml"])
        levels = {r["ruleId"]: r["level"] for r in sarif["runs"][0]["results"]}
        self.assertEqual(levels["SCGDPR-009"], "warning")
        self.assertEqual(levels["SCGDPR-020"], "note")

    def test_markdown_report_clean_pass(self) -> None:
        md = render_markdown_report([], ["clean.yaml"])
        self.assertIn("100/100", md)
        self.assertIn("Grade `A+`", md)
        self.assertIn("PASS", md)

    def test_markdown_report_renders_findings_table_and_escapes_pipes(self) -> None:
        hl7 = "PID|1||MRN1||DOE^J||19800101|M|||||||||||123-45-6789\n"
        findings = audit_hipaa_baa_content(hl7, "msg.hl7")
        md = render_markdown_report(findings, ["msg.hl7"])
        self.assertIn("## Findings Matrix", md)
        self.assertIn("HIPAA-007", md)
        self.assertIn("\\|", md)

    def test_should_fail_gate_thresholds(self) -> None:
        med = audit_sovereign_gdpr_content("auto_purge: false\n")
        high = audit_sovereign_gdpr_content("hyok_enabled: false\n")
        crit = audit_sovereign_gdpr_content('region = "us-east-1"\n')
        self.assertFalse(should_fail_gate(med, "high"))
        self.assertTrue(should_fail_gate(med, "medium"))
        self.assertTrue(should_fail_gate(high, "high"))
        self.assertFalse(should_fail_gate(high, "critical"))
        self.assertTrue(should_fail_gate(crit, "critical"))
        self.assertFalse(should_fail_gate(crit, "none"))

    def test_discover_files_ignores_pycache_and_git_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".git").mkdir()
            (root / ".git" / "bad.yaml").write_text("baa_executed: false\n", encoding="utf-8")
            (root / "__pycache__").mkdir()
            (root / "__pycache__" / "bad.json").write_text('{"baa_executed": false}\n', encoding="utf-8")
            (root / "good.yaml").write_text("baa_executed: true\n", encoding="utf-8")
            (root / "ignore.bin").write_bytes(b"\x00\x01\x02")
            found = discover_files([root])
            self.assertEqual([p.name for p in found], ["good.yaml"])

    def test_discover_files_raises_on_missing_target(self) -> None:
        with self.assertRaises(FileNotFoundError):
            discover_files(["/nonexistent/path/book177_missing.yaml"])

    def test_cli_list_rules_prints_all_45_and_exits_0(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["--list-rules"])
        self.assertEqual(code, 0)
        out = buf.getvalue()
        self.assertIn("SCGDPR-001", out)
        self.assertIn("SCGDPR-020", out)
        self.assertIn("HIPAA-001", out)
        self.assertIn("HIPAA-020", out)
        self.assertIn("SCHP-X05", out)

    def test_cli_exits_1_when_no_targets_provided(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            code = cli_main([])
        self.assertEqual(code, 1)
        self.assertIn("required", err.getvalue())

    def test_cli_exits_1_on_missing_path(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            code = cli_main(["/tmp/does_not_exist_book177_xyz.yaml"])
        self.assertEqual(code, 1)

    def test_cli_exits_0_on_compliant_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "compliant.yaml"
            cfg.write_text(
                'region: "eu-central-1"\nart48_subpoena_isolation: true\nhyok_enabled: true\n'
                'baa_executed: true\nephi_encryption_at_rest: true\nmtls_enabled: true\n'
                'audit_retention_days: 2190\nworm_immutable: true\n',
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli_main([str(cfg)])
            self.assertEqual(code, 0)
            self.assertIn("Score: 100/100 (A+)", buf.getvalue())

    def test_cli_exits_2_on_critical_finding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "bad.yaml"
            cfg.write_text("baa_executed: false\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                code = cli_main([str(cfg)])
            self.assertEqual(code, 2)

    def test_cli_exits_2_on_high_finding_default_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "high.yaml"
            cfg.write_text("hyok_enabled: false\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                code = cli_main([str(cfg)])
            self.assertEqual(code, 2)

    def test_cli_exits_0_on_medium_only_with_default_high_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "med.yaml"
            cfg.write_text("session_idle_timeout_minutes: 30\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                code = cli_main([str(cfg)])
            self.assertEqual(code, 0)

    def test_cli_exits_2_on_medium_with_fail_on_medium(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "med.yaml"
            cfg.write_text("session_idle_timeout_minutes: 30\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                code = cli_main([str(cfg), "--fail-on", "medium"])
            self.assertEqual(code, 2)

    def test_cli_exits_0_with_fail_on_none_even_on_critical(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "crit.yaml"
            cfg.write_text("fhir_public_access: true\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                code = cli_main([str(cfg), "--fail-on", "none"])
            self.assertEqual(code, 0)

    def test_cli_writes_sarif_markdown_and_json_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "stack.yaml"
            cfg.write_text('region: "us-east-1"\nbaa_executed: false\n', encoding="utf-8")
            sarif_p = root / "out" / "report.sarif"
            md_p = root / "out" / "report.md"
            json_p = root / "out" / "report.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli_main(
                    [
                        str(cfg),
                        "--sarif-out",
                        str(sarif_p),
                        "--md-out",
                        str(md_p),
                        "--json-out",
                        str(json_p),
                        "--quiet",
                    ]
                )
            self.assertEqual(code, 2)
            self.assertEqual(buf.getvalue(), "")
            self.assertTrue(sarif_p.is_file())
            self.assertTrue(md_p.is_file())
            self.assertTrue(json_p.is_file())
            sarif_data = json.loads(sarif_p.read_text(encoding="utf-8"))
            self.assertEqual(sarif_data["version"], "2.1.0")
            json_data = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertEqual(json_data["total_findings"], 3)
            self.assertIn("SCHP-X01", md_p.read_text(encoding="utf-8"))

    def test_sort_findings_orders_by_severity_desc_then_line(self) -> None:
        cfg = (
            'gdpr_classification: "unclassified"\n'
            'auto_purge: false\n'
            'hyok_enabled: false\n'
            'region = "us-east-1"\n'
        )
        ordered = audit_sovereign_gdpr_content(cfg)
        sevs = [f.severity for f in ordered]
        self.assertEqual(sevs, ["CRITICAL", "HIGH", "MEDIUM", "LOW"])

    def test_evidence_truncation_caps_at_160_chars(self) -> None:
        long_line = 'region = "us-east-1" ' + ("x" * 250) + "\n"
        findings = audit_sovereign_gdpr_content(long_line)
        self.assertLessEqual(len(findings[0].evidence), 160)
        self.assertTrue(findings[0].evidence.endswith("..."))

    def test_file_helpers_read_utf8_files_directly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1 = Path(td) / "eu.tf"
            p2 = Path(td) / "ehr.yaml"
            p1.write_text("art48_subpoena_isolation = false\n", encoding="utf-8")
            p2.write_text("break_glass_alerting: false\n", encoding="utf-8")
            self.assertIn("SCGDPR-003", _rule_ids(audit_sovereign_gdpr_file(p1)))
            self.assertIn("HIPAA-009", _rule_ids(audit_hipaa_baa_file(p2)))

    def test_correlate_returns_empty_for_empty_findings(self) -> None:
        self.assertEqual(correlate_cross_layer_findings([]), [])

    def test_format_rule_catalog_contains_header_and_47_lines(self) -> None:
        lines = format_rule_catalog().splitlines()
        self.assertEqual(len(lines), 47)  # 2 header lines + 45 rules

    def test_malformed_json_gracefully_falls_back_to_line_scanner(self) -> None:
        broken_json = '{"region": "us-east-1", "baa_executed": false\n'
        ids = _rule_ids(audit_content_unified(broken_json))
        self.assertIn("SCGDPR-001", ids)
        self.assertIn("HIPAA-001", ids)
        self.assertIn("SCHP-X01", ids)

    def test_sort_findings_is_idempotent(self) -> None:
        findings = audit_content_unified('region: "us-east-1"\nhyok_enabled: false\nbaa_executed: false\n')
        self.assertEqual(findings, sort_findings(reversed(findings)))


if __name__ == "__main__":
    unittest.main()
