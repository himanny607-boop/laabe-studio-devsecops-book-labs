#!/usr/bin/env python3
"""
test_pqc_cbom_suite.py — Comprehensive Unit Test Suite (>= 150 Distinct Tests).

Part of Book185_EN: Post-Quantum Cryptography Migration & CBOM Engineering (tool_213 | LS-103 | LS-100)
Run with:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_pqc_cbom_suite.py
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import cbom_inventory_auditor as cbom_mod
import pqc_readiness_gate_cli as cli_mod
import pqc_tls_cert_auditor as tls_mod

CODE_DIR = Path(__file__).resolve().parent
FIXED_NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
FIXED_TS = "2026-06-15T12:00:00Z"


def clean_tls_cfg() -> dict:
    return copy.deepcopy(cli_mod.make_demo_clean_bundle(timestamp=FIXED_TS)[0][0])


def clean_cbom_doc() -> dict:
    return copy.deepcopy(cli_mod.make_demo_clean_bundle(timestamp=FIXED_TS)[1])


def make_single_asset_cbom(asset: dict, timestamp: str = FIXED_TS) -> dict:
    return cbom_mod.build_cyclonedx_16_cbom("unit-test-app", [asset], timestamp=timestamp)


def base_clean_asset() -> dict:
    return {
        "bom_ref": "asset-001",
        "name": "Primary PQC KEM",
        "algorithm": "ML-KEM-1024",
        "oid": cbom_mod.NIST_PQC_OIDS["ML-KEM-1024"],
        "primitive": "kem",
        "nist_quantum_security_level": 5,
        "classical_security_bits": 256,
        "owner_team": "crypto-platform",
        "criticality": "tier-0",
        "domain": "network-equipment",
        "shelf_life_years": 10,
        "migration_years": 1,
        "crqc_horizon_years": 10,
        "pqc_meta": {
            "cnsa2_scope": True,
            "crypto_agility_tier": 3,
            "rotation_days": 90,
            "constant_time_verified": True,
            "third_party_vendor": False,
        },
    }


# =============================================================================
# 1. TLS 1.3 & Certificate Auditor Tests (PQCTLS-001..PQCTLS-020)
# =============================================================================
class TestTLSCertAuditorRules(unittest.TestCase):
    def test_tls_catalog_has_exactly_20_rules(self):
        self.assertEqual(len(tls_mod.RULE_CATALOG), 20)
        for i in range(1, 21):
            self.assertIn(f"PQCTLS-{i:03d}", tls_mod.RULE_CATALOG)

    def test_tls_clean_baseline_zero_findings_score_100(self):
        report = tls_mod.audit_tls_configs([clean_tls_cfg()])
        self.assertEqual(report.findings, [])
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A")

    def test_pqctls_001_triggers_on_tls10_in_protocols(self):
        cfg = clean_tls_cfg()
        cfg["protocols"] = ["TLSv1.0", "TLSv1.3"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-001", ids)

    def test_pqctls_001_triggers_on_tls11_min_protocol(self):
        cfg = clean_tls_cfg()
        cfg["min_protocol"] = "TLSv1.1"
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-001", ids)

    def test_pqctls_001_triggers_on_sslv3(self):
        cfg = clean_tls_cfg()
        cfg["protocols"] = ["SSLv3", "TLSv1.3"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-001", ids)

    def test_pqctls_001_clean_on_tls13_only(self):
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(clean_tls_cfg())}
        self.assertNotIn("PQCTLS-001", ids)

    def test_pqctls_002_triggers_on_tls12_minimum(self):
        cfg = clean_tls_cfg()
        cfg["min_protocol"] = "TLSv1.2"
        cfg["protocols"] = ["TLSv1.2", "TLSv1.3"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-002", ids)

    def test_pqctls_002_triggers_when_tls13_missing(self):
        cfg = clean_tls_cfg()
        cfg["min_protocol"] = "TLSv1.2"
        cfg["protocols"] = ["TLSv1.2"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-002", ids)

    def test_pqctls_002_clean_on_tls13_min(self):
        cfg = clean_tls_cfg()
        cfg["min_protocol"] = "TLS1.3"
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-002", ids)

    def test_pqctls_003_triggers_when_only_classical_groups(self):
        cfg = clean_tls_cfg()
        cfg["key_exchange_groups"] = ["X25519", "secp256r1"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-003", ids)

    def test_pqctls_003_triggers_when_groups_empty(self):
        cfg = clean_tls_cfg()
        cfg["key_exchange_groups"] = []
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-003", ids)

    def test_pqctls_003_clean_with_secp256r1mlkem768(self):
        cfg = clean_tls_cfg()
        cfg["key_exchange_groups"] = ["SecP256r1MLKEM768"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-003", ids)

    def test_pqctls_003_clean_with_mlkem1024(self):
        cfg = clean_tls_cfg()
        cfg["key_exchange_groups"] = ["MLKEM1024"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-003", ids)

    def test_pqctls_004_triggers_when_x25519_before_hybrid(self):
        cfg = clean_tls_cfg()
        cfg["key_exchange_groups"] = ["X25519", "X25519MLKEM768"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-004", ids)
        self.assertNotIn("PQCTLS-003", ids)

    def test_pqctls_004_clean_when_hybrid_is_first(self):
        cfg = clean_tls_cfg()
        cfg["key_exchange_groups"] = ["X25519MLKEM768", "X25519"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-004", ids)

    def test_pqctls_005_triggers_on_kyber_draft00(self):
        cfg = clean_tls_cfg()
        cfg["key_exchange_groups"] = ["X25519MLKEM768", "X25519Kyber768Draft00"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-005", ids)

    def test_pqctls_005_triggers_on_raw_kyber768(self):
        cfg = clean_tls_cfg()
        cfg["key_exchange_groups"] = ["X25519MLKEM768", "Kyber768"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-005", ids)

    def test_pqctls_006_triggers_on_cbc_cipher(self):
        cfg = clean_tls_cfg()
        cfg["cipher_suites"] = ["TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-006", ids)

    def test_pqctls_006_triggers_on_rc4_or_3des(self):
        cfg = clean_tls_cfg()
        cfg["cipher_suites"] = ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-006", ids)

    def test_pqctls_006_triggers_on_empty_ciphers(self):
        cfg = clean_tls_cfg()
        cfg["cipher_suites"] = []
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-006", ids)

    def test_pqctls_007_triggers_on_rsa_1024(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["key_algorithm"] = "RSA"
        cfg["certificate"]["key_bits"] = 1024
        cfg["certificate"]["pqc_migration_plan"] = True
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-007", ids)

    def test_pqctls_007_triggers_on_rsa_2048_without_plan(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["key_algorithm"] = "RSA"
        cfg["certificate"]["key_bits"] = 2048
        cfg["certificate"]["pqc_migration_plan"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-007", ids)

    def test_pqctls_007_allows_rsa_2048_with_plan(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["key_algorithm"] = "RSA"
        cfg["certificate"]["key_bits"] = 2048
        cfg["certificate"]["pqc_migration_plan"] = True
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-007", ids)

    def test_pqctls_007_allows_rsa_3072_without_plan(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["key_algorithm"] = "RSA"
        cfg["certificate"]["key_bits"] = 3072
        cfg["certificate"]["pqc_migration_plan"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-007", ids)

    def test_pqctls_008_triggers_on_classical_sig_without_dual_cert(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["signature_algorithm"] = "ECDSA-SHA384"
        cfg["certificate"]["dual_cert_pqc_enabled"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-008", ids)

    def test_pqctls_008_clean_when_dual_cert_enabled(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["signature_algorithm"] = "ECDSA-SHA384"
        cfg["certificate"]["dual_cert_pqc_enabled"] = True
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-008", ids)

    def test_pqctls_008_clean_with_slh_dsa_sig(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["signature_algorithm"] = "SLH-DSA-SHA2-256s"
        cfg["certificate"]["dual_cert_pqc_enabled"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-008", ids)

    def test_pqctls_009_triggers_on_sha1_hash(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["signature_hash"] = "SHA-1"
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-009", ids)

    def test_pqctls_009_triggers_on_md5_sig_alg(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["signature_hash"] = "SHA-384"
        cfg["certificate"]["signature_algorithm"] = "MD5withRSA"
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-009", ids)

    def test_pqctls_010_triggers_at_91_days(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["validity_days"] = 91
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-010", ids)

    def test_pqctls_010_clean_at_exact_90_days_boundary(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["validity_days"] = 90
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-010", ids)

    def test_pqctls_010_triggers_at_zero_days(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["validity_days"] = 0
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-010", ids)

    def test_pqctls_011_triggers_when_public_and_no_ocsp(self):
        cfg = clean_tls_cfg()
        cfg["public_facing"] = True
        cfg["ocsp_stapling"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-011", ids)

    def test_pqctls_011_skips_private_internal_listener(self):
        cfg = clean_tls_cfg()
        cfg["public_facing"] = False
        cfg["ocsp_stapling"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-011", ids)

    def test_pqctls_012_triggers_when_ct_sct_missing_public(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["ct_sct_present"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-012", ids)

    def test_pqctls_012_skips_private_internal_listener(self):
        cfg = clean_tls_cfg()
        cfg["public_facing"] = False
        cfg["certificate"]["ct_sct_present"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-012", ids)

    def test_pqctls_013_triggers_when_ca_composite_unready(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["ca_pqc_composite_ready"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-013", ids)

    def test_pqctls_014_triggers_when_hybrid_mtu_unvalidated(self):
        cfg = clean_tls_cfg()
        cfg["estimated_client_hello_bytes"] = 1580
        cfg["mtu_fragmentation_validated"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-014", ids)

    def test_pqctls_014_clean_at_1400_byte_boundary(self):
        cfg = clean_tls_cfg()
        cfg["estimated_client_hello_bytes"] = 1400
        cfg["mtu_fragmentation_validated"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-014", ids)

    def test_pqctls_015_triggers_above_24h_ticket_rotation(self):
        cfg = clean_tls_cfg()
        cfg["session_ticket_rotation_hours"] = 25
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-015", ids)

    def test_pqctls_015_clean_at_24h_boundary(self):
        cfg = clean_tls_cfg()
        cfg["session_ticket_rotation_hours"] = 24
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-015", ids)

    def test_pqctls_015_clean_when_session_tickets_disabled(self):
        cfg = clean_tls_cfg()
        cfg["session_tickets_enabled"] = False
        cfg["session_ticket_rotation_hours"] = 0
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-015", ids)

    def test_pqctls_016_triggers_on_0rtt_without_replay_protection(self):
        cfg = clean_tls_cfg()
        cfg["early_data_0rtt_enabled"] = True
        cfg["early_data_replay_protection"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-016", ids)

    def test_pqctls_016_clean_on_0rtt_with_replay_protection(self):
        cfg = clean_tls_cfg()
        cfg["early_data_0rtt_enabled"] = True
        cfg["early_data_replay_protection"] = True
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-016", ids)

    def test_pqctls_017_triggers_on_low_hsts(self):
        cfg = clean_tls_cfg()
        cfg["hsts_max_age_seconds"] = 86400
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-017", ids)

    def test_pqctls_017_clean_at_exact_1_year_boundary(self):
        cfg = clean_tls_cfg()
        cfg["hsts_max_age_seconds"] = 31536000
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-017", ids)

    def test_pqctls_018_triggers_wildcard_on_critical_boundary(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["is_wildcard"] = True
        cfg["data_sensitivity"] = "high"
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-018", ids)

    def test_pqctls_018_allows_wildcard_on_standard_boundary(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["is_wildcard"] = True
        cfg["data_sensitivity"] = "standard"
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-018", ids)

    def test_pqctls_019_triggers_unpinned_large_trust_store(self):
        cfg = clean_tls_cfg()
        cfg["trust_store_pinned"] = False
        cfg["trusted_root_ca_count"] = 51
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-019", ids)

    def test_pqctls_019_clean_at_50_root_cas_unpinned(self):
        cfg = clean_tls_cfg()
        cfg["trust_store_pinned"] = False
        cfg["trusted_root_ca_count"] = 50
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-019", ids)

    def test_pqctls_020_triggers_when_auto_renewal_disabled(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["auto_renewal_enabled"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-020", ids)

    def test_tls_score_deterministic_and_bounded_0_to_100(self):
        vuln_tls, _ = cli_mod.make_demo_vulnerable_bundle()
        r1 = tls_mod.audit_tls_configs(vuln_tls)
        r2 = tls_mod.audit_tls_configs(vuln_tls)
        self.assertEqual(r1.score, r2.score)
        self.assertGreaterEqual(r1.score, 0)
        self.assertLessEqual(r1.score, 100)
        self.assertEqual(r1.grade, "F")

    def test_tls_grade_boundaries(self):
        self.assertEqual(tls_mod.compute_grade(90), "A")
        self.assertEqual(tls_mod.compute_grade(89), "B")
        self.assertEqual(tls_mod.compute_grade(80), "B")
        self.assertEqual(tls_mod.compute_grade(70), "C")
        self.assertEqual(tls_mod.compute_grade(60), "D")
        self.assertEqual(tls_mod.compute_grade(59), "F")


# =============================================================================
# 2. CycloneDX 1.6 CBOM Auditor Tests (CBOM-001..CBOM-020)
# =============================================================================
class TestCBOMInventoryAuditorRules(unittest.TestCase):
    def test_cbom_catalog_has_exactly_20_rules(self):
        self.assertEqual(len(cbom_mod.CBOM_RULE_CATALOG), 20)
        for i in range(1, 21):
            self.assertIn(f"CBOM-{i:03d}", cbom_mod.CBOM_RULE_CATALOG)

    def test_cbom_clean_baseline_zero_findings_score_100(self):
        report = cbom_mod.audit_cbom_manifest(clean_cbom_doc(), reference_time=FIXED_NOW)
        self.assertEqual(report.findings, [])
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A")
        self.assertEqual(report.hndl_breach_count, 0)

    def test_cbom_001_triggers_on_spec_version_15(self):
        doc = clean_cbom_doc()
        doc["specVersion"] = "1.5"
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-001", ids)

    def test_cbom_001_triggers_on_wrong_bom_format(self):
        doc = clean_cbom_doc()
        doc["bomFormat"] = "SPDX"
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-001", ids)

    def test_cbom_002_triggers_on_empty_components(self):
        doc = clean_cbom_doc()
        doc["components"] = []
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-002", ids)

    def test_cbom_002_triggers_when_only_library_components(self):
        doc = clean_cbom_doc()
        doc["components"] = [{"type": "library", "name": "openssl"}]
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-002", ids)

    def test_cbom_003_triggers_when_owner_missing(self):
        asset = base_clean_asset()
        asset["owner_team"] = ""
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-003", ids)

    def test_cbom_003_triggers_when_criticality_missing(self):
        asset = base_clean_asset()
        asset["criticality"] = ""
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-003", ids)

    def test_cbom_004_triggers_on_mismatched_ml_kem_oid(self):
        asset = base_clean_asset()
        asset["algorithm"] = "ML-KEM-1024"
        asset["oid"] = "2.16.840.1.101.3.4.4.999"
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-004", ids)

    def test_cbom_004_triggers_on_draft_kyber_name(self):
        asset = base_clean_asset()
        asset["algorithm"] = "Kyber768"
        asset["oid"] = "1.3.6.1.4.1.99999.1"
        asset["pqc_meta"]["cnsa2_scope"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-004", ids)

    def test_cbom_004_clean_with_official_ml_dsa_65_oid(self):
        asset = base_clean_asset()
        asset["algorithm"] = "ML-DSA-65"
        asset["oid"] = "2.16.840.1.101.3.4.3.18"
        asset["nist_quantum_security_level"] = 3
        asset["pqc_meta"]["cnsa2_scope"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-004", ids)

    def test_cbom_004_clean_with_official_slh_dsa_256s_oid(self):
        asset = base_clean_asset()
        asset["algorithm"] = "SLH-DSA-SHA2-256s"
        asset["oid"] = "2.16.840.1.101.3.4.3.24"
        asset["nist_quantum_security_level"] = 5
        asset["pqc_meta"]["cnsa2_scope"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-004", ids)

    def test_cbom_005_triggers_ml_kem_512_on_tier0(self):
        asset = base_clean_asset()
        asset["algorithm"] = "ML-KEM-512"
        asset["oid"] = cbom_mod.NIST_PQC_OIDS["ML-KEM-512"]
        asset["nist_quantum_security_level"] = 1
        asset["pqc_meta"]["cnsa2_scope"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-005", ids)

    def test_cbom_005_triggers_ml_kem_768_on_cnsa2_scope(self):
        asset = base_clean_asset()
        asset["algorithm"] = "ML-KEM-768"
        asset["oid"] = cbom_mod.NIST_PQC_OIDS["ML-KEM-768"]
        asset["nist_quantum_security_level"] = 3
        asset["pqc_meta"]["cnsa2_scope"] = True
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-005", ids)

    def test_cbom_005_clean_ml_kem_512_on_standard_non_cnsa(self):
        asset = base_clean_asset()
        asset["algorithm"] = "ML-KEM-512"
        asset["oid"] = cbom_mod.NIST_PQC_OIDS["ML-KEM-512"]
        asset["nist_quantum_security_level"] = 1
        asset["criticality"] = "standard"
        asset["pqc_meta"]["cnsa2_scope"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-005", ids)

    def test_cbom_006_triggers_mosca_hndl_breach_on_rsa2048(self):
        asset = base_clean_asset()
        asset["algorithm"] = "RSA-2048"
        asset["oid"] = "1.2.840.113549.1.1.1"
        asset["shelf_life_years"] = 8
        asset["migration_years"] = 3
        asset["crqc_horizon_years"] = 10
        asset["pqc_meta"]["cnsa2_scope"] = False
        asset["pqc_meta"]["migration_target_year"] = 2029
        doc = make_single_asset_cbom(asset)
        report = cbom_mod.audit_cbom_manifest(doc, FIXED_NOW)
        self.assertIn("CBOM-006", {f.rule_id for f in report.findings})
        self.assertEqual(report.hndl_breach_count, 1)

    def test_cbom_006_clean_when_x_plus_y_equals_z(self):
        asset = base_clean_asset()
        asset["algorithm"] = "RSA-2048"
        asset["oid"] = "1.2.840.113549.1.1.1"
        asset["shelf_life_years"] = 7
        asset["migration_years"] = 3
        asset["crqc_horizon_years"] = 10
        asset["pqc_meta"]["cnsa2_scope"] = False
        asset["pqc_meta"]["migration_target_year"] = 2029
        doc = make_single_asset_cbom(asset)
        report = cbom_mod.audit_cbom_manifest(doc, FIXED_NOW)
        self.assertNotIn("CBOM-006", {f.rule_id for f in report.findings})
        self.assertEqual(report.hndl_breach_count, 0)

    def test_cbom_006_clean_on_quantum_safe_ml_kem_even_with_long_shelf_life(self):
        asset = base_clean_asset()
        asset["shelf_life_years"] = 25
        asset["migration_years"] = 3
        asset["crqc_horizon_years"] = 10
        doc = make_single_asset_cbom(asset)
        report = cbom_mod.audit_cbom_manifest(doc, FIXED_NOW)
        self.assertNotIn("CBOM-006", {f.rule_id for f in report.findings})

    def test_cbom_007_triggers_cnsa2_firmware_signing_using_ecdsa(self):
        asset = base_clean_asset()
        asset["algorithm"] = "ECDSA-P384"
        asset["oid"] = "1.2.840.10045.4.3.3"
        asset["domain"] = "firmware-signing"
        asset["pqc_meta"]["cnsa2_scope"] = True
        asset["pqc_meta"]["migration_target_year"] = 2028
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-007", ids)

    def test_cbom_007_clean_cnsa2_firmware_signing_using_ml_dsa_87(self):
        asset = base_clean_asset()
        asset["algorithm"] = "ML-DSA-87"
        asset["oid"] = cbom_mod.NIST_PQC_OIDS["ML-DSA-87"]
        asset["domain"] = "firmware-signing"
        asset["pqc_meta"]["cnsa2_scope"] = True
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-007", ids)

    def test_cbom_008_triggers_missing_target_year_on_rsa(self):
        asset = base_clean_asset()
        asset["algorithm"] = "RSA-2048"
        asset["oid"] = "1.2.840.113549.1.1.1"
        asset["shelf_life_years"] = 2
        asset["pqc_meta"]["cnsa2_scope"] = False
        asset["pqc_meta"]["migration_target_year"] = 0
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-008", ids)

    def test_cbom_008_triggers_cnsa2_target_2032_over_2030_cap(self):
        asset = base_clean_asset()
        asset["algorithm"] = "ECDSA-P384"
        asset["oid"] = "1.2.840.10045.4.3.3"
        asset["domain"] = "general"
        asset["shelf_life_years"] = 2
        asset["pqc_meta"]["cnsa2_scope"] = True
        asset["pqc_meta"]["migration_target_year"] = 2032
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-008", ids)

    def test_cbom_008_clean_non_cnsa_target_2033(self):
        asset = base_clean_asset()
        asset["algorithm"] = "ECDSA-P384"
        asset["oid"] = "1.2.840.10045.4.3.3"
        asset["domain"] = "general"
        asset["shelf_life_years"] = 2
        asset["pqc_meta"]["cnsa2_scope"] = False
        asset["pqc_meta"]["migration_target_year"] = 2033
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-008", ids)

    def test_cbom_009_triggers_hsm_fips_level_2(self):
        asset = base_clean_asset()
        asset["algorithm"] = "AES-256-GCM"
        asset["oid"] = "2.16.840.1.101.3.4.1.46"
        asset["primitive"] = "ae"
        asset["domain"] = "hsm"
        asset["pqc_meta"]["fips_140_3_level"] = 2
        asset["pqc_meta"]["hsm_pqc_firmware_ready"] = True
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-009", ids)

    def test_cbom_009_triggers_hsm_no_pqc_firmware(self):
        asset = base_clean_asset()
        asset["algorithm"] = "AES-256-GCM"
        asset["oid"] = "2.16.840.1.101.3.4.1.46"
        asset["primitive"] = "ae"
        asset["domain"] = "hsm"
        asset["pqc_meta"]["fips_140_3_level"] = 3
        asset["pqc_meta"]["hsm_pqc_firmware_ready"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-009", ids)

    def test_cbom_009_clean_hsm_level_3_pqc_ready(self):
        asset = base_clean_asset()
        asset["algorithm"] = "AES-256-GCM"
        asset["oid"] = "2.16.840.1.101.3.4.1.46"
        asset["primitive"] = "ae"
        asset["domain"] = "hsm"
        asset["pqc_meta"]["fips_140_3_level"] = 3
        asset["pqc_meta"]["hsm_pqc_firmware_ready"] = True
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-009", ids)

    def test_cbom_010_triggers_aes_128_gcm(self):
        asset = base_clean_asset()
        asset["algorithm"] = "AES-128-GCM"
        asset["oid"] = "2.16.840.1.101.3.4.1.6"
        asset["primitive"] = "ae"
        asset["classical_security_bits"] = 128
        asset["domain"] = "general"
        asset["pqc_meta"]["cnsa2_scope"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-010", ids)

    def test_cbom_010_clean_aes_256_gcm(self):
        asset = base_clean_asset()
        asset["algorithm"] = "AES-256-GCM"
        asset["oid"] = "2.16.840.1.101.3.4.1.46"
        asset["primitive"] = "ae"
        asset["classical_security_bits"] = 256
        asset["domain"] = "general"
        asset["pqc_meta"]["cnsa2_scope"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-010", ids)

    def test_cbom_011_triggers_sha1_hash(self):
        asset = base_clean_asset()
        asset["algorithm"] = "SHA-1"
        asset["oid"] = "1.3.14.3.2.26"
        asset["primitive"] = "hash"
        asset["domain"] = "general"
        asset["pqc_meta"]["cnsa2_scope"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-011", ids)

    def test_cbom_011_triggers_sha256_on_cnsa2_scope(self):
        asset = base_clean_asset()
        asset["algorithm"] = "SHA-256"
        asset["oid"] = "2.16.840.1.101.3.4.2.1"
        asset["primitive"] = "hash"
        asset["domain"] = "general"
        asset["pqc_meta"]["cnsa2_scope"] = True
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-011", ids)

    def test_cbom_011_clean_sha384_on_cnsa2_scope(self):
        asset = base_clean_asset()
        asset["algorithm"] = "SHA-384"
        asset["oid"] = "2.16.840.1.101.3.4.2.2"
        asset["primitive"] = "hash"
        asset["domain"] = "general"
        asset["pqc_meta"]["cnsa2_scope"] = True
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-011", ids)

    def test_cbom_011_clean_shake256_on_tier0(self):
        asset = base_clean_asset()
        asset["algorithm"] = "SHAKE256"
        asset["oid"] = "2.16.840.1.101.3.4.2.12"
        asset["primitive"] = "hash"
        asset["domain"] = "general"
        asset["pqc_meta"]["cnsa2_scope"] = True
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-011", ids)

    def test_cbom_012_triggers_kms_rsa_oaep_wrapping(self):
        asset = base_clean_asset()
        asset["domain"] = "kms-envelope"
        asset["pqc_meta"]["kek_wrapping_mode"] = "rsa-oaep"
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-012", ids)

    def test_cbom_012_clean_kms_hybrid_mlkem_wrapping(self):
        asset = base_clean_asset()
        asset["domain"] = "kms-envelope"
        asset["pqc_meta"]["kek_wrapping_mode"] = "ml-kem-1024-hybrid"
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-012", ids)

    def test_cbom_013_triggers_jwt_rs256_no_dual_jwks(self):
        asset = base_clean_asset()
        asset["domain"] = "jwt"
        asset["pqc_meta"]["jwt_alg"] = "RS256"
        asset["pqc_meta"]["dual_jwks_agility"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-013", ids)

    def test_cbom_013_clean_jwt_rs256_with_dual_jwks(self):
        asset = base_clean_asset()
        asset["domain"] = "oidc"
        asset["pqc_meta"]["jwt_alg"] = "ES256"
        asset["pqc_meta"]["dual_jwks_agility"] = True
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-013", ids)

    def test_cbom_014_triggers_ssh_without_hybrid_kex(self):
        asset = base_clean_asset()
        asset["domain"] = "ssh"
        asset["pqc_meta"]["ssh_kex_algorithms"] = ["curve25519-sha256", "ecdh-sha2-nistp256"]
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-014", ids)

    def test_cbom_014_clean_ssh_with_mlkem768x25519(self):
        asset = base_clean_asset()
        asset["domain"] = "ssh"
        asset["pqc_meta"]["ssh_kex_algorithms"] = ["mlkem768x25519-sha256", "curve25519-sha256"]
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-014", ids)

    def test_cbom_014_clean_ssh_with_sntrup761_csv_string(self):
        asset = base_clean_asset()
        asset["domain"] = "ssh"
        asset["pqc_meta"]["ssh_kex_algorithms"] = "sntrup761x25519-sha512@openssh.com,curve25519-sha256"
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-014", ids)

    def test_cbom_015_triggers_s3_archive_7y_classical_kek(self):
        asset = base_clean_asset()
        asset["domain"] = "s3-archive"
        asset["pqc_meta"]["retention_years"] = 7
        asset["pqc_meta"]["pqc_or_symmetric_256_kek"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-015", ids)

    def test_cbom_015_clean_s3_archive_6y_boundary(self):
        asset = base_clean_asset()
        asset["domain"] = "backup-storage"
        asset["pqc_meta"]["retention_years"] = 6.5
        asset["pqc_meta"]["pqc_or_symmetric_256_kek"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-015", ids)

    def test_cbom_015_clean_s3_archive_10y_with_pqc_kek(self):
        asset = base_clean_asset()
        asset["domain"] = "s3-archive"
        asset["pqc_meta"]["retention_years"] = 10
        asset["pqc_meta"]["pqc_or_symmetric_256_kek"] = True
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-015", ids)

    def test_cbom_016_triggers_agility_tier_1(self):
        asset = base_clean_asset()
        asset["pqc_meta"]["crypto_agility_tier"] = 1
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-016", ids)

    def test_cbom_016_clean_agility_tier_2(self):
        asset = base_clean_asset()
        asset["pqc_meta"]["crypto_agility_tier"] = 2
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-016", ids)

    def test_cbom_017_triggers_rotation_366_days(self):
        asset = base_clean_asset()
        asset["pqc_meta"]["rotation_days"] = 366
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-017", ids)

    def test_cbom_017_triggers_rotation_0_days(self):
        asset = base_clean_asset()
        asset["pqc_meta"]["rotation_days"] = 0
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-017", ids)

    def test_cbom_017_clean_at_365_days_boundary(self):
        asset = base_clean_asset()
        asset["pqc_meta"]["rotation_days"] = 365
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-017", ids)

    def test_cbom_018_triggers_constant_time_unverified(self):
        asset = base_clean_asset()
        asset["pqc_meta"]["constant_time_verified"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-018", ids)

    def test_cbom_018_clean_constant_time_verified(self):
        asset = base_clean_asset()
        asset["pqc_meta"]["constant_time_verified"] = True
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-018", ids)

    def test_cbom_019_triggers_unattested_third_party_vendor(self):
        asset = base_clean_asset()
        asset["pqc_meta"]["third_party_vendor"] = True
        asset["pqc_meta"]["vendor_pqc_attested"] = False
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-019", ids)

    def test_cbom_019_clean_attested_third_party_vendor(self):
        asset = base_clean_asset()
        asset["pqc_meta"]["third_party_vendor"] = True
        asset["pqc_meta"]["vendor_pqc_attested"] = True
        doc = make_single_asset_cbom(asset)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-019", ids)

    def test_cbom_020_triggers_stale_31_days(self):
        old_ts = (FIXED_NOW - timedelta(days=31)).strftime("%Y-%m-%dT%H:%M:%SZ")
        doc = make_single_asset_cbom(base_clean_asset(), timestamp=old_ts)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-020", ids)

    def test_cbom_020_clean_at_30_days_boundary(self):
        ok_ts = (FIXED_NOW - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        doc = make_single_asset_cbom(base_clean_asset(), timestamp=ok_ts)
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertNotIn("CBOM-020", ids)

    def test_cbom_020_triggers_manual_discovery_source(self):
        doc = make_single_asset_cbom(base_clean_asset(), timestamp=FIXED_TS)
        doc["metadata"]["properties"] = [{"name": "pqc:discovery_source", "value": "manual"}]
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-020", ids)

    def test_cbom_020_triggers_malformed_timestamp(self):
        doc = make_single_asset_cbom(base_clean_asset(), timestamp="not-a-timestamp")
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(doc, FIXED_NOW).findings}
        self.assertIn("CBOM-020", ids)


# =============================================================================
# 3. Mosca's Theorem HNDL Math & NIST OID Registry Tests
# =============================================================================
class TestMoscaMathAndNISTRegistry(unittest.TestCase):
    def test_mosca_breach_true_when_x_plus_y_gt_z(self):
        res = cbom_mod.calculate_mosca_risk(10.0, 3.0, 10.0)
        self.assertTrue(res.is_hndl_breach)
        self.assertEqual(res.total_exposure_years, 13.0)
        self.assertEqual(res.margin_years, -3.0)
        self.assertEqual(res.risk_band, "CRITICAL_HNDL_BREACH")

    def test_mosca_exact_boundary_x_plus_y_eq_z_not_breach(self):
        res = cbom_mod.calculate_mosca_risk(7.0, 3.0, 10.0)
        self.assertFalse(res.is_hndl_breach)
        self.assertEqual(res.margin_years, 0.0)
        self.assertEqual(res.risk_band, "HIGH_URGENCY_BUFFER")

    def test_mosca_high_urgency_buffer_2y(self):
        res = cbom_mod.calculate_mosca_risk(5.0, 3.0, 10.0)
        self.assertFalse(res.is_hndl_breach)
        self.assertEqual(res.margin_years, 2.0)
        self.assertEqual(res.risk_band, "HIGH_URGENCY_BUFFER")

    def test_mosca_moderate_planning_window(self):
        res = cbom_mod.calculate_mosca_risk(3.0, 2.5, 10.0)
        self.assertEqual(res.margin_years, 4.5)
        self.assertEqual(res.risk_band, "MODERATE_PLANNING_WINDOW")

    def test_mosca_controlled_horizon(self):
        res = cbom_mod.calculate_mosca_risk(1.0, 1.0, 10.0)
        self.assertEqual(res.margin_years, 8.0)
        self.assertEqual(res.risk_band, "CONTROLLED_HORIZON")

    def test_mosca_zero_shelf_life_allowed(self):
        res = cbom_mod.calculate_mosca_risk(0.0, 2.0, 10.0)
        self.assertFalse(res.is_hndl_breach)
        self.assertEqual(res.total_exposure_years, 2.0)

    def test_mosca_negative_shelf_life_raises(self):
        with self.assertRaises(ValueError):
            cbom_mod.calculate_mosca_risk(-1.0, 2.0, 10.0)

    def test_mosca_negative_migration_raises(self):
        with self.assertRaises(ValueError):
            cbom_mod.calculate_mosca_risk(5.0, -0.5, 10.0)

    def test_mosca_zero_crqc_horizon_raises(self):
        with self.assertRaises(ValueError):
            cbom_mod.calculate_mosca_risk(5.0, 2.0, 0.0)

    def test_mosca_to_dict_keys(self):
        d = cbom_mod.calculate_mosca_risk(6, 2, 10).to_dict()
        for key in (
            "shelf_life_years",
            "migration_years",
            "crqc_horizon_years",
            "total_exposure_years",
            "margin_years",
            "is_hndl_breach",
            "risk_band",
        ):
            self.assertIn(key, d)

    def test_nist_fips_203_oids_exact(self):
        self.assertEqual(cbom_mod.NIST_PQC_OIDS["ML-KEM-512"], "2.16.840.1.101.3.4.4.1")
        self.assertEqual(cbom_mod.NIST_PQC_OIDS["ML-KEM-768"], "2.16.840.1.101.3.4.4.2")
        self.assertEqual(cbom_mod.NIST_PQC_OIDS["ML-KEM-1024"], "2.16.840.1.101.3.4.4.3")

    def test_nist_fips_204_oids_exact(self):
        self.assertEqual(cbom_mod.NIST_PQC_OIDS["ML-DSA-44"], "2.16.840.1.101.3.4.3.17")
        self.assertEqual(cbom_mod.NIST_PQC_OIDS["ML-DSA-65"], "2.16.840.1.101.3.4.3.18")
        self.assertEqual(cbom_mod.NIST_PQC_OIDS["ML-DSA-87"], "2.16.840.1.101.3.4.3.19")

    def test_nist_fips_205_slh_dsa_count_and_oids(self):
        slh_keys = [k for k in cbom_mod.NIST_PQC_OIDS if k.startswith("SLH-DSA-")]
        self.assertEqual(len(slh_keys), 12)
        self.assertEqual(cbom_mod.NIST_PQC_OIDS["SLH-DSA-SHA2-128s"], "2.16.840.1.101.3.4.3.20")
        self.assertEqual(cbom_mod.NIST_PQC_OIDS["SLH-DSA-SHAKE-256f"], "2.16.840.1.101.3.4.3.31")

    def test_nist_security_levels_registry_complete(self):
        self.assertEqual(set(cbom_mod.NIST_PQC_OIDS.keys()), set(cbom_mod.NIST_PQC_SECURITY_LEVELS.keys()))
        self.assertEqual(cbom_mod.NIST_PQC_SECURITY_LEVELS["ML-KEM-768"], 3)
        self.assertEqual(cbom_mod.NIST_PQC_SECURITY_LEVELS["ML-KEM-1024"], 5)
        self.assertEqual(cbom_mod.NIST_PQC_SECURITY_LEVELS["ML-DSA-44"], 2)


# =============================================================================
# 4. CycloneDX 1.6 CBOM Builder Tests
# =============================================================================
class TestCycloneDX16Builder(unittest.TestCase):
    def test_builder_schema_uri_and_version(self):
        doc = cbom_mod.build_cyclonedx_16_cbom("core-api", [base_clean_asset()], timestamp=FIXED_TS)
        self.assertEqual(doc["$schema"], "http://cyclonedx.org/schema/bom-1.6.schema.json")
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["specVersion"], "1.6")

    def test_builder_serial_number_deterministic(self):
        d1 = cbom_mod.build_cyclonedx_16_cbom("core-api", [base_clean_asset()], timestamp=FIXED_TS)
        d2 = cbom_mod.build_cyclonedx_16_cbom("core-api", [base_clean_asset()], timestamp=FIXED_TS)
        self.assertEqual(d1["serialNumber"], d2["serialNumber"])
        self.assertTrue(d1["serialNumber"].startswith("urn:uuid:"))

    def test_builder_serial_changes_for_different_system(self):
        d1 = cbom_mod.build_cyclonedx_16_cbom("sys-a", [base_clean_asset()], timestamp=FIXED_TS)
        d2 = cbom_mod.build_cyclonedx_16_cbom("sys-b", [base_clean_asset()], timestamp=FIXED_TS)
        self.assertNotEqual(d1["serialNumber"], d2["serialNumber"])

    def test_builder_embeds_tool_213_and_ls103(self):
        doc = cbom_mod.build_cyclonedx_16_cbom("core-api", [base_clean_asset()], timestamp=FIXED_TS)
        tool = doc["metadata"]["tools"]["components"][0]
        self.assertEqual(tool["bom-ref"], "tool_213")
        props = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
        self.assertEqual(props["pqc:ecosystem_sku"], "LS-103")
        self.assertEqual(props["pqc:discovery_source"], "ci-automated")

    def test_builder_component_crypto_properties_populated(self):
        doc = cbom_mod.build_cyclonedx_16_cbom("core-api", [base_clean_asset()], timestamp=FIXED_TS)
        comp = doc["components"][0]
        self.assertEqual(comp["type"], "cryptographic-asset")
        self.assertEqual(comp["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.4.3")
        self.assertEqual(
            comp["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"],
            "ML-KEM-1024",
        )

    def test_builder_output_passes_own_auditor_cleanly(self):
        doc = cbom_mod.build_cyclonedx_16_cbom("core-api", [base_clean_asset()], timestamp=FIXED_TS)
        report = cbom_mod.audit_cbom_manifest(doc, reference_time=FIXED_NOW)
        self.assertEqual(report.score, 100)
        self.assertEqual(report.findings, [])

    def test_builder_handles_multiple_assets_preserving_order(self):
        a1 = base_clean_asset()
        a1["bom_ref"] = "first-ref"
        a2 = base_clean_asset()
        a2["bom_ref"] = "second-ref"
        a2["algorithm"] = "ML-DSA-87"
        a2["oid"] = cbom_mod.NIST_PQC_OIDS["ML-DSA-87"]
        doc = cbom_mod.build_cyclonedx_16_cbom("multi", [a1, a2], timestamp=FIXED_TS)
        self.assertEqual([c["bom-ref"] for c in doc["components"]], ["first-ref", "second-ref"])


# =============================================================================
# 5. Cross-Pillar Correlation Rules (PQCX-001..PQCX-005)
# =============================================================================
class TestCrossPillarCorrelationRules(unittest.TestCase):
    def test_cross_catalog_has_exactly_5_rules(self):
        self.assertEqual(len(cli_mod.CROSS_RULE_CATALOG), 5)
        for i in range(1, 6):
            self.assertIn(f"PQCX-{i:03d}", cli_mod.CROSS_RULE_CATALOG)

    def test_total_rule_count_across_all_three_pillars_is_45(self):
        total = (
            len(tls_mod.RULE_CATALOG)
            + len(cbom_mod.CBOM_RULE_CATALOG)
            + len(cli_mod.CROSS_RULE_CATALOG)
        )
        self.assertEqual(total, 45)

    def test_clean_unified_audit_has_zero_cross_findings_and_score_100(self):
        tls_cfgs, cbom = cli_mod.make_demo_clean_bundle(timestamp=FIXED_TS)
        report = cli_mod.run_unified_audit(tls_cfgs, cbom, reference_time=FIXED_NOW)
        self.assertEqual(report.cross_findings, [])
        self.assertEqual(report.overall_score, 100)
        self.assertEqual(report.overall_grade, "A")
        self.assertTrue(report.policy_passed)

    def test_pqcx_001_triggers_hndl_breach_plus_classical_tls(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["key_exchange_groups"] = ["X25519"]
        asset = base_clean_asset()
        asset["algorithm"] = "RSA-2048"
        asset["oid"] = "1.2.840.113549.1.1.1"
        asset["shelf_life_years"] = 9
        asset["migration_years"] = 3
        asset["crqc_horizon_years"] = 10
        asset["pqc_meta"]["cnsa2_scope"] = False
        asset["pqc_meta"]["migration_target_year"] = 2028
        cbom = make_single_asset_cbom(asset)
        report = cli_mod.run_unified_audit([tls_cfg], cbom, reference_time=FIXED_NOW)
        self.assertIn("PQCX-001", {f.rule_id for f in report.cross_findings})

    def test_pqcx_001_not_triggered_when_hybrid_tls_active(self):
        tls_cfg = clean_tls_cfg()
        asset = base_clean_asset()
        asset["algorithm"] = "RSA-2048"
        asset["oid"] = "1.2.840.113549.1.1.1"
        asset["shelf_life_years"] = 9
        asset["migration_years"] = 3
        asset["crqc_horizon_years"] = 10
        asset["pqc_meta"]["cnsa2_scope"] = False
        asset["pqc_meta"]["migration_target_year"] = 2028
        cbom = make_single_asset_cbom(asset)
        report = cli_mod.run_unified_audit([tls_cfg], cbom, reference_time=FIXED_NOW)
        self.assertNotIn("PQCX-001", {f.rule_id for f in report.cross_findings})

    def test_pqcx_002_triggers_unpinned_roots_plus_missing_owner(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["trust_store_pinned"] = False
        tls_cfg["trusted_root_ca_count"] = 120
        asset = base_clean_asset()
        asset["owner_team"] = ""
        cbom = make_single_asset_cbom(asset)
        report = cli_mod.run_unified_audit([tls_cfg], cbom, reference_time=FIXED_NOW)
        self.assertIn("PQCX-002", {f.rule_id for f in report.cross_findings})

    def test_pqcx_002_not_triggered_when_owner_present(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["trust_store_pinned"] = False
        tls_cfg["trusted_root_ca_count"] = 120
        cbom = make_single_asset_cbom(base_clean_asset())
        report = cli_mod.run_unified_audit([tls_cfg], cbom, reference_time=FIXED_NOW)
        self.assertNotIn("PQCX-002", {f.rule_id for f in report.cross_findings})

    def test_pqcx_003_triggers_non_pqc_hsm_plus_long_lived_cert(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["certificate"]["validity_days"] = 365
        asset = base_clean_asset()
        asset["algorithm"] = "AES-256-GCM"
        asset["oid"] = "2.16.840.1.101.3.4.1.46"
        asset["primitive"] = "ae"
        asset["domain"] = "hsm"
        asset["pqc_meta"]["fips_140_3_level"] = 2
        asset["pqc_meta"]["hsm_pqc_firmware_ready"] = False
        cbom = make_single_asset_cbom(asset)
        report = cli_mod.run_unified_audit([tls_cfg], cbom, reference_time=FIXED_NOW)
        self.assertIn("PQCX-003", {f.rule_id for f in report.cross_findings})

    def test_pqcx_003_not_triggered_when_hsm_pqc_ready(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["certificate"]["validity_days"] = 365
        cbom = clean_cbom_doc()
        report = cli_mod.run_unified_audit([tls_cfg], cbom, reference_time=FIXED_NOW)
        self.assertNotIn("PQCX-003", {f.rule_id for f in report.cross_findings})

    def test_pqcx_004_triggers_mtu_unvalidated_plus_no_auto_renewal(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["mtu_fragmentation_validated"] = False
        tls_cfg["certificate"]["auto_renewal_enabled"] = False
        report = cli_mod.run_unified_audit([tls_cfg], clean_cbom_doc(), reference_time=FIXED_NOW)
        self.assertIn("PQCX-004", {f.rule_id for f in report.cross_findings})

    def test_pqcx_004_not_triggered_when_auto_renewal_on(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["mtu_fragmentation_validated"] = False
        tls_cfg["certificate"]["auto_renewal_enabled"] = True
        report = cli_mod.run_unified_audit([tls_cfg], clean_cbom_doc(), reference_time=FIXED_NOW)
        self.assertNotIn("PQCX-004", {f.rule_id for f in report.cross_findings})

    def test_pqcx_005_triggers_cnsa2_plus_draft_kyber_plus_low_agility(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["key_exchange_groups"] = ["X25519MLKEM768", "X25519Kyber768Draft00"]
        asset = base_clean_asset()
        asset["algorithm"] = "ECDSA-P384"
        asset["oid"] = "1.2.840.10045.4.3.3"
        asset["domain"] = "firmware-signing"
        asset["pqc_meta"]["cnsa2_scope"] = True
        asset["pqc_meta"]["crypto_agility_tier"] = 1
        cbom = make_single_asset_cbom(asset)
        report = cli_mod.run_unified_audit([tls_cfg], cbom, reference_time=FIXED_NOW)
        self.assertIn("PQCX-005", {f.rule_id for f in report.cross_findings})

    def test_pqcx_005_not_triggered_when_agility_tier_2(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["key_exchange_groups"] = ["X25519MLKEM768", "X25519Kyber768Draft00"]
        asset = base_clean_asset()
        asset["algorithm"] = "ECDSA-P384"
        asset["oid"] = "1.2.840.10045.4.3.3"
        asset["domain"] = "firmware-signing"
        asset["pqc_meta"]["cnsa2_scope"] = True
        asset["pqc_meta"]["crypto_agility_tier"] = 2
        cbom = make_single_asset_cbom(asset)
        report = cli_mod.run_unified_audit([tls_cfg], cbom, reference_time=FIXED_NOW)
        self.assertNotIn("PQCX-005", {f.rule_id for f in report.cross_findings})

    def test_vulnerable_demo_triggers_multiple_cross_rules_and_blocks_policy(self):
        tls_cfgs, cbom = cli_mod.make_demo_vulnerable_bundle()
        report = cli_mod.run_unified_audit(tls_cfgs, cbom, reference_time=FIXED_NOW)
        cross_ids = {f.rule_id for f in report.cross_findings}
        self.assertIn("PQCX-001", cross_ids)
        self.assertIn("PQCX-002", cross_ids)
        self.assertIn("PQCX-003", cross_ids)
        self.assertIn("PQCX-005", cross_ids)
        self.assertFalse(report.policy_passed)
        self.assertEqual(report.overall_grade, "F")

    def test_cross_penalty_reduces_overall_score(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["mtu_fragmentation_validated"] = False
        tls_cfg["certificate"]["auto_renewal_enabled"] = False
        report = cli_mod.run_unified_audit([tls_cfg], clean_cbom_doc(), reference_time=FIXED_NOW)
        self.assertEqual(report.cross_penalty, 10)
        expected = round((report.tls_score + report.cbom_score) / 2) - 10
        self.assertEqual(report.overall_score, expected)


# =============================================================================
# 6. OASIS SARIF 2.1.0, Markdown Brief, Policy Gate & CLI Exit Code Tests
# =============================================================================
class TestExportsAndCLIBehavior(unittest.TestCase):
    def test_sarif_210_schema_and_version(self):
        tls_cfgs, cbom = cli_mod.make_demo_vulnerable_bundle()
        report = cli_mod.run_unified_audit(tls_cfgs, cbom, reference_time=FIXED_NOW)
        sarif = cli_mod.export_sarif_210(report, artifact_uri="prod.cbom.json")
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)

    def test_sarif_210_driver_lists_all_45_rules(self):
        tls_cfgs, cbom = cli_mod.make_demo_clean_bundle(timestamp=FIXED_TS)
        report = cli_mod.run_unified_audit(tls_cfgs, cbom, reference_time=FIXED_NOW)
        sarif = cli_mod.export_sarif_210(report)
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "PostQuantumPQCReadinessGuard")
        self.assertEqual(driver["properties"]["tool_id"], "tool_213")
        self.assertEqual(len(driver["rules"]), 45)
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_sarif_210_results_match_total_findings_count(self):
        tls_cfgs, cbom = cli_mod.make_demo_vulnerable_bundle()
        report = cli_mod.run_unified_audit(tls_cfgs, cbom, reference_time=FIXED_NOW)
        sarif = cli_mod.export_sarif_210(report)
        expected = (
            len(report.tls_report.findings)
            + len(report.cbom_report.findings)
            + len(report.cross_findings)
        )
        self.assertEqual(len(sarif["runs"][0]["results"]), expected)

    def test_sarif_210_result_structure_has_locations_and_valid_levels(self):
        tls_cfgs, cbom = cli_mod.make_demo_vulnerable_bundle()
        report = cli_mod.run_unified_audit(tls_cfgs, cbom, reference_time=FIXED_NOW)
        sarif = cli_mod.export_sarif_210(report, artifact_uri="bundle.json")
        valid_levels = {"error", "warning", "note"}
        for res in sarif["runs"][0]["results"]:
            self.assertIn(res["level"], valid_levels)
            self.assertIn("ruleId", res)
            self.assertEqual(
                res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                "bundle.json",
            )

    def test_markdown_brief_contains_pass_status_and_ecosystem_skus(self):
        tls_cfgs, cbom = cli_mod.make_demo_clean_bundle(timestamp=FIXED_TS)
        report = cli_mod.run_unified_audit(tls_cfgs, cbom, reference_time=FIXED_NOW)
        md = cli_mod.export_markdown_brief(report)
        self.assertIn("(PASS)", md)
        self.assertIn("LS-103", md)
        self.assertIn("LS-100", md)
        self.assertIn("tool_213", md)
        self.assertIn("No policy violations detected", md)

    def test_markdown_brief_contains_blocked_status_and_findings_table(self):
        tls_cfgs, cbom = cli_mod.make_demo_vulnerable_bundle()
        report = cli_mod.run_unified_audit(tls_cfgs, cbom, reference_time=FIXED_NOW)
        md = cli_mod.export_markdown_brief(report)
        self.assertIn("(BLOCKED)", md)
        self.assertIn("PQCX-001", md)
        self.assertIn("PQCTLS-001", md)
        self.assertIn("CBOM-006", md)

    def test_policy_gate_fail_on_low_blocks_on_low_finding(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["hsts_max_age_seconds"] = 100
        report = cli_mod.run_unified_audit(
            [tls_cfg], clean_cbom_doc(), min_score=50, fail_on="LOW", reference_time=FIXED_NOW
        )
        self.assertFalse(report.policy_passed)

    def test_policy_gate_fail_on_critical_allows_low_finding_if_score_ok(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["hsts_max_age_seconds"] = 100
        report = cli_mod.run_unified_audit(
            [tls_cfg], clean_cbom_doc(), min_score=80, fail_on="CRITICAL", reference_time=FIXED_NOW
        )
        self.assertTrue(report.policy_passed)

    def test_policy_gate_min_score_blocks_even_without_critical(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["hsts_max_age_seconds"] = 100
        report = cli_mod.run_unified_audit(
            [tls_cfg], clean_cbom_doc(), min_score=100, fail_on="CRITICAL", reference_time=FIXED_NOW
        )
        self.assertFalse(report.policy_passed)

    def test_cli_demo_clean_exit_code_0_and_all_outputs_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            rc = cli_mod.main(
                [
                    "--demo-clean",
                    "--json-out",
                    str(t / "report.json"),
                    "--md-out",
                    str(t / "brief.md"),
                    "--sarif-out",
                    str(t / "gate.sarif"),
                    "--cbom-out",
                    str(t / "out.cbom.json"),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue((t / "report.json").is_file())
            self.assertTrue((t / "brief.md").is_file())
            self.assertTrue((t / "gate.sarif").is_file())
            self.assertTrue((t / "out.cbom.json").is_file())
            sarif = json.loads((t / "gate.sarif").read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            cbom = json.loads((t / "out.cbom.json").read_text(encoding="utf-8"))
            self.assertEqual(cbom["specVersion"], "1.6")

    def test_cli_demo_vulnerable_exit_code_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = cli_mod.main(["--demo-vulnerable", "--json-out", str(Path(tmp) / "v.json")])
            self.assertEqual(rc, 2)

    def test_cli_mutually_exclusive_demos_exit_code_1(self):
        rc = cli_mod.main(["--demo-clean", "--demo-vulnerable"])
        self.assertEqual(rc, 1)

    def test_cli_missing_required_inputs_exit_code_1(self):
        rc = cli_mod.main([])
        self.assertEqual(rc, 1)

    def test_cli_nonexistent_file_exit_code_1(self):
        rc = cli_mod.main(["--tls-input", "/nonexistent/tls.json", "--cbom-input", "/nonexistent/cbom.json"])
        self.assertEqual(rc, 1)

    def test_cli_malformed_json_file_exit_code_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not-valid-json", encoding="utf-8")
            rc = cli_mod.main(["--tls-input", str(bad), "--cbom-input", str(bad)])
            self.assertEqual(rc, 1)

    def test_cli_file_inputs_clean_exit_code_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            tls_cfgs, cbom = cli_mod.make_demo_clean_bundle()
            (t / "tls.json").write_text(json.dumps({"tls_endpoints": tls_cfgs}), encoding="utf-8")
            (t / "cbom.json").write_text(json.dumps(cbom), encoding="utf-8")
            rc = cli_mod.main(
                [
                    "--tls-input",
                    str(t / "tls.json"),
                    "--cbom-input",
                    str(t / "cbom.json"),
                    "--json-out",
                    str(t / "out.json"),
                ]
            )
            self.assertEqual(rc, 0)
            out = json.loads((t / "out.json").read_text(encoding="utf-8"))
            self.assertEqual(out["overall_score"], 100)

    def test_standalone_tls_cli_exit_0_and_2_and_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "clean.json").write_text(json.dumps([clean_tls_cfg()]), encoding="utf-8")
            vuln_tls, _ = cli_mod.make_demo_vulnerable_bundle()
            (t / "vuln.json").write_text(json.dumps(vuln_tls), encoding="utf-8")
            self.assertEqual(tls_mod._cli(["--input", str(t / "clean.json"), "--json-out", str(t / "c.out")]), 0)
            self.assertEqual(tls_mod._cli(["--input", str(t / "vuln.json"), "--json-out", str(t / "v.out")]), 2)
            self.assertEqual(tls_mod._cli(["--input", str(t / "missing.json")]), 1)

    def test_standalone_cbom_cli_exit_0_and_2_and_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            _, clean_c = cli_mod.make_demo_clean_bundle()
            _, vuln_c = cli_mod.make_demo_vulnerable_bundle()
            (t / "clean.json").write_text(json.dumps(clean_c), encoding="utf-8")
            (t / "vuln.json").write_text(json.dumps(vuln_c), encoding="utf-8")
            self.assertEqual(cbom_mod._cli(["--input", str(t / "clean.json"), "--json-out", str(t / "c.out")]), 0)
            self.assertEqual(cbom_mod._cli(["--input", str(t / "vuln.json"), "--json-out", str(t / "v.out")]), 2)
            self.assertEqual(cbom_mod._cli(["--input", str(t / "missing.json")]), 1)

    def test_subprocess_cli_zero_bytecode_hygiene(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(CODE_DIR / "pqc_readiness_gate_cli.py"), "--demo-clean"],
            capture_output=True,
            text=True,
            env={"PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin:/usr/local/bin"},
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["tool_id"], "tool_213")
        pyc_files = list(CODE_DIR.rglob("*.pyc"))
        self.assertEqual(len(pyc_files), 0)


# =============================================================================
# 7. Extended Parameterized / Edge-Case Verification (Bringing Suite > 155 Tests)
# =============================================================================
class TestExtendedNISTAndMultiEndpointScenarios(unittest.TestCase):
    def test_multi_endpoint_tls_scoring_normalizes_cleanly(self):
        c1 = clean_tls_cfg()
        c2 = clean_tls_cfg()
        c2["endpoint"] = "edge-2.example.com:443"
        c2["hsts_max_age_seconds"] = 0
        report = tls_mod.audit_tls_configs([c1, c2])
        self.assertEqual(report.endpoints_audited, 2)
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.score, 99)

    def test_multi_endpoint_empty_list_returns_100(self):
        report = tls_mod.audit_tls_configs([])
        self.assertEqual(report.endpoints_audited, 0)
        self.assertEqual(report.score, 100)

    def test_tls_report_to_dict_serializable(self):
        report = tls_mod.audit_tls_configs([clean_tls_cfg()])
        encoded = json.dumps(report.to_dict())
        decoded = json.loads(encoded)
        self.assertEqual(decoded["engine"], "pqc_tls_cert_auditor")
        self.assertEqual(decoded["tool_id"], "tool_213")

    def test_cbom_report_to_dict_serializable(self):
        report = cbom_mod.audit_cbom_manifest(clean_cbom_doc(), FIXED_NOW)
        encoded = json.dumps(report.to_dict())
        decoded = json.loads(encoded)
        self.assertEqual(decoded["engine"], "cbom_inventory_auditor")
        self.assertEqual(decoded["tool_id"], "tool_213")

    def test_unified_report_to_dict_contains_skus(self):
        tls_cfgs, cbom = cli_mod.make_demo_clean_bundle(timestamp=FIXED_TS)
        report = cli_mod.run_unified_audit(tls_cfgs, cbom, reference_time=FIXED_NOW)
        d = report.to_dict()
        self.assertEqual(d["ecosystem_skus"], ["LS-103", "LS-100"])
        self.assertTrue(d["policy_passed"])

    def test_tls_composite_mldsa65_ecdsa_p256_accepted(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["signature_algorithm"] = "MLDSA65-ECDSA-P256"
        cfg["certificate"]["dual_cert_pqc_enabled"] = False
        self.assertEqual(tls_mod.audit_tls_endpoint(cfg), [])

    def test_tls_composite_mldsa87_ecdsa_p384_accepted(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["signature_algorithm"] = "MLDSA87-ECDSA-P384"
        cfg["certificate"]["dual_cert_pqc_enabled"] = False
        self.assertEqual(tls_mod.audit_tls_endpoint(cfg), [])

    def test_tls_secp384r1mlkem1024_group_accepted(self):
        cfg = clean_tls_cfg()
        cfg["key_exchange_groups"] = ["SecP384r1MLKEM1024"]
        self.assertEqual(tls_mod.audit_tls_endpoint(cfg), [])

    def test_tls_mlkem768_pure_group_accepted(self):
        cfg = clean_tls_cfg()
        cfg["key_exchange_groups"] = ["MLKEM768"]
        self.assertEqual(tls_mod.audit_tls_endpoint(cfg), [])

    def test_tls_draft_kyber512_flagged(self):
        cfg = clean_tls_cfg()
        cfg["key_exchange_groups"] = ["X25519MLKEM768", "X25519Kyber512Draft00"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-005", ids)

    def test_tls_draft_p256kyber768_flagged(self):
        cfg = clean_tls_cfg()
        cfg["key_exchange_groups"] = ["X25519MLKEM768", "P256Kyber768Draft00"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-005", ids)

    def test_tls_null_cipher_flagged(self):
        cfg = clean_tls_cfg()
        cfg["cipher_suites"] = ["TLS_ECDHE_RSA_WITH_NULL_SHA"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-006", ids)

    def test_tls_export_cipher_flagged(self):
        cfg = clean_tls_cfg()
        cfg["cipher_suites"] = ["TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"]
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-006", ids)

    def test_tls_rsa_4096_clean_without_sunset_waiver(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["key_algorithm"] = "RSA"
        cfg["certificate"]["key_bits"] = 4096
        cfg["certificate"]["pqc_migration_plan"] = False
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-007", ids)

    def test_tls_ecdsa_p256_not_flagged_by_rsa_rule_007(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["key_algorithm"] = "ECDSA"
        cfg["certificate"]["key_bits"] = 256
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-007", ids)

    def test_tls_wildcard_on_regulated_boundary_flagged(self):
        cfg = clean_tls_cfg()
        cfg["certificate"]["is_wildcard"] = True
        cfg["data_sensitivity"] = "regulated"
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertIn("PQCTLS-018", ids)

    def test_tls_pinned_trust_store_with_80_cas_clean(self):
        cfg = clean_tls_cfg()
        cfg["trust_store_pinned"] = True
        cfg["trusted_root_ca_count"] = 80
        ids = {f.rule_id for f in tls_mod.audit_tls_endpoint(cfg)}
        self.assertNotIn("PQCTLS-019", ids)

    def test_cbom_ml_dsa_44_oid_valid(self):
        asset = base_clean_asset()
        asset["algorithm"] = "ML-DSA-44"
        asset["oid"] = "2.16.840.1.101.3.4.3.17"
        asset["nist_quantum_security_level"] = 2
        asset["criticality"] = "standard"
        asset["pqc_meta"]["cnsa2_scope"] = False
        self.assertEqual(cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings, [])

    def test_cbom_ml_dsa_87_oid_valid(self):
        asset = base_clean_asset()
        asset["algorithm"] = "ML-DSA-87"
        asset["oid"] = "2.16.840.1.101.3.4.3.19"
        asset["nist_quantum_security_level"] = 5
        asset["domain"] = "software-signing"
        self.assertEqual(cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings, [])

    def test_cbom_slh_dsa_shake_192f_oid_valid(self):
        asset = base_clean_asset()
        asset["algorithm"] = "SLH-DSA-SHAKE-192f"
        asset["oid"] = "2.16.840.1.101.3.4.3.29"
        asset["nist_quantum_security_level"] = 3
        asset["pqc_meta"]["cnsa2_scope"] = False
        self.assertEqual(cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings, [])

    def test_cbom_slh_dsa_sha2_128f_oid_valid(self):
        asset = base_clean_asset()
        asset["algorithm"] = "SLH-DSA-SHA2-128f"
        asset["oid"] = "2.16.840.1.101.3.4.3.21"
        asset["nist_quantum_security_level"] = 1
        asset["criticality"] = "standard"
        asset["pqc_meta"]["cnsa2_scope"] = False
        self.assertEqual(cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings, [])

    def test_cbom_dilithium_draft_flagged_by_004(self):
        asset = base_clean_asset()
        asset["algorithm"] = "Dilithium3"
        asset["oid"] = "1.3.6.1.4.1.2.267.7.6.5"
        asset["pqc_meta"]["cnsa2_scope"] = False
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings}
        self.assertIn("CBOM-004", ids)

    def test_cbom_sphincs_draft_flagged_by_004(self):
        asset = base_clean_asset()
        asset["algorithm"] = "SPHINCS+-SHA2-128s"
        asset["oid"] = "1.3.9999.6.4.13"
        asset["pqc_meta"]["cnsa2_scope"] = False
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings}
        self.assertIn("CBOM-004", ids)

    def test_cbom_3des_symmetric_flagged_by_010(self):
        asset = base_clean_asset()
        asset["algorithm"] = "3DES"
        asset["oid"] = "1.2.840.113549.3.7"
        asset["primitive"] = "block-cipher"
        asset["classical_security_bits"] = 112
        asset["domain"] = "general"
        asset["pqc_meta"]["cnsa2_scope"] = False
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings}
        self.assertIn("CBOM-010", ids)

    def test_cbom_chacha20_poly1305_256_clean(self):
        asset = base_clean_asset()
        asset["algorithm"] = "ChaCha20-Poly1305"
        asset["oid"] = "1.2.840.113549.1.9.16.3.18"
        asset["primitive"] = "ae"
        asset["classical_security_bits"] = 256
        asset["domain"] = "general"
        asset["pqc_meta"]["cnsa2_scope"] = False
        self.assertEqual(cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings, [])

    def test_cbom_md5_hash_flagged_by_011(self):
        asset = base_clean_asset()
        asset["algorithm"] = "MD5"
        asset["oid"] = "1.2.840.113549.2.5"
        asset["primitive"] = "hash"
        asset["domain"] = "general"
        asset["pqc_meta"]["cnsa2_scope"] = False
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings}
        self.assertIn("CBOM-011", ids)

    def test_cbom_sha512_hash_clean_on_cnsa2(self):
        asset = base_clean_asset()
        asset["algorithm"] = "SHA-512"
        asset["oid"] = "2.16.840.1.101.3.4.2.3"
        asset["primitive"] = "hash"
        asset["domain"] = "general"
        asset["pqc_meta"]["cnsa2_scope"] = True
        self.assertEqual(cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings, [])

    def test_cbom_kms_ecdh_classical_flagged_by_012(self):
        asset = base_clean_asset()
        asset["domain"] = "kms-envelope"
        asset["pqc_meta"]["kek_wrapping_mode"] = "ecdh-classical"
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings}
        self.assertIn("CBOM-012", ids)

    def test_cbom_kms_symmetric_256_clean(self):
        asset = base_clean_asset()
        asset["domain"] = "kms-envelope"
        asset["pqc_meta"]["kek_wrapping_mode"] = "aes-256-kw"
        self.assertEqual(cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings, [])

    def test_cbom_jwt_ps256_flagged_by_013(self):
        asset = base_clean_asset()
        asset["domain"] = "jwt"
        asset["pqc_meta"]["jwt_alg"] = "PS256"
        asset["pqc_meta"]["dual_jwks_agility"] = False
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings}
        self.assertIn("CBOM-013", ids)

    def test_cbom_jwt_mldsa65_clean(self):
        asset = base_clean_asset()
        asset["domain"] = "jwt"
        asset["pqc_meta"]["jwt_alg"] = "ML-DSA-65"
        asset["pqc_meta"]["dual_jwks_agility"] = False
        self.assertEqual(cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings, [])

    def test_cbom_ssh_empty_kex_flagged_by_014(self):
        asset = base_clean_asset()
        asset["domain"] = "ssh"
        asset["pqc_meta"]["ssh_kex_algorithms"] = []
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings}
        self.assertIn("CBOM-014", ids)

    def test_cbom_cnsa2_software_signing_lms_accepted(self):
        asset = base_clean_asset()
        asset["algorithm"] = "LMS"
        asset["oid"] = "1.2.840.113549.1.9.16.3.17"
        asset["domain"] = "software-signing"
        asset["pqc_meta"]["cnsa2_scope"] = True
        self.assertEqual(cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings, [])

    def test_cbom_cnsa2_software_signing_xmss_accepted(self):
        asset = base_clean_asset()
        asset["algorithm"] = "XMSS"
        asset["oid"] = "1.3.6.1.5.5.7.6.34"
        asset["domain"] = "software-signing"
        asset["pqc_meta"]["cnsa2_scope"] = True
        self.assertEqual(cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings, [])

    def test_cbom_cnsa2_network_equipment_ml_kem_768_triggers_005_and_007(self):
        asset = base_clean_asset()
        asset["algorithm"] = "ML-KEM-768"
        asset["oid"] = cbom_mod.NIST_PQC_OIDS["ML-KEM-768"]
        asset["nist_quantum_security_level"] = 3
        asset["domain"] = "network-equipment"
        asset["pqc_meta"]["cnsa2_scope"] = True
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings}
        self.assertIn("CBOM-005", ids)
        self.assertIn("CBOM-007", ids)

    def test_cbom_constant_time_string_false_flagged(self):
        asset = base_clean_asset()
        asset["pqc_meta"]["constant_time_verified"] = "false"
        ids = {f.rule_id for f in cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings}
        self.assertIn("CBOM-018", ids)

    def test_cbom_hsm_level_4_pqc_ready_clean(self):
        asset = base_clean_asset()
        asset["algorithm"] = "AES-256-GCM"
        asset["oid"] = "2.16.840.1.101.3.4.1.46"
        asset["primitive"] = "ae"
        asset["domain"] = "hsm"
        asset["pqc_meta"]["fips_140_3_level"] = 4
        asset["pqc_meta"]["hsm_pqc_firmware_ready"] = True
        self.assertEqual(cbom_mod.audit_cbom_manifest(make_single_asset_cbom(asset), FIXED_NOW).findings, [])

    def test_cbom_grade_boundaries(self):
        self.assertEqual(cbom_mod.compute_grade(95), "A")
        self.assertEqual(cbom_mod.compute_grade(82), "B")
        self.assertEqual(cbom_mod.compute_grade(75), "C")
        self.assertEqual(cbom_mod.compute_grade(65), "D")
        self.assertEqual(cbom_mod.compute_grade(40), "F")

    def test_cli_grade_boundaries(self):
        self.assertEqual(cli_mod.compute_grade(90), "A")
        self.assertEqual(cli_mod.compute_grade(80), "B")
        self.assertEqual(cli_mod.compute_grade(70), "C")
        self.assertEqual(cli_mod.compute_grade(60), "D")
        self.assertEqual(cli_mod.compute_grade(0), "F")

    def test_pqcx_001_triggers_with_tls12_downgrade_plus_hndl(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["min_protocol"] = "TLSv1.2"
        asset = base_clean_asset()
        asset["algorithm"] = "ECDH"
        asset["oid"] = "1.3.132.1.12"
        asset["shelf_life_years"] = 11
        asset["migration_years"] = 2
        asset["crqc_horizon_years"] = 10
        asset["pqc_meta"]["cnsa2_scope"] = False
        asset["pqc_meta"]["migration_target_year"] = 2029
        report = cli_mod.run_unified_audit([tls_cfg], make_single_asset_cbom(asset), reference_time=FIXED_NOW)
        self.assertIn("PQCX-001", {f.rule_id for f in report.cross_findings})

    def test_pqcx_003_triggers_with_rsa_2048_unplanned_and_bad_hsm(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["certificate"]["key_algorithm"] = "RSA"
        tls_cfg["certificate"]["key_bits"] = 2048
        tls_cfg["certificate"]["pqc_migration_plan"] = False
        asset = base_clean_asset()
        asset["algorithm"] = "AES-256-GCM"
        asset["oid"] = "2.16.840.1.101.3.4.1.46"
        asset["primitive"] = "ae"
        asset["domain"] = "hsm"
        asset["pqc_meta"]["fips_140_3_level"] = 3
        asset["pqc_meta"]["hsm_pqc_firmware_ready"] = False
        report = cli_mod.run_unified_audit([tls_cfg], make_single_asset_cbom(asset), reference_time=FIXED_NOW)
        self.assertIn("PQCX-003", {f.rule_id for f in report.cross_findings})

    def test_pqcx_005_triggers_with_tls12_and_unscheduled_sunset_and_tier1(self):
        tls_cfg = clean_tls_cfg()
        tls_cfg["min_protocol"] = "TLSv1.2"
        asset = base_clean_asset()
        asset["algorithm"] = "RSA-2048"
        asset["oid"] = "1.2.840.113549.1.1.1"
        asset["shelf_life_years"] = 2
        asset["domain"] = "general"
        asset["pqc_meta"]["cnsa2_scope"] = False
        asset["pqc_meta"]["migration_target_year"] = 0
        asset["pqc_meta"]["crypto_agility_tier"] = 1
        report = cli_mod.run_unified_audit([tls_cfg], make_single_asset_cbom(asset), reference_time=FIXED_NOW)
        self.assertIn("PQCX-005", {f.rule_id for f in report.cross_findings})

    def test_sarif_tags_contain_nist_fips_and_tool_213(self):
        tls_cfgs, cbom = cli_mod.make_demo_clean_bundle(timestamp=FIXED_TS)
        report = cli_mod.run_unified_audit(tls_cfgs, cbom, reference_time=FIXED_NOW)
        sarif = cli_mod.export_sarif_210(report)
        for rule in sarif["runs"][0]["tool"]["driver"]["rules"]:
            tags = rule["properties"]["tags"]
            self.assertIn("nist-fips", tags)
            self.assertIn("tool_213", tags)

    def test_sarif_properties_track_overall_score_and_grade(self):
        tls_cfgs, cbom = cli_mod.make_demo_clean_bundle(timestamp=FIXED_TS)
        report = cli_mod.run_unified_audit(tls_cfgs, cbom, reference_time=FIXED_NOW)
        sarif = cli_mod.export_sarif_210(report)
        props = sarif["runs"][0]["properties"]
        self.assertEqual(props["overall_score"], 100)
        self.assertEqual(props["overall_grade"], "A")
        self.assertTrue(props["policy_passed"])


if __name__ == "__main__":
    unittest.main()
