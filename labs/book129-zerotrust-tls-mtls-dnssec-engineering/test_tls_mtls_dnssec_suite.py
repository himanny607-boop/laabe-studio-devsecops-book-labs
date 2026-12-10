#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Comprehensive 88-Test Zero-Dependency Unit Test Suite for Book129
(X.509/TLS 1.3 + Zero-Trust mTLS/SPIFFE + DNSSEC/DANE + Cross-Layer SARIF Gate).
Run with: PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_tls_mtls_dnssec_suite.py
"""

from __future__ import annotations

import base64
import datetime
import json
import unittest

from dnssec_zone_auditor import (
    audit_dnssec_zone,
    build_dnskey_rdata,
    compute_dnskey_key_tag,
    compute_ds_digest,
    encode_dns_wire_name,
)
from mtls_spiffe_auditor import audit_mtls_mesh, parse_spiffe_id
from unified_tls_dnssec_sarif_gate import evaluate_bundle, findings_to_sarif
from x509_tls_auditor import (
    audit_tls_endpoint,
    compute_spki_pin_sha256,
    decode_oid,
    decode_pem_blocks,
    parse_der_tlv,
    validate_ip_or_dns_san,
)

FIXED_NOW = datetime.datetime(2027, 3, 15, 0, 0, 0, tzinfo=datetime.timezone.utc)
SAMPLE_PUBKEY_B64 = base64.b64encode(b"\x04" + bytes(range(64))).decode("ascii")
SAMPLE_ZSK_B64 = base64.b64encode(b"\x04" + bytes(range(64, 128))).decode("ascii")


def make_clean_tls() -> dict:
    spki_hex = compute_spki_pin_sha256(b"demo-spki-ecdsa-p256-key-material")
    return {
        "endpoint": "api.quantong.example",
        "protocols": ["TLSv1.3"],
        "ciphers": ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"],
        "key_exchange_groups": ["X25519MLKEM768", "X25519"],
        "early_data_0rtt": False,
        "early_data_replay_protection": True,
        "ocsp_stapling": True,
        "hsts_header": "max-age=63072000; includeSubDomains; preload",
        "ct_sct_count": 3,
        "session_ticket_rotation_hours": 4.0,
        "cert": {
            "subject_cn": "api.quantong.example",
            "issuer": "QuanTong Issuing CA G2",
            "san": ["api.quantong.example", "edge.quantong.example"],
            "key_type": "ECDSA",
            "key_bits": 256,
            "sig_alg": "ecdsa-with-SHA256",
            "not_before": "2027-02-01T00:00:00Z",
            "not_after": "2027-05-01T00:00:00Z",
            "is_ca": False,
            "ext_key_usage": ["serverAuth"],
            "spki_sha256": spki_hex,
            "self_signed": False,
        },
        "chain": [
            {"subject_cn": "QuanTong Issuing CA G2", "issuer": "QuanTong Root CA G1", "is_ca": True},
        ],
    }


def make_clean_mtls() -> dict:
    return {
        "mesh_name": "prod-us-west-mesh",
        "mtls_mode": "STRICT",
        "require_client_cert": True,
        "trust_domain": "prod-us.quantong.internal",
        "svid_ttl_hours": 2.0,
        "client_cert_revocation": "SHORT_LIVED",
        "private_key_storage": "MEMORY_TMPFS",
        "verify_depth": 2,
        "allow_legacy_cn_fallback": False,
        "sni_host_match_enforced": True,
        "header_x_fcc_sanitized": True,
        "plaintext_bypass_ports": [],
        "workload_attestation": ["k8s_psat", "tpm_devid"],
        "client_eku_enforced": True,
        "egress_mtls_verified": True,
        "audit_logging_enabled": True,
        "break_glass_ttl_minutes": 30,
        "authorization_rules": [
            {
                "source_spiffe": "spiffe://prod-us.quantong.internal/ns/payments/sa/checkout-api",
                "target_service": "ledger-core",
            }
        ],
        "federated_trust_domains": [
            {
                "domain": "prod-eu.quantong.internal",
                "bundle_endpoint_https": "https://spire-eu.quantong.internal:8443/bundle",
                "auto_allow_all": False,
            }
        ],
    }


def make_clean_dnssec() -> dict:
    zname = "quantong.example."
    ksk_tag = compute_dnskey_key_tag(257, 3, 13, SAMPLE_PUBKEY_B64)
    zsk_tag = compute_dnskey_key_tag(256, 3, 13, SAMPLE_ZSK_B64)
    ds_dig = compute_ds_digest(zname, 257, 3, 13, SAMPLE_PUBKEY_B64, digest_type=2)
    spki_hex = compute_spki_pin_sha256(b"demo-spki-ecdsa-p256-key-material")
    return {
        "zone_name": zname,
        "dnssec_enabled": True,
        "dnskeys": [
            {"flags": 257, "protocol": 3, "algorithm": 13, "public_key_b64": SAMPLE_PUBKEY_B64, "key_bits": 256},
            {"flags": 256, "protocol": 3, "algorithm": 13, "public_key_b64": SAMPLE_ZSK_B64, "key_bits": 256},
        ],
        "ds_records": [
            {"key_tag": ksk_tag, "algorithm": 13, "digest_type": 2, "digest": ds_dig},
        ],
        "rrsigs": [
            {"type_covered": "DNSKEY", "algorithm": 13, "key_tag": ksk_tag, "inception": "2027-03-01T00:00:00Z", "expiration": "2027-03-28T00:00:00Z"},
            {"type_covered": "A", "algorithm": 13, "key_tag": zsk_tag, "inception": "2027-03-01T00:00:00Z", "expiration": "2027-03-28T00:00:00Z"},
        ],
        "denial_of_existence": "NSEC3",
        "nsec3_params": {"hash_alg": 1, "flags": 0, "iterations": 0, "salt_hex": ""},
        "caa_records": [{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}],
        "tlsa_records": [{"usage": 3, "selector": 1, "matching_type": 1, "cert_data_hex": spki_hex}],
        "edns_udp_payload_size": 1232,
        "zone_transfer_axfr_open": False,
        "zsk_age_days": 45,
        "ksk_age_days": 180,
    }


class TestPrimitivesAndHelpers(unittest.TestCase):
    def test_01_der_tlv_short_length(self):
        tag, val, nxt = parse_der_tlv(b"\x02\x02\x01\x00")
        self.assertEqual((tag, val, nxt), (0x02, b"\x01\x00", 4))

    def test_02_der_tlv_long_length(self):
        payload = b"A" * 130
        raw = b"\x04\x81\x82" + payload
        tag, val, nxt = parse_der_tlv(raw)
        self.assertEqual((tag, len(val), nxt), (0x04, 130, 133))

    def test_03_der_tlv_truncated_raises(self):
        with self.assertRaises(ValueError):
            parse_der_tlv(b"\x30\x10\x01\x02")

    def test_04_der_tlv_indefinite_raises(self):
        with self.assertRaises(ValueError):
            parse_der_tlv(b"\x30\x80\x00\x00")

    def test_05_decode_oid_rsa_sha256(self):
        # 1.2.840.113549.1.1.11
        oid_bytes = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B])
        self.assertEqual(decode_oid(oid_bytes), "1.2.840.113549.1.1.11")

    def test_06_decode_oid_empty_raises(self):
        with self.assertRaises(ValueError):
            decode_oid(b"")

    def test_07_decode_pem_blocks_multi(self):
        b1 = base64.b64encode(b"cert-one").decode()
        b2 = base64.b64encode(b"cert-two").decode()
        pem = f"-----BEGIN CERTIFICATE-----\n{b1}\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n{b2}\n-----END CERTIFICATE-----"
        blocks = decode_pem_blocks(pem)
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[0][1], b"cert-one")

    def test_08_spki_pin_sha256_len(self):
        pin = compute_spki_pin_sha256(b"test-spki")
        self.assertEqual(len(pin), 64)

    def test_09_validate_san_dns_ok(self):
        self.assertEqual(validate_ip_or_dns_san("DNS:api.quantong.example"), (True, "DNS"))

    def test_10_validate_san_wildcard_ok(self):
        self.assertEqual(validate_ip_or_dns_san("*.edge.quantong.example"), (True, "DNS"))

    def test_11_validate_san_ip_ok(self):
        self.assertEqual(validate_ip_or_dns_san("IP:2001:db8::1"), (True, "IP"))

    def test_12_validate_san_invalid_ip(self):
        self.assertEqual(validate_ip_or_dns_san("IP:999.1.1.1"), (False, "INVALID_IP"))

    def test_13_validate_san_invalid_dns(self):
        self.assertEqual(validate_ip_or_dns_san("bad_host!name"), (False, "INVALID_DNS"))

    def test_14_parse_spiffe_valid(self):
        self.assertEqual(
            parse_spiffe_id("spiffe://prod.quantong.internal/ns/app/sa/web"),
            ("prod.quantong.internal", "/ns/app/sa/web"),
        )

    def test_15_parse_spiffe_reject_traversal(self):
        self.assertIsNone(parse_spiffe_id("spiffe://prod.quantong.internal/ns/../sa/admin"))

    def test_16_parse_spiffe_reject_trailing_slash(self):
        self.assertIsNone(parse_spiffe_id("spiffe://prod.quantong.internal/ns/app/"))

    def test_17_encode_dns_wire_name_canonical(self):
        self.assertEqual(encode_dns_wire_name("Example.COM."), b"\x07example\x03com\x00")

    def test_18_encode_dns_wire_root(self):
        self.assertEqual(encode_dns_wire_name("."), b"\x00")

    def test_19_encode_dns_wire_long_label_raises(self):
        with self.assertRaises(ValueError):
            encode_dns_wire_name(("a" * 64) + ".com")

    def test_20_dnskey_key_tag_deterministic(self):
        t1 = compute_dnskey_key_tag(257, 3, 13, SAMPLE_PUBKEY_B64)
        t2 = compute_dnskey_key_tag(257, 3, 13, SAMPLE_PUBKEY_B64)
        self.assertEqual(t1, t2)
        self.assertTrue(0 <= t1 <= 65535)

    def test_21_ds_digest_sha256_and_sha384(self):
        d256 = compute_ds_digest("quantong.example.", 257, 3, 13, SAMPLE_PUBKEY_B64, digest_type=2)
        d384 = compute_ds_digest("quantong.example.", 257, 3, 13, SAMPLE_PUBKEY_B64, digest_type=4)
        self.assertEqual(len(d256), 64)
        self.assertEqual(len(d384), 96)

    def test_22_ds_digest_unsupported_raises(self):
        with self.assertRaises(ValueError):
            compute_ds_digest("quantong.example.", 257, 3, 13, SAMPLE_PUBKEY_B64, digest_type=99)

    def test_23_dnskey_rdata_header(self):
        rd = build_dnskey_rdata(257, 3, 13, SAMPLE_PUBKEY_B64)
        self.assertEqual(rd[:4], b"\x01\x01\x03\x0d")


class TestTLSAuditorRules(unittest.TestCase):
    def _rules(self, cfg):
        return {f.rule_id for f in audit_tls_endpoint(cfg, now=FIXED_NOW)}

    def test_24_clean_tls_zero_findings(self):
        self.assertEqual(self._rules(make_clean_tls()), set())

    def test_25_tls_001_deprecated_protocol(self):
        cfg = make_clean_tls(); cfg["protocols"].append("TLSv1.0")
        self.assertIn("TLS-001", self._rules(cfg))

    def test_26_tls_002_missing_tls13(self):
        cfg = make_clean_tls(); cfg["protocols"] = ["TLSv1.2"]
        self.assertIn("TLS-002", self._rules(cfg))

    def test_27_tls_003_cbc_cipher(self):
        cfg = make_clean_tls(); cfg["ciphers"].append("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA")
        self.assertIn("TLS-003", self._rules(cfg))

    def test_28_tls_003_static_rsa_cipher(self):
        cfg = make_clean_tls(); cfg["ciphers"].append("TLS_RSA_WITH_AES_128_GCM_SHA256")
        self.assertIn("TLS-003", self._rules(cfg))

    def test_29_tls_004_sha1_sig(self):
        cfg = make_clean_tls(); cfg["cert"]["sig_alg"] = "sha1WithRSAEncryption"
        self.assertIn("TLS-004", self._rules(cfg))

    def test_30_tls_005_weak_rsa_1024(self):
        cfg = make_clean_tls(); cfg["cert"]["key_type"] = "RSA"; cfg["cert"]["key_bits"] = 1024
        self.assertIn("TLS-005", self._rules(cfg))

    def test_31_tls_005_weak_ecdsa_192(self):
        cfg = make_clean_tls(); cfg["cert"]["key_type"] = "ECDSA"; cfg["cert"]["key_bits"] = 192
        self.assertIn("TLS-005", self._rules(cfg))

    def test_32_tls_006_expired_cert(self):
        cfg = make_clean_tls(); cfg["cert"]["not_after"] = "2027-03-01T00:00:00Z"
        self.assertIn("TLS-006", self._rules(cfg))

    def test_33_tls_006_expiring_within_14_days(self):
        cfg = make_clean_tls(); cfg["cert"]["not_after"] = "2027-03-20T00:00:00Z"
        self.assertIn("TLS-006", self._rules(cfg))

    def test_34_tls_007_excessive_lifetime(self):
        cfg = make_clean_tls(); cfg["cert"]["not_after"] = "2029-01-01T00:00:00Z"
        self.assertIn("TLS-007", self._rules(cfg))

    def test_35_tls_008_missing_san(self):
        cfg = make_clean_tls(); cfg["cert"]["san"] = []
        self.assertIn("TLS-008", self._rules(cfg))

    def test_36_tls_009_double_wildcard_san(self):
        cfg = make_clean_tls(); cfg["cert"]["san"] = ["*.*.quantong.example"]
        self.assertIn("TLS-009", self._rules(cfg))

    def test_37_tls_010_self_signed(self):
        cfg = make_clean_tls(); cfg["cert"]["self_signed"] = True
        self.assertIn("TLS-010", self._rules(cfg))

    def test_38_tls_011_leaf_is_ca(self):
        cfg = make_clean_tls(); cfg["cert"]["is_ca"] = True
        self.assertIn("TLS-011", self._rules(cfg))

    def test_39_tls_012_missing_server_auth_eku(self):
        cfg = make_clean_tls(); cfg["cert"]["ext_key_usage"] = ["clientAuth"]
        self.assertIn("TLS-012", self._rules(cfg))

    def test_40_tls_013_ocsp_stapling_disabled(self):
        cfg = make_clean_tls(); cfg["ocsp_stapling"] = False
        self.assertIn("TLS-013", self._rules(cfg))

    def test_41_tls_014_weak_hsts(self):
        cfg = make_clean_tls(); cfg["hsts_header"] = "max-age=3600"
        self.assertIn("TLS-014", self._rules(cfg))

    def test_42_tls_015_0rtt_no_replay_guard(self):
        cfg = make_clean_tls(); cfg["early_data_0rtt"] = True; cfg["early_data_replay_protection"] = False
        self.assertIn("TLS-015", self._rules(cfg))

    def test_43_tls_016_low_ct_scts(self):
        cfg = make_clean_tls(); cfg["ct_sct_count"] = 1
        self.assertIn("TLS-016", self._rules(cfg))

    def test_44_tls_017_broken_chain_issuer(self):
        cfg = make_clean_tls(); cfg["chain"][0]["subject_cn"] = "Wrong Intermediate CA"
        self.assertIn("TLS-017", self._rules(cfg))

    def test_45_tls_017_non_ca_intermediate(self):
        cfg = make_clean_tls(); cfg["chain"][0]["is_ca"] = False
        self.assertIn("TLS-017", self._rules(cfg))

    def test_46_tls_018_long_stek_rotation(self):
        cfg = make_clean_tls(); cfg["session_ticket_rotation_hours"] = 72
        self.assertIn("TLS-018", self._rules(cfg))

    def test_47_tls_019_missing_pqc_hybrid(self):
        cfg = make_clean_tls(); cfg["key_exchange_groups"] = ["X25519", "P-256"]
        self.assertIn("TLS-019", self._rules(cfg))

    def test_48_tls_020_leaked_private_key_in_pem(self):
        cfg = make_clean_tls(); cfg["pem_bundle"] = "-----BEGIN " + "EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----"
        self.assertIn("TLS-020", self._rules(cfg))


class TestMTLSAuditorRules(unittest.TestCase):
    def _rules(self, pol):
        return {f.rule_id for f in audit_mtls_mesh(pol)}

    def test_49_clean_mtls_zero_findings(self):
        self.assertEqual(self._rules(make_clean_mtls()), set())

    def test_50_mtls_001_permissive_mode(self):
        p = make_clean_mtls(); p["mtls_mode"] = "PERMISSIVE"
        self.assertIn("MTLS-001", self._rules(p))

    def test_51_mtls_002_no_client_cert(self):
        p = make_clean_mtls(); p["require_client_cert"] = False
        self.assertIn("MTLS-002", self._rules(p))

    def test_52_mtls_003_long_svid_ttl(self):
        p = make_clean_mtls(); p["svid_ttl_hours"] = 72.0
        self.assertIn("MTLS-003", self._rules(p))

    def test_53_mtls_004_generic_trust_domain(self):
        p = make_clean_mtls(); p["trust_domain"] = "cluster.local"
        self.assertIn("MTLS-004", self._rules(p))

    def test_54_mtls_005_wildcard_principal(self):
        p = make_clean_mtls(); p["authorization_rules"][0]["source_spiffe"] = "spiffe://prod-us.quantong.internal/*"
        self.assertIn("MTLS-005", self._rules(p))

    def test_55_mtls_006_malformed_spiffe_uri(self):
        p = make_clean_mtls(); p["authorization_rules"][0]["source_spiffe"] = "http://not-spiffe/sa/foo"
        self.assertIn("MTLS-006", self._rules(p))

    def test_56_mtls_007_missing_revocation(self):
        p = make_clean_mtls(); p["client_cert_revocation"] = "NONE"
        self.assertIn("MTLS-007", self._rules(p))

    def test_57_mtls_008_insecure_key_storage(self):
        p = make_clean_mtls(); p["private_key_storage"] = "HOST_DISK"
        self.assertIn("MTLS-008", self._rules(p))

    def test_58_mtls_009_federated_auto_allow(self):
        p = make_clean_mtls(); p["federated_trust_domains"][0]["auto_allow_all"] = True
        self.assertIn("MTLS-009", self._rules(p))

    def test_59_mtls_010_http_bundle_endpoint(self):
        p = make_clean_mtls(); p["federated_trust_domains"][0]["bundle_endpoint_https"] = "http://insecure.local/bundle"
        self.assertIn("MTLS-010", self._rules(p))

    def test_60_mtls_011_excessive_verify_depth(self):
        p = make_clean_mtls(); p["verify_depth"] = 9
        self.assertIn("MTLS-011", self._rules(p))

    def test_61_mtls_012_legacy_cn_fallback(self):
        p = make_clean_mtls(); p["allow_legacy_cn_fallback"] = True
        self.assertIn("MTLS-012", self._rules(p))

    def test_62_mtls_013_sni_host_mismatch(self):
        p = make_clean_mtls(); p["sni_host_match_enforced"] = False
        self.assertIn("MTLS-013", self._rules(p))

    def test_63_mtls_014_xfcc_unsanitized(self):
        p = make_clean_mtls(); p["header_x_fcc_sanitized"] = False
        self.assertIn("MTLS-014", self._rules(p))

    def test_64_mtls_015_plaintext_bypass_ports(self):
        p = make_clean_mtls(); p["plaintext_bypass_ports"] = [8080, 9090]
        self.assertIn("MTLS-015", self._rules(p))

    def test_65_mtls_016_weak_attestation(self):
        p = make_clean_mtls(); p["workload_attestation"] = ["static_token"]
        self.assertIn("MTLS-016", self._rules(p))

    def test_66_mtls_017_client_eku_not_enforced(self):
        p = make_clean_mtls(); p["client_eku_enforced"] = False
        self.assertIn("MTLS-017", self._rules(p))

    def test_67_mtls_018_egress_mtls_unverified(self):
        p = make_clean_mtls(); p["egress_mtls_verified"] = False
        self.assertIn("MTLS-018", self._rules(p))

    def test_68_mtls_019_audit_logging_off(self):
        p = make_clean_mtls(); p["audit_logging_enabled"] = False
        self.assertIn("MTLS-019", self._rules(p))

    def test_69_mtls_020_break_glass_ttl_too_long(self):
        p = make_clean_mtls(); p["break_glass_ttl_minutes"] = 240
        self.assertIn("MTLS-020", self._rules(p))


class TestDNSSECAuditorRules(unittest.TestCase):
    def _rules(self, z):
        return {f.rule_id for f in audit_dnssec_zone(z, now=FIXED_NOW)}

    def test_70_clean_dnssec_zero_findings(self):
        self.assertEqual(self._rules(make_clean_dnssec()), set())

    def test_71_dnssec_001_disabled(self):
        z = make_clean_dnssec(); z["dnssec_enabled"] = False
        self.assertIn("DNSSEC-001", self._rules(z))

    def test_72_dnssec_002_missing_dnskeys(self):
        z = make_clean_dnssec(); z["dnskeys"] = []
        self.assertIn("DNSSEC-002", self._rules(z))

    def test_73_dnssec_003_bad_protocol(self):
        z = make_clean_dnssec(); z["dnskeys"][0]["protocol"] = 2
        self.assertIn("DNSSEC-003", self._rules(z))

    def test_74_dnssec_004_deprecated_rsasha1(self):
        z = make_clean_dnssec(); z["dnskeys"][1]["algorithm"] = 5
        self.assertIn("DNSSEC-004", self._rules(z))

    def test_75_dnssec_005_weak_rsa_key(self):
        z = make_clean_dnssec(); z["dnskeys"][0]["algorithm"] = 8; z["dnskeys"][0]["key_bits"] = 1024
        self.assertIn("DNSSEC-005", self._rules(z))

    def test_76_dnssec_006_missing_ksk(self):
        z = make_clean_dnssec(); z["dnskeys"] = [z["dnskeys"][1]]
        self.assertIn("DNSSEC-006", self._rules(z))

    def test_77_dnssec_007_missing_ds(self):
        z = make_clean_dnssec(); z["ds_records"] = []
        self.assertIn("DNSSEC-007", self._rules(z))

    def test_78_dnssec_008_sha1_ds(self):
        z = make_clean_dnssec(); z["ds_records"][0]["digest_type"] = 1
        self.assertIn("DNSSEC-008", self._rules(z))

    def test_79_dnssec_009_ds_digest_mismatch(self):
        z = make_clean_dnssec(); z["ds_records"][0]["digest"] = "0" * 64
        self.assertIn("DNSSEC-009", self._rules(z))

    def test_80_dnssec_010_expired_rrsig(self):
        z = make_clean_dnssec(); z["rrsigs"][0]["expiration"] = "2027-03-10T00:00:00Z"
        self.assertIn("DNSSEC-010", self._rules(z))

    def test_81_dnssec_011_long_rrsig_window(self):
        z = make_clean_dnssec(); z["rrsigs"][0]["expiration"] = "2027-06-01T00:00:00Z"
        self.assertIn("DNSSEC-011", self._rules(z))

    def test_82_dnssec_012_nsec_zone_walking(self):
        z = make_clean_dnssec(); z["denial_of_existence"] = "NSEC"
        self.assertIn("DNSSEC-012", self._rules(z))

    def test_83_dnssec_013_nsec3_nonzero_iterations(self):
        z = make_clean_dnssec(); z["nsec3_params"]["iterations"] = 150
        self.assertIn("DNSSEC-013", self._rules(z))

    def test_84_dnssec_014_015_nsec3_salt_and_optout(self):
        z = make_clean_dnssec(); z["nsec3_params"]["salt_hex"] = "AABBCCDDEEFF00112233"; z["nsec3_params"]["flags"] = 1
        rules = self._rules(z)
        self.assertIn("DNSSEC-014", rules)
        self.assertIn("DNSSEC-015", rules)

    def test_85_dnssec_016_to_020_hygiene(self):
        z = make_clean_dnssec()
        z["caa_records"] = []
        z["tlsa_records"] = [{"usage": 0, "selector": 0, "matching_type": 0, "cert_data_hex": "aa"}]
        z["edns_udp_payload_size"] = 4096
        z["zone_transfer_axfr_open"] = True
        z["zsk_age_days"] = 240
        rules = self._rules(z)
        for rid in ("DNSSEC-016", "DNSSEC-017", "DNSSEC-018", "DNSSEC-019", "DNSSEC-020"):
            self.assertIn(rid, rules)


class TestCrossLayerAndSARIFGate(unittest.TestCase):
    def test_86_clean_bundle_exit_zero_and_sarif_schema(self):
        bundle = {
            "tls_endpoints": [make_clean_tls()],
            "mtls_meshes": [make_clean_mtls()],
            "dnssec_zones": [make_clean_dnssec()],
        }
        code, findings, sarif = evaluate_bundle(bundle, now=FIXED_NOW)
        self.assertEqual(code, 0)
        self.assertEqual(findings, [])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 0)

    def test_87_xbnd_001_002_003_all_triggered_exit_two(self):
        tls = make_clean_tls()
        tls["ct_sct_count"] = 0
        tls["cert"]["spki_sha256"] = "f" * 64
        mtls = make_clean_mtls()
        mtls["mtls_mode"] = "PERMISSIVE"
        mtls["header_x_fcc_sanitized"] = False
        dns = make_clean_dnssec()
        dns["caa_records"] = []
        bundle = {"tls_endpoints": [tls], "mtls_meshes": [mtls], "dnssec_zones": [dns]}
        code, findings, sarif = evaluate_bundle(bundle, now=FIXED_NOW)
        rids = {f.rule_id for f in findings}
        self.assertEqual(code, 2)
        self.assertIn("XBND-001", rids)
        self.assertIn("XBND-002", rids)
        self.assertIn("XBND-003", rids)
        self.assertTrue(len(json.dumps(sarif)) > 200)

    def test_88_medium_only_returns_exit_one(self):
        tls = make_clean_tls()
        tls["ocsp_stapling"] = False
        bundle = {"tls_endpoints": [tls], "mtls_meshes": [make_clean_mtls()], "dnssec_zones": [make_clean_dnssec()]}
        code, findings, _ = evaluate_bundle(bundle, now=FIXED_NOW)
        self.assertEqual(code, 1)
        self.assertEqual({f.rule_id for f in findings}, {"TLS-013"})


if __name__ == "__main__":
    unittest.main()
