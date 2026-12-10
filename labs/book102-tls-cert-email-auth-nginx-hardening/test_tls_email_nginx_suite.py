#!/usr/bin/env python3
"""Comprehensive 72-Case Zero-Dependency Verification Suite for Book102.

Tests:
  - TestX509TlsCertAuditor (24 tests): ASN.1 DER/PEM codec, synthetic cert
    builder, all 20 rules (CERT-001 through CERT-020), chain linkage, AKI/SKI,
    SARIF 2.1.0, Markdown/JSON, and CLI exit codes 0/1/2.
  - TestEmailAuthDnsAuditor (24 tests): SPF 10-lookup & 2-void-lookup limits,
    cycle detection, DKIM RSA/Ed25519 DER bit-width verification,
    DKIM-Signature coverage, DMARC, MTA-STS, TLS-RPT, BIMI (MAIL-001 through
    MAIL-022), Grade A+ generator, SARIF 2.1.0, and CLI exit codes 0/1/2.
  - TestNginxHardeningAuditor (24 tests): Nginx lexer & block AST parser,
    all 20 rules (NGX-001 through NGX-020), add_header shadowing trap,
    off-by-slash alias traversal, SSRF proxy_pass, upstream TLS verification,
    Slowloris timeouts, Grade A+ template self-audit, SARIF 2.1.0, and CLI 0/1/2.

Run cleanly with zero bytecode:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s code_samples -v
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import email_auth_dns_auditor as mail_mod
import nginx_hardening_auditor as ngx_mod
import x509_tls_cert_auditor as cert_mod

REF_NOW = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)


def _rule_ids(report: object) -> set[str]:
    return {f.rule_id for f in report.findings}  # type: ignore[attr-defined]


# ===========================================================================
# 1. X.509 ASN.1 DER/PEM & TLS Policy Auditor Tests (24 cases)
# ===========================================================================


class TestX509TlsCertAuditor(unittest.TestCase):
    def _make_good_pair(self) -> tuple[cert_mod.X509Certificate, cert_mod.X509Certificate]:
        pem = cert_mod.build_hardened_sample_chain("api.example.com", now=REF_NOW)
        certs = cert_mod.parse_pem_bundle(pem)
        return certs[0], certs[1]

    def test_01_asn1_der_roundtrip_primitives(self) -> None:
        encoded = cert_mod.der_sequence(
            cert_mod.der_int(0),
            cert_mod.der_int(65537),
            cert_mod.der_int(-42),
            cert_mod.der_bool(True),
            cert_mod.der_oid("1.2.840.113549.1.1.11"),
            cert_mod.der_utf8_string("Laabe Studio"),
            cert_mod.der_time(datetime(2026, 12, 9, 0, 0, 0, tzinfo=timezone.utc)),
            cert_mod.der_time(datetime(2052, 1, 15, 8, 30, 0, tzinfo=timezone.utc)),
        )
        root = cert_mod.parse_asn1_der(encoded)
        self.assertEqual(len(root.children), 8)
        self.assertEqual(cert_mod.decode_asn1_integer(root.children[0]), 0)
        self.assertEqual(cert_mod.decode_asn1_integer(root.children[1]), 65537)
        self.assertEqual(cert_mod.decode_asn1_integer(root.children[2]), -42)
        self.assertTrue(cert_mod.decode_asn1_boolean(root.children[3]))
        self.assertEqual(cert_mod.decode_asn1_oid(root.children[4]), "1.2.840.113549.1.1.11")
        self.assertEqual(cert_mod.decode_asn1_string(root.children[5]), "Laabe Studio")
        self.assertEqual(cert_mod.decode_asn1_time(root.children[6]).year, 2026)
        self.assertEqual(cert_mod.decode_asn1_time(root.children[7]).year, 2052)

    def test_02_asn1_rejects_indefinite_and_truncated_der(self) -> None:
        with self.assertRaises(cert_mod.Asn1ParseError):
            cert_mod.parse_asn1_der(b"\x30\x80\x00\x00")
        with self.assertRaises(cert_mod.Asn1ParseError):
            cert_mod.parse_asn1_der(b"\x30\x0a\x02\x01\x01")
        with self.assertRaises(cert_mod.Asn1ParseError):
            cert_mod.parse_asn1_der(b"\x02\x81\x01\x05")  # non-canonical long form < 128

    def test_03_hardened_sample_chain_scores_100_a_plus(self) -> None:
        leaf, inter = self._make_good_pair()
        auditor = cert_mod.X509TlsCertAuditor(hostname="api.example.com", now=REF_NOW)
        report = auditor.audit_chain(
            [leaf, inter],
            tls_protocols=["TLSv1.2", "TLSv1.3"],
            tls_ciphers=["TLS_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384"],
        )
        self.assertTrue(report.passed)
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A+")
        self.assertEqual(report.findings, [])

    def test_04_cert_001_expired_certificate(self) -> None:
        _, inter = self._make_good_pair()
        expired_der = cert_mod.build_der_certificate(
            subject={"CN": "api.example.com"},
            issuer=inter.subject,
            not_before=REF_NOW - timedelta(days=100),
            not_after=REF_NOW - timedelta(days=1),
            san_dns=["api.example.com"],
            key_usages=["digitalSignature"],
            ekus=["serverAuth"],
            ocsp_must_staple=True,
        )
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
            [cert_mod.parse_x509_der(expired_der), inter]
        )
        self.assertIn("CERT-001", _rule_ids(report))
        self.assertFalse(report.passed)

    def test_05_cert_002_expiring_within_7_days(self) -> None:
        _, inter = self._make_good_pair()
        der = cert_mod.build_der_certificate(
            subject={"CN": "api.example.com"},
            issuer=inter.subject,
            not_before=REF_NOW - timedelta(days=80),
            not_after=REF_NOW + timedelta(days=5),
            san_dns=["api.example.com"],
            key_usages=["digitalSignature"],
            ekus=["serverAuth"],
            ocsp_must_staple=True,
        )
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
            [cert_mod.parse_x509_der(der), inter]
        )
        self.assertIn("CERT-002", _rule_ids(report))
        self.assertNotIn("CERT-001", _rule_ids(report))

    def test_06_cert_003_expiring_within_14_and_30_days(self) -> None:
        _, inter = self._make_good_pair()
        for days in (12, 25):
            der = cert_mod.build_der_certificate(
                subject={"CN": "api.example.com"},
                issuer=inter.subject,
                not_before=REF_NOW - timedelta(days=60),
                not_after=REF_NOW + timedelta(days=days),
                san_dns=["api.example.com"],
                key_usages=["digitalSignature"],
                ekus=["serverAuth"],
                ocsp_must_staple=True,
            )
            report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
                [cert_mod.parse_x509_der(der), inter]
            )
            self.assertIn("CERT-003", _rule_ids(report))

    def test_07_cert_004_future_not_before(self) -> None:
        _, inter = self._make_good_pair()
        der = cert_mod.build_der_certificate(
            subject={"CN": "api.example.com"},
            issuer=inter.subject,
            not_before=REF_NOW + timedelta(days=2),
            not_after=REF_NOW + timedelta(days=90),
            san_dns=["api.example.com"],
            key_usages=["digitalSignature"],
            ekus=["serverAuth"],
            ocsp_must_staple=True,
        )
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
            [cert_mod.parse_x509_der(der), inter]
        )
        self.assertIn("CERT-004", _rule_ids(report))

    def test_08_cert_005_weak_signature_md5_and_sha1(self) -> None:
        _, inter = self._make_good_pair()
        for oid in ("1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5"):
            der = cert_mod.build_der_certificate(
                subject={"CN": "api.example.com"},
                issuer=inter.subject,
                not_before=REF_NOW - timedelta(days=5),
                not_after=REF_NOW + timedelta(days=60),
                sig_alg_oid=oid,
                san_dns=["api.example.com"],
                key_usages=["digitalSignature"],
                ekus=["serverAuth"],
                ocsp_must_staple=True,
            )
            report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
                [cert_mod.parse_x509_der(der), inter]
            )
            self.assertIn("CERT-005", _rule_ids(report))

    def test_09_cert_006_weak_rsa_1024_key(self) -> None:
        _, inter = self._make_good_pair()
        der = cert_mod.build_der_certificate(
            subject={"CN": "api.example.com"},
            issuer=inter.subject,
            not_before=REF_NOW - timedelta(days=5),
            not_after=REF_NOW + timedelta(days=60),
            key_type="RSA",
            rsa_bits=1024,
            san_dns=["api.example.com"],
            key_usages=["digitalSignature"],
            ekus=["serverAuth"],
            ocsp_must_staple=True,
        )
        parsed = cert_mod.parse_x509_der(der)
        self.assertEqual(parsed.public_key_bits, 1024)
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain([parsed, inter])
        self.assertIn("CERT-006", _rule_ids(report))

    def test_10_cert_007_weak_ecdsa_curve(self) -> None:
        _, inter = self._make_good_pair()
        der = cert_mod.build_der_certificate(
            subject={"CN": "api.example.com"},
            issuer=inter.subject,
            not_before=REF_NOW - timedelta(days=5),
            not_after=REF_NOW + timedelta(days=60),
            key_type="ECDSA",
            ec_curve_oid="1.2.840.10045.3.1.1",  # secp192r1
            san_dns=["api.example.com"],
            key_usages=["digitalSignature"],
            ekus=["serverAuth"],
            ocsp_must_staple=True,
        )
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
            [cert_mod.parse_x509_der(der), inter]
        )
        self.assertIn("CERT-007", _rule_ids(report))

    def test_11_cert_008_missing_san(self) -> None:
        _, inter = self._make_good_pair()
        der = cert_mod.build_der_certificate(
            subject={"CN": "api.example.com"},
            issuer=inter.subject,
            not_before=REF_NOW - timedelta(days=5),
            not_after=REF_NOW + timedelta(days=60),
            san_dns=None,
            key_usages=["digitalSignature"],
            ekus=["serverAuth"],
            ocsp_must_staple=True,
        )
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
            [cert_mod.parse_x509_der(der), inter]
        )
        self.assertIn("CERT-008", _rule_ids(report))

    def test_12_cert_009_overbroad_wildcard_and_hostname_mismatch(self) -> None:
        _, inter = self._make_good_pair()
        der_wild = cert_mod.build_der_certificate(
            subject={"CN": "*.com"},
            issuer=inter.subject,
            not_before=REF_NOW - timedelta(days=5),
            not_after=REF_NOW + timedelta(days=60),
            san_dns=["*.com"],
            key_usages=["digitalSignature"],
            ekus=["serverAuth"],
            ocsp_must_staple=True,
        )
        r1 = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain([cert_mod.parse_x509_der(der_wild), inter])
        self.assertIn("CERT-009", _rule_ids(r1))

        leaf, _ = self._make_good_pair()
        r2 = cert_mod.X509TlsCertAuditor(hostname="other.example.org", now=REF_NOW).audit_chain([leaf, inter])
        self.assertIn("CERT-009", _rule_ids(r2))

    def test_13_cert_010_leaf_ca_true(self) -> None:
        _, inter = self._make_good_pair()
        der = cert_mod.build_der_certificate(
            subject={"CN": "api.example.com"},
            issuer=inter.subject,
            not_before=REF_NOW - timedelta(days=5),
            not_after=REF_NOW + timedelta(days=60),
            san_dns=["api.example.com"],
            is_ca=True,
            key_usages=["digitalSignature"],
            ekus=["serverAuth"],
            ocsp_must_staple=True,
        )
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
            [cert_mod.parse_x509_der(der), inter]
        )
        self.assertIn("CERT-010", _rule_ids(report))

    def test_14_cert_011_lifetime_exceeds_398_days(self) -> None:
        _, inter = self._make_good_pair()
        der = cert_mod.build_der_certificate(
            subject={"CN": "api.example.com"},
            issuer=inter.subject,
            not_before=REF_NOW - timedelta(days=10),
            not_after=REF_NOW + timedelta(days=500),
            san_dns=["api.example.com"],
            key_usages=["digitalSignature"],
            ekus=["serverAuth"],
            ocsp_must_staple=True,
        )
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
            [cert_mod.parse_x509_der(der), inter]
        )
        self.assertIn("CERT-011", _rule_ids(report))

    def test_15_cert_012_self_signed_leaf(self) -> None:
        der = cert_mod.build_der_certificate(
            subject={"CN": "self.example.com"},
            issuer={"CN": "self.example.com"},
            not_before=REF_NOW - timedelta(days=5),
            not_after=REF_NOW + timedelta(days=60),
            san_dns=["self.example.com"],
            key_usages=["digitalSignature"],
            ekus=["serverAuth"],
            ocsp_must_staple=True,
        )
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain([cert_mod.parse_x509_der(der)])
        self.assertIn("CERT-012", _rule_ids(report))

    def test_16_cert_013_broken_chain_ordering(self) -> None:
        leaf, inter = self._make_good_pair()
        # Reversed order: inter then leaf
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain([inter, leaf])
        self.assertIn("CERT-013", _rule_ids(report))

    def test_17_cert_014_missing_intermediate(self) -> None:
        leaf, _ = self._make_good_pair()
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain([leaf])
        self.assertIn("CERT-014", _rule_ids(report))

    def test_18_cert_015_aki_ski_mismatch(self) -> None:
        _, inter = self._make_good_pair()
        der = cert_mod.build_der_certificate(
            subject={"CN": "api.example.com"},
            issuer=inter.subject,
            not_before=REF_NOW - timedelta(days=5),
            not_after=REF_NOW + timedelta(days=60),
            san_dns=["api.example.com"],
            key_usages=["digitalSignature"],
            ekus=["serverAuth"],
            ski=b"\x01" * 20,
            aki=b"\xff" * 20,  # does not match inter SKI
            ocsp_must_staple=True,
        )
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
            [cert_mod.parse_x509_der(der), inter]
        )
        self.assertIn("CERT-015", _rule_ids(report))

    def test_19_cert_016_and_cert_017_eku_ku_and_ct_staple(self) -> None:
        _, inter = self._make_good_pair()
        der = cert_mod.build_der_certificate(
            subject={"CN": "api.example.com"},
            issuer=inter.subject,
            not_before=REF_NOW - timedelta(days=5),
            not_after=REF_NOW + timedelta(days=60),
            san_dns=["api.example.com"],
            key_usages=["keyEncipherment"],
            ekus=["clientAuth"],
            ocsp_must_staple=False,
            include_sct=False,
        )
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
            [cert_mod.parse_x509_der(der), inter]
        )
        ids = _rule_ids(report)
        self.assertIn("CERT-016", ids)
        self.assertIn("CERT-017", ids)

    def test_20_cert_018_v1_and_non_positive_serial(self) -> None:
        _, inter = self._make_good_pair()
        der = cert_mod.build_der_certificate(
            subject={"CN": "legacy.example.com"},
            issuer=inter.subject,
            not_before=REF_NOW - timedelta(days=5),
            not_after=REF_NOW + timedelta(days=60),
            version=1,
            serial_number=0,
        )
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
            [cert_mod.parse_x509_der(der), inter]
        )
        self.assertIn("CERT-018", _rule_ids(report))

    def test_21_cert_019_and_cert_020_tls_policy_downgrade_and_weak_ciphers(self) -> None:
        leaf, inter = self._make_good_pair()
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
            [leaf, inter],
            tls_protocols=["TLSv1.0", "TLSv1.1", "TLSv1.2"],
            tls_ciphers=["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "RC4-SHA"],
        )
        ids = _rule_ids(report)
        self.assertIn("CERT-019", ids)
        self.assertIn("CERT-020", ids)
        self.assertFalse(report.passed)

    def test_22_san_ip_address_and_wildcard_matching(self) -> None:
        _, inter = self._make_good_pair()
        der = cert_mod.build_der_certificate(
            subject={"CN": "*.svc.example.com"},
            issuer=inter.subject,
            not_before=REF_NOW - timedelta(days=5),
            not_after=REF_NOW + timedelta(days=60),
            san_dns=["*.svc.example.com"],
            san_ips=["192.0.2.44", "2001:db8::10"],
            key_usages=["digitalSignature"],
            ekus=["serverAuth"],
            ocsp_must_staple=True,
        )
        leaf = cert_mod.parse_x509_der(der)
        self.assertEqual(leaf.san_ips, ["192.0.2.44", "2001:db8::10"])
        r_ok = cert_mod.X509TlsCertAuditor(hostname="payments.svc.example.com", now=REF_NOW).audit_chain([leaf, inter])
        self.assertNotIn("CERT-009", _rule_ids(r_ok))
        r_ip = cert_mod.X509TlsCertAuditor(hostname="192.0.2.44", now=REF_NOW).audit_chain([leaf, inter])
        self.assertNotIn("CERT-009", _rule_ids(r_ip))

    def test_23_sarif_and_markdown_output_schema(self) -> None:
        leaf, inter = self._make_good_pair()
        report = cert_mod.X509TlsCertAuditor(now=REF_NOW).audit_chain(
            [leaf, inter], tls_protocols=["TLSv1.0"], target="edge.pem"
        )
        sarif = json.loads(cert_mod.format_sarif_report(report))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], cert_mod.TOOL_NAME)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CERT-019")
        md = cert_mod.format_markdown_report(report)
        self.assertIn("CERT-019", md)
        self.assertIn("Certificate Chain Summary", md)

    def test_24_cli_exit_codes_0_1_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            good_pem = Path(tmp) / "good.pem"
            good_pem.write_text(cert_mod.build_hardened_sample_chain("api.example.com"), encoding="utf-8")

            bad_json = Path(tmp) / "bad_tls.json"
            bad_json.write_text(
                json.dumps(
                    {
                        "hostname": "api.example.com",
                        "pem_chain": good_pem.read_text(encoding="utf-8"),
                        "tls_protocols": ["TLSv1.0", "TLSv1.2"],
                    }
                ),
                encoding="utf-8",
            )

            broken = Path(tmp) / "broken.pem"
            broken.write_text("NOT A CERTIFICATE", encoding="utf-8")

            with patch("sys.stdout", new=io.StringIO()), patch("sys.stderr", new=io.StringIO()):
                self.assertEqual(cert_mod.main([str(good_pem), "--format", "json"]), 0)
                self.assertEqual(cert_mod.main([str(bad_json), "--format", "sarif"]), 1)
                self.assertEqual(cert_mod.main([str(broken)]), 2)


# ===========================================================================
# 2. Email Authentication (SPF/DKIM/DMARC/MTA-STS/TLS-RPT/BIMI) Tests (24 cases)
# ===========================================================================


class TestEmailAuthDnsAuditor(unittest.TestCase):
    def _base_zone(self) -> dict:
        return mail_mod.generate_hardened_email_zone("example.com")

    def test_25_hardened_baseline_scores_100_a_plus(self) -> None:
        zone = self._base_zone()
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertTrue(report.passed)
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A+")
        self.assertEqual(report.findings, [])
        self.assertEqual(report.spf_trace.dns_lookups, 1)

    def test_26_mail_001_missing_spf(self) -> None:
        zone = self._base_zone()
        zone["txt_records"]["example.com"] = ["google-site-verification=abc"]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-001", _rule_ids(report))

    def test_27_mail_002_duplicate_spf_permerror(self) -> None:
        zone = self._base_zone()
        zone["txt_records"]["example.com"] = [
            "v=spf1 ip4:198.51.100.1 -all",
            "v=spf1 ip4:203.0.113.2 -all",
        ]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-002", _rule_ids(report))

    def test_28_mail_003_permissive_plus_all(self) -> None:
        zone = self._base_zone()
        zone["txt_records"]["example.com"] = ["v=spf1 ip4:198.51.100.0/24 +all"]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-003", _rule_ids(report))
        self.assertFalse(report.passed)

    def test_29_mail_004_neutral_or_missing_all(self) -> None:
        zone = self._base_zone()
        zone["txt_records"]["example.com"] = ["v=spf1 ip4:198.51.100.0/24 ?all"]
        self.assertIn("MAIL-004", _rule_ids(mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)))

        zone["txt_records"]["example.com"] = ["v=spf1 ip4:198.51.100.0/24"]
        self.assertIn("MAIL-004", _rule_ids(mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)))

    def test_30_mail_005_spf_exceeds_10_dns_lookups_recursively(self) -> None:
        zone = self._base_zone()
        # Chain 6 includes, each of which includes another sub-domain => 12 lookups
        root_terms = [f"include:s{i}.vendor.net" for i in range(6)]
        zone["txt_records"]["example.com"] = ["v=spf1 " + " ".join(root_terms) + " -all"]
        for i in range(6):
            zone["txt_records"][f"s{i}.vendor.net"] = [f"v=spf1 include:leaf{i}.vendor.net -all"]
            zone["txt_records"][f"leaf{i}.vendor.net"] = ["v=spf1 ip4:198.51.100.10 -all"]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertEqual(report.spf_trace.dns_lookups, 12)
        self.assertIn("MAIL-005", _rule_ids(report))

    def test_31_spf_exactly_10_lookups_passes_budget(self) -> None:
        zone = self._base_zone()
        includes = [f"include:h{i}.vendor.net" for i in range(10)]
        zone["txt_records"]["example.com"] = ["v=spf1 " + " ".join(includes) + " -all"]
        for i in range(10):
            zone["txt_records"][f"h{i}.vendor.net"] = ["v=spf1 ip4:198.51.100.5 -all"]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertEqual(report.spf_trace.dns_lookups, 10)
        self.assertNotIn("MAIL-005", _rule_ids(report))

    def test_32_mail_006_void_lookups_and_cycle_detection(self) -> None:
        zone = self._base_zone()
        zone["txt_records"]["example.com"] = [
            "v=spf1 include:dead1.invalid include:dead2.invalid include:dead3.invalid -all"
        ]
        r_void = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertEqual(r_void.spf_trace.void_lookups, 3)
        self.assertIn("MAIL-006", _rule_ids(r_void))

        zone2 = self._base_zone()
        zone2["txt_records"]["example.com"] = ["v=spf1 include:a.example.com -all"]
        zone2["txt_records"]["a.example.com"] = ["v=spf1 include:b.example.com -all"]
        zone2["txt_records"]["b.example.com"] = ["v=spf1 include:a.example.com -all"]
        r_cyc = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone2)
        self.assertTrue(r_cyc.spf_trace.has_cycle)
        self.assertIn("MAIL-006", _rule_ids(r_cyc))

    def test_33_mail_007_deprecated_ptr_and_overbroad_cidr(self) -> None:
        zone = self._base_zone()
        zone["txt_records"]["example.com"] = ["v=spf1 ptr ip4:10.0.0.0/4 -all"]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-007", _rule_ids(report))
        self.assertTrue(report.spf_trace.deprecated_ptr)
        self.assertIn("10.0.0.0/4", report.spf_trace.overbroad_cidrs)

    def test_34_mail_008_softfail_and_255_byte_chunk(self) -> None:
        zone = self._base_zone()
        ips = " ".join(f"ip4:198.51.100.{i}" for i in range(1, 20))
        zone["txt_records"]["example.com"] = [f"v=spf1 {ips} ~all"]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-008", _rule_ids(report))
        self.assertTrue(report.spf_trace.exceeds_255_chunk)

    def test_35_mail_009_missing_dkim(self) -> None:
        zone = self._base_zone()
        for k in list(zone["txt_records"].keys()):
            if "._domainkey." in k:
                del zone["txt_records"][k]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-009", _rule_ids(report))

    def test_36_mail_010_dkim_rsa_512_and_malformed_der(self) -> None:
        zone = self._base_zone()
        k512 = mail_mod.build_dkim_spki_b64("rsa", 512)
        zone["txt_records"]["s2026rsa._domainkey.example.com"] = [f"v=DKIM1; k=rsa; p={k512}"]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-010", _rule_ids(report))

        zone["txt_records"]["s2026rsa._domainkey.example.com"] = ["v=DKIM1; k=rsa; p=!!!NOTB64!!!"]
        report2 = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-010", _rule_ids(report2))

    def test_37_mail_011_dkim_rsa_1024_below_2048(self) -> None:
        zone = self._base_zone()
        k1024 = mail_mod.build_dkim_spki_b64("rsa", 1024)
        zone["txt_records"]["s2026rsa._domainkey.example.com"] = [f"v=DKIM1; k=rsa; p={k1024}"]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-011", _rule_ids(report))
        self.assertNotIn("MAIL-010", _rule_ids(report))

    def test_38_mail_012_dkim_testing_revoked_and_sha1(self) -> None:
        zone = self._base_zone()
        k2048 = mail_mod.build_dkim_spki_b64("rsa", 2048)
        zone["txt_records"]["s2026rsa._domainkey.example.com"] = [
            f"v=DKIM1; k=rsa; t=y; h=sha1; p={k2048}"
        ]
        zone["txt_records"]["old._domainkey.example.com"] = ["v=DKIM1; k=rsa; p="]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        m12 = [f for f in report.findings if f.rule_id == "MAIL-012"]
        self.assertGreaterEqual(len(m12), 3)

    def test_39_mail_013_dkim_signature_sha1_and_missing_headers(self) -> None:
        zone = self._base_zone()
        zone["dkim_signatures"] = [
            "DKIM-Signature: v=1; a=rsa-sha1; d=example.com; s=s2026rsa; h=from:to; bh=aa==; b=bb=="
        ]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-013", _rule_ids(report))

    def test_40_mail_014_and_mail_015_dmarc_missing_and_duplicate(self) -> None:
        zone = self._base_zone()
        del zone["txt_records"]["_dmarc.example.com"]
        self.assertIn("MAIL-014", _rule_ids(mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)))

        zone["txt_records"]["_dmarc.example.com"] = [
            "v=DMARC1; p=reject; rua=mailto:a@example.com",
            "v=DMARC1; p=quarantine; rua=mailto:b@example.com",
        ]
        self.assertIn("MAIL-015", _rule_ids(mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)))

    def test_41_mail_016_dmarc_p_none(self) -> None:
        zone = self._base_zone()
        zone["txt_records"]["_dmarc.example.com"] = [
            "v=DMARC1; p=none; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc@example.com"
        ]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-016", _rule_ids(report))

    def test_42_mail_017_dmarc_weak_sp_and_partial_pct(self) -> None:
        zone = self._base_zone()
        zone["txt_records"]["_dmarc.example.com"] = [
            "v=DMARC1; p=reject; sp=none; pct=50; adkim=s; aspf=s; rua=mailto:dmarc@example.com"
        ]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-017", _rule_ids(report))

    def test_43_mail_018_and_mail_019_dmarc_relaxed_and_bad_rua(self) -> None:
        zone = self._base_zone()
        zone["txt_records"]["_dmarc.example.com"] = [
            "v=DMARC1; p=reject; sp=reject; adkim=r; aspf=r; rua=https://bad.example.com/report"
        ]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        ids = _rule_ids(report)
        self.assertIn("MAIL-018", ids)
        self.assertIn("MAIL-019", ids)

    def test_44_mail_020_mta_sts_testing_or_missing(self) -> None:
        zone = self._base_zone()
        zone["mta_sts_policy"] = "version: STSv1\nmode: testing\nmx: mail1.example.com\nmax_age: 3600\n"
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-020", _rule_ids(report))

    def test_45_mail_021_missing_or_invalid_tls_rpt(self) -> None:
        zone = self._base_zone()
        zone["txt_records"]["_smtp._tls.example.com"] = ["v=TLSRPTv1; rua=ftp://bad.example.com"]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-021", _rule_ids(report))

    def test_46_mail_022_bimi_http_logo_and_no_dmarc_enforcement(self) -> None:
        zone = self._base_zone()
        zone["txt_records"]["_dmarc.example.com"] = [
            "v=DMARC1; p=none; sp=none; rua=mailto:dmarc@example.com"
        ]
        zone["txt_records"]["default._bimi.example.com"] = [
            "v=BIMI1; l=http://example.com/logo.png; a=http://example.com/vmc.pem"
        ]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertIn("MAIL-022", _rule_ids(report))

    def test_47_spf_redirect_modifier_resolution(self) -> None:
        zone = self._base_zone()
        zone["txt_records"]["example.com"] = ["v=spf1 redirect=_spf.corp.example.com"]
        zone["txt_records"]["_spf.corp.example.com"] = ["v=spf1 ip4:198.51.100.0/24 -all"]
        report = mail_mod.EmailAuthDnsAuditor().audit_snapshot(zone)
        self.assertEqual(report.spf_trace.dns_lookups, 1)
        self.assertEqual(report.spf_trace.terminal_qualifier, "-")
        self.assertTrue(report.passed)

    def test_48_email_cli_and_sarif_exit_codes_0_1_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            good_f = Path(tmp) / "good.json"
            good_f.write_text(json.dumps(self._base_zone()), encoding="utf-8")

            bad_zone = self._base_zone()
            bad_zone["txt_records"]["example.com"] = ["v=spf1 +all"]
            bad_f = Path(tmp) / "bad.json"
            bad_f.write_text(json.dumps(bad_zone), encoding="utf-8")

            broken_f = Path(tmp) / "broken.json"
            broken_f.write_text("{not valid json", encoding="utf-8")

            sarif_out = Path(tmp) / "mail.sarif"
            with patch("sys.stdout", new=io.StringIO()), patch("sys.stderr", new=io.StringIO()):
                self.assertEqual(mail_mod.main([str(good_f), "--format", "json"]), 0)
                self.assertEqual(
                    mail_mod.main([str(bad_f), "--format", "sarif", "--output", str(sarif_out)]), 1
                )
                self.assertEqual(mail_mod.main([str(broken_f)]), 2)
            sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], mail_mod.TOOL_NAME)


# ===========================================================================
# 3. Nginx Configuration Lexer, Block AST & Hardening Auditor Tests (24 cases)
# ===========================================================================


class TestNginxHardeningAuditor(unittest.TestCase):
    def _good_conf(self) -> str:
        return ngx_mod.generate_hardened_nginx_config("app.example.com")

    def test_49_lexer_and_ast_nested_blocks_quotes_comments(self) -> None:
        conf = """
        # Top comment
        http {
            add_header Content-Security-Policy "default-src 'self'; script-src 'none'" always;
            server {
                listen 443 ssl;
                location ~ /\\.(?!well-known) {
                    deny all;
                }
            }
        }
        """
        ast = ngx_mod.parse_nginx(conf)
        http = ast.find_last("http")
        self.assertIsNotNone(http)
        assert http is not None
        ah = http.find_last("add_header")
        self.assertIsNotNone(ah)
        assert ah is not None
        self.assertEqual(ah.args[0], "Content-Security-Policy")
        self.assertIn("script-src 'none'", ah.args[1])

    def test_50_parser_rejects_unterminated_quote_and_missing_brace(self) -> None:
        with self.assertRaises(ngx_mod.NginxParseError):
            ngx_mod.parse_nginx('http { add_header X-Test "unterminated; }')
        with self.assertRaises(ngx_mod.NginxParseError):
            ngx_mod.parse_nginx("http { server { listen 80; }")
        with self.assertRaises(ngx_mod.NginxParseError):
            ngx_mod.parse_nginx("http { server { listen 80; } } }")

    def test_51_hardened_template_self_audit_scores_100_a_plus(self) -> None:
        report = ngx_mod.NginxHardeningAuditor().audit_text(self._good_conf())
        self.assertTrue(report.passed, f"Unexpected findings: {[f.to_dict() for f in report.findings]}")
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A+")
        self.assertEqual(report.server_count, 2)

    def test_52_ngx_001_deprecated_tls_protocols(self) -> None:
        conf = self._good_conf().replace(
            "ssl_protocols TLSv1.2 TLSv1.3;", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;"
        )
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-001", _rule_ids(report))
        self.assertFalse(report.passed)

    def test_53_ngx_002_missing_ssl_protocols(self) -> None:
        conf = self._good_conf().replace("ssl_protocols TLSv1.2 TLSv1.3;", "")
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-002", _rule_ids(report))

    def test_54_ngx_003_weak_ssl_ciphers(self) -> None:
        conf = self._good_conf().replace(
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
            "RC4-SHA:DES-CBC3-SHA:HIGH",
        )
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-003", _rule_ids(report))

    def test_55_ngx_004_missing_ocsp_stapling(self) -> None:
        conf = self._good_conf().replace("ssl_stapling on;", "").replace("ssl_stapling_verify on;", "")
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-004", _rule_ids(report))

    def test_56_ngx_005_missing_or_short_hsts(self) -> None:
        conf = self._good_conf().replace("max-age=63072000", "max-age=3600")
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-005", _rule_ids(report))

    def test_57_ngx_006_missing_nosniff(self) -> None:
        conf = self._good_conf().replace('add_header X-Content-Type-Options "nosniff" always;', "")
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-006", _rule_ids(report))

    def test_58_ngx_007_missing_clickjacking_defense(self) -> None:
        conf = (
            self._good_conf()
            .replace('add_header X-Frame-Options "DENY" always;', "")
            .replace("frame-ancestors 'none'; ", "")
        )
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-007", _rule_ids(report))

    def test_59_ngx_008_add_header_inheritance_shadowing_trap(self) -> None:
        # Classic Nginx pitfall: adding X-Custom-Cache in location / wipes ALL server security headers!
        conf = self._good_conf().replace(
            "location / {",
            'location / {\n            add_header X-Cache-Status "HIT";',
        )
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-008", _rule_ids(report))
        m = [f for f in report.findings if f.rule_id == "NGX-008"][0]
        self.assertIn("strict-transport-security", m.message)

    def test_60_ngx_008_missing_always_on_security_header(self) -> None:
        conf = self._good_conf().replace(
            'add_header X-Content-Type-Options "nosniff" always;',
            'add_header X-Content-Type-Options "nosniff";',
        )
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-008", _rule_ids(report))

    def test_61_ngx_009_server_tokens_exposed(self) -> None:
        conf = self._good_conf().replace("server_tokens off;", "server_tokens on;")
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-009", _rule_ids(report))

    def test_62_ngx_010_upstream_https_missing_ssl_verify(self) -> None:
        conf = self._good_conf().replace("proxy_ssl_verify on;", "proxy_ssl_verify off;")
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-010", _rule_ids(report))

    def test_63_ngx_011_ssrf_variable_proxy_pass(self) -> None:
        conf = self._good_conf().replace(
            "proxy_pass https://backend_tls;", "proxy_pass https://$arg_target;"
        )
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-011", _rule_ids(report))
        self.assertFalse(report.passed)

    def test_64_ngx_012_missing_rate_limiting(self) -> None:
        conf = self._good_conf().replace(
            "limit_req_zone $binary_remote_addr zone=edge_api:10m rate=20r/s;", ""
        )
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-012", _rule_ids(report))

    def test_65_ngx_013_unlimited_or_missing_body_size(self) -> None:
        conf = self._good_conf().replace("client_max_body_size 10m;", "client_max_body_size 0;")
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-013", _rule_ids(report))

    def test_66_ngx_014_missing_slowloris_timeouts(self) -> None:
        conf = self._good_conf().replace("client_header_timeout 10s;", "")
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-014", _rule_ids(report))

    def test_67_ngx_015_autoindex_on(self) -> None:
        conf = self._good_conf().replace("location / {", "location / {\n            autoindex on;")
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-015", _rule_ids(report))

    def test_68_ngx_016_missing_dotfile_deny_rule(self) -> None:
        conf = self._good_conf().replace(
            "location ~ /\\.(?!well-known) {\n            deny all;\n            return 404;\n        }",
            "",
        )
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-016", _rule_ids(report))
        self.assertFalse(report.passed)

    def test_69_ngx_017_unencrypted_port_80_without_redirect(self) -> None:
        conf = self._good_conf().replace(
            "return 301 https://$host$request_uri;",
            "root /var/www/html;",
        )
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-017", _rule_ids(report))

    def test_70_ngx_018_off_by_slash_alias_path_traversal(self) -> None:
        bad_alias = """
        location /downloads {
            alias /var/www/downloads/;
        }
        """
        conf = self._good_conf().replace("location / {", bad_alias + "\n        location / {")
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        self.assertIn("NGX-018", _rule_ids(report))

    def test_71_ngx_019_and_ngx_020_proxy_hygiene_and_session_tickets(self) -> None:
        conf = (
            self._good_conf()
            .replace("proxy_http_version 1.1;", "")
            .replace("proxy_set_header Host $host;", "proxy_set_header Host $http_host;")
            .replace("ssl_session_tickets off;", "")
        )
        report = ngx_mod.NginxHardeningAuditor().audit_text(conf)
        ids = _rule_ids(report)
        self.assertIn("NGX-019", ids)
        self.assertIn("NGX-020", ids)

    def test_72_nginx_cli_sarif_and_exit_codes_0_1_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            good_c = Path(tmp) / "good.conf"
            good_c.write_text(self._good_conf(), encoding="utf-8")

            bad_c = Path(tmp) / "bad.conf"
            bad_c.write_text(
                self._good_conf().replace("ssl_protocols TLSv1.2 TLSv1.3;", "ssl_protocols TLSv1;"),
                encoding="utf-8",
            )

            syntax_c = Path(tmp) / "broken.conf"
            syntax_c.write_text("http { server { listen 80;", encoding="utf-8")

            sarif_out = Path(tmp) / "ngx.sarif"
            with patch("sys.stdout", new=io.StringIO()), patch("sys.stderr", new=io.StringIO()):
                self.assertEqual(ngx_mod.main([str(good_c), "--format", "markdown"]), 0)
                self.assertEqual(
                    ngx_mod.main([str(bad_c), "--format", "sarif", "--output", str(sarif_out)]), 1
                )
                self.assertEqual(ngx_mod.main([str(syntax_c)]), 2)
            sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], ngx_mod.TOOL_NAME)
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "NGX-001")


if __name__ == "__main__":
    unittest.main()
