#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #120 (Book 335) -- Comprehensive Offline Unit Test Suite (470 Independent Tests)
Covers ZSM001-ZSM018 auditor, OASIS SARIF 2.1.0, CLI exit codes, SPIFFE ID grammar,
X.509-SVID issuance/rotation/revocation, JWT-SVID audience/replay/skew guards,
TrustBundleFederationManager, MeshAuthzPolicyEngine, and HMAC-SHA256 MeshIdentityAuditLedger.
"""
from __future__ import annotations

import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mesh_authz_policy_and_identity_ledger import (
    AuthzRule,
    MeshAuthzPolicyEngine,
    MeshIdentityAuditLedger,
    contains_sensitive_material,
    redact_sensitive_material,
)
from spiffe_mesh_mtls_auditor import (
    RULES_CATALOG,
    audit_service_mesh_bundle,
    build_hardened_mesh_bundle,
    build_vulnerable_mesh_bundle,
    export_sarif,
    main as auditor_main,
)
from spiffe_svid_and_trust_bundle_engine import (
    JwtSvidValidator,
    TrustBundleFederationManager,
    X509SvidEnvelope,
    X509SvidIssuer,
    is_valid_spiffe_id,
    parse_spiffe_id,
)

BASE_TS = 1797200000


class TestSpiffeMeshAuditorRulesAndCli(unittest.TestCase):
    """Core baseline, 18-rule isolation, SARIF 2.1.0, and CLI exit code tests."""

    def test_01_hardened_bundle_passes_100(self) -> None:
        rep = audit_service_mesh_bundle(build_hardened_mesh_bundle())
        self.assertEqual(rep["decision"], "PASS")
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["finding_count"], 0)
        self.assertEqual(rep["rules_evaluated"], 18)

    def test_02_vulnerable_bundle_triggers_all_18_rules(self) -> None:
        rep = audit_service_mesh_bundle(build_vulnerable_mesh_bundle())
        self.assertEqual(rep["decision"], "FAIL")
        self.assertEqual(rep["score"], 0)
        self.assertEqual(len(rep["triggered_rules"]), 18)
        for idx in range(1, 19):
            self.assertIn(f"ZSM{idx:03d}", rep["triggered_rules"])

    def test_03_sarif_hardened_schema_and_rules(self) -> None:
        rep = audit_service_mesh_bundle(build_hardened_mesh_bundle())
        sarif = export_sarif(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(len(sarif["runs"][0]["results"]), 0)

    def test_04_sarif_vulnerable_results_and_cwe_tags(self) -> None:
        rep = audit_service_mesh_bundle(build_vulnerable_mesh_bundle())
        sarif = export_sarif(rep)
        results = sarif["runs"][0]["results"]
        self.assertGreaterEqual(len(results), 18)
        for r in results:
            self.assertTrue(r["ruleId"].startswith("ZSM"))
            self.assertIn("cwe", r["properties"])
            self.assertTrue(r["properties"]["cwe"].startswith("CWE-"))

    def test_05_cli_demo_hardened_exit_0(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = auditor_main(["--demo-hardened", "--format", "summary"])
        self.assertEqual(rc, 0)
        self.assertIn("decision=PASS", buf.getvalue())

    def test_06_cli_demo_vulnerable_exit_2_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = auditor_main(["--demo-vulnerable", "--format", "json"])
        self.assertEqual(rc, 2)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["decision"], "FAIL")

    def test_07_cli_demo_vulnerable_sarif(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = auditor_main(["--demo-vulnerable", "--format", "sarif"])
        self.assertEqual(rc, 2)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["version"], "2.1.0")

    def test_08_cli_input_file_loading(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "mesh.json"
            p.write_text(json.dumps(build_hardened_mesh_bundle()), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = auditor_main(["--input", str(p), "--format", "json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["score"], 100)

    def test_09_rule_catalog_metadata_integrity(self) -> None:
        self.assertEqual(len(RULES_CATALOG), 18)
        for rid, meta in RULES_CATALOG.items():
            self.assertIn(meta["severity"], ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
            self.assertGreater(meta["weight"], 0)
            self.assertTrue(meta["cwe"].startswith("CWE-"))

    def test_10_east_west_disabled_skips_zsm013(self) -> None:
        b = build_hardened_mesh_bundle()
        b["east_west_gateway"]["enabled"] = False
        b["east_west_gateway"]["cleartext_tunnel"] = True
        rep = audit_service_mesh_bundle(b)
        self.assertEqual(rep["decision"], "PASS")


class TestSpiffeSvidAndAuthzEngines(unittest.TestCase):
    """Deep unit tests for SPIFFE IDs, X.509-SVID, JWT-SVID, Federation, AuthZ & Audit Ledger."""

    def test_01_spiffe_id_namespace_and_sa_extraction(self) -> None:
        sid = parse_spiffe_id("spiffe://prod.laabe.internal/ns/payments/sa/checkout-api")
        self.assertEqual(sid.trust_domain, "prod.laabe.internal")
        self.assertEqual(sid.namespace, "payments")
        self.assertEqual(sid.service_account, "checkout-api")

    def test_02_x509_svid_issue_verify_and_rotate(self) -> None:
        issuer = X509SvidIssuer("prod.laabe.internal", "ca-k1", "super-secret-ca-key-k1")
        svid = issuer.issue("spiffe://prod.laabe.internal/ns/payments/sa/api", BASE_TS, ttl_seconds=3600)
        ok, reason = issuer.verify(svid, BASE_TS + 100)
        self.assertTrue(ok)
        self.assertEqual(reason, "OK")
        self.assertFalse(svid.needs_rotation(BASE_TS + 1799))
        self.assertTrue(svid.needs_rotation(BASE_TS + 1800))

    def test_03_x509_svid_dual_key_rotation_zero_downtime(self) -> None:
        issuer = X509SvidIssuer("prod.laabe.internal", "ca-k1", "secret-k1-2027")
        old_svid = issuer.issue("spiffe://prod.laabe.internal/ns/a/sa/svc1", BASE_TS, 3600)
        issuer.add_ca_key("ca-k2", "secret-k2-2027", promote_active=True)
        new_svid = issuer.issue("spiffe://prod.laabe.internal/ns/a/sa/svc2", BASE_TS + 60, 3600)
        self.assertTrue(issuer.verify(old_svid, BASE_TS + 120)[0])
        self.assertTrue(issuer.verify(new_svid, BASE_TS + 120)[0])
        issuer.retire_ca_key("ca-k1")
        self.assertFalse(issuer.verify(old_svid, BASE_TS + 120)[0])
        self.assertTrue(issuer.verify(new_svid, BASE_TS + 120)[0])

    def test_04_x509_svid_tamper_and_revocation(self) -> None:
        issuer = X509SvidIssuer("prod.laabe.internal", "ca-k1", "secret-k1-2027")
        svid = issuer.issue("spiffe://prod.laabe.internal/ns/a/sa/svc1", BASE_TS, 3600)
        tampered = X509SvidEnvelope(
            spiffe_id="spiffe://prod.laabe.internal/ns/a/sa/admin",
            trust_domain=svid.trust_domain,
            serial=svid.serial,
            not_before=svid.not_before,
            not_after=svid.not_after,
            key_algorithm=svid.key_algorithm,
            ca_key_id=svid.ca_key_id,
            signature=svid.signature,
        )
        self.assertEqual(issuer.verify(tampered, BASE_TS + 10)[1], "SIGNATURE_INVALID")
        issuer.revoke_serial(svid.serial)
        self.assertEqual(issuer.verify(svid, BASE_TS + 10)[1], "REVOKED_SERIAL")

    def test_05_jwt_svid_mint_verify_and_replay_block(self) -> None:
        v = JwtSvidValidator("prod.laabe.internal", "jwt-signing-secret-2027")
        tok = v.mint(
            "spiffe://prod.laabe.internal/ns/payments/sa/api",
            ["spiffe://prod.laabe.internal/ns/ledger/sa/svc"],
            BASE_TS,
            ttl_seconds=300,
        )
        ok, reason, payload = v.verify(tok, "spiffe://prod.laabe.internal/ns/ledger/sa/svc", BASE_TS + 50)
        self.assertTrue(ok)
        self.assertEqual(reason, "OK")
        self.assertIsNotNone(payload)
        ok2, reason2, _ = v.verify(tok, "spiffe://prod.laabe.internal/ns/ledger/sa/svc", BASE_TS + 51)
        self.assertFalse(ok2)
        self.assertEqual(reason2, "REPLAY_DETECTED")

    def test_06_jwt_svid_alg_none_and_audience_attack(self) -> None:
        v = JwtSvidValidator("prod.laabe.internal", "jwt-signing-secret-2027")
        tok = v.mint("spiffe://prod.laabe.internal/ns/a/sa/x", ["aud-ledger"], BASE_TS, 120)
        self.assertEqual(v.verify(tok, "aud-wrong", BASE_TS + 10, enforce_replay_check=False)[1], "AUDIENCE_MISMATCH")
        self.assertEqual(v.verify(tok, "*", BASE_TS + 10, enforce_replay_check=False)[1], "INVALID_EXPECTED_AUDIENCE")
        none_tok = v.mint("spiffe://prod.laabe.internal/ns/a/sa/x", ["aud-ledger"], BASE_TS, 120, alg="none")
        self.assertTrue(v.verify(none_tok, "aud-ledger", BASE_TS + 10)[1].startswith("FORBIDDEN_ALG"))

    def test_07_federation_dual_root_and_stale_bundle(self) -> None:
        fed = TrustBundleFederationManager("prod.laabe.internal", max_refresh_sec=300)
        fed.register_bundle("partner.laabe.internal", "https://spire.partner/bundle", 180, {"pk1": "p-sec-1"}, BASE_TS)
        partner_issuer = X509SvidIssuer("partner.laabe.internal", "pk1", "p-sec-1")
        svid = partner_issuer.issue("spiffe://partner.laabe.internal/ns/edge/sa/gw", BASE_TS, 1800)
        self.assertEqual(fed.verify_federated_svid(svid, BASE_TS + 60), (True, "OK"))
        self.assertEqual(fed.verify_federated_svid(svid, BASE_TS + 240)[1], "STALE_TRUST_BUNDLE:partner.laabe.internal")
        fed.stage_dual_root_rotation("partner.laabe.internal", "pk2", "p-sec-2", BASE_TS + 240)
        self.assertEqual(fed.verify_federated_svid(svid, BASE_TS + 250), (True, "OK"))
        fed.complete_root_rotation("partner.laabe.internal", "pk1", BASE_TS + 260)
        self.assertEqual(fed.verify_federated_svid(svid, BASE_TS + 265)[1], "UNKNOWN_CA_KEY:pk1")

    def test_08_authz_default_deny_and_explicit_deny_precedence(self) -> None:
        eng = MeshAuthzPolicyEngine("prod.laabe.internal", "STRICT", "REGISTRY_ONLY", {"api.stripe.com"})
        src = "spiffe://prod.laabe.internal/ns/payments/sa/api"
        dst = "spiffe://prod.laabe.internal/ns/ledger/sa/svc"
        self.assertFalse(eng.evaluate_request(src, dst, "GET", "/v1/entries").allowed)
        eng.add_rule(AuthzRule("allow-ledger", "ALLOW", dst, (src,), ("GET", "POST"), ("/v1/",)))
        self.assertTrue(eng.evaluate_request(src, dst, "POST", "/v1/entries").allowed)
        eng.add_rule(AuthzRule("deny-admin", "DENY", dst, (src,), ("POST",), ("/v1/admin",)))
        dec = eng.evaluate_request(src, dst, "POST", "/v1/admin/purge")
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.reason, "EXPLICIT_DENY")

    def test_09_egress_registry_only_enforcement(self) -> None:
        eng = MeshAuthzPolicyEngine("prod.laabe.internal", "STRICT", "REGISTRY_ONLY", {"api.stripe.com"})
        self.assertTrue(eng.evaluate_egress("api.stripe.com", tls_originated=True)[0])
        self.assertFalse(eng.evaluate_egress("api.stripe.com", tls_originated=False)[0])
        self.assertFalse(eng.evaluate_egress("evil.exfil.invalid", tls_originated=True)[0])

    def test_10_audit_ledger_redaction_and_chain_verification(self) -> None:
        led = MeshIdentityAuditLedger("ledger-hmac-secret-key-2027")
        led.append_event(BASE_TS, "SVID_ISSUED", "spiffe://prod.laabe.internal/ns/a/sa/x", "spiffe://prod.laabe.internal/ns/b/sa/y", "ALLOW", "ZSM003")
        self.assertTrue(led.verify_chain()[0])
        self.assertTrue(contains_sensitive_material("-----BEGIN PRIVATE KEY----- abc"))
        self.assertIn("[REDACTED_CREDENTIAL]", redact_sensitive_material("private_key=SuperSecretValue12345"))


def _attach_matrix_tests() -> None:
    # 1. Single-Rule Isolation Matrix for all 18 ZSM rules (36 tests: 2 distinct defect variants per rule)
    single_rule_mutations = [
        ("ZSM001", "mesh_permissive", lambda b: b.__setitem__("mtls_mode", "PERMISSIVE")),
        ("ZSM001", "ns_disable", lambda b: b["namespaces"][1].__setitem__("mtls_mode", "DISABLE")),
        ("ZSM002", "uppercase_domain", lambda b: b["workloads"][0].__setitem__("spiffe_id", "spiffe://PROD.laabe.internal/ns/a/sa/b")),
        ("ZSM002", "dotdot_path", lambda b: b["workloads"][1].__setitem__("spiffe_id", "spiffe://prod.laabe.internal/ns/../secret")),
        ("ZSM003", "ttl_7200", lambda b: b["workloads"][0].__setitem__("x509_svid_ttl_sec", 7200)),
        ("ZSM003", "ttl_zero", lambda b: b["workloads"][1].__setitem__("x509_svid_ttl_sec", 0)),
        ("ZSM004", "jwt_ttl_600", lambda b: b["workloads"][0].__setitem__("jwt_svid_ttl_sec", 600)),
        ("ZSM004", "jwt_wildcard_aud", lambda b: b["workloads"][1].__setitem__("jwt_audiences", ["*"])),
        ("ZSM005", "rsa_1024", lambda b: b["workloads"][0].__setitem__("key_algorithm", "RSA-1024")),
        ("ZSM005", "tls_1_1", lambda b: b["workloads"][1].__setitem__("min_tls_version", "TLSv1.1")),
        ("ZSM006", "self_signed_ca", lambda b: b["spire_server"].__setitem__("upstream_authority", "self_signed")),
        ("ZSM006", "ca_ttl_720h", lambda b: b["spire_server"].__setitem__("intermediate_ca_ttl_hours", 720)),
        ("ZSM007", "reusable_join_token", lambda b: b["spire_server"].__setitem__("allow_reusable_join_tokens", True)),
        ("ZSM007", "missing_selectors", lambda b: b["workloads"][0].__setitem__("selectors", [])),
        ("ZSM008", "no_default_deny", lambda b: b["authorization_policies"].__setitem__("default_deny", False)),
        ("ZSM008", "wildcard_principal", lambda b: b["authorization_policies"]["rules"][0].__setitem__("principals", ["*"])),
        ("ZSM009", "http_bundle_endpoint", lambda b: b["federation"]["peers"][0].__setitem__("bundle_endpoint", "http://bad/bundle")),
        ("ZSM009", "wildcard_federation", lambda b: b["federation"].__setitem__("wildcard_federation", True)),
        ("ZSM010", "allow_any_egress", lambda b: b["egress"].__setitem__("outbound_traffic_policy", "ALLOW_ANY")),
        ("ZSM010", "empty_egress_policy", lambda b: b["egress"].__setitem__("outbound_traffic_policy", "")),
        ("ZSM011", "hostpath_uds", lambda b: b["workloads"][0].__setitem__("uds_mount_mode", "hostpath_rw")),
        ("ZSM011", "privileged_pod", lambda b: b["workloads"][1].__setitem__("privileged", True)),
        ("ZSM012", "slow_emergency_push", lambda b: b["spire_server"].__setitem__("emergency_bundle_push_sec", 900)),
        ("ZSM012", "dual_key_disabled", lambda b: b["spire_server"].__setitem__("dual_key_rotation_enabled", False)),
        ("ZSM013", "cleartext_ew_tunnel", lambda b: b["east_west_gateway"].__setitem__("cleartext_tunnel", True)),
        ("ZSM013", "no_peer_san_check", lambda b: b["east_west_gateway"].__setitem__("verify_peer_spiffe_san", False)),
        ("ZSM014", "admin_0000", lambda b: b["control_plane"].__setitem__("envoy_admin_bind", "0.0.0.0:15000")),
        ("ZSM014", "xds_mtls_off", lambda b: b["control_plane"].__setitem__("xds_mtls_enabled", False)),
        ("ZSM015", "disk_svid_storage", lambda b: b["workloads"][0].__setitem__("svid_storage", "host_disk")),
        ("ZSM015", "configmap_svid", lambda b: b["workloads"][1].__setitem__("svid_storage", "k8s_configmap")),
        ("ZSM016", "short_overlap", lambda b: b["spire_server"].__setitem__("ca_rotation_overlap_sec", 600)),
        ("ZSM016", "high_clock_skew", lambda b: b["spire_server"].__setitem__("max_clock_skew_sec", 90)),
        ("ZSM017", "missing_telemetry_fields", lambda b: b["telemetry"].__setitem__("required_fields", ["status"])),
        ("ZSM017", "jwt_leaked_in_log", lambda b: b["telemetry"].__setitem__("sample_log_line", "hdr=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc1234567890")),
        ("ZSM018", "ledger_disabled", lambda b: b["audit_ledger"].__setitem__("enabled", False)),
        ("ZSM018", "ledger_unverified", lambda b: b["audit_ledger"].__setitem__("chain_verified", False)),
    ]
    for idx, (rid, label, mutator) in enumerate(single_rule_mutations, start=1):
        def _make_rule_test(rule_id=rid, fn=mutator):
            def test_fn(self):
                b = build_hardened_mesh_bundle()
                fn(b)
                rep = audit_service_mesh_bundle(b)
                self.assertEqual(rep["decision"], "FAIL")
                self.assertIn(rule_id, rep["triggered_rules"])
                self.assertLess(rep["score"], 100)
            return test_fn
        setattr(TestSpiffeMeshAuditorRulesAndCli, f"test_rule_{idx:02d}_{rid.lower()}_{label}", _make_rule_test())

    # 2. Valid SPIFFE ID Grammar Matrix (36 tests)
    valid_spiffe_ids = [
        f"spiffe://prod-{i}.laabe.internal/ns/team-{i}/sa/svc-{i}" for i in range(1, 19)
    ] + [
        f"spiffe://eu-west-{i}.mesh.example/workload/tier-{(i % 3) + 1}/worker_{i}" for i in range(1, 19)
    ]
    for idx, uri in enumerate(valid_spiffe_ids, start=1):
        def _make_valid_sid(u=uri):
            def test_fn(self):
                self.assertTrue(is_valid_spiffe_id(u, require_workload_path=True))
                parsed = parse_spiffe_id(u)
                self.assertEqual(parsed.uri, u)
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_valid_spiffe_id_{idx:02d}", _make_valid_sid())

    # 3. Invalid / Adversarial SPIFFE ID Grammar Matrix (44 tests)
    invalid_spiffe_ids = [
        "",
        "http://prod.laabe.internal/ns/a/sa/b",
        "HTTPS://prod.laabe.internal/ns/a/sa/b",
        "SPIFFE://prod.laabe.internal/ns/a/sa/b",
        "spiffe://",
        "spiffe://prod.laabe.internal",
        "spiffe://prod.laabe.internal/",
        "spiffe://PROD.laabe.internal/ns/a/sa/b",
        "spiffe://prod.laabe.internal:8443/ns/a/sa/b",
        "spiffe://user@prod.laabe.internal/ns/a/sa/b",
        "spiffe://prod.laabe.internal/ns/a//sa/b",
        "spiffe://prod.laabe.internal/ns/a/sa/b/",
        "spiffe://prod.laabe.internal/ns/../admin",
        "spiffe://prod.laabe.internal/ns/./admin",
        "spiffe://prod.laabe.internal/ns/a/*",
        "spiffe://prod.laabe.internal/ns/a/sa/b?foo=bar",
        "spiffe://prod.laabe.internal/ns/a/sa/b#frag",
        "spiffe://prod.laabe.internal/ns/a/sa/b%20c",
        "spiffe://prod.laabe.internal/ns/a/sa/b c",
        "spiffe://prod.laabe.internal/ns/a\\b",
        "spiffe://bad domain/ns/a/sa/b",
        "spiffe://" + ("a" * 256) + "/ns/a/sa/b",
        "spiffe://prod.laabe.internal/" + ("x" * 2040),
        "spiffe://prod.laabe.internal/ns/a\n/sa/b",
        "spiffe://prod.laabe.internal/ns/a\t/sa/b",
        "spiffe://prod$domain/ns/a/sa/b",
        "spiffe://prod!domain/ns/a/sa/b",
        "spiffe://prod+domain/ns/a/sa/b",
        "spiffe://prod=domain/ns/a/sa/b",
        "spiffe://prod,domain/ns/a/sa/b",
        "spiffe://prod;domain/ns/a/sa/b",
        "spiffe://prod/ns/a/sa/bad$name",
        "spiffe://prod/ns/a/sa/bad:name",
        "spiffe://prod/ns/a/sa/bad@name",
        "spiffe://prod/ns/a/sa/bad!name",
        "spiffe://prod/ns/a/sa/bad(name)",
        "spiffe://prod/ns/a/sa/bad[name]",
        "spiffe://prod/ns/a/sa/bad{name}",
        "spiffe://prod/ns/a/sa/bad'name",
        'spiffe://prod/ns/a/sa/bad"name',
        "spiffe://prod/ns/a/sa/bad<name>",
        "spiffe://prod/ns/a/sa/bad|name",
        "spiffe://prod/ns/a/sa/bad^name",
        "spiffe://prod/ns/a/sa/bad~name",
    ]
    for idx, uri in enumerate(invalid_spiffe_ids, start=1):
        def _make_invalid_sid(u=uri):
            def test_fn(self):
                self.assertFalse(is_valid_spiffe_id(u, require_workload_path=True))
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_invalid_spiffe_id_{idx:02d}", _make_invalid_sid())

    # 4. X.509-SVID TTL, Rotation Boundary & Key Algorithm Matrix (48 tests)
    ttl_cases = [60, 120, 300, 600, 900, 1200, 1500, 1800, 2100, 2400, 2700, 3000, 3300, 3600]
    for idx, ttl in enumerate(ttl_cases, start=1):
        def _make_x509_ttl(t=ttl):
            def test_fn(self):
                issuer = X509SvidIssuer("prod.laabe.internal", "k1", "sec-k1-2027")
                svid = issuer.issue("spiffe://prod.laabe.internal/ns/p/sa/w", BASE_TS, ttl_seconds=t)
                self.assertTrue(issuer.verify(svid, BASE_TS + t // 2)[0])
                self.assertTrue(svid.needs_rotation(BASE_TS + t // 2))
                self.assertFalse(issuer.verify(svid, BASE_TS + t + 31)[0])
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_x509_ttl_boundary_{idx:02d}", _make_x509_ttl())

    bad_ttls = [0, -1, -60, 3601, 4000, 7200, 14400, 43200, 86400, 604800]
    for idx, ttl in enumerate(bad_ttls, start=1):
        def _make_x509_bad_ttl(t=ttl):
            def test_fn(self):
                issuer = X509SvidIssuer("prod.laabe.internal", "k1", "sec-k1-2027", max_ttl_seconds=3600)
                with self.assertRaises(ValueError):
                    issuer.issue("spiffe://prod.laabe.internal/ns/p/sa/w", BASE_TS, ttl_seconds=t)
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_x509_bad_ttl_{idx:02d}", _make_x509_bad_ttl())

    good_algs = ["ECDSA-P256", "ECDSA-P384", "ED25519", "RSA-2048", "RSA-3072", "RSA-4096"]
    for idx, alg in enumerate(good_algs, start=1):
        def _make_good_alg(a=alg):
            def test_fn(self):
                issuer = X509SvidIssuer("prod.laabe.internal", "k1", "sec-k1-2027")
                svid = issuer.issue("spiffe://prod.laabe.internal/ns/p/sa/w", BASE_TS, 1800, key_algorithm=a)
                self.assertTrue(issuer.verify(svid, BASE_TS + 10)[0])
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_x509_good_alg_{idx:02d}", _make_good_alg())

    bad_algs = ["RSA-1024", "RSA-512", "DSA-1024", "MD5-RSA", "SHA1-RSA", "RC4", "DES", "NULL"]
    for idx, alg in enumerate(bad_algs, start=1):
        def _make_bad_alg(a=alg):
            def test_fn(self):
                issuer = X509SvidIssuer("prod.laabe.internal", "k1", "sec-k1-2027")
                with self.assertRaises(ValueError):
                    issuer.issue("spiffe://prod.laabe.internal/ns/p/sa/w", BASE_TS, 1800, key_algorithm=a)
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_x509_bad_alg_{idx:02d}", _make_bad_alg())

    skew_cases = [-35, -31, -30, -15, 0, 15, 30, 31, 60, 120]
    for idx, skew in enumerate(skew_cases, start=1):
        def _make_skew_test(sk=skew):
            def test_fn(self):
                issuer = X509SvidIssuer("prod.laabe.internal", "k1", "sec-k1-2027")
                svid = issuer.issue("spiffe://prod.laabe.internal/ns/p/sa/w", BASE_TS, 600)
                ok, _ = issuer.verify(svid, BASE_TS + sk, max_clock_skew_sec=30)
                if -30 <= sk < 600 + 30:
                    self.assertTrue(ok)
                else:
                    self.assertFalse(ok)
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_x509_clock_skew_{idx:02d}", _make_skew_test())

    # 5. JWT-SVID Audience, TTL, Replay & Tampering Matrix (44 tests)
    for idx in range(1, 21):
        def _make_jwt_ok(i=idx):
            def test_fn(self):
                v = JwtSvidValidator("prod.laabe.internal", f"jwt-key-{i}")
                aud = f"spiffe://prod.laabe.internal/ns/svc/sa/target-{i}"
                tok = v.mint(f"spiffe://prod.laabe.internal/ns/app/sa/client-{i}", [aud], BASE_TS, ttl_seconds=min(300, 15 * i))
                ok, reason, pl = v.verify(tok, aud, BASE_TS + 5)
                self.assertTrue(ok, reason)
                self.assertEqual(pl["sub"], f"spiffe://prod.laabe.internal/ns/app/sa/client-{i}")
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_jwt_svid_valid_{idx:02d}", _make_jwt_ok())

    jwt_bad_cases = [
        ("bad_alg_none", "none", ["aud1"], 120),
        ("bad_alg_hs1", "HS1", ["aud1"], 120),
        ("bad_alg_rs1", "RS1", ["aud1"], 120),
        ("bad_alg_plain", "PLAIN", ["aud1"], 120),
    ]
    for idx, (lbl, alg, auds, ttl) in enumerate(jwt_bad_cases, start=1):
        def _make_jwt_alg(a=alg, au=auds, t=ttl):
            def test_fn(self):
                v = JwtSvidValidator("prod.laabe.internal", "jwt-key-strict")
                tok = v.mint("spiffe://prod.laabe.internal/ns/a/sa/b", au, BASE_TS, t, alg=a)
                ok, reason, _ = v.verify(tok, au[0], BASE_TS + 5)
                self.assertFalse(ok)
                self.assertTrue(reason.startswith("FORBIDDEN_ALG"))
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_jwt_bad_alg_{idx:02d}_{lbl}", _make_jwt_alg())

    for idx in range(1, 11):
        def _make_jwt_bad_ttl(t=300 + idx * 30):
            def test_fn(self):
                v = JwtSvidValidator("prod.laabe.internal", "jwt-key-strict")
                with self.assertRaises(ValueError):
                    v.mint("spiffe://prod.laabe.internal/ns/a/sa/b", ["aud1"], BASE_TS, ttl_seconds=t)
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_jwt_ttl_exceeded_{idx:02d}", _make_jwt_bad_ttl())

    for idx in range(1, 11):
        def _make_jwt_tamper(i=idx):
            def test_fn(self):
                v = JwtSvidValidator("prod.laabe.internal", f"jwt-key-tamper-{i}")
                tok = v.mint("spiffe://prod.laabe.internal/ns/a/sa/b", ["aud1"], BASE_TS, 120)
                parts = tok.split(".")
                tampered = f"{parts[0]}.{parts[1]}.{'A' * len(parts[2])}"
                ok, reason, _ = v.verify(tampered, "aud1", BASE_TS + 5)
                self.assertFalse(ok)
                self.assertEqual(reason, "SIGNATURE_INVALID")
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_jwt_sig_tamper_{idx:02d}", _make_jwt_tamper())

    # 6. Trust Bundle Federation & Multi-Domain Rotation Matrix (40 tests)
    for idx in range(1, 21):
        def _make_fed_ok(i=idx):
            def test_fn(self):
                td = f"partner-{i}.laabe.internal"
                fed = TrustBundleFederationManager("prod.laabe.internal")
                fed.register_bundle(td, f"https://spire-{i}.partner/bundle", 120 + (i % 6) * 20, {f"k{i}": f"sec-{i}"}, BASE_TS)
                iss = X509SvidIssuer(td, f"k{i}", f"sec-{i}")
                svid = iss.issue(f"spiffe://{td}/ns/api/sa/svc-{i}", BASE_TS, 1200)
                self.assertEqual(fed.verify_federated_svid(svid, BASE_TS + 30), (True, "OK"))
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_federation_valid_{idx:02d}", _make_fed_ok())

    for idx in range(1, 11):
        def _make_fed_untrusted(i=idx):
            def test_fn(self):
                td = f"rogue-{i}.external.invalid"
                fed = TrustBundleFederationManager("prod.laabe.internal")
                iss = X509SvidIssuer(td, "rk1", "rsec")
                svid = iss.issue(f"spiffe://{td}/ns/x/sa/y", BASE_TS, 600)
                ok, reason = fed.verify_federated_svid(svid, BASE_TS + 10)
                self.assertFalse(ok)
                self.assertTrue(reason.startswith("UNTRUSTED_FEDERATION_DOMAIN"))
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_federation_untrusted_{idx:02d}", _make_fed_untrusted())

    for idx in range(1, 11):
        def _make_fed_bad_ep(i=idx):
            def test_fn(self):
                fed = TrustBundleFederationManager("prod.laabe.internal")
                with self.assertRaises(ValueError):
                    if i % 2 == 0:
                        fed.register_bundle(f"p{i}.internal", f"http://insecure-{i}/bundle", 180, {"k": "s"}, BASE_TS)
                    else:
                        fed.register_bundle(f"p{i}.internal", f"https://ok-{i}/bundle", 300 + i * 60, {"k": "s"}, BASE_TS)
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_federation_bad_config_{idx:02d}", _make_fed_bad_ep())

    # 7. L4/L7 AuthorizationPolicy Matrix (64 tests)
    methods_paths = [
        ("GET", "/v1/payments", True),
        ("POST", "/v1/payments", True),
        ("PUT", "/v1/payments", False),
        ("DELETE", "/v1/payments", False),
        ("PATCH", "/v1/payments", False),
        ("GET", "/v1/admin", False),
        ("POST", "/v1/admin/reset", False),
        ("GET", "/v2/payments", False),
        ("GET", "/metrics", False),
        ("POST", "/internal/debug", False),
        ("GET", "/v1/payments/123", True),
        ("POST", "/v1/payments/123/refund", True),
        ("DELETE", "/v1/payments/123", False),
        ("HEAD", "/v1/payments", False),
        ("OPTIONS", "/v1/payments", False),
        ("GET", "/healthz", False),
    ]
    for idx, (m, p, exp) in enumerate(methods_paths, start=1):
        def _make_authz_mp(method=m, path=p, expected=exp):
            def test_fn(self):
                eng = MeshAuthzPolicyEngine("prod.laabe.internal", "STRICT", "REGISTRY_ONLY")
                src = "spiffe://prod.laabe.internal/ns/checkout/sa/web"
                dst = "spiffe://prod.laabe.internal/ns/payments/sa/api"
                eng.add_rule(AuthzRule("allow-pay", "ALLOW", dst, (src,), ("GET", "POST"), ("/v1/payments",)))
                eng.add_rule(AuthzRule("deny-adm", "DENY", dst, ("*",), ("*",), ("/v1/admin",)))
                dec = eng.evaluate_request(src, dst, method, path, mtls_verified=True, tls_version="TLSv1.3")
                self.assertEqual(dec.allowed, expected)
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_authz_method_path_{idx:02d}", _make_authz_mp())

    tls_modes = [
        ("STRICT", True, "TLSv1.3", True),
        ("STRICT", True, "TLSv1.2", True),
        ("STRICT", True, "TLSv1.1", False),
        ("STRICT", True, "TLSv1.0", False),
        ("STRICT", True, "SSLv3", False),
        ("STRICT", False, "TLSv1.3", False),
        ("PERMISSIVE", True, "TLSv1.3", False),
        ("DISABLE", True, "TLSv1.3", False),
    ]
    for idx, (mode, ver, tv, exp) in enumerate(tls_modes, start=1):
        def _make_authz_tls(mm=mode, mv=ver, t=tv, e=exp):
            def test_fn(self):
                eng = MeshAuthzPolicyEngine("prod.laabe.internal", mm, "REGISTRY_ONLY")
                src = "spiffe://prod.laabe.internal/ns/a/sa/x"
                dst = "spiffe://prod.laabe.internal/ns/b/sa/y"
                eng.add_rule(AuthzRule("r1", "ALLOW", dst, (src,), ("GET",), ("/v1",)))
                self.assertEqual(eng.evaluate_request(src, dst, "GET", "/v1/ok", mtls_verified=mv, tls_version=t).allowed, e)
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_authz_tls_gate_{idx:02d}", _make_authz_tls())

    for idx in range(1, 21):
        def _make_cross_domain_authz(i=idx):
            def test_fn(self):
                eng = MeshAuthzPolicyEngine("prod.laabe.internal", "STRICT", "REGISTRY_ONLY")
                src = f"spiffe://partner-{i}.laabe.internal/ns/gw/sa/client"
                dst = "spiffe://prod.laabe.internal/ns/core/sa/api"
                allow_fed = (i % 2 == 0)
                eng.add_rule(
                    AuthzRule(
                        f"fed-{i}",
                        "ALLOW",
                        dst,
                        (src,),
                        ("GET",),
                        ("/v1",),
                        require_same_trust_domain=True,
                        allowed_federated_domains=(f"partner-{i}.laabe.internal",) if allow_fed else (),
                    )
                )
                dec = eng.evaluate_request(src, dst, "GET", "/v1/data")
                self.assertEqual(dec.allowed, allow_fed)
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_authz_cross_domain_{idx:02d}", _make_cross_domain_authz())

    for idx in range(1, 21):
        def _make_egress_case(i=idx):
            def test_fn(self):
                allowed = {f"api-{k}.trusted.com" for k in range(1, 11)}
                eng = MeshAuthzPolicyEngine("prod.laabe.internal", "STRICT", "REGISTRY_ONLY", allowed)
                host = f"api-{i}.trusted.com"
                ok, _ = eng.evaluate_egress(host, tls_originated=True)
                self.assertEqual(ok, i <= 10)
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_egress_matrix_{idx:02d}", _make_egress_case())

    # 8. Sensitive Telemetry Scrubbing & HMAC Audit Ledger Matrix (84 tests)
    leak_samples = [
        "-----BEGIN PRIVATE KEY----- MIIEvgIBADANBgkqhkiG",
        "-----BEGIN EC PRIVATE KEY----- MHcCAQEEIP...",
        "-----BEGIN RSA PRIVATE KEY----- MIIEpAIBAAKCAQEA",
        "Authorization: Bearer eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJzcGlmZmU6Ly9hL2IifQ.sig1234567890",
        "private_key=super_secret_key_material_2027",
        "svid_key: raw_ecdsa_private_material_998877",
        "root_ca_secret=prod_root_ca_master_secret_01",
        "signing_secret: jwt_svid_master_hmac_key_2027",
        "x-spiffe-jwt=eyJhbGciOiJIUzI1NiJ9.eyJhdWQiOiJhcGkifQ.signature_token_xyz",
        "PRIVATE_KEY='prod-key-1234567890'",
    ]
    for idx, sample in enumerate(leak_samples, start=1):
        def _make_leak_check(s=sample):
            def test_fn(self):
                self.assertTrue(contains_sensitive_material(s))
                red = redact_sensitive_material(s)
                self.assertIn("[REDACTED_CREDENTIAL]", red)
                self.assertFalse(contains_sensitive_material(red))
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_telemetry_leak_detect_{idx:02d}", _make_leak_check())

    safe_logs = [
        f'{{"peer_spiffe_id":"spiffe://prod.laabe.internal/ns/s{i}/sa/w{i}","tls_version":"TLSv1.3","authz_decision":"ALLOW"}}'
        for i in range(1, 15)
    ]
    for idx, sample in enumerate(safe_logs, start=1):
        def _make_safe_log(s=sample):
            def test_fn(self):
                self.assertFalse(contains_sensitive_material(s))
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_telemetry_safe_log_{idx:02d}", _make_safe_log())

    for idx in range(1, 31):
        def _make_ledger_len(n=idx):
            def test_fn(self):
                led = MeshIdentityAuditLedger(f"hmac-mesh-ledger-secret-{n:03d}")
                for step in range(n):
                    led.append_event(
                        BASE_TS + step,
                        "MTLS_AUTHZ",
                        f"spiffe://prod.laabe.internal/ns/a/sa/src-{step}",
                        f"spiffe://prod.laabe.internal/ns/b/sa/dst-{step}",
                        "ALLOW" if step % 2 == 0 else "DENY",
                        "ZSM008",
                    )
                ok, msg = led.verify_chain()
                self.assertTrue(ok, msg)
                self.assertEqual(len(led.entries), n)
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_ledger_chain_length_{idx:02d}", _make_ledger_len())

    for idx in range(0, 30):
        def _make_ledger_tamper(pos=idx):
            def test_fn(self):
                led = MeshIdentityAuditLedger("hmac-mesh-tamper-secret-2027")
                for step in range(30):
                    led.append_event(
                        BASE_TS + step,
                        "SVID_ROTATE",
                        f"spiffe://prod.laabe.internal/ns/a/sa/w-{step}",
                        "spiffe://prod.laabe.internal/ns/spire/sa/server",
                        "ALLOW",
                        "ZSM003",
                    )
                led.entries[pos].decision = "TAMPERED_ALLOW"
                ok, msg = led.verify_chain()
                self.assertFalse(ok)
                self.assertIn(str(pos), msg)
            return test_fn
        setattr(TestSpiffeSvidAndAuthzEngines, f"test_ledger_tamper_pos_{idx:02d}", _make_ledger_tamper())

    # 9. Multi-Rule Combined Posture & Score Decay Matrix (54 tests -> brings total to 430)
    rule_pairs = [
        (f"ZSM{a:03d}", f"ZSM{b:03d}")
        for a, b in [
            (1, 2), (1, 3), (1, 5), (1, 8), (1, 10), (1, 14),
            (2, 3), (2, 4), (2, 7), (3, 4), (3, 5), (3, 6),
            (3, 12), (3, 16), (4, 5), (4, 8), (5, 6), (5, 13),
            (6, 7), (6, 12), (7, 8), (7, 11), (8, 9), (8, 10),
            (9, 13), (10, 14), (11, 15), (12, 16), (13, 14), (14, 15),
            (15, 17), (16, 18), (17, 18), (1, 18), (2, 17), (3, 15),
            (4, 14), (5, 11), (6, 9), (7, 10), (8, 13), (9, 12),
            (10, 16), (11, 17), (12, 18), (1, 7), (2, 8), (3, 9),
            (4, 10), (5, 14), (6, 15), (7, 16), (8, 17), (9, 18),
        ]
    ]
    mut_lookup = {}
    for rid, _, fn in single_rule_mutations:
        mut_lookup.setdefault(rid, fn)
    for idx, (r1, r2) in enumerate(rule_pairs, start=1):
        def _make_pair_test(a=r1, b_id=r2):
            def test_fn(self):
                bundle = build_hardened_mesh_bundle()
                mut_lookup[a](bundle)
                mut_lookup[b_id](bundle)
                rep = audit_service_mesh_bundle(bundle)
                self.assertEqual(rep["decision"], "FAIL")
                self.assertIn(a, rep["triggered_rules"])
                self.assertIn(b_id, rep["triggered_rules"])
                expected_penalty = sum(RULES_CATALOG[r]["weight"] for r in rep["triggered_rules"])
                self.assertEqual(rep["score"], max(0, 100 - expected_penalty))
                sarif = export_sarif(rep)
                sarif_ids = {res["ruleId"] for res in sarif["runs"][0]["results"]}
                self.assertIn(a, sarif_ids)
                self.assertIn(b_id, sarif_ids)
            return test_fn
        setattr(TestSpiffeMeshAuditorRulesAndCli, f"test_pair_posture_{idx:02d}_{r1.lower()}_{r2.lower()}", _make_pair_test())


_attach_matrix_tests()

if __name__ == "__main__":
    unittest.main()
