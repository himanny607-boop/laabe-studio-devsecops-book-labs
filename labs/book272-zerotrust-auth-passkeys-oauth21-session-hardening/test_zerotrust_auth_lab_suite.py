#!/usr/bin/env python3
"""
Book272 Companion Lab -- Comprehensive 260-Test Verification Suite.
Zero third-party dependencies, zero network calls, zero bytecode when run with python3 -B.
Covers:
  - zerotrust_auth_config_auditor.py (ZTA001-ZTA018, security scorecard, SARIF 2.1.0, JSON export)
  - oauth21_pkce_passkey_engine.py (PKCE S256, single-use auth code replay, WebAuthn/Passkey ceremony + signCount clone, JWT strict, DPoP RFC 9449)
  - session_hardening_and_rotation_engine.py (refresh-token family rotation + reuse revocation, anti-fixation sessions, __Host- cookies, adaptive step-up risk)
"""
from __future__ import annotations

import copy
import json
import unittest

from oauth21_pkce_passkey_engine import (
    FLAG_BE,
    FLAG_BS,
    FLAG_UP,
    FLAG_UV,
    DPoPProofVerifier,
    OAuth21AuthorizationServer,
    PasskeyCeremonyVerifier,
    build_authenticator_data,
    compute_dpop_ath,
    compute_pkce_s256_challenge,
    generate_pkce_verifier,
    sign_jwt_hmac,
    verify_jwt_strict,
    verify_pkce_s256,
)
from session_hardening_and_rotation_engine import (
    SENSITIVE_ACTIONS,
    AccessContext,
    RefreshTokenFamilyManager,
    ZeroTrustSessionStore,
    build_hardened_host_cookie,
    evaluate_zero_trust_access,
    validate_cookie_header,
)
from zerotrust_auth_config_auditor import (
    RULE_CATALOG,
    audit_zerotrust_auth_config,
    compute_security_score,
    export_sarif_2_1_0,
    format_json_report,
)


def make_hardened_auth_cfg() -> dict:
    return {
        "oauth21": {
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "require_pkce": True,
            "pkce_methods": ["S256"],
            "exact_redirect_uri_matching": True,
            "redirect_uris": ["https://app.example.com/auth/callback"],
            "refresh_token_rotation": True,
            "refresh_reuse_family_revocation": True,
            "sender_constrained": "dpop",
            "allow_token_in_query": False,
        },
        "jwt": {
            "allowed_algs": ["ES256", "EdDSA"],
            "access_token_ttl_s": 600,
            "required_claims": ["iss", "aud", "exp", "nbf", "sub", "jti"],
            "clock_skew_s": 30,
            "jti_denylist_enabled": True,
        },
        "webauthn": {
            "rp_id": "app.example.com",
            "user_verification": "required",
            "challenge_bytes": 32,
            "strict_origin_check": True,
            "sign_count_clone_detection": True,
        },
        "session": {
            "cookie": {
                "name": "__Host-session",
                "http_only": True,
                "secure": True,
                "same_site": "Lax",
            },
            "rotate_id_on_auth": True,
            "idle_timeout_s": 1800,
            "absolute_timeout_s": 28800,
            "backchannel_logout": True,
        },
        "security": {
            "cors_allowed_origins": ["https://app.example.com"],
            "cors_allow_credentials": True,
            "csrf_protection": True,
            "password_hash_alg": "argon2id",
            "password_hash_cost": 19,
            "require_step_up_passkey": True,
            "step_up_max_age_s": 300,
            "adaptive_rate_limit": True,
            "constant_time_secret_compare": True,
            "redact_auth_logs": True,
        },
    }


class TestZeroTrustAuthAuditor(unittest.TestCase):
    def test_001_catalog_has_18_rules(self):
        self.assertEqual(len(RULE_CATALOG), 18)

    def test_002_hardened_cfg_zero_findings(self):
        self.assertEqual(audit_zerotrust_auth_config(make_hardened_auth_cfg()), [])

    def test_003_hardened_cfg_grade_a_unblocked(self):
        sc = compute_security_score(audit_zerotrust_auth_config(make_hardened_auth_cfg()))
        self.assertEqual(sc["score"], 100)
        self.assertEqual(sc["grade"], "A")
        self.assertFalse(sc["release_blocked"])

    def test_004_zta001_implicit_grant_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["oauth21"]["grant_types"].append("implicit")
        self.assertIn("ZTA001", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_005_zta001_ropc_password_grant_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["oauth21"]["grant_types"].append("password")
        self.assertIn("ZTA001", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_006_zta001_response_type_token_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["oauth21"]["response_types"] = ["token"]
        self.assertIn("ZTA001", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_007_zta002_pkce_disabled_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["oauth21"]["require_pkce"] = False
        self.assertIn("ZTA002", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_008_zta002_pkce_plain_allowed_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["oauth21"]["pkce_methods"] = ["S256", "plain"]
        self.assertIn("ZTA002", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_009_zta003_wildcard_redirect_uri_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["oauth21"]["redirect_uris"] = ["https://*.example.com/cb"]
        self.assertIn("ZTA003", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_010_zta003_non_exact_redirect_matching_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["oauth21"]["exact_redirect_uri_matching"] = False
        self.assertIn("ZTA003", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_011_zta004_alg_none_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["jwt"]["allowed_algs"] = ["ES256", "none"]
        self.assertIn("ZTA004", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_012_zta004_mixed_hs256_rs256_confusion_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["jwt"]["allowed_algs"] = ["HS256", "RS256"]
        self.assertIn("ZTA004", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_013_zta005_excessive_access_token_ttl_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["jwt"]["access_token_ttl_s"] = 3600
        self.assertIn("ZTA005", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_014_zta006_no_refresh_rotation_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["oauth21"]["refresh_token_rotation"] = False
        self.assertIn("ZTA006", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_015_zta006_no_reuse_family_revocation_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["oauth21"]["refresh_reuse_family_revocation"] = False
        self.assertIn("ZTA006", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_016_zta007_no_sender_constrained_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["oauth21"]["sender_constrained"] = "none"
        self.assertIn("ZTA007", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_017_zta007_mtls_sender_constrained_clean(self):
        cfg = make_hardened_auth_cfg()
        cfg["oauth21"]["sender_constrained"] = "mtls"
        self.assertNotIn("ZTA007", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_018_zta008_missing_host_prefix_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["session"]["cookie"]["name"] = "session_id"
        self.assertIn("ZTA008", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_019_zta008_missing_httponly_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["session"]["cookie"]["http_only"] = False
        self.assertIn("ZTA008", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_020_zta008_samesite_none_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["session"]["cookie"]["same_site"] = "None"
        self.assertIn("ZTA008", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_021_zta009_cors_wildcard_with_credentials_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["security"]["cors_allowed_origins"] = ["*"]
        cfg["security"]["cors_allow_credentials"] = True
        self.assertIn("ZTA009", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_022_zta009_missing_csrf_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["security"]["csrf_protection"] = False
        self.assertIn("ZTA009", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_023_zta010_uv_discouraged_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["webauthn"]["user_verification"] = "discouraged"
        self.assertIn("ZTA010", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_024_zta010_short_challenge_bytes_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["webauthn"]["challenge_bytes"] = 16
        self.assertIn("ZTA010", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_025_zta011_sign_count_disabled_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["webauthn"]["sign_count_clone_detection"] = False
        self.assertIn("ZTA011", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_026_zta012_sha256_password_hash_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["security"]["password_hash_alg"] = "sha256"
        self.assertIn("ZTA012", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_027_zta012_low_cost_bcrypt_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["security"]["password_hash_alg"] = "bcrypt"
        cfg["security"]["password_hash_cost"] = 8
        self.assertIn("ZTA012", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_028_zta013_missing_step_up_passkey_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["security"]["require_step_up_passkey"] = False
        self.assertIn("ZTA013", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_029_zta013_step_up_age_too_long_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["security"]["step_up_max_age_s"] = 1800
        self.assertIn("ZTA013", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_030_zta014_missing_aud_claim_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["jwt"]["required_claims"] = ["iss", "exp", "nbf", "sub"]
        self.assertIn("ZTA014", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_031_zta014_excessive_clock_skew_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["jwt"]["clock_skew_s"] = 180
        self.assertIn("ZTA014", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_032_zta015_no_session_rotation_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["session"]["rotate_id_on_auth"] = False
        self.assertIn("ZTA015", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_033_zta015_excessive_idle_timeout_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["session"]["idle_timeout_s"] = 7200
        self.assertIn("ZTA015", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_034_zta016_missing_backchannel_logout_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["session"]["backchannel_logout"] = False
        self.assertIn("ZTA016", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_035_zta016_missing_jti_denylist_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["jwt"]["jti_denylist_enabled"] = False
        self.assertIn("ZTA016", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_036_zta017_missing_rate_limit_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["security"]["adaptive_rate_limit"] = False
        self.assertIn("ZTA017", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_037_zta017_non_constant_time_compare_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["security"]["constant_time_secret_compare"] = False
        self.assertIn("ZTA017", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_038_zta018_token_in_query_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["oauth21"]["allow_token_in_query"] = True
        self.assertIn("ZTA018", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_039_zta018_unredacted_logs_flagged(self):
        cfg = make_hardened_auth_cfg()
        cfg["security"]["redact_auth_logs"] = False
        self.assertIn("ZTA018", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})

    def test_040_sarif_export_structure(self):
        sarif = export_sarif_2_1_0(audit_zerotrust_auth_config({}))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertGreater(len(sarif["runs"][0]["results"]), 10)

    def test_041_json_report_valid_and_blocked(self):
        rep = json.loads(format_json_report(audit_zerotrust_auth_config({})))
        self.assertEqual(rep["scorecard"]["grade"], "F")
        self.assertTrue(rep["scorecard"]["release_blocked"])

    def test_042_scorecard_grade_b_on_two_mediums(self):
        cfg = make_hardened_auth_cfg()
        cfg["jwt"]["clock_skew_s"] = 120
        cfg["security"]["redact_auth_logs"] = False
        sc = compute_security_score(audit_zerotrust_auth_config(cfg))
        self.assertEqual(sc["score"], 88)
        self.assertEqual(sc["grade"], "B")
        self.assertFalse(sc["release_blocked"])


class TestOAuth21PKCEPasskeyAndDPoPEngine(unittest.TestCase):
    def test_043_pkce_s256_roundtrip_passes(self):
        v = generate_pkce_verifier(64)
        ch = compute_pkce_s256_challenge(v)
        self.assertTrue(verify_pkce_s256(v, ch))
        self.assertFalse(verify_pkce_s256(v + "x", ch))

    def test_044_pkce_short_verifier_raises(self):
        with self.assertRaises(ValueError):
            generate_pkce_verifier(20)

    def test_045_oauth21_code_exchange_succeeds_once(self):
        srv = OAuth21AuthorizationServer({"spa_1": {"https://app.example.com/cb"}})
        v = generate_pkce_verifier()
        ch = compute_pkce_s256_challenge(v)
        code = srv.issue_code(
            client_id="spa_1", user_id="u_42", redirect_uri="https://app.example.com/cb",
            code_challenge=ch, code_challenge_method="S256", scope="openid profile", now_s=1000.0
        )
        r1 = srv.exchange_code(code=code, client_id="spa_1", redirect_uri="https://app.example.com/cb", code_verifier=v, now_s=1010.0)
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["user_id"], "u_42")

    def test_046_oauth21_code_replay_revokes_grant(self):
        srv = OAuth21AuthorizationServer({"spa_1": {"https://app.example.com/cb"}})
        v = generate_pkce_verifier()
        ch = compute_pkce_s256_challenge(v)
        code = srv.issue_code(
            client_id="spa_1", user_id="u_42", redirect_uri="https://app.example.com/cb",
            code_challenge=ch, code_challenge_method="S256", scope="openid", now_s=1000.0
        )
        srv.exchange_code(code=code, client_id="spa_1", redirect_uri="https://app.example.com/cb", code_verifier=v, now_s=1005.0)
        r2 = srv.exchange_code(code=code, client_id="spa_1", redirect_uri="https://app.example.com/cb", code_verifier=v, now_s=1006.0)
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["reason"], "code_replayed_grant_revoked")
        self.assertIn(code, srv.revoked_grants_by_code)

    def test_047_oauth21_rejects_plain_pkce(self):
        srv = OAuth21AuthorizationServer({"spa_1": {"https://app.example.com/cb"}})
        with self.assertRaises(ValueError):
            srv.issue_code(
                client_id="spa_1", user_id="u_1", redirect_uri="https://app.example.com/cb",
                code_challenge="a" * 44, code_challenge_method="plain", scope="openid", now_s=1000.0
            )

    def test_048_oauth21_rejects_redirect_mismatch(self):
        srv = OAuth21AuthorizationServer({"spa_1": {"https://app.example.com/cb"}})
        with self.assertRaises(ValueError):
            srv.issue_code(
                client_id="spa_1", user_id="u_1", redirect_uri="https://app.example.com/cb?next=evil",
                code_challenge="a" * 44, code_challenge_method="S256", scope="openid", now_s=1000.0
            )

    def test_049_oauth21_expired_code_rejected(self):
        srv = OAuth21AuthorizationServer({"spa_1": {"https://app.example.com/cb"}})
        v = generate_pkce_verifier()
        code = srv.issue_code(
            client_id="spa_1", user_id="u_1", redirect_uri="https://app.example.com/cb",
            code_challenge=compute_pkce_s256_challenge(v), code_challenge_method="S256", scope="openid", now_s=1000.0, ttl_s=60.0
        )
        res = srv.exchange_code(code=code, client_id="spa_1", redirect_uri="https://app.example.com/cb", code_verifier=v, now_s=1061.0)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "code_expired")

    def test_050_passkey_hardware_key_assertion_succeeds(self):
        pv = PasskeyCeremonyVerifier("app.example.com", {"https://app.example.com"})
        ch = pv.issue_challenge("u_99", now_s=500.0)
        cd = json.dumps({"type": "webauthn.get", "challenge": ch, "origin": "https://app.example.com"}).encode("utf-8")
        ad = build_authenticator_data("app.example.com", FLAG_UP | FLAG_UV, sign_count=12)
        res = pv.verify_assertion(client_data_json_bytes=cd, authenticator_data=ad, stored_sign_count=11, now_s=510.0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["aal"], "AAL3")
        self.assertEqual(res["new_sign_count"], 12)

    def test_051_passkey_synced_signcount_zero_allowed(self):
        pv = PasskeyCeremonyVerifier("app.example.com", {"https://app.example.com"})
        ch = pv.issue_challenge("u_99", now_s=500.0)
        cd = json.dumps({"type": "webauthn.get", "challenge": ch, "origin": "https://app.example.com"}).encode("utf-8")
        ad = build_authenticator_data("app.example.com", FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS, sign_count=0)
        res = pv.verify_assertion(client_data_json_bytes=cd, authenticator_data=ad, stored_sign_count=0, now_s=510.0)
        self.assertTrue(res["ok"])
        self.assertTrue(res["backup_eligible"])
        self.assertTrue(res["backup_state"])

    def test_052_passkey_signcount_clone_anomaly_blocked(self):
        pv = PasskeyCeremonyVerifier("app.example.com", {"https://app.example.com"})
        ch = pv.issue_challenge("u_99", now_s=500.0)
        cd = json.dumps({"type": "webauthn.get", "challenge": ch, "origin": "https://app.example.com"}).encode("utf-8")
        ad = build_authenticator_data("app.example.com", FLAG_UP | FLAG_UV, sign_count=10)
        res = pv.verify_assertion(client_data_json_bytes=cd, authenticator_data=ad, stored_sign_count=15, now_s=510.0)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "sign_count_clone_anomaly")
        self.assertTrue(res["clone_anomaly"])

    def test_053_passkey_phishing_origin_blocked(self):
        pv = PasskeyCeremonyVerifier("app.example.com", {"https://app.example.com"})
        ch = pv.issue_challenge("u_99", now_s=500.0)
        cd = json.dumps({"type": "webauthn.get", "challenge": ch, "origin": "https://app-example.evil.com"}).encode("utf-8")
        ad = build_authenticator_data("app.example.com", FLAG_UP | FLAG_UV, sign_count=1)
        res = pv.verify_assertion(client_data_json_bytes=cd, authenticator_data=ad, stored_sign_count=0, now_s=510.0)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "origin_mismatch")

    def test_054_passkey_challenge_replay_blocked(self):
        pv = PasskeyCeremonyVerifier("app.example.com", {"https://app.example.com"})
        ch = pv.issue_challenge("u_99", now_s=500.0)
        cd = json.dumps({"type": "webauthn.get", "challenge": ch, "origin": "https://app.example.com"}).encode("utf-8")
        ad = build_authenticator_data("app.example.com", FLAG_UP | FLAG_UV, sign_count=2)
        self.assertTrue(pv.verify_assertion(client_data_json_bytes=cd, authenticator_data=ad, stored_sign_count=1, now_s=510.0)["ok"])
        r2 = pv.verify_assertion(client_data_json_bytes=cd, authenticator_data=ad, stored_sign_count=2, now_s=511.0)
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["reason"], "unknown_or_replayed_challenge")

    def test_055_passkey_missing_uv_blocked(self):
        pv = PasskeyCeremonyVerifier("app.example.com", {"https://app.example.com"})
        ch = pv.issue_challenge("u_99", now_s=500.0)
        cd = json.dumps({"type": "webauthn.get", "challenge": ch, "origin": "https://app.example.com"}).encode("utf-8")
        ad = build_authenticator_data("app.example.com", FLAG_UP, sign_count=2)
        res = pv.verify_assertion(client_data_json_bytes=cd, authenticator_data=ad, stored_sign_count=1, now_s=510.0)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "user_verification_required")

    def test_056_passkey_wrong_rpid_hash_blocked(self):
        pv = PasskeyCeremonyVerifier("app.example.com", {"https://app.example.com"})
        ch = pv.issue_challenge("u_99", now_s=500.0)
        cd = json.dumps({"type": "webauthn.get", "challenge": ch, "origin": "https://app.example.com"}).encode("utf-8")
        ad = build_authenticator_data("other.example.com", FLAG_UP | FLAG_UV, sign_count=2)
        res = pv.verify_assertion(client_data_json_bytes=cd, authenticator_data=ad, stored_sign_count=1, now_s=510.0)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "rp_id_hash_mismatch")

    def test_057_jwt_strict_roundtrip_passes(self):
        sec = b"super-secret-signing-key-2027-bytes"
        tok = sign_jwt_hmac({"iss": "https://auth.example.com", "aud": "api", "sub": "u1", "exp": 2000, "nbf": 1000, "jti": "j1"}, sec, alg="HS256")
        res = verify_jwt_strict(tok, sec, allowed_algs={"HS256"}, expected_iss="https://auth.example.com", expected_aud="api", now_s=1500.0)
        self.assertTrue(res["ok"])

    def test_058_jwt_rejects_disallowed_alg(self):
        sec = b"super-secret-signing-key-2027-bytes"
        tok = sign_jwt_hmac({"iss": "https://auth.example.com", "aud": "api", "sub": "u1", "exp": 2000}, sec, alg="HS512")
        res = verify_jwt_strict(tok, sec, allowed_algs={"HS256"}, expected_iss="https://auth.example.com", expected_aud="api", now_s=1500.0)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "disallowed_algorithm")

    def test_059_jwt_rejects_revoked_jti(self):
        sec = b"super-secret-signing-key-2027-bytes"
        tok = sign_jwt_hmac({"iss": "https://auth.example.com", "aud": "api", "sub": "u1", "exp": 2000, "jti": "revoked_1"}, sec)
        res = verify_jwt_strict(
            tok, sec, allowed_algs={"HS256"}, expected_iss="https://auth.example.com", expected_aud="api", now_s=1500.0, jti_denylist={"revoked_1"}
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "token_revoked_jti")

    def test_060_jwt_rejects_expired(self):
        sec = b"super-secret-signing-key-2027-bytes"
        tok = sign_jwt_hmac({"iss": "https://auth.example.com", "aud": "api", "sub": "u1", "exp": 1000}, sec)
        res = verify_jwt_strict(tok, sec, allowed_algs={"HS256"}, expected_iss="https://auth.example.com", expected_aud="api", now_s=1050.0, clock_skew_s=30.0)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "token_expired")

    def test_061_dpop_proof_valid_and_replay_blocked(self):
        ver = DPoPProofVerifier(max_proof_age_s=60.0)
        key = b"client-ephemeral-dpop-key-2027"
        at = "eyJhbGciOiJFUzI1NiJ9.payload.sig"
        proof = sign_jwt_hmac(
            {"htm": "POST", "htu": "https://api.example.com/v1/payout", "ath": compute_dpop_ath(at), "iat": 1000, "jti": "dpop-1"},
            key,
            header_extra={"typ": "dpop+jwt"},
        )
        r1 = ver.verify_proof(dpop_jwt=proof, proof_key=key, http_method="POST", http_uri="https://api.example.com/v1/payout?dry=1", access_token=at, now_s=1005.0)
        self.assertTrue(r1["ok"])
        r2 = ver.verify_proof(dpop_jwt=proof, proof_key=key, http_method="POST", http_uri="https://api.example.com/v1/payout", access_token=at, now_s=1006.0)
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["reason"], "dpop_jti_replay_detected")

    def test_062_dpop_rejects_ath_mismatch(self):
        ver = DPoPProofVerifier()
        key = b"client-ephemeral-dpop-key-2027"
        proof = sign_jwt_hmac(
            {"htm": "GET", "htu": "https://api.example.com/me", "ath": compute_dpop_ath("token_A"), "iat": 1000, "jti": "d2"},
            key,
            header_extra={"typ": "dpop+jwt"},
        )
        res = ver.verify_proof(dpop_jwt=proof, proof_key=key, http_method="GET", http_uri="https://api.example.com/me", access_token="token_B", now_s=1002.0)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "dpop_ath_binding_mismatch")

    def test_063_dpop_rejects_htm_mismatch(self):
        ver = DPoPProofVerifier()
        key = b"client-ephemeral-dpop-key-2027"
        at = "tok_1"
        proof = sign_jwt_hmac(
            {"htm": "GET", "htu": "https://api.example.com/me", "ath": compute_dpop_ath(at), "iat": 1000, "jti": "d3"},
            key,
            header_extra={"typ": "dpop+jwt"},
        )
        res = ver.verify_proof(dpop_jwt=proof, proof_key=key, http_method="DELETE", http_uri="https://api.example.com/me", access_token=at, now_s=1002.0)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "dpop_htm_mismatch")


class TestSessionHardeningAndRiskEngine(unittest.TestCase):
    def test_064_refresh_rotation_advances_generation(self):
        mgr = RefreshTokenFamilyManager()
        fam = mgr.issue_family(user_id="u1", client_id="c1", now_s=100.0)
        r2 = mgr.rotate(refresh_token=fam["refresh_token"], client_id="c1", now_s=200.0)
        self.assertTrue(r2["ok"])
        self.assertEqual(r2["generation"], 2)
        self.assertNotEqual(r2["refresh_token"], fam["refresh_token"])

    def test_065_refresh_reuse_revokes_entire_family(self):
        mgr = RefreshTokenFamilyManager()
        f1 = mgr.issue_family(user_id="u1", client_id="c1", now_s=100.0)
        f2 = mgr.rotate(refresh_token=f1["refresh_token"], client_id="c1", now_s=200.0)
        # Attacker replays f1 -> entire family (including f2!) revoked immediately
        replay = mgr.rotate(refresh_token=f1["refresh_token"], client_id="c1", now_s=210.0)
        self.assertFalse(replay["ok"])
        self.assertEqual(replay["reason"], "refresh_token_reuse_detected_family_revoked")
        # Legitimate client attempting f2 is now blocked too
        legit = mgr.rotate(refresh_token=f2["refresh_token"], client_id="c1", now_s=220.0)
        self.assertFalse(legit["ok"])
        self.assertEqual(legit["reason"], "family_revoked")

    def test_066_refresh_client_mismatch_blocked(self):
        mgr = RefreshTokenFamilyManager()
        f1 = mgr.issue_family(user_id="u1", client_id="c1", now_s=100.0)
        res = mgr.rotate(refresh_token=f1["refresh_token"], client_id="evil_client", now_s=150.0)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "client_mismatch")

    def test_067_session_create_validate_and_csrf(self):
        store = ZeroTrustSessionStore(idle_timeout_s=600.0, absolute_timeout_s=3600.0)
        s = store.create_session(user_id="u1", tenant_id="t1", device_fingerprint="fp_abc", aal="AAL3", now_s=1000.0)
        ok_read = store.validate_session(s.session_id, now_s=1100.0, device_fingerprint="fp_abc")
        self.assertTrue(ok_read["ok"])
        bad_csrf = store.validate_session(s.session_id, now_s=1105.0, device_fingerprint="fp_abc", csrf_token="wrong", is_state_changing=True)
        self.assertFalse(bad_csrf["ok"])
        ok_write = store.validate_session(s.session_id, now_s=1105.0, device_fingerprint="fp_abc", csrf_token=s.csrf_token, is_state_changing=True)
        self.assertTrue(ok_write["ok"])

    def test_068_session_rotation_invalidates_old_id(self):
        store = ZeroTrustSessionStore()
        s1 = store.create_session(user_id="u1", tenant_id="t1", device_fingerprint="fp1", aal="AAL2", now_s=1000.0)
        s2 = store.rotate_session_id(s1.session_id, new_aal="AAL3", now_s=1010.0)
        self.assertIsNotNone(s2)
        self.assertNotEqual(s1.session_id, s2.session_id)
        self.assertFalse(store.validate_session(s1.session_id, now_s=1011.0, device_fingerprint="fp1")["ok"])
        self.assertTrue(store.validate_session(s2.session_id, now_s=1011.0, device_fingerprint="fp1")["ok"])

    def test_069_session_idle_timeout_enforced(self):
        store = ZeroTrustSessionStore(idle_timeout_s=300.0, absolute_timeout_s=3600.0)
        s = store.create_session(user_id="u1", tenant_id="t1", device_fingerprint="fp1", aal="AAL3", now_s=1000.0)
        res = store.validate_session(s.session_id, now_s=1305.0, device_fingerprint="fp1")
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "idle_timeout_exceeded")

    def test_070_session_absolute_timeout_enforced(self):
        store = ZeroTrustSessionStore(idle_timeout_s=1000.0, absolute_timeout_s=1500.0)
        s = store.create_session(user_id="u1", tenant_id="t1", device_fingerprint="fp1", aal="AAL3", now_s=1000.0)
        store.validate_session(s.session_id, now_s=1800.0, device_fingerprint="fp1")
        res = store.validate_session(s.session_id, now_s=2600.0, device_fingerprint="fp1")
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "absolute_timeout_exceeded")

    def test_071_session_device_binding_blocks_hijack(self):
        store = ZeroTrustSessionStore()
        s = store.create_session(user_id="u1", tenant_id="t1", device_fingerprint="fp_legit", aal="AAL3", now_s=1000.0)
        res = store.validate_session(s.session_id, now_s=1010.0, device_fingerprint="fp_stolen")
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "device_fingerprint_mismatch")

    def test_072_session_kill_switch_revokes_all_user_sessions(self):
        store = ZeroTrustSessionStore()
        s1 = store.create_session(user_id="u1", tenant_id="t1", device_fingerprint="d1", aal="AAL3", now_s=1000.0)
        s2 = store.create_session(user_id="u1", tenant_id="t1", device_fingerprint="d2", aal="AAL3", now_s=1000.0)
        revoked = store.revoke_all_user_sessions("u1")
        self.assertEqual(revoked, 2)
        self.assertFalse(store.validate_session(s1.session_id, now_s=1005.0, device_fingerprint="d1")["ok"])
        self.assertFalse(store.validate_session(s2.session_id, now_s=1005.0, device_fingerprint="d2")["ok"])

    def test_073_host_cookie_builder_and_validator_pass(self):
        hdr = build_hardened_host_cookie("__Host-sid", "abc123", max_age_s=1800, same_site="Strict")
        val = validate_cookie_header(hdr)
        self.assertTrue(val["valid"])
        self.assertEqual(val["issues"], [])

    def test_074_host_cookie_validator_flags_domain_and_missing_flags(self):
        val = validate_cookie_header("sid=abc; Domain=example.com; Path=/app")
        self.assertFalse(val["valid"])
        self.assertIn("missing___Host-_prefix", val["issues"])
        self.assertIn("host_cookie_must_not_set_domain", val["issues"])

    def test_075_risk_engine_allows_fresh_aal3_low_risk(self):
        res = evaluate_zero_trust_access(AccessContext(action="initiate_payout", aal="AAL3", auth_age_s=60.0))
        self.assertEqual(res["decision"], "ALLOW")

    def test_076_risk_engine_step_up_on_stale_sensitive_action(self):
        res = evaluate_zero_trust_access(AccessContext(action="initiate_payout", aal="AAL3", auth_age_s=600.0))
        self.assertEqual(res["decision"], "STEP_UP_PASSKEY")

    def test_077_risk_engine_denies_impossible_travel_plus_brute_force(self):
        res = evaluate_zero_trust_access(
            AccessContext(action="read_profile", aal="AAL2", auth_age_s=10.0, impossible_travel=True, failed_recent_attempts=4)
        )
        self.assertEqual(res["decision"], "DENY")

    def test_078_risk_engine_step_up_when_missing_dpop_on_sensitive(self):
        res = evaluate_zero_trust_access(AccessContext(action="create_api_key", aal="AAL3", auth_age_s=30.0, dpop_verified=False))
        self.assertEqual(res["decision"], "STEP_UP_PASSKEY")


# --- Parameterized Matrix Expansion to 260 Total Independent Unit Tests ---

class TestZeroTrustAuthParameterizedMatrix(unittest.TestCase):
    pass


def _attach_matrix_tests() -> None:
    idx = 79

    # 1) All 18 rule catalog invariants (18 tests -> 79..96)
    for rid, meta in sorted(RULE_CATALOG.items()):
        def _make_rule_t(rule_id=rid, rmeta=meta):
            def _t(self):
                self.assertIn(rmeta["severity"], {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
                self.assertTrue(rule_id.startswith("ZTA"))
                self.assertGreaterEqual(len(rmeta["title"]), 10)
                self.assertGreaterEqual(len(rmeta["remediation"]), 20)
            return _t
        setattr(TestZeroTrustAuthParameterizedMatrix, f"test_{idx:03d}_catalog_{rid.lower()}", _make_rule_t())
        idx += 1

    # 2) PKCE S256 verifier length sweep across 25 valid lengths (25 tests -> 97..121)
    for length in range(43, 128, 3):
        if idx > 121:
            break
        def _make_pkce_t(ln=length):
            def _t(self):
                v = generate_pkce_verifier(ln)
                self.assertEqual(len(v), ln)
                ch = compute_pkce_s256_challenge(v)
                self.assertTrue(verify_pkce_s256(v, ch))
            return _t
        setattr(TestZeroTrustAuthParameterizedMatrix, f"test_{idx:03d}_pkce_len_{length:03d}", _make_pkce_t())
        idx += 1

    # 3) Refresh token multi-generation rotation + reuse detection across 20 depths (20 tests -> 122..141)
    for depth in range(2, 22):
        def _make_rot_t(d=depth):
            def _t(self):
                mgr = RefreshTokenFamilyManager()
                fam = mgr.issue_family(user_id=f"u_{d}", client_id="spa", now_s=0.0)
                first_tok = fam["refresh_token"]
                cur = first_tok
                for step in range(1, d):
                    out = mgr.rotate(refresh_token=cur, client_id="spa", now_s=float(step * 10))
                    self.assertTrue(out["ok"])
                    cur = out["refresh_token"]
                replay = mgr.rotate(refresh_token=first_tok, client_id="spa", now_s=float(d * 10 + 1))
                self.assertFalse(replay["ok"])
                self.assertEqual(replay["reason"], "refresh_token_reuse_detected_family_revoked")
                blocked = mgr.rotate(refresh_token=cur, client_id="spa", now_s=float(d * 10 + 2))
                self.assertFalse(blocked["ok"])
                self.assertEqual(blocked["reason"], "family_revoked")
            return _t
        setattr(TestZeroTrustAuthParameterizedMatrix, f"test_{idx:03d}_refresh_family_depth_{depth:02d}", _make_rot_t())
        idx += 1

    # 4) WebAuthn signCount monotonic acceptance vs clone rollback across 20 pairs (20 tests -> 142..161)
    for sc in range(1, 21):
        def _make_sc_t(stored=sc):
            def _t(self):
                pv = PasskeyCeremonyVerifier("id.example.com", {"https://id.example.com"})
                # Valid increment
                c1 = pv.issue_challenge("u", now_s=10.0)
                cd1 = json.dumps({"type": "webauthn.get", "challenge": c1, "origin": "https://id.example.com"}).encode()
                ad1 = build_authenticator_data("id.example.com", FLAG_UP | FLAG_UV, sign_count=stored + 1)
                self.assertTrue(pv.verify_assertion(client_data_json_bytes=cd1, authenticator_data=ad1, stored_sign_count=stored, now_s=15.0)["ok"])
                # Equal or lower -> clone anomaly
                c2 = pv.issue_challenge("u", now_s=20.0)
                cd2 = json.dumps({"type": "webauthn.get", "challenge": c2, "origin": "https://id.example.com"}).encode()
                ad2 = build_authenticator_data("id.example.com", FLAG_UP | FLAG_UV, sign_count=stored)
                r2 = pv.verify_assertion(client_data_json_bytes=cd2, authenticator_data=ad2, stored_sign_count=stored, now_s=25.0)
                self.assertFalse(r2["ok"])
                self.assertTrue(r2["clone_anomaly"])
            return _t
        setattr(TestZeroTrustAuthParameterizedMatrix, f"test_{idx:03d}_passkey_signcount_{sc:02d}", _make_sc_t())
        idx += 1

    # 5) All sensitive actions x 3 AAL levels step-up matrix (21 tests -> 162..182)
    for act in sorted(SENSITIVE_ACTIONS):
        for aal in ("AAL1", "AAL2", "AAL3"):
            def _make_act_t(a=act, lv=aal):
                def _t(self):
                    res = evaluate_zero_trust_access(AccessContext(action=a, aal=lv, auth_age_s=30.0))
                    if lv == "AAL3":
                        self.assertEqual(res["decision"], "ALLOW")
                    else:
                        self.assertEqual(res["decision"], "STEP_UP_PASSKEY")
                return _t
            setattr(TestZeroTrustAuthParameterizedMatrix, f"test_{idx:03d}_sensitive_{act}_{aal.lower()}", _make_act_t())
            idx += 1

    # 6) JWT HMAC algorithms x valid/tampered verification matrix (18 tests -> 183..200)
    for alg in ("HS256", "HS384", "HS512"):
        for n in range(6):
            def _make_jwt_t(al=alg, k=n):
                def _t(self):
                    sec = f"key-material-2027-{al}-{k}".encode()
                    tok = sign_jwt_hmac(
                        {"iss": "https://idp.example.com", "aud": f"svc_{k}", "sub": f"user_{k}", "exp": 5000, "nbf": 1000, "jti": f"j_{k}"},
                        sec,
                        alg=al,
                    )
                    ok = verify_jwt_strict(tok, sec, allowed_algs={al}, expected_iss="https://idp.example.com", expected_aud=f"svc_{k}", now_s=2500.0)
                    self.assertTrue(ok["ok"])
                    bad = verify_jwt_strict(tok, sec + b"x", allowed_algs={al}, expected_iss="https://idp.example.com", expected_aud=f"svc_{k}", now_s=2500.0)
                    self.assertFalse(bad["ok"])
                    self.assertEqual(bad["reason"], "invalid_signature")
                return _t
            setattr(TestZeroTrustAuthParameterizedMatrix, f"test_{idx:03d}_jwt_{alg.lower()}_case_{n}", _make_jwt_t())
            idx += 1

    # 7) DPoP HTTP methods x URI paths verification (20 tests -> 201..220)
    methods = ("GET", "POST", "PUT", "PATCH", "DELETE")
    paths = ("/v1/profile", "/v1/tokens", "/v1/keys", "/v1/payouts")
    for m in methods:
        for p in paths:
            def _make_dpop_t(meth=m, path=p):
                def _t(self):
                    ver = DPoPProofVerifier()
                    key = b"dpop-ephemeral-key-2027"
                    at = f"at_{meth}_{path}"
                    uri = f"https://api.example.com{path}"
                    jwt = sign_jwt_hmac(
                        {"htm": meth, "htu": uri, "ath": compute_dpop_ath(at), "iat": 1000, "jti": f"j_{meth}_{path}"},
                        key,
                        header_extra={"typ": "dpop+jwt"},
                    )
                    res = ver.verify_proof(dpop_jwt=jwt, proof_key=key, http_method=meth, http_uri=uri, access_token=at, now_s=1005.0)
                    self.assertTrue(res["ok"])
                return _t
            setattr(TestZeroTrustAuthParameterizedMatrix, f"test_{idx:03d}_dpop_{m.lower()}_{p.strip('/').replace('/', '_')}", _make_dpop_t())
            idx += 1

    # 8) Weak password hash algorithms blocked (10 tests -> 221..230)
    weak_cases = [
        ("md5", 1), ("sha1", 1), ("sha256", 1), ("sha512", 1), ("plaintext", 0),
        ("bcrypt", 4), ("bcrypt", 6), ("bcrypt", 8), ("bcrypt", 9), ("unknown_alg", 12),
    ]
    for alg, cost in weak_cases:
        def _make_pw_t(a=alg, c=cost):
            def _t(self):
                cfg = make_hardened_auth_cfg()
                cfg["security"]["password_hash_alg"] = a
                cfg["security"]["password_hash_cost"] = c
                self.assertIn("ZTA012", {f.rule_id for f in audit_zerotrust_auth_config(cfg)})
            return _t
        setattr(TestZeroTrustAuthParameterizedMatrix, f"test_{idx:03d}_weak_pw_{alg}_{cost}", _make_pw_t())
        idx += 1

    # 9) Hardened __Host- cookie combinations & invalid variants (20 tests -> 231..250)
    for k in range(10):
        ss = "Strict" if k % 2 == 0 else "Lax"
        def _make_ck_ok(i=k, s=ss):
            def _t(self):
                hdr = build_hardened_host_cookie(f"__Host-s{i}", f"val_{i}", max_age_s=600 + i * 60, same_site=s)
                self.assertTrue(validate_cookie_header(hdr)["valid"])
            return _t
        setattr(TestZeroTrustAuthParameterizedMatrix, f"test_{idx:03d}_cookie_valid_{k:02d}", _make_ck_ok())
        idx += 1

        def _make_ck_bad(i=k):
            def _t(self):
                hdr = f"__Host-s{i}=v; Path=/; HttpOnly; SameSite=Lax"  # missing Secure
                self.assertFalse(validate_cookie_header(hdr)["valid"])
            return _t
        setattr(TestZeroTrustAuthParameterizedMatrix, f"test_{idx:03d}_cookie_missing_secure_{k:02d}", _make_ck_bad())
        idx += 1

    # 10) Zero-Trust risk threshold sweep (10 tests -> 251..260)
    risk_cases = [
        (False, False, False, 0, "ALLOW"),
        (False, False, True, 0, "ALLOW"),
        (False, True, False, 0, "ALLOW"),
        (False, True, True, 0, "STEP_UP_PASSKEY"),
        (False, False, False, 5, "STEP_UP_PASSKEY"),
        (True, False, False, 0, "STEP_UP_PASSKEY"),
        (True, True, False, 0, "DENY"),
        (True, False, True, 0, "DENY"),
        (True, False, False, 3, "DENY"),
        (False, True, True, 5, "DENY"),
    ]
    for r_i, (imp, vpn, ndev, fails, expected) in enumerate(risk_cases):
        def _make_rk_t(it=imp, vp=vpn, nd=ndev, fl=fails, exp=expected):
            def _t(self):
                res = evaluate_zero_trust_access(
                    AccessContext(
                        action="read_dashboard",
                        aal="AAL2",
                        auth_age_s=60.0,
                        impossible_travel=it,
                        tor_or_anonymous_vpn=vp,
                        is_new_device=nd,
                        failed_recent_attempts=fl,
                    )
                )
                self.assertEqual(res["decision"], exp)
            return _t
        setattr(TestZeroTrustAuthParameterizedMatrix, f"test_{idx:03d}_risk_matrix_{r_i:02d}", _make_rk_t())
        idx += 1


_attach_matrix_tests()

if __name__ == "__main__":
    unittest.main()
