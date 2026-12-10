#!/usr/bin/env python3
"""
test_oauth_redos_suite.py — 68-Test Zero-Dependency Verification Suite for Book109.
Run with: PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_oauth_redos_suite.py
"""
from __future__ import annotations

import unittest

from auth_redos_ci_gate import UnifiedAuthReDoSGate
from oauth21_oidc_auditor import (
    OAuth21OIDCAuditor,
    audit_redirect_uri,
    b64url_decode,
    b64url_encode,
    build_synthetic_jwt,
    compute_oidc_half_hash,
    compute_pkce_s256,
    export_oauth_sarif,
    verify_pkce_s256,
)
from redos_ast_analyzer import (
    ReDoSASTAnalyzer,
    RegexParser,
    compute_star_height,
    extract_regex_literals_from_source,
)

NOW = 1_765_000_000


def make_hardened_oauth_bundle() -> dict:
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    challenge = compute_pkce_s256(verifier)
    access_tok = "eyJhbGciOiJFUzI1NiJ9.access_payload_sample.sig"
    auth_code = "SplxlOBeZQQYbYS6WxSbIA"
    id_tok = build_synthetic_jwt(
        {"alg": "ES256", "kid": "key-2026-01", "typ": "JWT"},
        {
            "iss": "https://auth.example.com",
            "sub": "user-4821",
            "aud": "client-prod-api",
            "exp": NOW + 600,
            "iat": NOW - 5,
            "nbf": NOW - 5,
            "nonce": "n-0S6_WzA2Mj",
            "at_hash": compute_oidc_half_hash(access_tok, "ES256"),
            "c_hash": compute_oidc_half_hash(auth_code, "ES256"),
        },
    )
    return {
        "client_id": "client-prod-api",
        "client_type": "public",
        "response_types": ["code"],
        "grant_types": ["authorization_code", "refresh_token"],
        "pkce_required": True,
        "code_challenge_methods_supported": ["S256"],
        "code_challenge_method": "S256",
        "code_verifier": verifier,
        "code_challenge": challenge,
        "redirect_uris": ["https://app.example.com/oauth/callback"],
        "allow_partial_redirect_match": False,
        "allow_token_in_query": False,
        "refresh_token_rotation": True,
        "dpop_required": True,
        "enforce_state_csrf": True,
        "multi_issuer_client": True,
        "authorization_response_iss_parameter_supported": True,
        "access_token_ttl_seconds": 600,
        "expected_issuer": "https://auth.example.com",
        "expected_audience": "client-prod-api",
        "expected_nonce": "n-0S6_WzA2Mj",
        "access_token": access_tok,
        "authorization_code": auth_code,
        "id_token": id_tok,
        "jwks": {
            "keys": [
                {"kty": "EC", "crv": "P-256", "kid": "key-2026-01", "x": "abc", "y": "def"},
                {"kty": "RSA", "kid": "rsa-2026-01", "n": b64url_encode(b"\x80" * 256), "e": "AQAB"},
            ]
        },
    }


class TestPKCEAndCryptoHelpers(unittest.TestCase):
    def test_01_rfc7636_known_vector(self) -> None:
        # Official RFC 7636 Appendix B test vector
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        self.assertEqual(compute_pkce_s256(verifier), expected)
        self.assertTrue(verify_pkce_s256(verifier, expected))

    def test_02_pkce_rejects_short_verifier(self) -> None:
        self.assertFalse(verify_pkce_s256("short-verifier", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"))

    def test_03_pkce_rejects_long_verifier(self) -> None:
        self.assertFalse(verify_pkce_s256("a" * 129, "anything"))

    def test_04_pkce_rejects_invalid_charset(self) -> None:
        self.assertFalse(verify_pkce_s256("a" * 42 + "!", "anything"))

    def test_05_pkce_rejects_mismatched_challenge(self) -> None:
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        self.assertFalse(verify_pkce_s256(verifier, "A" * 43))

    def test_06_b64url_rejects_padding(self) -> None:
        with self.assertRaises(ValueError):
            b64url_decode("YWJj=")

    def test_07_b64url_rejects_standard_base64_chars(self) -> None:
        with self.assertRaises(ValueError):
            b64url_decode("ab+cd/ef")

    def test_08_oidc_half_hash_lengths(self) -> None:
        self.assertEqual(len(b64url_decode(compute_oidc_half_hash("tok", "RS256"))), 16)
        self.assertEqual(len(b64url_decode(compute_oidc_half_hash("tok", "ES384"))), 24)
        self.assertEqual(len(b64url_decode(compute_oidc_half_hash("tok", "PS512"))), 32)


class TestRedirectURISecurity(unittest.TestCase):
    def test_09_https_exact_uri_passes(self) -> None:
        self.assertEqual(audit_redirect_uri("https://portal.example.org/auth/cb"), [])

    def test_10_loopback_http_allowed_rfc8252(self) -> None:
        self.assertEqual(audit_redirect_uri("http://127.0.0.1:8443/cb"), [])
        self.assertEqual(audit_redirect_uri("http://[::1]:5000/callback"), [])

    def test_11_non_loopback_http_rejected(self) -> None:
        res = audit_redirect_uri("http://app.example.com/cb")
        self.assertTrue(any(f.rule_id == "OAUTH-006" for f in res))

    def test_12_wildcard_subdomain_rejected(self) -> None:
        res = audit_redirect_uri("https://*.example.com/cb")
        self.assertTrue(any(f.rule_id == "OAUTH-005" and f.severity == "CRITICAL" for f in res))

    def test_13_fragment_component_rejected(self) -> None:
        res = audit_redirect_uri("https://app.example.com/cb#frag")
        self.assertTrue(any(f.rule_id == "OAUTH-007" for f in res))

    def test_14_userinfo_at_confusion_rejected(self) -> None:
        res = audit_redirect_uri("https://trusted.example.com@evil.attacker/cb")
        self.assertTrue(any(f.rule_id == "OAUTH-008" and f.severity == "CRITICAL" for f in res))

    def test_15_path_traversal_rejected(self) -> None:
        res = audit_redirect_uri("https://app.example.com/oauth/../../open-redirect")
        self.assertTrue(any(f.rule_id == "OAUTH-008" for f in res))

    def test_16_javascript_scheme_rejected(self) -> None:
        res = audit_redirect_uri("javascript:alert(1)")
        self.assertTrue(any(f.rule_id == "OAUTH-006" and f.severity == "CRITICAL" for f in res))

    def test_17_reverse_dns_native_scheme_allowed(self) -> None:
        self.assertEqual(audit_redirect_uri("com.example.mobileapp:/oauth2redirect"), [])

    def test_18_unqualified_custom_scheme_flagged(self) -> None:
        res = audit_redirect_uri("myapp://callback")
        self.assertTrue(any(f.rule_id == "OAUTH-006" for f in res))


class TestOAuth21OIDCAuditor(unittest.TestCase):
    def setUp(self) -> None:
        self.auditor = OAuth21OIDCAuditor()

    def test_19_hardened_bundle_passes_100(self) -> None:
        rep = self.auditor.audit_bundle(make_hardened_oauth_bundle(), now=NOW)
        self.assertTrue(rep.passed)
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.exit_code, 0)
        self.assertEqual(rep.findings, [])

    def test_20_implicit_flow_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["response_types"] = ["token"]
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-001" for f in rep.findings))
        self.assertEqual(rep.exit_code, 2)

    def test_21_ropc_password_grant_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["grant_types"] = ["password"]
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-002" for f in rep.findings))

    def test_22_missing_pkce_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["pkce_required"] = False
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-003" for f in rep.findings))

    def test_23_plain_pkce_method_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["code_challenge_methods_supported"] = ["plain", "S256"]
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-004" for f in rep.findings))

    def test_24_tampered_pkce_verifier_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["code_verifier"] = "x" * 50
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-004" and f.severity == "CRITICAL" for f in rep.findings))

    def test_25_partial_redirect_match_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["allow_partial_redirect_match"] = True
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-005" for f in rep.findings))

    def test_26_token_in_query_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["allow_token_in_query"] = True
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-009" for f in rep.findings))

    def test_27_public_client_unprotected_refresh_token_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["refresh_token_rotation"] = False
        b["dpop_required"] = False
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-010" for f in rep.findings))

    def test_28_disabled_state_csrf_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["enforce_state_csrf"] = False
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-011" for f in rep.findings))

    def test_29_mixup_missing_iss_flagged(self) -> None:
        b = make_hardened_oauth_bundle()
        b["authorization_response_iss_parameter_supported"] = False
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-012" for f in rep.findings))
        self.assertEqual(rep.exit_code, 1)

    def test_30_excessive_access_token_ttl_flagged(self) -> None:
        b = make_hardened_oauth_bundle()
        b["access_token_ttl_seconds"] = 86400
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-013" for f in rep.findings))

    def test_31_alg_none_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["id_token"] = build_synthetic_jwt({"alg": "none"}, {"iss": "https://auth.example.com", "aud": "client-prod-api", "exp": NOW + 60, "iat": NOW})
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-015" for f in rep.findings))

    def test_32_hs256_algorithm_confusion_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["id_token"] = build_synthetic_jwt({"alg": "HS256"}, {"iss": "https://auth.example.com", "aud": "client-prod-api", "exp": NOW + 60, "iat": NOW, "nonce": "n-0S6_WzA2Mj"})
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-015" for f in rep.findings))

    def test_33_jku_header_injection_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["id_token"] = build_synthetic_jwt(
            {"alg": "ES256", "jku": "https://evil.attacker/jwks.json"},
            {"iss": "https://auth.example.com", "aud": "client-prod-api", "exp": NOW + 60, "iat": NOW, "nonce": "n-0S6_WzA2Mj"},
        )
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-016" for f in rep.findings))

    def test_34_issuer_mismatch_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["id_token"] = build_synthetic_jwt(
            {"alg": "ES256"},
            {"iss": "https://evil-idp.example.net", "aud": "client-prod-api", "exp": NOW + 60, "iat": NOW, "nonce": "n-0S6_WzA2Mj"},
        )
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-017" for f in rep.findings))

    def test_35_audience_mismatch_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["id_token"] = build_synthetic_jwt(
            {"alg": "ES256"},
            {"iss": "https://auth.example.com", "aud": "other-client", "exp": NOW + 60, "iat": NOW, "nonce": "n-0S6_WzA2Mj"},
        )
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-018" for f in rep.findings))

    def test_36_multi_audience_missing_azp_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["id_token"] = build_synthetic_jwt(
            {"alg": "ES256"},
            {"iss": "https://auth.example.com", "aud": ["client-prod-api", "partner-api"], "exp": NOW + 60, "iat": NOW, "nonce": "n-0S6_WzA2Mj"},
        )
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-018" for f in rep.findings))

    def test_37_expired_token_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["id_token"] = build_synthetic_jwt(
            {"alg": "ES256"},
            {"iss": "https://auth.example.com", "aud": "client-prod-api", "exp": NOW - 120, "iat": NOW - 720, "nonce": "n-0S6_WzA2Mj"},
        )
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-019" for f in rep.findings))

    def test_38_nonce_mismatch_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["expected_nonce"] = "different-nonce"
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-020" for f in rep.findings))

    def test_39_at_hash_substitution_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["access_token"] = "substituted-attacker-access-token"
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-021" for f in rep.findings))

    def test_40_c_hash_substitution_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["authorization_code"] = "tampered-code"
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-021" for f in rep.findings))

    def test_41_jwks_private_key_exposure_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["jwks"]["keys"][0]["d"] = "LEAKED_PRIVATE_SCALAR"
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-022" and f.severity == "CRITICAL" for f in rep.findings))

    def test_42_jwks_weak_rsa_1024_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["jwks"]["keys"][1]["n"] = b64url_encode(b"\x80" * 128)  # 1024-bit
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-022" for f in rep.findings))

    def test_43_jwks_duplicate_kid_blocked(self) -> None:
        b = make_hardened_oauth_bundle()
        b["jwks"]["keys"][1]["kid"] = "key-2026-01"
        rep = self.auditor.audit_bundle(b, now=NOW)
        self.assertTrue(any(f.rule_id == "OAUTH-022" for f in rep.findings))

    def test_44_sarif_export_valid_schema(self) -> None:
        b = make_hardened_oauth_bundle()
        b["pkce_required"] = False
        rep = self.auditor.audit_bundle(b, now=NOW)
        sarif = export_oauth_sarif(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "OAUTH-003")


class TestReDoSASTAnalyzer(unittest.TestCase):
    def setUp(self) -> None:
        self.analyzer = ReDoSASTAnalyzer()

    def test_45_linear_email_safe(self) -> None:
        rep = self.analyzer.analyze(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}$")
        self.assertTrue(rep.safe)
        self.assertEqual(rep.complexity_class, "O(n)")
        self.assertEqual(rep.star_height, 1)

    def test_46_linear_uuid_safe(self) -> None:
        rep = self.analyzer.analyze(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        self.assertTrue(rep.safe)
        self.assertEqual(rep.complexity_class, "O(n)")

    def test_47_classic_nested_plus_exponential(self) -> None:
        rep = self.analyzer.analyze(r"^(a+)+$")
        self.assertFalse(rep.safe)
        self.assertEqual(rep.complexity_class, "O(2^n)")
        self.assertEqual(rep.star_height, 2)
        self.assertTrue(any(f.rule_id == "REDOS-002" and f.evil_probe for f in rep.findings))

    def test_48_nested_star_star_exponential(self) -> None:
        rep = self.analyzer.analyze(r"^(a*)*b$")
        self.assertEqual(rep.complexity_class, "O(2^n)")
        self.assertTrue(any(f.rule_id == "REDOS-004" for f in rep.findings))

    def test_49_real_world_hostname_nested_quantifier(self) -> None:
        rep = self.analyzer.analyze(r"^([a-zA-Z0-9._-]+)+$")
        self.assertEqual(rep.complexity_class, "O(2^n)")
        self.assertEqual(rep.exit_code, 2)

    def test_50_star_height_three(self) -> None:
        ast = RegexParser(r"(((a+)+)+)").parse()
        self.assertEqual(compute_star_height(ast), 3)

    def test_51_overlapping_alternation_exponential(self) -> None:
        rep = self.analyzer.analyze(r"^(a|ab)+$")
        self.assertEqual(rep.complexity_class, "O(2^n)")
        self.assertTrue(any(f.rule_id == "REDOS-005" for f in rep.findings))

    def test_52_overlapping_class_alternation_exponential(self) -> None:
        rep = self.analyzer.analyze(r"^(\w|\d)+$")
        self.assertEqual(rep.complexity_class, "O(2^n)")
        self.assertTrue(any(f.rule_id == "REDOS-005" for f in rep.findings))

    def test_53_disjoint_alternation_linear_safe(self) -> None:
        rep = self.analyzer.analyze(r"^([a-z]|[0-9])+$")
        self.assertTrue(rep.safe)
        self.assertEqual(rep.complexity_class, "O(n)")

    def test_54_adjacent_overlapping_quantifiers_quadratic(self) -> None:
        rep = self.analyzer.analyze(r"^\w+\w+$")
        self.assertEqual(rep.complexity_class, "O(n^2)")
        self.assertTrue(any(f.rule_id == "REDOS-006" for f in rep.findings))

    def test_55_adjacent_disjoint_quantifiers_linear(self) -> None:
        rep = self.analyzer.analyze(r"^[a-z]+[0-9]+$")
        self.assertTrue(rep.safe)
        self.assertEqual(rep.complexity_class, "O(n)")

    def test_56_nullable_separator_bridge_quadratic(self) -> None:
        rep = self.analyzer.analyze(r"^[a-z]+_?[a-z]+$")
        self.assertEqual(rep.complexity_class, "O(n^2)")
        self.assertTrue(any(f.rule_id == "REDOS-007" for f in rep.findings))

    def test_57_mandatory_disjoint_separator_linear(self) -> None:
        rep = self.analyzer.analyze(r"^[a-z]+:[a-z]+$")
        self.assertTrue(rep.safe)
        self.assertEqual(rep.complexity_class, "O(n)")

    def test_58_backreference_flagged(self) -> None:
        rep = self.analyzer.analyze(r"^(\w+)=\1$")
        self.assertFalse(rep.safe)
        self.assertTrue(any(f.rule_id == "REDOS-011" for f in rep.findings))

    def test_59_lookahead_inside_loop_flagged(self) -> None:
        rep = self.analyzer.analyze(r"^((?=a)a)+$")
        self.assertFalse(rep.safe)
        self.assertTrue(any(f.rule_id == "REDOS-012" for f in rep.findings))

    def test_60_unanchored_leading_dotstar_flagged(self) -> None:
        rep = self.analyzer.analyze(r".*error:\d+")
        self.assertEqual(rep.complexity_class, "O(n^2)")
        self.assertTrue(any(f.rule_id == "REDOS-014" for f in rep.findings))

    def test_61_atomic_group_eliminates_star_height_blowup(self) -> None:
        rep = self.analyzer.analyze(r"^(?>a+)+$")
        self.assertTrue(rep.safe)
        self.assertEqual(rep.star_height, 1)

    def test_62_possessive_quantifier_prevents_backtracking(self) -> None:
        rep = self.analyzer.analyze(r"^a++b$")
        self.assertTrue(rep.safe)

    def test_63_malformed_regex_handled_gracefully(self) -> None:
        rep = self.analyzer.analyze(r"(unclosed[abc")
        self.assertEqual(rep.complexity_class, "INVALID")
        self.assertEqual(rep.exit_code, 2)

    def test_64_source_code_regex_extraction(self) -> None:
        src = 'PAT1 = re.compile(r"^(a+)+$")\nconst r = new RegExp("^([a-z]+)+$");\n'
        extracted = extract_regex_literals_from_source(src)
        self.assertEqual(len(extracted), 2)
        self.assertEqual(extracted[0][1], r"^(a+)+$")
        self.assertEqual(extracted[1][1], r"^([a-z]+)+$")


class TestUnifiedSecurityGate(unittest.TestCase):
    def setUp(self) -> None:
        self.gate = UnifiedAuthReDoSGate()

    def test_65_clean_service_passes_gate(self) -> None:
        rep = self.gate.evaluate(
            service_name="checkout-gateway",
            oauth_bundle=make_hardened_oauth_bundle(),
            regex_inventory=[("validators.py:12", r"^[A-Z0-9_-]{8,64}$")],
            now=NOW,
        )
        self.assertTrue(rep.passed)
        self.assertEqual(rep.exit_code, 0)
        self.assertEqual(rep.overall_score, 100)

    def test_66_vulnerable_regex_fails_clean_oauth(self) -> None:
        rep = self.gate.evaluate(
            service_name="checkout-gateway",
            oauth_bundle=make_hardened_oauth_bundle(),
            source_files={"routes.py": 'EMAIL_RE = re.compile(r"^([a-z0-9._-]+)+@example\\.com$")\n'},
            now=NOW,
        )
        self.assertFalse(rep.passed)
        self.assertEqual(rep.exit_code, 2)

    def test_67_vulnerable_oauth_fails_clean_regex(self) -> None:
        bad_oauth = make_hardened_oauth_bundle()
        bad_oauth["redirect_uris"] = ["https://*.example.com/cb"]
        rep = self.gate.evaluate(
            service_name="auth-service",
            oauth_bundle=bad_oauth,
            regex_inventory=[("slug.py:4", r"^[a-z0-9-]+$")],
            now=NOW,
        )
        self.assertFalse(rep.passed)
        self.assertEqual(rep.exit_code, 2)

    def test_68_unified_sarif_merges_both_engines(self) -> None:
        bad_oauth = make_hardened_oauth_bundle()
        bad_oauth["pkce_required"] = False
        rep = self.gate.evaluate(
            service_name="edge-auth",
            oauth_bundle=bad_oauth,
            regex_inventory=[("waf.py:9", r"^(a+)+$")],
            now=NOW,
        )
        sarif = rep.to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 2)
        tool_names = {r["tool"]["driver"]["name"] for r in sarif["runs"]}
        self.assertEqual(tool_names, {"OAuth21OIDCAuditor", "ReDoSASTAnalyzer"})


if __name__ == "__main__":
    unittest.main()
