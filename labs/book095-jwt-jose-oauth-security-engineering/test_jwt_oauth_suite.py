#!/usr/bin/env python3
"""Comprehensive 68-test verification suite for Book95 Zero-Dependency JWT/JOSE & OAuth 2.1 Auditors.

Run without bytecode pollution:
    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s code_samples -v
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import jwt_jose_auditor as jja
import oauth21_pkce_auditor as o21


FIXED_NOW = 1_750_000_000
STRONG_HS256_SECRET = "9xK#4mP2$vL8qR7!nT5wY1zB6cF3hJ0dE2gU9aS4"
STRONG_HS384_SECRET = "9xK#4mP2$vL8qR7!nT5wY1zB6cF3hJ0dE2gU9aS4vM7pQ1rW5tX8yN3k"
STRONG_HS512_SECRET = "9xK#4mP2$vL8qR7!nT5wY1zB6cF3hJ0dE2gU9aS4vM7pQ1rW5tX8yN3kZ0bC6fH2jL4mP9"

# Synthetic 2048-bit RSA modulus (high bit set => exact 2048 bits) and 1024-bit modulus for unit testing
RSA_2048_N = jja.b64url_encode((1 << 2047 | 0x123456789ABCDEF).to_bytes(256, "big"))
RSA_1024_N = jja.b64url_encode((1 << 1023 | 0x123456789ABCDEF).to_bytes(128, "big"))
RSA_E_65537 = jja.b64url_encode((65537).to_bytes(3, "big"))
RSA_E_3 = jja.b64url_encode((3).to_bytes(1, "big"))


def _make_raw_token(header: dict, payload: dict, signature: bytes = b"synthetic-sig-bytes-32-chars-ok!") -> str:
    h = jja.b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = jja.b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    s = jja.b64url_encode(signature)
    return f"{h}.{p}.{s}"


def _valid_claims(now: int = FIXED_NOW) -> dict:
    return {
        "iss": "https://auth.example.com",
        "sub": "user-48291",
        "aud": "https://api.example.com",
        "iat": now - 60,
        "nbf": now - 60,
        "exp": now + 600,
        "jti": "jti-9f8e7d6c5b4a3210",
    }


class TestBase64UrlAndStructure(unittest.TestCase):
    """Tests for RFC 7515 strict Base64URL decoding and compact structure (JWT-001, JWT-002)."""

    def test_01_strict_b64url_valid_roundtrip(self) -> None:
        raw = b'{"alg":"ES256","typ":"at+jwt"}'
        enc = jja.b64url_encode(raw)
        dec, err = jja.strict_b64url_decode(enc)
        self.assertIsNone(err)
        self.assertEqual(dec, raw)

    def test_02_strict_b64url_rejects_padding(self) -> None:
        dec, err = jja.strict_b64url_decode("eyJhbGciOiJFUzI1NiJ9==")
        self.assertIsNone(dec)
        self.assertIn("padding", err or "")

    def test_03_strict_b64url_rejects_invalid_charset(self) -> None:
        dec, err = jja.strict_b64url_decode("abc+def/ghi")
        self.assertIsNone(dec)
        self.assertIn("non-alphabet", err or "")

    def test_04_strict_b64url_rejects_mod4_eq_1_length(self) -> None:
        dec, err = jja.strict_b64url_decode("abcde")
        self.assertIsNone(dec)
        self.assertIn("invalid length", err or "")

    def test_05_strict_b64url_rejects_non_canonical_trailing_bits(self) -> None:
        # "AB" encodes byte 0x00 with trailing 4 bits = 0001 (non-zero; canonical is "AA")
        dec, err = jja.strict_b64url_decode("AB")
        self.assertIsNone(dec)
        self.assertIn("non-canonical trailing bits", err or "")

    def test_06_malformed_two_segment_token_triggers_jwt001(self) -> None:
        auditor = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW))
        report = auditor.audit_token("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxIn0")
        self.assertTrue(any(f.rule_id == "JWT-001" for f in report.findings))

    def test_07_five_segment_jwe_triggers_jwt001_notice(self) -> None:
        auditor = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW))
        report = auditor.audit_token("a.b.c.d.e")
        self.assertTrue(any(f.rule_id == "JWT-001" and "JWE" in f.message for f in report.findings))

    def test_08_non_json_header_triggers_jwt001(self) -> None:
        bad_hdr = jja.b64url_encode(b"not-a-json-object")
        pay = jja.b64url_encode(b'{"sub":"1"}')
        sig = jja.b64url_encode(b"sig")
        auditor = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW))
        report = auditor.audit_token(f"{bad_hdr}.{pay}.{sig}")
        self.assertTrue(any(f.rule_id == "JWT-001" for f in report.findings))

    def test_09_padded_segment_triggers_jwt002_and_continues_audit(self) -> None:
        hdr = jja.b64url_encode(b'{"alg":"none"}') + "=="
        pay = jja.b64url_encode(json.dumps(_valid_claims()).encode("utf-8"))
        sig = jja.b64url_encode(b"sig")
        auditor = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW))
        report = auditor.audit_token(f"{hdr}.{pay}.{sig}")
        ids = {f.rule_id for f in report.findings}
        self.assertIn("JWT-002", ids)
        self.assertIn("JWT-003", ids)


class TestJwtHeaderAndAlgorithmRules(unittest.TestCase):
    """Tests for alg:none, allowlists, confusion, jku/x5u/jwk/x5c, kid, crit (JWT-003..012)."""

    def test_10_clean_asymmetric_token_passes_zero_findings(self) -> None:
        policy = jja.AuditPolicy(
            expected_iss="https://auth.example.com",
            expected_aud="https://api.example.com",
            expected_typ="at+jwt",
            require_jti=True,
            now_ts=FIXED_NOW,
        )
        token = _make_raw_token({"alg": "ES256", "typ": "at+jwt", "kid": "sig-2026-01"}, _valid_claims())
        report = jja.JwtJoseAuditor(policy).audit_token(token)
        self.assertEqual(report.findings, [])

    def test_11_alg_none_case_insensitive_triggers_jwt003(self) -> None:
        for variant in ("none", "None", "NONE", ""):
            token = _make_raw_token({"alg": variant}, _valid_claims())
            report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(token)
            self.assertTrue(any(f.rule_id == "JWT-003" for f in report.findings), f"Failed for {variant!r}")

    def test_12_disallowed_algorithm_triggers_jwt004(self) -> None:
        policy = jja.AuditPolicy(allowed_algs=frozenset({"EdDSA"}), now_ts=FIXED_NOW)
        token = _make_raw_token({"alg": "RS256"}, _valid_claims())
        report = jja.JwtJoseAuditor(policy).audit_token(token)
        self.assertTrue(any(f.rule_id == "JWT-004" for f in report.findings))

    def test_13_rs256_to_hs256_pem_confusion_triggers_jwt005(self) -> None:
        pem_pub = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----"
        token = jja.sign_hs_jwt({"typ": "JWT"}, _valid_claims(), pem_pub, alg="HS256")
        policy = jja.AuditPolicy(allow_symmetric=True, expected_key_type="symmetric", now_ts=FIXED_NOW)
        report = jja.JwtJoseAuditor(policy).audit_token(token, hmac_secret=pem_pub)
        self.assertTrue(any(f.rule_id == "JWT-005" for f in report.findings))

    def test_14_hs256_against_asymmetric_policy_triggers_jwt005(self) -> None:
        token = jja.sign_hs_jwt({"typ": "JWT"}, _valid_claims(), STRONG_HS256_SECRET, alg="HS256")
        policy = jja.AuditPolicy(expected_key_type="asymmetric", allow_symmetric=False, now_ts=FIXED_NOW)
        report = jja.JwtJoseAuditor(policy).audit_token(token)
        self.assertTrue(any(f.rule_id == "JWT-005" for f in report.findings))

    def test_15_jku_ssrf_and_http_downgrade_trigger_jwt006(self) -> None:
        for url in (
            "http://keys.example.com/jwks.json",
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/jwks.json",
            "https://untrusted.example.net/jwks.json",
        ):
            token = _make_raw_token({"alg": "RS256", "jku": url}, _valid_claims())
            policy = jja.AuditPolicy(trusted_jku_hosts=frozenset({"keys.example.com"}), now_ts=FIXED_NOW)
            report = jja.JwtJoseAuditor(policy).audit_token(token)
            self.assertTrue(any(f.rule_id == "JWT-006" for f in report.findings), f"Failed for {url}")

    def test_16_jku_trusted_https_host_passes_jwt006(self) -> None:
        token = _make_raw_token({"alg": "RS256", "jku": "https://keys.example.com/jwks.json"}, _valid_claims())
        policy = jja.AuditPolicy(trusted_jku_hosts=frozenset({"keys.example.com"}), now_ts=FIXED_NOW)
        report = jja.JwtJoseAuditor(policy).audit_token(token)
        self.assertFalse(any(f.rule_id == "JWT-006" for f in report.findings))

    def test_17_x5u_ssrf_triggers_jwt007(self) -> None:
        token = _make_raw_token({"alg": "RS256", "x5u": "https://10.0.0.12/cert.pem"}, _valid_claims())
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(token)
        self.assertTrue(any(f.rule_id == "JWT-007" for f in report.findings))

    def test_18_embedded_jwk_triggers_jwt008(self) -> None:
        token = _make_raw_token(
            {"alg": "ES256", "jwk": {"kty": "EC", "crv": "P-256", "x": "abc", "y": "def"}},
            _valid_claims(),
        )
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(token)
        self.assertTrue(any(f.rule_id == "JWT-008" for f in report.findings))

    def test_19_embedded_x5c_triggers_jwt009(self) -> None:
        token = _make_raw_token({"alg": "RS256", "x5c": ["MIIBIjAN"]}, _valid_claims())
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(token)
        self.assertTrue(any(f.rule_id == "JWT-009" for f in report.findings))

    def test_20_kid_path_traversal_posix_triggers_jwt010(self) -> None:
        for bad_kid in ("../../../../etc/passwd", "/var/secrets/signing.key", "..%2e%2e/keys/prod"):
            token = _make_raw_token({"alg": "RS256", "kid": bad_kid}, _valid_claims())
            report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(token)
            self.assertTrue(any(f.rule_id == "JWT-010" for f in report.findings), f"Failed for {bad_kid}")

    def test_21_kid_sql_injection_triggers_jwt011(self) -> None:
        for sqli_kid in ("k1' UNION SELECT 'secret' --", "k1' OR 1=1 --", "k1; DROP TABLE keys"):
            token = _make_raw_token({"alg": "RS256", "kid": sqli_kid}, _valid_claims())
            report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(token)
            self.assertTrue(any(f.rule_id == "JWT-011" for f in report.findings), f"Failed for {sqli_kid}")

    def test_22_kid_command_injection_triggers_jwt011(self) -> None:
        for cmd_kid in ("key1$(id)", "key1`whoami`", "key1|cat /etc/hosts"):
            token = _make_raw_token({"alg": "RS256", "kid": cmd_kid}, _valid_claims())
            report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(token)
            self.assertTrue(any(f.rule_id == "JWT-011" for f in report.findings), f"Failed for {cmd_kid}")

    def test_23_crit_unsupported_extension_triggers_jwt012(self) -> None:
        token = _make_raw_token({"alg": "ES256", "crit": ["x-custom-ext"], "x-custom-ext": True}, _valid_claims())
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(token)
        self.assertTrue(any(f.rule_id == "JWT-012" for f in report.findings))

    def test_24_crit_supported_extension_passes_jwt012(self) -> None:
        policy = jja.AuditPolicy(supported_crit=frozenset({"x-tenant-bind"}), now_ts=FIXED_NOW)
        token = _make_raw_token({"alg": "ES256", "crit": ["x-tenant-bind"], "x-tenant-bind": "t1"}, _valid_claims())
        report = jja.JwtJoseAuditor(policy).audit_token(token)
        self.assertFalse(any(f.rule_id == "JWT-012" for f in report.findings))

    def test_25_crit_containing_standard_param_triggers_jwt012(self) -> None:
        policy = jja.AuditPolicy(supported_crit=frozenset({"alg"}), now_ts=FIXED_NOW)
        token = _make_raw_token({"alg": "ES256", "crit": ["alg"]}, _valid_claims())
        report = jja.JwtJoseAuditor(policy).audit_token(token)
        self.assertTrue(any(f.rule_id == "JWT-012" for f in report.findings))


class TestClaimsAndHmacCrypto(unittest.TestCase):
    """Tests for exp/nbf/iat/iss/aud/jti/typ, PII exposure, and HMAC crypto (JWT-013..020)."""

    def test_26_missing_exp_triggers_jwt013(self) -> None:
        claims = _valid_claims()
        del claims["exp"]
        token = _make_raw_token({"alg": "ES256"}, claims)
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(token)
        self.assertTrue(any(f.rule_id == "JWT-013" for f in report.findings))

    def test_27_expired_token_triggers_jwt013(self) -> None:
        claims = _valid_claims()
        claims["exp"] = FIXED_NOW - 120
        token = _make_raw_token({"alg": "ES256"}, claims)
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(token)
        self.assertTrue(any(f.rule_id == "JWT-013" and "expired" in f.message for f in report.findings))

    def test_28_excessive_ttl_over_15m_triggers_jwt014(self) -> None:
        claims = _valid_claims()
        claims["exp"] = claims["iat"] + 3600
        token = _make_raw_token({"alg": "ES256"}, claims)
        report = jja.JwtJoseAuditor(jja.AuditPolicy(max_ttl_seconds=900, now_ts=FIXED_NOW)).audit_token(token)
        self.assertTrue(any(f.rule_id == "JWT-014" for f in report.findings))

    def test_29_future_nbf_and_inverted_window_trigger_jwt015(self) -> None:
        claims = _valid_claims()
        claims["nbf"] = FIXED_NOW + 900
        token = _make_raw_token({"alg": "ES256"}, claims)
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(token)
        self.assertTrue(any(f.rule_id == "JWT-015" for f in report.findings))

    def test_30_mismatched_iss_and_aud_trigger_jwt016(self) -> None:
        policy = jja.AuditPolicy(
            expected_iss="https://auth.prod.example.com",
            expected_aud="https://billing.example.com",
            now_ts=FIXED_NOW,
        )
        token = _make_raw_token({"alg": "ES256"}, _valid_claims())
        report = jja.JwtJoseAuditor(policy).audit_token(token)
        jwt16 = [f for f in report.findings if f.rule_id == "JWT-016"]
        self.assertEqual(len(jwt16), 2)

    def test_31_missing_jti_and_wrong_typ_trigger_jwt017(self) -> None:
        claims = _valid_claims()
        del claims["jti"]
        policy = jja.AuditPolicy(expected_typ="at+jwt", require_jti=True, now_ts=FIXED_NOW)
        token = _make_raw_token({"alg": "ES256", "typ": "JWT"}, claims)
        report = jja.JwtJoseAuditor(policy).audit_token(token)
        jwt17 = [f for f in report.findings if f.rule_id == "JWT-017"]
        self.assertEqual(len(jwt17), 2)

    def test_32_sensitive_pii_and_secrets_in_payload_trigger_jwt018(self) -> None:
        claims = _valid_claims()
        claims["user_password"] = "hunter2"
        claims["profile"] = {"tax_ref": "123-45-6789"}
        token = _make_raw_token({"alg": "ES256"}, claims)
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(token)
        jwt18 = [f for f in report.findings if f.rule_id == "JWT-018"]
        self.assertGreaterEqual(len(jwt18), 2)

    def test_33_hs256_strong_secret_valid_signature_passes(self) -> None:
        token = jja.sign_hs_jwt({"typ": "at+jwt"}, _valid_claims(), STRONG_HS256_SECRET, alg="HS256")
        policy = jja.AuditPolicy(allow_symmetric=True, expected_key_type="symmetric", now_ts=FIXED_NOW)
        report = jja.JwtJoseAuditor(policy).audit_token(token, hmac_secret=STRONG_HS256_SECRET)
        self.assertEqual(report.findings, [])

    def test_34_hs384_and_hs512_valid_signatures_pass(self) -> None:
        policy = jja.AuditPolicy(allow_symmetric=True, expected_key_type="symmetric", now_ts=FIXED_NOW)
        for alg, sec in (("HS384", STRONG_HS384_SECRET), ("HS512", STRONG_HS512_SECRET)):
            tok = jja.sign_hs_jwt({"typ": "at+jwt"}, _valid_claims(), sec, alg=alg)
            rep = jja.JwtJoseAuditor(policy).audit_token(tok, hmac_secret=sec)
            self.assertEqual(rep.findings, [], f"Failed for {alg}: {rep.findings}")

    def test_35_weak_hmac_secret_triggers_jwt019(self) -> None:
        token = jja.sign_hs_jwt({"typ": "JWT"}, _valid_claims(), "secret", alg="HS256")
        policy = jja.AuditPolicy(allow_symmetric=True, expected_key_type="symmetric", now_ts=FIXED_NOW)
        report = jja.JwtJoseAuditor(policy).audit_token(token, hmac_secret="secret")
        self.assertTrue(any(f.rule_id == "JWT-019" for f in report.findings))

    def test_36_tampered_hmac_signature_triggers_jwt020(self) -> None:
        token = jja.sign_hs_jwt({"typ": "JWT"}, _valid_claims(), STRONG_HS256_SECRET, alg="HS256")
        parts = token.split(".")
        tampered = f"{parts[0]}.{parts[1]}.{jja.b64url_encode(b'0' * 32)}"
        policy = jja.AuditPolicy(allow_symmetric=True, expected_key_type="symmetric", now_ts=FIXED_NOW)
        report = jja.JwtJoseAuditor(policy).audit_token(tampered, hmac_secret=STRONG_HS256_SECRET)
        self.assertTrue(any(f.rule_id == "JWT-020" for f in report.findings))

    def test_37_empty_signature_segment_triggers_jwt020(self) -> None:
        h = jja.b64url_encode(b'{"alg":"RS256"}')
        p = jja.b64url_encode(json.dumps(_valid_claims()).encode("utf-8"))
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(f"{h}.{p}.")
        self.assertTrue(any(f.rule_id == "JWT-020" for f in report.findings))


class TestJwksHealthAndRotation(unittest.TestCase):
    """Tests for JWKS structure, crypto strength, private leak, and rotation (JWT-021..024)."""

    def _valid_jwks(self) -> dict:
        return {
            "keys": [
                {
                    "kid": "rsa-2026-active",
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "PS256",
                    "n": RSA_2048_N,
                    "e": RSA_E_65537,
                    "exp": FIXED_NOW + 86400 * 30,
                },
                {
                    "kid": "ec-2026-next",
                    "kty": "EC",
                    "use": "sig",
                    "alg": "ES256",
                    "crv": "P-256",
                    "x": jja.b64url_encode(b"\x11" * 32),
                    "y": jja.b64url_encode(b"\x22" * 32),
                    "exp": FIXED_NOW + 86400 * 60,
                },
            ]
        }

    def test_38_healthy_dual_key_jwks_passes(self) -> None:
        policy = jja.AuditPolicy(require_jwks_overlap=True, now_ts=FIXED_NOW)
        report = jja.JwtJoseAuditor(policy).audit_jwks(self._valid_jwks())
        self.assertEqual(report.findings, [])

    def test_39_jwks_duplicate_kid_triggers_jwt021(self) -> None:
        jwks = self._valid_jwks()
        jwks["keys"][1]["kid"] = jwks["keys"][0]["kid"]
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_jwks(jwks)
        self.assertTrue(any(f.rule_id == "JWT-021" and "Duplicate" in f.message for f in report.findings))

    def test_40_jwks_missing_use_and_alg_triggers_jwt021(self) -> None:
        jwks = self._valid_jwks()
        del jwks["keys"][0]["use"]
        del jwks["keys"][0]["alg"]
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_jwks(jwks)
        jwt21 = [f for f in report.findings if f.rule_id == "JWT-021"]
        self.assertEqual(len(jwt21), 2)

    def test_41_jwks_rsa_1024_and_weak_e_trigger_jwt022(self) -> None:
        jwks = self._valid_jwks()
        jwks["keys"][0]["n"] = RSA_1024_N
        jwks["keys"][0]["e"] = RSA_E_3
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_jwks(jwks)
        jwt22 = [f for f in report.findings if f.rule_id == "JWT-022"]
        self.assertEqual(len(jwt22), 2)

    def test_42_jwks_weak_ec_curve_and_oct_key_trigger_jwt022(self) -> None:
        jwks = {
            "keys": [
                {"kid": "ec-bad", "kty": "EC", "use": "sig", "alg": "ES256K", "crv": "secp256k1", "x": "AA", "y": "BB"},
                {"kid": "sym-leak", "kty": "oct", "use": "sig", "alg": "HS256", "k": "c2VjcmV0"},
            ]
        }
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_jwks(jwks)
        ids = {f.rule_id for f in report.findings}
        self.assertIn("JWT-022", ids)
        self.assertIn("JWT-023", ids)

    def test_43_jwks_private_key_d_leak_triggers_jwt023(self) -> None:
        jwks = self._valid_jwks()
        jwks["keys"][1]["d"] = jja.b64url_encode(b"\x99" * 32)
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_jwks(jwks)
        self.assertTrue(any(f.rule_id == "JWT-023" for f in report.findings))

    def test_44_jwks_expired_and_revoked_keys_trigger_jwt024(self) -> None:
        jwks = self._valid_jwks()
        jwks["keys"][0]["exp"] = FIXED_NOW - 10
        jwks["keys"][1]["status"] = "revoked"
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_jwks(jwks)
        jwt24 = [f for f in report.findings if f.rule_id == "JWT-024"]
        self.assertEqual(len(jwt24), 2)

    def test_45_jwks_single_key_overlap_policy_triggers_jwt024(self) -> None:
        jwks = {"keys": [self._valid_jwks()["keys"][0]]}
        policy = jja.AuditPolicy(require_jwks_overlap=True, now_ts=FIXED_NOW)
        report = jja.JwtJoseAuditor(policy).audit_jwks(jwks)
        self.assertTrue(any(f.rule_id == "JWT-024" and "overlapping" in f.message for f in report.findings))


class TestOAuth21PkceAndRedirectRules(unittest.TestCase):
    """Tests for OAuth 2.1 authorization flow, PKCE S256, redirect URI, state/nonce, scopes (OAUTH-001..008, 013)."""

    def _valid_flow(self) -> dict:
        verifier, challenge = o21.generate_pkce_pair(32)
        return {
            "response_type": "code",
            "grant_type": "authorization_code",
            "client_type": "public",
            "code_verifier": verifier,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "redirect_uri": "https://app.example.com/oauth/callback",
            "registered_redirect_uris": ["https://app.example.com/oauth/callback"],
            "state": "st_8fK2mP9qR4vW7xZ1nT3bL5",
            "nonce": "nc_3aC6eG9iK2mO5qS8uW1yB4",
            "scope": "openid profile orders:read",
            "refresh_token_rotation": True,
        }

    def test_46_pkce_s256_generate_and_verify_roundtrip(self) -> None:
        verifier, challenge = o21.generate_pkce_pair(48)
        self.assertGreaterEqual(len(verifier), 64)
        self.assertTrue(o21.verify_pkce_s256(verifier, challenge))
        self.assertFalse(o21.verify_pkce_s256(verifier + "X", challenge))

    def test_47_clean_oauth21_flow_passes(self) -> None:
        report = o21.OAuth21Auditor(o21.OAuth21Policy(now_ts=FIXED_NOW)).audit_authorization_flow(self._valid_flow())
        self.assertEqual(report.findings, [])

    def test_48_implicit_flow_triggers_oauth001(self) -> None:
        flow = self._valid_flow()
        flow["response_type"] = "id_token token"
        report = o21.OAuth21Auditor().audit_authorization_flow(flow)
        self.assertTrue(any(f.rule_id == "OAUTH-001" for f in report.findings))

    def test_49_ropc_password_grant_triggers_oauth002(self) -> None:
        flow = self._valid_flow()
        flow["grant_type"] = "password"
        report = o21.OAuth21Auditor().audit_authorization_flow(flow)
        self.assertTrue(any(f.rule_id == "OAUTH-002" for f in report.findings))

    def test_50_pkce_plain_or_missing_triggers_oauth003(self) -> None:
        flow = self._valid_flow()
        flow["code_challenge_method"] = "plain"
        report = o21.OAuth21Auditor().audit_authorization_flow(flow)
        self.assertTrue(any(f.rule_id == "OAUTH-003" for f in report.findings))

    def test_51_pkce_low_entropy_verifier_triggers_oauth004(self) -> None:
        flow = self._valid_flow()
        flow["code_verifier"] = "a" * 50
        flow["code_challenge"] = o21.compute_pkce_s256_challenge(flow["code_verifier"])
        report = o21.OAuth21Auditor().audit_authorization_flow(flow)
        self.assertTrue(any(f.rule_id == "OAUTH-004" for f in report.findings))

    def test_52_pkce_challenge_mismatch_triggers_oauth005(self) -> None:
        flow = self._valid_flow()
        flow["code_challenge"] = o21.compute_pkce_s256_challenge("B" * 43 + "9xK2mP7qR4vW1zN5")
        report = o21.OAuth21Auditor().audit_authorization_flow(flow)
        self.assertTrue(any(f.rule_id == "OAUTH-005" for f in report.findings))

    def test_53_unsafe_redirect_uris_trigger_oauth006(self) -> None:
        bad_uris = (
            "https://*.example.com/cb",
            "http://app.example.com/cb",
            "https://app.example.com/cb#frag",
            "https://app.example.com/oauth/../../evil",
            "https://evil.example.net/cb",
        )
        for uri in bad_uris:
            flow = self._valid_flow()
            flow["redirect_uri"] = uri
            report = o21.OAuth21Auditor().audit_authorization_flow(flow)
            self.assertTrue(any(f.rule_id == "OAUTH-006" for f in report.findings), f"Failed for {uri}")

    def test_54_loopback_http_redirect_uri_is_permitted_when_exact_match(self) -> None:
        flow = self._valid_flow()
        flow["redirect_uri"] = "http://127.0.0.1:8400/callback"
        flow["registered_redirect_uris"] = ["http://127.0.0.1:8400/callback"]
        report = o21.OAuth21Auditor().audit_authorization_flow(flow)
        self.assertFalse(any(f.rule_id == "OAUTH-006" for f in report.findings))

    def test_55_state_and_nonce_replay_trigger_oauth007_and_oauth008(self) -> None:
        auditor = o21.OAuth21Auditor()
        flow1 = self._valid_flow()
        self.assertEqual(auditor.audit_authorization_flow(flow1).findings, [])
        # Replaying same state & nonce
        rep2 = auditor.audit_authorization_flow(flow1)
        ids = {f.rule_id for f in rep2.findings}
        self.assertIn("OAUTH-007", ids)
        self.assertIn("OAUTH-008", ids)

    def test_56_wildcard_scope_and_disabled_rotation_trigger_oauth013_and_012(self) -> None:
        flow = self._valid_flow()
        flow["scope"] = "openid admin:*"
        flow["refresh_token_rotation"] = False
        report = o21.OAuth21Auditor().audit_authorization_flow(flow)
        ids = {f.rule_id for f in report.findings}
        self.assertIn("OAUTH-013", ids)
        self.assertIn("OAUTH-012", ids)


class TestDpopRotationAndDiscovery(unittest.TestCase):
    """Tests for DPoP (RFC 9449), Refresh Token Rotation state machine, and OIDC Discovery (OAUTH-009..018)."""

    def _sample_ec_jwk(self) -> dict:
        return {
            "kty": "EC",
            "crv": "P-256",
            "x": jja.b64url_encode(b"\x33" * 32),
            "y": jja.b64url_encode(b"\x44" * 32),
        }

    def _make_dpop(self, header_overrides: dict | None = None, payload_overrides: dict | None = None, access_token: str = "at.demo.token") -> tuple[str, str]:
        jwk = self._sample_ec_jwk()
        jkt = o21.compute_jwk_thumbprint(jwk)
        hdr = {"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk}
        if header_overrides:
            hdr.update(header_overrides)
        pay = {
            "htm": "POST",
            "htu": "https://api.example.com/v1/payments",
            "jti": "dpop-jti-7b8c9d0e1f2a",
            "iat": FIXED_NOW - 5,
            "ath": o21.compute_dpop_ath(access_token),
        }
        if payload_overrides:
            pay.update(payload_overrides)
        return _make_raw_token(hdr, pay), jkt

    def test_57_valid_dpop_proof_passes_all_bindings(self) -> None:
        access_tok = "eyJ.access.token"
        dpop, jkt = self._make_dpop(access_token=access_tok)
        auditor = o21.OAuth21Auditor(o21.OAuth21Policy(now_ts=FIXED_NOW))
        report = auditor.audit_dpop_proof(
            dpop,
            expected_htm="POST",
            expected_htu="https://api.example.com:443/v1/payments?trace=1",
            access_token=access_tok,
            expected_cnf_jkt=jkt,
        )
        self.assertEqual(report.findings, [])

    def test_58_dpop_wrong_typ_and_private_key_leak_trigger_oauth009(self) -> None:
        bad_jwk = self._sample_ec_jwk()
        bad_jwk["d"] = jja.b64url_encode(b"\x77" * 32)
        dpop, _ = self._make_dpop(header_overrides={"typ": "JWT", "jwk": bad_jwk})
        report = o21.OAuth21Auditor(o21.OAuth21Policy(now_ts=FIXED_NOW)).audit_dpop_proof(
            dpop, expected_htm="POST", expected_htu="https://api.example.com/v1/payments"
        )
        oauth9 = [f for f in report.findings if f.rule_id == "OAUTH-009"]
        self.assertGreaterEqual(len(oauth9), 2)

    def test_59_dpop_htm_htu_stale_iat_and_jti_replay_trigger_oauth010(self) -> None:
        auditor = o21.OAuth21Auditor(o21.OAuth21Policy(now_ts=FIXED_NOW))
        dpop, _ = self._make_dpop(payload_overrides={"htm": "GET", "iat": FIXED_NOW - 300})
        rep1 = auditor.audit_dpop_proof(dpop, expected_htm="POST", expected_htu="https://api.example.com/v1/orders")
        oauth10_1 = [f for f in rep1.findings if f.rule_id == "OAUTH-010"]
        self.assertEqual(len(oauth10_1), 3)
        # Replay same jti
        rep2 = auditor.audit_dpop_proof(dpop, expected_htm="GET", expected_htu="https://api.example.com/v1/payments")
        self.assertTrue(any(f.rule_id == "OAUTH-010" and "replay" in f.message for f in rep2.findings))

    def test_60_dpop_ath_and_cnf_jkt_mismatch_trigger_oauth011(self) -> None:
        dpop, _ = self._make_dpop(access_token="token-A")
        report = o21.OAuth21Auditor(o21.OAuth21Policy(now_ts=FIXED_NOW)).audit_dpop_proof(
            dpop,
            expected_htm="POST",
            expected_htu="https://api.example.com/v1/payments",
            access_token="token-B",
            expected_cnf_jkt="wrong-thumbprint",
        )
        oauth11 = [f for f in report.findings if f.rule_id == "OAUTH-011"]
        self.assertEqual(len(oauth11), 2)

    def test_61_refresh_rotation_reuse_revokes_entire_family(self) -> None:
        events = [
            {"action": "issue", "token_id": "rt-1", "family_id": "fam-99", "client_id": "spa-app"},
            {"action": "rotate", "presented_token_id": "rt-1", "new_token_id": "rt-2", "client_id": "spa-app"},
            # Attacker replays already-rotated rt-1 -> must revoke family!
            {"action": "rotate", "presented_token_id": "rt-1", "new_token_id": "rt-3", "client_id": "spa-app"},
            # Subsequent legitimate use of rt-2 must also be rejected because family is revoked
            {"action": "rotate", "presented_token_id": "rt-2", "new_token_id": "rt-4", "client_id": "spa-app"},
        ]
        report = o21.OAuth21Auditor().audit_refresh_rotation_trace(events)
        oauth12 = [f for f in report.findings if f.rule_id == "OAUTH-012"]
        self.assertEqual(len(oauth12), 2)
        self.assertIn("reuse detected", oauth12[0].message)
        self.assertIn("already revoked", oauth12[1].message)

    def test_62_oidc_discovery_hardened_baseline_passes(self) -> None:
        discovery = {
            "issuer": "https://auth.example.com",
            "authorization_endpoint": "https://auth.example.com/authorize",
            "token_endpoint": "https://auth.example.com/oauth/token",
            "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
            "revocation_endpoint": "https://auth.example.com/oauth/revoke",
            "pushed_authorization_request_endpoint": "https://auth.example.com/oauth/par",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "id_token_signing_alg_values_supported": ["ES256", "PS256"],
            "token_endpoint_auth_methods_supported": ["private_key_jwt", "tls_client_auth"],
            "dpop_signing_alg_values_supported": ["ES256", "EdDSA"],
        }
        report = o21.OAuth21Auditor().audit_oidc_discovery(discovery)
        self.assertEqual(report.findings, [])

    def test_63_oidc_discovery_insecure_config_triggers_oauth014_to_018(self) -> None:
        discovery = {
            "issuer": "http://auth.example.com",
            "authorization_endpoint": "http://auth.example.com/authorize",
            "token_endpoint": "https://auth.example.com/oauth/token",
            "jwks_uri": "https://auth.example.com/.well-known/jwks.json",
            "response_types_supported": ["code", "token"],
            "grant_types_supported": ["authorization_code", "implicit", "password"],
            "code_challenge_methods_supported": ["plain"],
            "id_token_signing_alg_values_supported": ["HS256", "none"],
            "token_endpoint_auth_methods_supported": ["client_secret_post"],
        }
        report = o21.OAuth21Auditor().audit_oidc_discovery(discovery)
        ids = {f.rule_id for f in report.findings}
        self.assertTrue({"OAUTH-014", "OAUTH-015", "OAUTH-016", "OAUTH-017", "OAUTH-018"}.issubset(ids))


class TestSarifExportAndCliExitCodes(unittest.TestCase):
    """Tests for SARIF 2.1.0, Markdown, JSON reports and deterministic 0/1/2 CLI exit codes."""

    def test_64_jwt_sarif_210_schema_and_markdown_export(self) -> None:
        token = _make_raw_token({"alg": "none", "kid": "../../etc/passwd"}, _valid_claims())
        report = jja.JwtJoseAuditor(jja.AuditPolicy(now_ts=FIXED_NOW)).audit_token(token)
        sarif = report.to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], jja.SARIF_SCHEMA)
        self.assertEqual(len(sarif["runs"]), 1)
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 2)
        md = report.to_markdown()
        self.assertIn("JWT-003", md)
        self.assertIn("JWT-010", md)

    def test_65_oauth_sarif_210_export_contains_oauth_rules(self) -> None:
        report = o21.OAuth21Auditor().audit_authorization_flow({"response_type": "token", "redirect_uri": "http://evil.test/cb"})
        sarif = o21.export_oauth_sarif(report)
        self.assertEqual(sarif["version"], "2.1.0")
        rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
        self.assertIn("OAUTH-001", rule_ids)
        self.assertIn("OAUTH-006", rule_ids)

    def test_66_jwt_cli_exit_codes_0_1_2(self) -> None:
        clean_tok = _make_raw_token({"alg": "ES256", "typ": "at+jwt"}, _valid_claims())
        bad_tok = _make_raw_token({"alg": "none"}, _valid_claims())

        buf_ok = io.StringIO()
        with contextlib.redirect_stdout(buf_ok):
            rc0 = jja.main(["--token", clean_tok, "--now-ts", str(FIXED_NOW), "--format", "json"])
        self.assertEqual(rc0, 0)

        buf_fail = io.StringIO()
        with contextlib.redirect_stdout(buf_fail):
            rc1 = jja.main(["--token", bad_tok, "--now-ts", str(FIXED_NOW), "--format", "sarif"])
        self.assertEqual(rc1, 1)
        self.assertEqual(json.loads(buf_fail.getvalue())["version"], "2.1.0")

        buf_err = io.StringIO()
        with contextlib.redirect_stderr(buf_err):
            rc2 = jja.main(["--token-file", "/nonexistent/path/to/missing.jwt"])
        self.assertEqual(rc2, 2)

    def test_67_oauth_cli_exit_codes_0_1_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            good_disc = Path(tmpdir) / "good.json"
            bad_disc = Path(tmpdir) / "bad.json"
            good_disc.write_text(
                json.dumps(
                    {
                        "issuer": "https://auth.example.com",
                        "authorization_endpoint": "https://auth.example.com/auth",
                        "token_endpoint": "https://auth.example.com/token",
                        "jwks_uri": "https://auth.example.com/jwks.json",
                        "revocation_endpoint": "https://auth.example.com/revoke",
                        "pushed_authorization_request_endpoint": "https://auth.example.com/par",
                        "response_types_supported": ["code"],
                        "grant_types_supported": ["authorization_code"],
                        "code_challenge_methods_supported": ["S256"],
                        "id_token_signing_alg_values_supported": ["ES256"],
                        "token_endpoint_auth_methods_supported": ["private_key_jwt"],
                        "dpop_signing_alg_values_supported": ["ES256"],
                    }
                ),
                encoding="utf-8",
            )
            bad_disc.write_text(json.dumps({"issuer": "http://insecure.example.com"}), encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(o21.main(["--discovery-file", str(good_disc), "--format", "markdown"]), 0)
                self.assertEqual(o21.main(["--discovery-file", str(bad_disc), "--format", "sarif"]), 1)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(o21.main(["--discovery-file", str(Path(tmpdir) / "missing.json")]), 2)

    def test_68_rfc7638_jwk_thumbprint_deterministic_rsa_and_okp(self) -> None:
        rsa_jwk = {"kty": "RSA", "n": RSA_2048_N, "e": RSA_E_65537, "kid": "ignored-by-rfc7638", "use": "sig"}
        rsa_jwk_reordered = {"e": RSA_E_65537, "n": RSA_2048_N, "kty": "RSA"}
        self.assertEqual(o21.compute_jwk_thumbprint(rsa_jwk), o21.compute_jwk_thumbprint(rsa_jwk_reordered))

        okp_jwk = {"kty": "OKP", "crv": "Ed25519", "x": jja.b64url_encode(b"\x55" * 32)}
        t_okp = o21.compute_jwk_thumbprint(okp_jwk)
        self.assertEqual(len(t_okp), 43)


if __name__ == "__main__":
    unittest.main()
