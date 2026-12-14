#!/usr/bin/env python3
"""
Comprehensive Zero-Dependency Unit Test Suite for Book 324 (Lab #115):
Production JWT, JWKS Key Rotation & Zero-Trust Token Defense.
Run: PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -p "test_*.py" -v
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

from jwt_crypto_and_jwks_rotation_engine import (
    JwksKeyRingManager,
    ZeroTrustJwtVerifier,
    b64url_decode,
    b64url_encode,
    compute_jwk_thumbprint,
)
from jwt_jwks_zerotrust_auditor import (
    ALLOWED_ASYMMETRIC_ALGS,
    RULE_CATALOG,
    SENSITIVE_CLAIM_KEYS,
    WEAK_SECRET_LITERALS,
    audit_jwt_jwks_config,
    build_sarif_report,
    main as auditor_main,
    sample_hardened_jwt_config,
)
from refresh_rotation_and_token_audit_ledger import (
    DpopProofValidator,
    RefreshTokenFamilyStore,
    TokenSecurityAuditLedger,
)


def make_verifier_fixture(now_ts: int = 1_700_000_000):
    kr = JwksKeyRingManager(grace_window_seconds=3600, max_unknown_kid_misses=5)
    kr.add_key("key-2027-01", "EdDSA", "OKP", hashlib.sha256(b"seed-1").digest(), now_ts=now_ts - 100)
    verifier = ZeroTrustJwtVerifier(
        keyring=kr,
        allowed_issuers=["https://auth.laabe-studio.example"],
        allowed_audiences=["https://api.laabe-studio.example/v2"],
        allowed_algorithms=("EdDSA", "ES256"),
        required_typ="at+jwt",
        max_clock_skew_seconds=30,
        max_access_ttl_seconds=900,
        supported_crit=("exp_tenant",),
    )
    payload = {
        "iss": "https://auth.laabe-studio.example",
        "aud": "https://api.laabe-studio.example/v2",
        "sub": "usr_01J9EXAMPLE",
        "iat": now_ts - 10,
        "nbf": now_ts - 10,
        "exp": now_ts + 590,
        "jti": "jti_0123456789abcdef",
        "scope": "orders:read",
    }
    return kr, verifier, payload


class TestJwtAuditorCore(unittest.TestCase):
    def test_hardened_baseline_scores_100(self) -> None:
        r = audit_jwt_jwks_config(sample_hardened_jwt_config())
        self.assertEqual(r.score, 100)
        self.assertTrue(r.passed)
        self.assertEqual(r.findings, [])
        self.assertEqual(r.rules_evaluated, 18)

    def test_malformed_root_fails_closed(self) -> None:
        r = audit_jwt_jwks_config("not-a-dict")  # type: ignore[arg-type]
        self.assertFalse(r.passed)
        self.assertEqual(r.score, 0)
        self.assertEqual(r.findings[0].rule_id, "JWT018")

    def test_empty_config_triggers_blocking_rules(self) -> None:
        r = audit_jwt_jwks_config({})
        self.assertFalse(r.passed)
        ids = {f.rule_id for f in r.findings}
        for req in ("JWT002", "JWT003", "JWT004", "JWT005", "JWT006", "JWT007", "JWT008", "JWT009", "JWT010", "JWT011", "JWT012", "JWT013", "JWT015", "JWT016", "JWT017", "JWT018"):
            self.assertIn(req, ids)

    def test_sarif_2_1_0_clean_and_dirty(self) -> None:
        r_clean = audit_jwt_jwks_config(sample_hardened_jwt_config())
        s_clean = build_sarif_report(r_clean, "clean.json")
        self.assertEqual(s_clean["version"], "2.1.0")
        self.assertEqual(len(s_clean["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(s_clean["runs"][0]["results"], [])

        cfg = sample_hardened_jwt_config()
        cfg["verification"]["allow_alg_none"] = True
        cfg["verification"]["clock_skew_seconds"] = 300
        r_bad = audit_jwt_jwks_config(cfg)
        s_bad = build_sarif_report(r_bad, "bad.json")
        rids = {x["ruleId"] for x in s_bad["runs"][0]["results"]}
        self.assertIn("JWT001", rids)
        self.assertIn("JWT007", rids)

    def test_cli_demo_and_file_sarif(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = auditor_main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["score"], 100)

        with tempfile.TemporaryDirectory() as td:
            inp = Path(td) / "cfg.json"
            sp = Path(td) / "out.sarif"
            cfg = sample_hardened_jwt_config()
            cfg["verification"]["allow_alg_none"] = True
            inp.write_text(json.dumps(cfg), encoding="utf-8")
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = auditor_main(["--input", str(inp), "--sarif", str(sp)])
            self.assertEqual(rc2, 1)
            self.assertTrue(sp.exists())
            self.assertEqual(json.loads(sp.read_text(encoding="utf-8"))["version"], "2.1.0")

    def test_cli_no_args_returns_2(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = auditor_main([])
        self.assertEqual(rc, 2)


class TestJwtVerifierAndJwksRotation(unittest.TestCase):
    def test_valid_token_verifies_cleanly(self) -> None:
        now = 1_700_000_000
        kr, verifier, payload = make_verifier_fixture(now)
        tok = kr.sign_jwt(payload)
        res = verifier.verify(tok, now_ts=now)
        self.assertTrue(res.valid)
        self.assertEqual(res.reason, "VERIFIED")
        self.assertEqual(res.claims["sub"], "usr_01J9EXAMPLE")

    def test_zero_downtime_jwks_rotation_and_retirement(self) -> None:
        now = 1_700_000_000
        kr, verifier, payload = make_verifier_fixture(now)
        old_tok = kr.sign_jwt(payload)
        kr.rotate_key("key-2027-02", "EdDSA", "OKP", hashlib.sha256(b"seed-2").digest(), now_ts=now + 10)
        new_payload = dict(payload, iat=now + 10, nbf=now + 10, exp=now + 610, jti="jti_new_0123456789")
        new_tok = kr.sign_jwt(new_payload)
        # During grace window both old and new keys verify!
        self.assertTrue(verifier.verify(old_tok, now_ts=now + 50).valid)
        self.assertTrue(verifier.verify(new_tok, now_ts=now + 50).valid)
        # After grace window expires, old key is retired/revoked!
        late_payload = dict(payload, iat=now + 3700, nbf=now + 3700, exp=now + 4000, jti="jti_late_012345678")
        late_old_tok = kr.sign_jwt(late_payload, kid_override="key-2027-01")
        r_old = verifier.verify(late_old_tok, now_ts=now + 3710)
        self.assertFalse(r_old.valid)
        self.assertEqual(r_old.reason, "KEY_REVOKED")

    def test_unknown_kid_dos_rate_limiting(self) -> None:
        now = 1_700_000_000
        kr, _, _ = make_verifier_fixture(now)
        for i in range(5):
            rec, st = kr.resolve_verification_key(f"unknown-kid-{i}", now)
            self.assertIsNone(rec)
            self.assertEqual(st, "UNKNOWN_KID")
        rec6, st6 = kr.resolve_verification_key("unknown-kid-6", now)
        self.assertIsNone(rec6)
        self.assertEqual(st6, "UNKNOWN_KID_RATE_LIMITED")

    def test_refresh_token_rotation_and_reuse_theft_revocation(self) -> None:
        store = RefreshTokenFamilyStore()
        fam, rt1 = store.issue_family("usr_42", now_ts=1000)
        ok1, c1, rt2 = store.rotate(rt1, now_ts=1500)
        self.assertTrue(ok1)
        self.assertEqual(c1, "ROTATED")
        assert rt2 is not None
        # Attacker replays consumed rt1 -> revokes entire family!
        ok_rep, c_rep, rt_none = store.rotate(rt1, now_ts=1600)
        self.assertFalse(ok_rep)
        self.assertEqual(c_rep, "REUSE_DETECTED_FAMILY_REVOKED")
        self.assertIsNone(rt_none)
        self.assertTrue(store.is_family_revoked(fam))
        # Legitimate rt2 is now also blocked due to family compromise containment!
        ok_legit, c_legit, _ = store.rotate(rt2, now_ts=1700)
        self.assertFalse(ok_legit)
        self.assertEqual(c_legit, "FAMILY_REVOKED")

    def test_dpop_proof_binding_and_replay_defense(self) -> None:
        now = 1_700_000_000
        seed = hashlib.sha256(b"client-dpop-seed").digest()
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url_encode(hashlib.sha256(b"pub" + seed).digest())}
        jkt = compute_jwk_thumbprint(jwk)
        kr, verifier, payload = make_verifier_fixture(now)
        payload["cnf"] = {"jkt": jkt}
        access_tok = kr.sign_jwt(payload)
        dpop_val = DpopProofValidator()
        proof = dpop_val.create_proof(
            jwk, seed, "POST", "https://api.laabe-studio.example/v2/transfers?dry=1", now, "dpop_jti_12345678", access_token=access_tok
        )
        ok_d, st_d, out_jkt = dpop_val.validate(
            proof, "POST", "https://api.laabe-studio.example/v2/transfers", now + 5, seed, access_token=access_tok
        )
        self.assertTrue(ok_d)
        self.assertEqual(st_d, "DPOP_VALID")
        self.assertEqual(out_jkt, jkt)
        self.assertTrue(verifier.verify(access_tok, now + 5, expected_dpop_jkt=out_jkt).valid)
        # Replay of same DPoP proof fails
        ok_d2, st_d2, _ = dpop_val.validate(
            proof, "POST", "https://api.laabe-studio.example/v2/transfers", now + 6, seed, access_token=access_tok
        )
        self.assertFalse(ok_d2)
        self.assertEqual(st_d2, "DPOP_JTI_REPLAY")

    def test_token_audit_ledger_hashes_raw_jwt_and_detects_tamper(self) -> None:
        now = 1_700_000_000
        kr, _, payload = make_verifier_fixture(now)
        raw_tok = kr.sign_jwt(payload)
        led = TokenSecurityAuditLedger(b"M" * 32)
        rec = led.record("JWT_VERIFY", "ALLOW", "VERIFIED", raw_tok, "key-2027-01", now)
        self.assertNotIn(".", rec["token_sha256"])
        self.assertEqual(len(rec["token_sha256"]), 64)
        ok, msg = led.verify_chain()
        self.assertTrue(ok)
        self.assertEqual(msg, "VERIFIED_1_ENTRIES")
        led.entries[0]["decision"] = "DENY"
        ok2, _ = led.verify_chain()
        self.assertFalse(ok2)


class TestParametricJwtRules(unittest.TestCase):
    pass


class TestParametricVerifierAttacks(unittest.TestCase):
    pass


class TestParametricRotationDpopLedger(unittest.TestCase):
    pass


def _attach_parametric_tests() -> None:
    # 1. All 18 rules catalog + SARIF registration (36 tests)
    for rid in sorted(RULE_CATALOG.keys()):
        def _mk_meta(r_id: str):
            def _t(self: unittest.TestCase) -> None:
                m = RULE_CATALOG[r_id]
                self.assertIn(m["severity"], {"CRITICAL", "HIGH", "MEDIUM", "LOW"})
                self.assertTrue(m["cwe"].startswith("CWE-"))
                self.assertGreater(len(m["remediation"]), 20)
            return _t
        setattr(TestParametricJwtRules, f"test_catalog_{rid.lower()}", _mk_meta(rid))

        def _mk_sarif(r_id: str):
            def _t(self: unittest.TestCase) -> None:
                s = build_sarif_report(audit_jwt_jwks_config(sample_hardened_jwt_config()))
                self.assertIn(r_id, [x["id"] for x in s["runs"][0]["tool"]["driver"]["rules"]])
            return _t
        setattr(TestParametricJwtRules, f"test_sarif_reg_{rid.lower()}", _mk_sarif(rid))

    # 2. JWT001-JWT018 rule boundary matrices (140+ tests)
    for idx, (an, es, exp) in enumerate([(False, False, True), (True, False, False), (False, True, False), (True, True, False)]):
        def _mk_r1(a: bool, e: bool, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["verification"]["allow_alg_none"] = a
                cfg["verification"]["allow_empty_signature"] = e
                self.assertEqual("JWT001" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt001_case_{idx:02d}", _mk_r1(an, es, exp))

    for alg in sorted(ALLOWED_ASYMMETRIC_ALGS):
        def _mk_good_alg(a: str):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["verification"]["allowed_algorithms"] = [a]
                self.assertNotIn("JWT002", {f.rule_id for f in audit_jwt_jwks_config(cfg).findings})
            return _t
        setattr(TestParametricJwtRules, f"test_jwt002_allow_{alg.lower()}", _mk_good_alg(alg))

    for bad_alg in ("HS256", "HS384", "HS512", "none", "None", "RS1", "MD5"):
        def _mk_bad_alg(a: str):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["verification"]["allowed_algorithms"] = ["EdDSA", a]
                self.assertIn("JWT002", {f.rule_id for f in audit_jwt_jwks_config(cfg).findings})
            return _t
        setattr(TestParametricJwtRules, f"test_jwt002_reject_{bad_alg.lower()}", _mk_bad_alg(bad_alg))

    for idx, (jwk_r, jku_r, exp) in enumerate([(True, True, True), (False, True, False), (True, False, False), (False, False, False)]):
        def _mk_r3(a: bool, b: bool, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["verification"]["reject_embedded_jwk"] = a
                cfg["verification"]["reject_jku_x5u_headers"] = b
                self.assertEqual("JWT003" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt003_header_inj_{idx:02d}", _mk_r3(jwk_r, jku_r, exp))

    for idx, (sk, rx, exp) in enumerate([(True, r"^[A-Za-z0-9._-]{4,64}$", True), (False, r"^[A-Za-z0-9]+$", False), (True, "", False)]):
        def _mk_r4(s: bool, r: str, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["verification"]["strict_kid_sanitization"] = s
                cfg["verification"]["kid_regex"] = r
                self.assertEqual("JWT004" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt004_kid_san_{idx:02d}", _mk_r4(sk, rx, exp))

    for idx, (iss_l, aud_l, exp) in enumerate([
        (["https://auth.example.com"], ["api://v1"], True),
        (["http://auth.example.com"], ["api://v1"], False),
        (["*"], ["api://v1"], False),
        (["https://auth.example.com"], ["*"], False),
        ([], ["api://v1"], False),
        (["https://auth.example.com"], [], False),
    ]):
        def _mk_r5(il: Any, al: Any, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["claims"]["allowed_issuers"] = il
                cfg["claims"]["allowed_audiences"] = al
                self.assertEqual("JWT005" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt005_iss_aud_{idx:02d}", _mk_r5(iss_l, aud_l, exp))

    for ttl, exp in [(60, True), (300, True), (900, True), (901, False), (3600, False), (0, False), (-10, False)]:
        def _mk_r6(t: int, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["claims"]["max_access_ttl_seconds"] = t
                self.assertEqual("JWT006" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt006_ttl_{abs(ttl)}_{'neg' if ttl < 0 else 'pos'}", _mk_r6(ttl, exp))

    for skew, exp in [(0, True), (5, True), (15, True), (30, True), (31, False), (120, False), (-1, False)]:
        def _mk_r7(sk: int, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["verification"]["clock_skew_seconds"] = sk
                self.assertEqual("JWT007" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt007_skew_{abs(skew)}_{'neg' if skew < 0 else 'pos'}", _mk_r7(skew, exp))

    for idx, (rj, rc, exp) in enumerate([(True, True, True), (False, True, False), (True, False, False)]):
        def _mk_r8(a: bool, b: bool, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["claims"]["require_jti"] = a
                cfg["verification"]["jti_replay_cache_enabled"] = b
                self.assertEqual("JWT008" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt008_jti_{idx:02d}", _mk_r8(rj, rc, exp))

    for idx, (rot, rev, days, exp) in enumerate([
        (True, True, 7, True), (True, True, 30, True),
        (True, True, 31, False), (True, True, 0, False),
        (False, True, 14, False), (True, False, 14, False),
    ]):
        def _mk_r9(ro: bool, rv: bool, d: int, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["refresh_tokens"] = {"rotation_enabled": ro, "revoke_family_on_reuse": rv, "max_ttl_days": d}
                self.assertEqual("JWT009" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt009_refresh_{idx:02d}", _mk_r9(rot, rev, days, exp))

    for idx, (cad, gr, kty, bits, exp) in enumerate([
        (30, 48, "OKP", 0, True), (90, 24, "EC", 0, True), (60, 72, "RSA", 2048, True), (60, 72, "RSA", 4096, True),
        (91, 48, "OKP", 0, False), (60, 12, "OKP", 0, False), (60, 48, "RSA", 1024, False), (60, 48, "OCT", 256, False),
    ]):
        def _mk_r10(cd: int, gh: int, kt: str, rb: int, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["jwks"].update({"rotation_cadence_days": cd, "grace_window_hours": gh, "primary_kty": kt, "min_rsa_bits": rb})
                self.assertEqual("JWT010" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt010_jwks_rot_{idx:02d}", _mk_r10(cad, gr, kty, bits, exp))

    for idx, (uri, ttl, rl, fc, exp) in enumerate([
        ("https://auth.ex/.well-known/jwks.json", 300, True, True, True),
        ("http://auth.ex/.well-known/jwks.json", 300, True, True, False),
        ("https://auth.ex/.well-known/jwks.json", 301, True, True, False),
        ("https://auth.ex/.well-known/jwks.json", 0, True, True, False),
        ("https://auth.ex/.well-known/jwks.json", 120, False, True, False),
        ("https://auth.ex/.well-known/jwks.json", 120, True, False, False),
    ]):
        def _mk_r11(u: str, t: int, r: bool, f: bool, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["jwks"].update({"uri": u, "cache_ttl_seconds": t, "unknown_kid_rate_limit_enabled": r, "fail_closed_on_fetch_error": f})
                self.assertEqual("JWT011" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt011_jwks_fetch_{idx:02d}", _mk_r11(uri, ttl, rl, fc, exp))

    for typ_v, exp in [("at+jwt", True), ("application/at+jwt", True), ("JWT", False), ("", False), ("id+jwt", False)]:
        def _mk_r12(tv: str, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["verification"]["required_typ"] = tv
                self.assertEqual("JWT012" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt012_typ_{typ_v.replace('+', '_').replace('/', '_') or 'empty'}", _mk_r12(typ_v, exp))

    for sc, exp in [("dpop", True), ("mtls", True), ("dpop_or_mtls", True), ("none", False), ("bearer", False)]:
        def _mk_r13(s: str, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["verification"]["sender_constraint_mode"] = s
                self.assertEqual("JWT013" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt013_sender_constraint_{sc}", _mk_r13(sc, exp))

    for pii_k in sorted(SENSITIVE_CLAIM_KEYS):
        def _mk_r14(pk: str):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["claims"]["payload_claim_keys"] = ["sub", pk]
                self.assertIn("JWT014", {f.rule_id for f in audit_jwt_jwks_config(cfg).findings})
            return _t
        setattr(TestParametricJwtRules, f"test_jwt014_pii_claim_{pii_k}", _mk_r14(pii_k))

    for idx, (ho, sec, ss, qs, ls, exp) in enumerate([
        (True, True, "Strict", False, False, True),
        (True, True, "Lax", False, False, True),
        (False, True, "Strict", False, False, False),
        (True, False, "Strict", False, False, False),
        (True, True, "None", False, False, False),
        (True, True, "Strict", True, False, False),
        (True, True, "Strict", False, True, False),
    ]):
        def _mk_r15(a: bool, b: bool, s: str, q: bool, l: bool, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["transport"] = {
                    "cookie_httponly": a, "cookie_secure": b, "cookie_samesite": s,
                    "allow_token_in_query_string": q, "allow_localstorage_storage": l,
                }
                self.assertEqual("JWT015" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt015_transport_{idx:02d}", _mk_r15(ho, sec, ss, qs, ls, exp))

    for wlit in sorted(WEAK_SECRET_LITERALS):
        def _mk_r16(wl: str):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["secrets"]["signing_secret_literal"] = wl
                self.assertIn("JWT016", {f.rule_id for f in audit_jwt_jwks_config(cfg).findings})
            return _t
        setattr(TestParametricJwtRules, f"test_jwt016_weak_lit_{wlit.replace('-', '_')}", _mk_r16(wlit))

    for idx, (fc, hm, lr, exp) in enumerate([
        (True, True, False, True), (False, True, False, False),
        (True, False, False, False), (True, True, True, False),
    ]):
        def _mk_r18(f: bool, h: bool, r: bool, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                cfg = sample_hardened_jwt_config()
                cfg["audit_ledger"] = {"fail_closed_middleware": f, "hmac_ledger_enabled": h, "log_raw_tokens": r}
                self.assertEqual("JWT018" not in {f.rule_id for f in audit_jwt_jwks_config(cfg).findings}, ex)
            return _t
        setattr(TestParametricJwtRules, f"test_jwt018_audit_{idx:02d}", _mk_r18(fc, hm, lr, exp))

    # 3. Runtime Verifier Adversarial Attack Matrix (115+ tests)
    for bad_alg in ("none", "None", "NONE", "HS256", "HS384", "HS512", "RS256", "PS256"):
        def _mk_alg_atk(a: str):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                h = b64url_encode(json.dumps({"alg": a, "typ": "at+jwt", "kid": "key-2027-01"}).encode())
                p = b64url_encode(json.dumps(payload).encode())
                s = b64url_encode(b"forged-signature-bytes")
                res = verifier.verify(f"{h}.{p}.{s}", now_ts=now)
                self.assertFalse(res.valid)
            return _t
        setattr(TestParametricVerifierAttacks, f"test_attack_alg_{bad_alg.lower()}", _mk_alg_atk(bad_alg))

    for inj_k, inj_v in [
        ("jwk", {"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}),
        ("jku", "https://attacker.example/jwks.json"),
        ("x5u", "https://attacker.example/cert.pem"),
        ("x5c", ["MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"]),
    ]:
        def _mk_hdr_atk(k: str, v: Any):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                tok = kr.sign_jwt(payload, extra_headers={k: v})
                res = verifier.verify(tok, now_ts=now)
                self.assertFalse(res.valid)
                self.assertIn("HEADER_KEY_INJECTION", res.reason)
            return _t
        setattr(TestParametricVerifierAttacks, f"test_attack_header_inj_{inj_k}", _mk_hdr_atk(inj_k, inj_v))

    for idx, bad_kid in enumerate([
        "../../etc/passwd",
        "' OR '1'='1",
        "key; rm -rf /",
        "key with spaces",
        "ab",
        "a" * 65,
        "key/sub/path",
        "key\\win\\path",
        "key$HOME",
        "key\x00null",
    ]):
        def _mk_kid_atk(bk: str):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                h = b64url_encode(json.dumps({"alg": "EdDSA", "typ": "at+jwt", "kid": bk}).encode())
                p = b64url_encode(json.dumps(payload).encode())
                s = b64url_encode(b"sig")
                res = verifier.verify(f"{h}.{p}.{s}", now_ts=now)
                self.assertFalse(res.valid)
                self.assertEqual(res.reason, "INVALID_KID_SYNTAX")
            return _t
        setattr(TestParametricVerifierAttacks, f"test_attack_kid_injection_{idx:02d}", _mk_kid_atk(bad_kid))

    for bad_typ in ("JWT", "jwt", "id+jwt", "logout+jwt", "dpop+jwt", ""):
        def _mk_typ_atk(bt: str):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                tok = kr.sign_jwt(payload, typ=bt)
                res = verifier.verify(tok, now_ts=now)
                self.assertFalse(res.valid)
                self.assertIn("INVALID_TOKEN_TYP", res.reason)
            return _t
        setattr(TestParametricVerifierAttacks, f"test_attack_typ_confusion_{bad_typ.replace('+', '_') or 'empty'}", _mk_typ_atk(bad_typ))

    # Clock skew boundary tests (exact second-by-second around 30s skew) (20 tests)
    for delta in (-45, -35, -31, -30, -15, 0, 15, 30, 31, 45):
        def _mk_exp_delta(d: int):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                payload["iat"] = now - 600
                payload["nbf"] = now - 600
                payload["exp"] = now - d  # positive d => already expired by d seconds
                tok = kr.sign_jwt(payload)
                res = verifier.verify(tok, now_ts=now)
                self.assertEqual(res.valid, d <= 30)
            return _t
        setattr(TestParametricVerifierAttacks, f"test_exp_skew_delta_{abs(delta)}_{'past' if delta >= 0 else 'future'}", _mk_exp_delta(delta))

        def _mk_nbf_delta(d: int):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                payload["iat"] = now
                payload["nbf"] = now + d  # positive d => nbf in future by d seconds
                payload["exp"] = now + 600
                tok = kr.sign_jwt(payload)
                res = verifier.verify(tok, now_ts=now)
                self.assertEqual(res.valid, d <= 30)
            return _t
        setattr(TestParametricVerifierAttacks, f"test_nbf_skew_delta_{abs(delta)}_{'fut' if delta >= 0 else 'past'}", _mk_nbf_delta(delta))

    # Missing required claims (5 tests)
    for req_c in ("exp", "iat", "nbf", "sub", "jti"):
        def _mk_miss(rc: str):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                del payload[rc]
                tok = kr.sign_jwt(payload)
                res = verifier.verify(tok, now_ts=now)
                self.assertFalse(res.valid)
                self.assertEqual(res.reason, f"MISSING_CLAIM:{rc}")
            return _t
        setattr(TestParametricVerifierAttacks, f"test_missing_claim_{req_c}", _mk_miss(req_c))

    # PII in runtime payload rejected (9 tests)
    for pii_k in ("password", "passwd", "ssn", "social_security_number", "credit_card", "pan", "cvv", "api_secret", "private_key"):
        def _mk_rt_pii(pk: str):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                payload[pk] = "sensitive-val"
                tok = kr.sign_jwt(payload)
                res = verifier.verify(tok, now_ts=now)
                self.assertFalse(res.valid)
                self.assertIn("PII_LEAK_IN_CLAIMS", res.reason)
            return _t
        setattr(TestParametricVerifierAttacks, f"test_runtime_pii_reject_{pii_k}", _mk_rt_pii(pii_k))

    # Crit extension enforcement (6 tests)
    for idx, (extra, expect_ok) in enumerate([
        ({"crit": ["exp_tenant"], "exp_tenant": "t-1"}, True),
        ({"crit": ["unknown_ext"], "unknown_ext": "1"}, False),
        ({"crit": ["exp_tenant"]}, False),
        ({"crit": []}, False),
        ({"crit": "exp_tenant"}, False),
        ({"crit": ["exp_tenant", "other_ext"], "exp_tenant": "t-1", "other_ext": "x"}, False),
    ]):
        def _mk_crit(ex_h: Dict[str, Any], ok: bool):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                tok = kr.sign_jwt(payload, extra_headers=ex_h)
                self.assertEqual(verifier.verify(tok, now_ts=now).valid, ok)
            return _t
        setattr(TestParametricVerifierAttacks, f"test_crit_header_case_{idx:02d}", _mk_crit(extra, expect_ok))

    # Malformed JWT strings & Base64URL edge cases (10 tests)
    for idx, bad_tok in enumerate([
        "", "onlyone", "two.parts", "a.b.c.d", "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxIn0.",
        "not+valid+b64.eyJzdWIiOiIxIn0.AAAA", "eyJhbGciOiJFZERTQSJ9==.eyJzdWIiOiIxIn0.AAAA",
        "W10.W10.AAAA", "e30.W10.AAAA", "W10.e30.AAAA",
    ]):
        def _mk_malf(bt: str):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                _, verifier, _ = make_verifier_fixture(now)
                self.assertFalse(verifier.verify(bt, now_ts=now).valid)
            return _t
        setattr(TestParametricVerifierAttacks, f"test_malformed_jwt_{idx:02d}", _mk_malf(bad_tok))

    # 4. Multi-generation Refresh Rotation, DPoP & Audit Ledger Stress Matrix (110+ tests)
    for gens in range(2, 22):
        def _mk_gen(g: int):
            def _t(self: unittest.TestCase) -> None:
                st = RefreshTokenFamilyStore()
                fam, cur = st.issue_family(f"usr_{g}", now_ts=10000)
                first = cur
                for step in range(1, g):
                    ok, code, nxt = st.rotate(cur, now_ts=10000 + step * 60)
                    self.assertTrue(ok)
                    self.assertEqual(code, "ROTATED")
                    assert nxt is not None
                    cur = nxt
                # Replaying generation 1 immediately revokes the whole family
                ok_r, code_r, _ = st.rotate(first, now_ts=10000 + g * 60)
                self.assertFalse(ok_r)
                self.assertEqual(code_r, "REUSE_DETECTED_FAMILY_REVOKED")
                self.assertTrue(st.is_family_revoked(fam))
            return _t
        setattr(TestParametricRotationDpopLedger, f"test_refresh_chain_gen_{gens:02d}", _mk_gen(gens))

    for method_req, method_proof, exp in [
        ("GET", "GET", True), ("POST", "POST", True), ("PUT", "PUT", True), ("DELETE", "DELETE", True),
        ("GET", "POST", False), ("POST", "PUT", False), ("DELETE", "GET", False), ("PATCH", "POST", False),
    ]:
        def _mk_dpop_m(mr: str, mp: str, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                seed = hashlib.sha256(f"dpop-{mr}-{mp}".encode()).digest()
                jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url_encode(hashlib.sha256(seed).digest())}
                dv = DpopProofValidator()
                pr = dv.create_proof(jwk, seed, mp, "https://api.ex/v2/items", now, f"jti_{mr}_{mp}_123456")
                ok, _, _ = dv.validate(pr, mr, "https://api.ex/v2/items", now + 2, seed)
                self.assertEqual(ok, ex)
            return _t
        setattr(TestParametricRotationDpopLedger, f"test_dpop_method_{method_req.lower()}_vs_{method_proof.lower()}", _mk_dpop_m(method_req, method_proof, exp))

    for uri_req, uri_proof, exp in [
        ("https://api.ex/v2/orders?page=1", "https://api.ex/v2/orders", True),
        ("https://API.EX/v2/orders#frag", "https://api.ex/v2/orders", True),
        ("https://api.ex/v2/orders", "https://api.ex/v2/admin", False),
        ("https://api.ex/v2/orders", "https://evil.ex/v2/orders", False),
        ("https://api.ex/v2/orders", "http://api.ex/v2/orders", False),
    ]:
        def _mk_dpop_u(ur: str, up: str, ex: bool):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                seed = hashlib.sha256(f"u-{ur}-{up}".encode()).digest()
                jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url_encode(hashlib.sha256(seed).digest())}
                dv = DpopProofValidator()
                pr = dv.create_proof(jwk, seed, "GET", up, now, f"jti_u_{abs(hash(ur+up)) % 100000:05d}999")
                ok, _, _ = dv.validate(pr, "GET", ur, now + 1, seed)
                self.assertEqual(ok, ex)
            return _t
        setattr(TestParametricRotationDpopLedger, f"test_dpop_htu_{abs(hash(uri_req + uri_proof)) % 100000}_{int(exp)}", _mk_dpop_u(uri_req, uri_proof, exp))

    for age_s in (-20, -16, -15, 0, 10, 30, 60, 61, 90, 120):
        def _mk_dpop_age(ag: int):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                seed = hashlib.sha256(f"age-{ag}".encode()).digest()
                jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url_encode(hashlib.sha256(seed).digest())}
                dv = DpopProofValidator(max_age_seconds=60, max_future_skew=15)
                pr = dv.create_proof(jwk, seed, "GET", "https://api.ex/v2/me", now - ag, f"jti_age_{abs(ag)}_123456")
                ok, _, _ = dv.validate(pr, "GET", "https://api.ex/v2/me", now, seed)
                self.assertEqual(ok, -15 <= ag <= 60)
            return _t
        setattr(TestParametricRotationDpopLedger, f"test_dpop_age_{abs(age_s)}_{'fut' if age_s < 0 else 'old'}", _mk_dpop_age(age_s))

    # Multi-rotation JWKS sequence tests (15 tests)
    for kcount in range(2, 17):
        def _mk_rot_seq(kc: int):
            def _t(self: unittest.TestCase) -> None:
                kr = JwksKeyRingManager(grace_window_seconds=3600)
                for i in range(kc):
                    kr.rotate_key(f"rot-key-{i:03d}", "EdDSA", "OKP", hashlib.sha256(f"s-{i}".encode()).digest(), now_ts=1000 + i * 100)
                self.assertEqual(kr.get_active_signing_key().kid, f"rot-key-{kc - 1:03d}")
                self.assertEqual(len(kr.export_jwks()["keys"]), kc)
                # Revoke oldest key explicitly
                self.assertTrue(kr.revoke_key("rot-key-000"))
                rec, st = kr.resolve_verification_key("rot-key-000", now_ts=1000 + kc * 100)
                self.assertIsNone(rec)
                self.assertEqual(st, "KEY_REVOKED")
            return _t
        setattr(TestParametricRotationDpopLedger, f"test_jwks_multi_rotation_{kcount:02d}", _mk_rot_seq(kcount))

    # Base64URL codec & RFC 7638 JWK thumbprint tests (20 tests)
    for length in range(1, 21):
        def _mk_b64(ln: int):
            def _t(self: unittest.TestCase) -> None:
                raw = bytes((i * 17 + ln) % 256 for i in range(ln))
                enc = b64url_encode(raw)
                self.assertNotIn("=", enc)
                self.assertEqual(b64url_decode(enc), raw)
            return _t
        setattr(TestParametricRotationDpopLedger, f"test_b64url_roundtrip_len_{length:02d}", _mk_b64(length))

    # TokenSecurityAuditLedger chain tests (20 tests)
    for n_rec in range(1, 21):
        def _mk_tled(nr: int):
            def _t(self: unittest.TestCase) -> None:
                led = TokenSecurityAuditLedger(hashlib.sha256(f"tled-{nr}".encode()).digest())
                for j in range(nr):
                    led.record("VERIFY", "ALLOW", "VERIFIED", f"hdr{j}.pay{j}.sig{j}", f"kid-{j}", 5000 + j)
                ok, msg = led.verify_chain()
                self.assertTrue(ok)
                self.assertEqual(msg, f"VERIFIED_{nr}_ENTRIES")
                for e in led.entries:
                    self.assertNotIn(".", e["token_sha256"])
                led.entries[nr // 2]["reason"] = "TAMPERED"
                self.assertFalse(led.verify_chain()[0])
            return _t
        setattr(TestParametricRotationDpopLedger, f"test_token_ledger_len_{n_rec:02d}", _mk_tled(n_rec))

    # Runtime iss / aud / jti / TTL / signature tamper / thumbprint matrix (68 tests)
    for idx, (iss_v, aud_v, exp_ok) in enumerate([
        ("https://auth.laabe-studio.example", "https://api.laabe-studio.example/v2", True),
        ("https://auth.laabe-studio.example", ["https://other.example", "https://api.laabe-studio.example/v2"], True),
        ("https://evil.example", "https://api.laabe-studio.example/v2", False),
        ("https://auth.laabe-studio.example/", "https://api.laabe-studio.example/v2", False),
        ("", "https://api.laabe-studio.example/v2", False),
        ("https://auth.laabe-studio.example", "https://api.laabe-studio.example/v1", False),
        ("https://auth.laabe-studio.example", "*", False),
        ("https://auth.laabe-studio.example", [], False),
        ("https://auth.laabe-studio.example", None, False),
        (None, "https://api.laabe-studio.example/v2", False),
    ]):
        def _mk_ia(iv: Any, av: Any, ok: bool):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                payload["iss"] = iv
                payload["aud"] = av
                tok = kr.sign_jwt(payload)
                self.assertEqual(verifier.verify(tok, now_ts=now).valid, ok)
            return _t
        setattr(TestParametricVerifierAttacks, f"test_runtime_iss_aud_case_{idx:02d}", _mk_ia(iss_v, aud_v, exp_ok))

    for ttl_span in (60, 120, 300, 600, 900, 901, 1200, 3600, 0, -60):
        def _mk_ttl_rt(sp: int):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                payload["iat"] = now - 5
                payload["nbf"] = now - 5
                payload["exp"] = payload["iat"] + sp
                tok = kr.sign_jwt(payload)
                self.assertEqual(verifier.verify(tok, now_ts=now).valid, 0 < sp <= 900)
            return _t
        setattr(TestParametricVerifierAttacks, f"test_runtime_ttl_span_{abs(ttl_span)}_{'neg' if ttl_span < 0 else 'pos'}", _mk_ttl_rt(ttl_span))

    for idx in range(1, 16):
        def _mk_jti_rep(i: int):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                payload["jti"] = f"jti_unique_case_{i:04d}"
                tok = kr.sign_jwt(payload)
                r1 = verifier.verify(tok, now_ts=now, enforce_single_use_jti=True)
                self.assertTrue(r1.valid)
                r2 = verifier.verify(tok, now_ts=now + 1, enforce_single_use_jti=True)
                self.assertFalse(r2.valid)
                self.assertEqual(r2.reason, "JTI_REPLAY_DETECTED")
            return _t
        setattr(TestParametricVerifierAttacks, f"test_runtime_jti_replay_{idx:02d}", _mk_jti_rep(idx))

    for idx in range(1, 16):
        def _mk_jti_rev(i: int):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                jti = f"jti_revoked_case_{i:04d}"
                payload["jti"] = jti
                tok = kr.sign_jwt(payload)
                verifier.revoke_jti(jti)
                r = verifier.verify(tok, now_ts=now)
                self.assertFalse(r.valid)
                self.assertEqual(r.reason, "TOKEN_REVOKED")
            return _t
        setattr(TestParametricVerifierAttacks, f"test_runtime_jti_revoked_{idx:02d}", _mk_jti_rev(idx))

    for idx in range(1, 11):
        def _mk_sig_tamper(i: int):
            def _t(self: unittest.TestCase) -> None:
                now = 1_700_000_000
                kr, verifier, payload = make_verifier_fixture(now)
                payload["sub"] = f"usr_tamper_{i}"
                tok = kr.sign_jwt(payload)
                h, p, s = tok.split(".")
                flip = "A" if s[0] != "A" else "B"
                bad_tok = f"{h}.{p}.{flip}{s[1:]}"
                r = verifier.verify(bad_tok, now_ts=now)
                self.assertFalse(r.valid)
                self.assertEqual(r.reason, "INVALID_SIGNATURE")
            return _t
        setattr(TestParametricVerifierAttacks, f"test_runtime_sig_tamper_{idx:02d}", _mk_sig_tamper(idx))

    for idx, jwk_obj in enumerate([
        {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
        {"kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},
        {"kty": "RSA", "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbIS", "e": "AQAB"},
        {"kty": "OKP", "crv": "Ed448", "x": "AAAAbbbbCCCCddddEEEEffff00001111"},
        {"kty": "EC", "crv": "P-384", "x": "AAAA11112222", "y": "BBBB33334444"},
        {"kty": "RSA", "n": "testModulusValue999", "e": "AQAB"},
        {"kty": "OKP", "crv": "Ed25519", "x": "zzzzYYYYxxxxWWWW"},
    ]):
        def _mk_tp(jo: Dict[str, Any]):
            def _t(self: unittest.TestCase) -> None:
                tp1 = compute_jwk_thumbprint(jo)
                tp2 = compute_jwk_thumbprint(dict(jo, kid="ignored-by-rfc7638", use="sig"))
                self.assertEqual(tp1, tp2)
                self.assertEqual(len(b64url_decode(tp1)), 32)
            return _t
        setattr(TestParametricRotationDpopLedger, f"test_rfc7638_jwk_thumbprint_{idx:02d}", _mk_tp(jwk_obj))


_attach_parametric_tests()

if __name__ == "__main__":
    unittest.main()
