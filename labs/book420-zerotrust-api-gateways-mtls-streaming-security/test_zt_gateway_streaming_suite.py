#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 420 Zero-Trust API Gateways, mTLS & Streaming Security."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from zt_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    ZeroTrustAttestationLedger,
    ZeroTrustDriftMonitor,
    ZeroTrustGatewaySecurityError,
    ZeroTrustReleaseGate,
    build_healthy_telemetry,
    contains_sensitive_gateway_secret,
)
from zt_gateway_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_zt_gateway_policy,
    build_hardened_zt_gateway_policy,
    clone_and_mutate,
    export_zt_gateway_sarif,
)
from zt_mtls_streaming_engine import (
    AdaptiveGatewayQuotaLimiter,
    MtlsCertificateChainValidator,
    StreamingEventIntegrityVerifier,
)


class TestZeroTrustGatewayPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_zt_gateway_policy(build_hardened_zt_gateway_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("ZTGW002")
        sarif = export_zt_gateway_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "ZTGW002")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_zt_gateway_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestZeroTrustGatewayPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_zt_gateway_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_zt_gateway_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestZeroTrustGatewayPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestMtlsQuotaAndStreamingEngines(unittest.TestCase):
    def test_mtls_validator_trusts_short_lived_spiffe_tls13(self) -> None:
        res = MtlsCertificateChainValidator().validate(
            spiffe_id="spiffe://laabe.internal/ns/prod/sa/api-gw",
            tls_version="TLS1.3",
            ttl_hours=12,
            overlap_pct=35.0,
            revoked=False,
        )
        self.assertTrue(res["trusted"])
        self.assertEqual(res["reasons"], [])

    def test_mtls_validator_rejects_invalid_spiffe(self) -> None:
        with self.assertRaises(ValueError):
            MtlsCertificateChainValidator().validate("https://bad", "TLS1.3", 12, 30.0)

    def test_adaptive_quota_limiter_blocks_excess_burst(self) -> None:
        rep = AdaptiveGatewayQuotaLimiter().evaluate_burst(
            tenant_id="tenant-alpha",
            capacity=10,
            refill_per_sec=1,
            elapsed_sec=0,
            requests=[4, 4, 4],
        )
        self.assertEqual(rep["allowed_requests"], 2)
        self.assertEqual(rep["throttled_requests"], 1)
        self.assertEqual(rep["remaining_tokens"], 2)

    def test_streaming_verifier_blocks_replay_nonce(self) -> None:
        verifier = StreamingEventIntegrityVerifier("super-secret-stream-key-2027")
        sig = verifier.sign("orders.v1", 1_760_000_000, "nonce-001", "abc123")
        ok = verifier.verify_frame("orders.v1", 1_760_000_000, 1_760_000_050, "nonce-001", "abc123", sig)
        dup = verifier.verify_frame("orders.v1", 1_760_000_000, 1_760_000_051, "nonce-001", "abc123", sig)
        self.assertTrue(ok["accepted"])
        self.assertFalse(dup["accepted"])
        self.assertEqual(dup["reason"], "NONCE_REPLAY_DETECTED")


for _cap in (10, 25, 50):
    for _ttl in (4, 8, 12, 18, 24):
        def _mk_mtls(cap: int = _cap, ttl: int = _ttl):
            def _t(self: unittest.TestCase) -> None:
                v = MtlsCertificateChainValidator().validate("spiffe://laabe.internal/gw", "TLS1.3", ttl, 30.0)
                q = AdaptiveGatewayQuotaLimiter().evaluate_burst("t1", cap, 2, 0, [1, 2])
                self.assertTrue(v["trusted"])
                self.assertEqual(q["allowed_requests"], 2)
            return _t
        setattr(TestMtlsQuotaAndStreamingEngines, f"test_mtls_quota_{_cap}_{_ttl}", _mk_mtls())


class TestZeroTrustLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = ZeroTrustAttestationLedger("super-secret-ztgw-hmac-2027")
        ledger.append("mesh-ca", "rotate_svid", {"ttl_hours": 12, "overlap_pct": 35.0})
        ledger.append("secops", "pin_topic_acl", {"topic": "payments.settled"})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["ttl_hours"] = 999
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_jwt_and_private_keys(self) -> None:
        ledger = ZeroTrustAttestationLedger("super-secret-ztgw-hmac-2027")
        with self.assertRaises(ZeroTrustGatewaySecurityError):
            ledger.append("gw", "bad", {"auth": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"})
        self.assertTrue(contains_sensitive_gateway_secret("-----BEGIN RSA PRIVATE KEY-----"))

    def test_healthy_gate_approves(self) -> None:
        res = ZeroTrustReleaseGate().evaluate(build_hardened_zt_gateway_policy(), self.healthy_tel, 96.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_posture_score_blocks_gate(self) -> None:
        res = ZeroTrustReleaseGate().evaluate(build_hardened_zt_gateway_policy(), self.healthy_tel, 72.0)
        self.assertFalse(res["approved"])
        self.assertIn("POSTURE_SCORE_BELOW_85", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = ZeroTrustDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestZeroTrustLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [4, 72], DRIFT_PAIRS), 427))
for _idx, (_rid, _ttl, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, ttl: int = _ttl, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_zt_gateway_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            svid = MtlsCertificateChainValidator().validate("spiffe://laabe.internal/gw", "TLS1.3", ttl, 30.0)
            score = 96.0 if svid["trusted"] else 73.0
            gate = ZeroTrustReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestZeroTrustLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_t{int(_ttl)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
