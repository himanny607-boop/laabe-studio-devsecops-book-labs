#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 411 High-Throughput Caching Engineering."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from caching_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    CachingAttestationLedger,
    CachingDriftMonitor,
    CachingReleaseGate,
    CachingSecurityError,
    build_healthy_telemetry,
    contains_sensitive_cache_secret,
)
from caching_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_caching_policy,
    build_hardened_caching_policy,
    clone_and_mutate,
    export_caching_sarif,
)
from caching_stampede_hotkey_engine import (
    CacheStampedeCoalescingSimulator,
    CdnOriginShieldSavingsCalculator,
    RedisHotKeySkewAnalyzer,
)


class TestCachingPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_caching_policy(build_hardened_caching_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("CACH004")
        sarif = export_caching_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CACH004")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_caching_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestCachingPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_caching_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_caching_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestCachingPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestCachingStampedeAndHotKeyEngines(unittest.TestCase):
    def test_singleflight_coalescing_protects_origin(self) -> None:
        rep = CacheStampedeCoalescingSimulator().simulate(4000, 120.0, singleflight_enabled=True, swr_coverage_ratio=0.9)
        self.assertTrue(rep["origin_protected"])
        self.assertGreater(rep["stampede_collapse_factor"], 100.0)

    def test_stampede_simulator_invalid_inputs_raise(self) -> None:
        with self.assertRaises(ValueError):
            CacheStampedeCoalescingSimulator().simulate(0, 50.0)

    def test_hotkey_skew_triggers_l1_replication(self) -> None:
        res = RedisHotKeySkewAnalyzer().analyze([1200, 1250, 1180, 9400], hotkey_qps=8200.0)
        self.assertTrue(res["skew_breached"])
        self.assertTrue(res["l1_replication_required"])
        self.assertGreaterEqual(res["projected_redis_offload_pct"], 90.0)

    def test_cdn_origin_shield_achieves_target(self) -> None:
        res = CdnOriginShieldSavingsCalculator().evaluate(32, 45.0, 48.0, origin_shield_enabled=True)
        self.assertTrue(res["meets_finops_target"])
        self.assertLess(res["shielded_monthly_usd"], res["unshielded_monthly_usd"])


for _rps in (1000, 3000, 8000):
    for _lat in (25.0, 50.0, 100.0, 200.0, 400.0):
        def _mk_sim(rps: int = _rps, lat: float = _lat):
            def _t(self: unittest.TestCase) -> None:
                res = CacheStampedeCoalescingSimulator().simulate(rps, lat, singleflight_enabled=True)
                self.assertTrue(res["origin_protected"])
            return _t
        setattr(TestCachingStampedeAndHotKeyEngines, f"test_sim_{_rps}_{int(_lat)}", _mk_sim())


class TestCachingLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = CachingAttestationLedger("super-secret-caching-hmac-2027")
        ledger.append("edge-sre", "enable_singleflight", {"ttl_jitter_pct": 20.0})
        ledger.append("cdn-ops", "purge_surrogate", {"tag": "product-411"})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["ttl_jitter_pct"] = 0.0
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_redis_uri_and_secrets(self) -> None:
        ledger = CachingAttestationLedger("super-secret-caching-hmac-2027")
        with self.assertRaises(CachingSecurityError):
            ledger.append("edge-sre", "bad", {"dsn": "redis://:prodpass999@10.0.1.5:6379/0"})
        self.assertTrue(contains_sensitive_cache_secret("AKIAIOSFODNN7EXAMPLE"))

    def test_healthy_gate_approves(self) -> None:
        res = CachingReleaseGate().evaluate(build_hardened_caching_policy(), self.healthy_tel, 96.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_resilience_score_blocks_gate(self) -> None:
        res = CachingReleaseGate().evaluate(build_hardened_caching_policy(), self.healthy_tel, 70.0)
        self.assertFalse(res["approved"])
        self.assertIn("RESILIENCE_SCORE_BELOW_85", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = CachingDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestCachingLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [16, 48], DRIFT_PAIRS), 427))
for _idx, (_rid, _pops, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, pops: int = _pops, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_caching_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            cdn = CdnOriginShieldSavingsCalculator().evaluate(pops, 20.0, 32.0, origin_shield_enabled=True)
            score = 95.0 if cdn["meets_finops_target"] else 60.0
            gate = CachingReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestCachingLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_p{_pops}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
