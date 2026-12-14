#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 368 Companion Lab (Lab #137) — 624 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from egress_tiering_and_compaction_engine import (
    ObjectStorageTcoCalculator,
    SmallObjectCompactionPlanner,
    StorageWorkloadProfile,
)
from storage_attestation_ledger_and_gate import (
    StorageAttestationLedger,
    StorageDriftMonitor,
    StorageFinopsReleaseGate,
    StorageFinopsSecurityError,
    contains_sensitive_storage_credential,
)
from storage_finops_policy_auditor import (
    RULE_CATALOG,
    audit_storage_finops_policy,
    build_hardened_storage_finops_policy,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "STOR001": lambda p: p["egress_and_cdn"].__setitem__("zero_egress_r2_or_cdn_shield_enabled", False),
    "STOR002": lambda p: p["egress_and_cdn"].__setitem__("cloudfront_cache_hit_ratio_min", 0.62),
    "STOR003": lambda p: p["egress_and_cdn"].__setitem__("origin_shield_enabled", False),
    "STOR004": lambda p: p["egress_and_cdn"].__setitem__("public_s3_direct_egress_blocked", False),
    "STOR005": lambda p: p["egress_and_cdn"].__setitem__("signed_url_max_ttl_seconds", 86400),
    "STOR006": lambda p: p["lifecycle_and_tiering"].__setitem__("abort_incomplete_multipart_days", 90),
    "STOR007": lambda p: p["lifecycle_and_tiering"].__setitem__("noncurrent_version_expire_days", 365),
    "STOR008": lambda p: p["lifecycle_and_tiering"].__setitem__("intelligent_tiering_or_gir_enabled", False),
    "STOR009": lambda p: p["lifecycle_and_tiering"].__setitem__("small_object_compaction_min_kb", 16),
    "STOR010": lambda p: p["lifecycle_and_tiering"].__setitem__("delete_marker_cleanup_enabled", False),
    "STOR011": lambda p: p["request_and_security"].__setitem__("s3_kms_bucket_key_enabled", False),
    "STOR012": lambda p: p["request_and_security"].__setitem__("list_api_polling_blocked", False),
    "STOR013": lambda p: p["request_and_security"].__setitem__("etag_conditional_get_enabled", False),
    "STOR014": lambda p: p["request_and_security"].__setitem__("parquet_zstd_columnar_enabled", False),
    "STOR015": lambda p: p["governance"].__setitem__("storage_lens_telemetry_enabled", False),
    "STOR016": lambda p: p["governance"].__setitem__("bucket_chargeback_tags_complete", False),
    "STOR017": lambda p: p["governance"].__setitem__("egress_budget_circuit_breaker", False),
    "STOR018": lambda p: p["governance"].__setitem__("shadow_storage_regression_max_pct", 12.0),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "egress_tb_daily_spike_pct": lambda t: t.__setitem__("egress_tb_daily_spike_pct", 45.0),
    "cache_hit_ratio_drop_pct": lambda t: t.__setitem__("cache_hit_ratio_drop_pct", 14.0),
    "incomplete_mpu_gb": lambda t: t.__setitem__("incomplete_mpu_gb", 980.0),
    "small_object_ratio_pct": lambda t: t.__setitem__("small_object_ratio_pct", 52.0),
    "list_requests_per_min": lambda t: t.__setitem__("list_requests_per_min", 22000),
    "kms_unbucketed_pct": lambda t: t.__setitem__("kms_unbucketed_pct", 35.0),
    "noncurrent_version_waste_tb": lambda t: t.__setitem__("noncurrent_version_waste_tb", 9.5),
}


class TestStoragePolicyBaseline(unittest.TestCase):
    def test_hardened_baseline_passes_100(self) -> None:
        rep = audit_storage_finops_policy(build_hardened_storage_finops_policy())
        self.assertTrue(rep["passed"])
        self.assertFalse(rep["blocking_failed"])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["total_rules"], 18)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 0)

    def test_empty_policy_fails_all_18(self) -> None:
        rep = audit_storage_finops_policy({})
        self.assertFalse(rep["passed"])
        self.assertTrue(rep["blocking_failed"])
        self.assertEqual(rep["failed_rules"], 18)
        self.assertEqual(rep["score"], 0)
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 18)


class TestRuleCatalogSingleAndPairwise(unittest.TestCase):
    pass


for _rid, _mut in RULE_MUTATIONS.items():
    def _mk_single(rid: str = _rid, mut: Callable[[Dict[str, Any]], None] = _mut):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_storage_finops_policy()
            mut(p)
            rep = audit_storage_finops_policy(p)
            self.assertFalse(rep["passed"])
            self.assertIn(rid, [f["rule_id"] for f in rep["findings"]])
            self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 1)
        return _t
    setattr(TestRuleCatalogSingleAndPairwise, f"test_single_{_rid}", _mk_single())

for _idx, (_r1, _r2) in enumerate(itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2), start=1):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_storage_finops_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            rep = audit_storage_finops_policy(p)
            self.assertEqual(rep["failed_rules"], 2)
            self.assertEqual({f["rule_id"] for f in rep["findings"]}, {r1, r2})
        return _t
    setattr(TestRuleCatalogSingleAndPairwise, f"test_pair_{_idx:03d}_{_r1}_{_r2}", _mk_pair())


class TestTcoAndCompactionEngine(unittest.TestCase):
    def test_r2_cloudfront_tco_arbitrage(self) -> None:
        prof = StorageWorkloadProfile(
            stored_tb=250.0,
            monthly_egress_tb=180.0,
            monthly_put_millions=80.0,
            monthly_get_millions=600.0,
            small_object_pct=45.0,
            incomplete_mpu_tb=12.0,
        )
        res = ObjectStorageTcoCalculator().compare_architectures(prof, cdn_cache_hit_ratio=0.94, r2_hot_egress_share=0.85)
        self.assertGreater(res["monthly_savings_usd"], 12000.0)
        self.assertGreater(res["savings_pct"], 60.0)

    def test_small_object_compaction_roi(self) -> None:
        out = SmallObjectCompactionPlanner().evaluate_compaction(50_000_000, 12.0, target_bundle_mb=64.0)
        self.assertGreater(out["put_reduction_ratio"], 4000.0)
        self.assertGreater(out["request_and_monitoring_savings_usd"], 300.0)

    def test_compaction_rejects_nonpositive(self) -> None:
        with self.assertRaises(ValueError):
            SmallObjectCompactionPlanner().evaluate_compaction(0, 10.0)


for _idx, (_stb, _etb) in enumerate([(50.0, 40.0), (120.0, 90.0), (400.0, 300.0), (800.0, 500.0)], start=1):
    def _mk_tco_case(stb: float = _stb, etb: float = _etb):
        def _t(self: unittest.TestCase) -> None:
            prof = StorageWorkloadProfile(stb, etb, 30.0, 200.0, small_object_pct=30.0, incomplete_mpu_tb=5.0)
            res = ObjectStorageTcoCalculator().compare_architectures(prof)
            self.assertGreater(res["savings_pct"], 55.0)
        return _t
    setattr(TestTcoAndCompactionEngine, f"test_tco_matrix_{_idx:02d}", _mk_tco_case())


class TestAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "egress_tb_daily_spike_pct": 3.5,
            "cache_hit_ratio_drop_pct": 0.4,
            "incomplete_mpu_gb": 12.0,
            "small_object_ratio_pct": 6.0,
            "list_requests_per_min": 180,
            "kms_unbucketed_pct": 0.0,
            "noncurrent_version_waste_tb": 0.3,
        }

    def test_attestation_and_credential_blocker(self) -> None:
        led = StorageAttestationLedger("storage_finops_hmac_secret_2027")
        led.append("finops-ci", "lifecycle_apply", {"buckets": 42})
        led.append("gate", "verify", {"tests": 624})
        self.assertTrue(led.verify_chain())
        with self.assertRaises(StorageFinopsSecurityError):
            led.append("ci", "oops", {"key": "AKIAIOSFODNN7EXAMPLE"})
        self.assertTrue(contains_sensitive_storage_credential("cf_r2_1234567890abcdefghij1234"))

    def test_healthy_gate_approves(self) -> None:
        res = StorageFinopsReleaseGate().evaluate(build_hardened_storage_finops_policy(), self.healthy_tel, 68.4)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = StorageDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

# 10 error rules x 2 egress tiers x 21 drift pairs -> 420 -> slice 434 with 11 rules = 434 -> total 624 tests!
ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
for _idx, (_rid, _etb, (_sa, _sb)) in enumerate(
    itertools.islice(
        itertools.product(ERROR_RULES, [120.0, 450.0, 900.0], DRIFT_PAIRS),
        435,
    ),
    start=1,
):
    def _mk_stress(rid: str = _rid, etb: float = _etb, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_storage_finops_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            tco = ObjectStorageTcoCalculator().compare_architectures(
                StorageWorkloadProfile(200.0, etb, 40.0, 300.0, small_object_pct=35.0, incomplete_mpu_tb=8.0)
            )
            gate = StorageFinopsReleaseGate().evaluate(p, tel, tco["savings_pct"])
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
            self.assertGreater(tco["savings_pct"], 55.0)
        return _t
    setattr(TestAttestationDriftAndGate, f"test_integrated_storage_gate_stress_{_idx:03d}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
