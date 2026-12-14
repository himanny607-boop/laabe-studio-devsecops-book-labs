#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 391 Companion Lab (Lab #148) — 630 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from egress_attestation_ledger_and_gate import (
    EgressAttestationLedger,
    EgressDriftMonitor,
    EgressFinOpsReleaseGate,
    EgressFinOpsSecurityError,
    contains_sensitive_egress_secret,
)
from egress_nat_optimizer_engine import (
    CdnOriginEgressReducer,
    CrossAzAffinityPlanner,
    HourlyEgressSample,
    NatGatewayOffloadAnalyzer,
    UnsafeEgressFinOpsError,
)
from egress_nat_policy_auditor import (
    RULE_CATALOG,
    audit_egress_nat_policy,
    build_hardened_egress_nat_policy,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "EGRESS001": lambda p: p["vpc_and_nat_offload"].__setitem__("vpc_gateway_endpoints_s3_ddb", False),
    "EGRESS002": lambda p: p["vpc_and_nat_offload"].__setitem__("privatelink_high_volume_apis_enabled", False),
    "EGRESS003": lambda p: p["vpc_and_nat_offload"].__setitem__("nat_gateway_traffic_share_pct", 42.0),
    "EGRESS004": lambda p: p["vpc_and_nat_offload"].__setitem__("ipv6_egress_only_igw_enabled", False),
    "EGRESS005": lambda p: p["vpc_and_nat_offload"].__setitem__("internal_subnet_public_egress_blocked", False),
    "EGRESS006": lambda p: p["vpc_and_nat_offload"].__setitem__("registry_pull_through_cache_enabled", False),
    "EGRESS007": lambda p: p["cross_az_and_cdn"].__setitem__("az_local_traffic_affinity_pct", 52.0),
    "EGRESS008": lambda p: p["cross_az_and_cdn"].__setitem__("cdn_origin_shield_enabled", False),
    "EGRESS009": lambda p: p["cross_az_and_cdn"].__setitem__("cdn_cache_hit_ratio_pct", 60.0),
    "EGRESS010": lambda p: p["cross_az_and_cdn"].__setitem__("payload_compression_enabled", False),
    "EGRESS011": lambda p: p["cross_az_and_cdn"].__setitem__("cross_region_replication_share_pct", 28.0),
    "EGRESS012": lambda p: p["cross_az_and_cdn"].__setitem__("cross_az_fanout_compression_enabled", False),
    "EGRESS013": lambda p: p["governance_and_budget"].__setitem__("egress_flow_logs_enabled", False),
    "EGRESS014": lambda p: p["governance_and_budget"].__setitem__("nat_monthly_budget_pct_cap", 26.0),
    "EGRESS015": lambda p: p["governance_and_budget"].__setitem__("direct_vpc_peering_high_volume", False),
    "EGRESS016": lambda p: p["governance_and_budget"].__setitem__("mandatory_egress_cost_tags", False),
    "EGRESS017": lambda p: p["governance_and_budget"].__setitem__("egress_daily_anomaly_threshold_pct", 55.0),
    "EGRESS018": lambda p: p["governance_and_budget"].__setitem__("egress_weekly_showback_enabled", False),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "az_local_affinity_pct": lambda t: t.__setitem__("az_local_affinity_pct", 61.0),
    "cdn_cache_hit_ratio_pct": lambda t: t.__setitem__("cdn_cache_hit_ratio_pct", 64.0),
    "nat_gateway_share_pct": lambda t: t.__setitem__("nat_gateway_share_pct", 38.0),
    "cross_region_transfer_pct": lambda t: t.__setitem__("cross_region_transfer_pct", 22.0),
    "untagged_egress_spend_pct": lambda t: t.__setitem__("untagged_egress_spend_pct", 9.5),
    "nat_monthly_budget_pct": lambda t: t.__setitem__("nat_monthly_budget_pct", 24.0),
    "daily_egress_anomaly_pct": lambda t: t.__setitem__("daily_egress_anomaly_pct", 65.0),
}


class TestEgressNatPolicyAuditor(unittest.TestCase):
    def test_hardened_baseline_passes_all_18_rules_and_sarif(self) -> None:
        rep = audit_egress_nat_policy(build_hardened_egress_nat_policy())
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["score"], 100.0)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["tool"]["driver"]["rules"]), 18)

    def test_empty_policy_triggers_all_18_rules(self) -> None:
        rep = audit_egress_nat_policy({})
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["error_count"] + rep["warning_count"], 18)


for _rid, _mut in RULE_MUTATIONS.items():
    def _mk_single(rid: str = _rid, mut: Callable[[Dict[str, Any]], None] = _mut):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_egress_nat_policy()
            mut(p)
            rep = audit_egress_nat_policy(p)
            self.assertFalse(rep["passed"])
            self.assertIn(rid, {f["rule_id"] for f in rep["findings"]})
        return _t
    setattr(TestEgressNatPolicyAuditor, f"test_single_rule_{_rid}", _mk_single())

for _ra, _rb in itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2):
    def _mk_pair(ra: str = _ra, rb: str = _rb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_egress_nat_policy()
            RULE_MUTATIONS[ra](p)
            RULE_MUTATIONS[rb](p)
            rep = audit_egress_nat_policy(p)
            ids = {f["rule_id"] for f in rep["findings"]}
            self.assertIn(ra, ids)
            self.assertIn(rb, ids)
        return _t
    setattr(TestEgressNatPolicyAuditor, f"test_pair_{_ra}_{_rb}", _mk_pair())


class TestEgressNatOptimizerEngines(unittest.TestCase):
    def test_nat_offload_achieves_over_70_pct_savings(self) -> None:
        samples = [HourlyEgressSample(i, 60.0, 25.0, 10.0) for i in range(24)]
        rep = NatGatewayOffloadAnalyzer().analyze_offload(samples, True, True, 90.0, strict=True)
        self.assertGreaterEqual(rep["savings_pct"], 70.0)
        self.assertLessEqual(rep["nat_share_pct"], 15.0)

    def test_nat_offload_rejects_low_savings_when_strict(self) -> None:
        samples = [HourlyEgressSample(0, 10.0, 10.0, 80.0)]
        with self.assertRaises(UnsafeEgressFinOpsError):
            NatGatewayOffloadAnalyzer().analyze_offload(samples, True, True, 85.0, strict=True)

    def test_cross_az_affinity_planner_cuts_transfer_costs(self) -> None:
        rep = CrossAzAffinityPlanner().plan(10000.0, 35.0, 92.0, compression_ratio=0.45, strict=True)
        self.assertGreaterEqual(rep["reduction_pct"], 90.0)
        self.assertGreater(rep["monthly_savings_usd"], 100.0)
        with self.assertRaises(UnsafeEgressFinOpsError):
            CrossAzAffinityPlanner().plan(10000.0, 35.0, 65.0, strict=True)

    def test_cdn_origin_egress_reducer_scoring(self) -> None:
        lean = CdnOriginEgressReducer().evaluate_egress(50000.0, 94.0, 40.0)
        self.assertTrue(lean["meets_efficiency_floor"])
        self.assertGreaterEqual(lean["egress_savings_pct"], 70.0)
        wasteful = CdnOriginEgressReducer().evaluate_egress(50000.0, 35.0, 0.0)
        self.assertFalse(wasteful["meets_efficiency_floor"])


for _s3 in (55.0, 75.0, 95.0):
    for _hit in (82.0, 90.0, 96.0):
        def _mk_opt(s3: float = _s3, hit: float = _hit):
            def _t(self: unittest.TestCase) -> None:
                samples = [HourlyEgressSample(i, s3, 25.0, 8.0) for i in range(12)]
                rep = NatGatewayOffloadAnalyzer().analyze_offload(samples, True, True, hit, strict=True)
                self.assertGreaterEqual(rep["savings_pct"], 60.0)
            return _t
        setattr(TestEgressNatOptimizerEngines, f"test_nat_grid_s3{int(_s3)}_hit{int(_hit)}", _mk_opt())


class TestEgressAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "az_local_affinity_pct": 92.0,
            "cdn_cache_hit_ratio_pct": 94.0,
            "nat_gateway_share_pct": 9.0,
            "cross_region_transfer_pct": 5.5,
            "untagged_egress_spend_pct": 0.4,
            "nat_monthly_budget_pct": 7.5,
            "daily_egress_anomaly_pct": 4.0,
        }

    def test_ledger_chain_verifies_and_detects_tamper(self) -> None:
        ledger = EgressAttestationLedger("super-secret-egress-hmac-key-2027")
        ledger.append("netops-bot", "attach_s3_gw_endpoint", {"vpc": "vpc-prod-01", "saved_pct": 74.2})
        ledger.append("cdn-ops", "enable_origin_shield", {"pop": "iad", "hit_ratio": 94.1})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["details"]["saved_pct"] = 10.0
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_raw_cdn_and_aws_keys(self) -> None:
        ledger = EgressAttestationLedger("super-secret-egress-hmac-key-2027")
        with self.assertRaises(EgressFinOpsSecurityError):
            ledger.append("ops", "bad_export", {"token": "cf_api_token_abc123456789"})
        self.assertTrue(contains_sensitive_egress_secret("AKIAIOSFODNN7EXAMPLE"))

    def test_healthy_gate_approves(self) -> None:
        res = EgressFinOpsReleaseGate().evaluate(build_hardened_egress_nat_policy(), self.healthy_tel, 96.5)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = EgressDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestEgressAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# len(ERROR_RULES) == 12; 12 * 2 * 21 = 504 -> islice 424 for exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [91.0, 95.0], DRIFT_PAIRS), 424))
# 2 + 18 + 153 + 4 + 9 + 3 + 7 + 424 + 10 = 630 tests
for _idx, (_rid, _hit, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, hit: float = _hit, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_egress_nat_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            cdn = CdnOriginEgressReducer().evaluate_egress(20000.0, hit, 35.0)
            gate = EgressFinOpsReleaseGate().evaluate(p, tel, cdn["egress_efficiency_score_pct"])
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
        return _t
    setattr(TestEgressAttestationDriftAndGate, f"test_integrated_egress_gate_stress_{_idx:03d}", _mk_stress())

for _idx, _rid in enumerate(ERROR_RULES[:10], start=1):
    def _mk_low_eff(rid: str = _rid):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_egress_nat_policy()
            RULE_MUTATIONS[rid](p)
            gate = EgressFinOpsReleaseGate().evaluate(p, self.healthy_tel, 64.0)
            self.assertFalse(gate["approved"])
            self.assertIn("egress_efficiency_below_88", gate["blocking_reasons"])
            self.assertIn(rid, gate["blocking_reasons"])
        return _t
    setattr(TestEgressAttestationDriftAndGate, f"test_low_efficiency_blocks_{_idx:02d}", _mk_low_eff())


if __name__ == "__main__":
    unittest.main()
