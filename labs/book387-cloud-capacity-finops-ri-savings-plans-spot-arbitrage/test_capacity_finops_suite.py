#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 387 Companion Lab (Lab #146) — 630 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from capacity_finops_attestation_ledger_and_gate import (
    CapacityFinOpsAttestationLedger,
    CapacityFinOpsDriftMonitor,
    CapacityFinOpsReleaseGate,
    CapacityFinOpsSecurityError,
    contains_sensitive_finops_secret,
)
from finops_capacity_policy_auditor import (
    RULE_CATALOG,
    audit_capacity_finops_policy,
    build_hardened_capacity_finops_policy,
)
from ri_savings_spot_arbitrage_engine import (
    CommitmentPortfolioOptimizer,
    HourlyComputeSample,
    IdleWasteReclaimer,
    SpotArbitragePlanner,
    UnsafeFinOpsCapacityError,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "FINCAP001": lambda p: p["commitment_portfolio"].__setitem__("compute_sp_coverage_pct", 15.0),
    "FINCAP002": lambda p: p["commitment_portfolio"].__setitem__("convertible_ri_cap_pct", 70.0),
    "FINCAP003": lambda p: p["commitment_portfolio"].__setitem__("commitment_utilization_floor_pct", 65.0),
    "FINCAP004": lambda p: p["commitment_portfolio"].__setitem__("max_three_year_lockin_pct", 80.0),
    "FINCAP005": lambda p: p["commitment_portfolio"].__setitem__("unused_ri_alert_hours", 240),
    "FINCAP006": lambda p: p["commitment_portfolio"].__setitem__("sp_hourly_commitment_headroom_pct", 0.5),
    "FINCAP007": lambda p: p["spot_arbitrage"].__setitem__("multi_az_pool_diversity_min", 1),
    "FINCAP008": lambda p: p["spot_arbitrage"].__setitem__("spot_to_ondemand_fallback_enabled", False),
    "FINCAP009": lambda p: p["spot_arbitrage"].__setitem__("rebalance_recommendation_drain_enabled", False),
    "FINCAP010": lambda p: p["spot_arbitrage"].__setitem__("stateful_workload_spot_blocked", False),
    "FINCAP011": lambda p: p["spot_arbitrage"].__setitem__("max_spot_cluster_share_pct", 98.0),
    "FINCAP012": lambda p: p["spot_arbitrage"].__setitem__("spot_savings_floor_pct", 15.0),
    "FINCAP013": lambda p: p["waste_and_governance"].__setitem__("unattached_ebs_ttl_hours", 720),
    "FINCAP014": lambda p: p["waste_and_governance"].__setitem__("idle_gpu_scale_to_zero_minutes", 360),
    "FINCAP015": lambda p: p["waste_and_governance"].__setitem__("mandatory_cost_allocation_tags", False),
    "FINCAP016": lambda p: p["waste_and_governance"].__setitem__("anomaly_daily_burn_spike_pct", 90.0),
    "FINCAP017": lambda p: p["waste_and_governance"].__setitem__("rightsizing_p95_cpu_target_pct", 20.0),
    "FINCAP018": lambda p: p["waste_and_governance"].__setitem__("chargeback_showback_weekly_enabled", False),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "sp_utilization_pct": lambda t: t.__setitem__("sp_utilization_pct", 74.0),
    "effective_savings_rate_pct": lambda t: t.__setitem__("effective_savings_rate_pct", 11.0),
    "spot_interruption_rate_pct": lambda t: t.__setitem__("spot_interruption_rate_pct", 19.0),
    "untagged_spend_pct": lambda t: t.__setitem__("untagged_spend_pct", 14.0),
    "orphan_ebs_gb": lambda t: t.__setitem__("orphan_ebs_gb", 2400.0),
    "idle_gpu_hours_daily": lambda t: t.__setitem__("idle_gpu_hours_daily", 36.0),
    "daily_burn_anomaly_pct": lambda t: t.__setitem__("daily_burn_anomaly_pct", 65.0),
}


class TestCapacityFinOpsPolicyAuditor(unittest.TestCase):
    def test_hardened_policy_passes_100_and_sarif_valid(self) -> None:
        res = audit_capacity_finops_policy(build_hardened_capacity_finops_policy())
        self.assertTrue(res["passed"])
        self.assertFalse(res["blocking_failed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["total_rules"], 18)
        self.assertEqual(res["sarif"]["version"], "2.1.0")
        self.assertEqual(res["sarif"]["runs"][0]["results"], [])

    def test_empty_policy_fails_all_18_rules(self) -> None:
        res = audit_capacity_finops_policy({})
        self.assertFalse(res["passed"])
        self.assertTrue(res["blocking_failed"])
        self.assertEqual(res["failed_rules"], 18)


for _rid, _lvl, _, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, lvl: str = _lvl):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_capacity_finops_policy()
            RULE_MUTATIONS[rid](p)
            res = audit_capacity_finops_policy(p)
            self.assertFalse(res["passed"])
            self.assertEqual(res["blocking_failed"], lvl == "error")
            self.assertEqual([f["rule_id"] for f in res["findings"]], [rid])
        return _t
    setattr(TestCapacityFinOpsPolicyAuditor, f"test_single_rule_failure_{_rid}", _mk_single())

for _a, _b in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(a: str = _a, b: str = _b):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_capacity_finops_policy()
            RULE_MUTATIONS[a](p)
            RULE_MUTATIONS[b](p)
            res = audit_capacity_finops_policy(p)
            self.assertEqual(res["failed_rules"], 2)
            self.assertEqual({f["rule_id"] for f in res["findings"]}, {a, b})
        return _t
    setattr(TestCapacityFinOpsPolicyAuditor, f"test_pair_rule_failure_{_a}_{_b}", _mk_pair())


class TestCommitmentSpotAndWasteEngine(unittest.TestCase):
    def test_commitment_optimizer_hits_high_utilization_and_esr(self) -> None:
        samples = [HourlyComputeSample(i, 100.0 + (i % 5) * 10.0) for i in range(24)]
        rep = CommitmentPortfolioOptimizer().optimize_commitment(samples, target_coverage_pct=68.0, sp_discount_rate=0.34, strict=True)
        self.assertGreaterEqual(rep["utilization_pct"], 90.0)
        self.assertGreaterEqual(rep["effective_savings_rate_pct"], 25.0)

    def test_over_commitment_blocked_in_strict_mode(self) -> None:
        samples = [HourlyComputeSample(i, 200.0 if i < 12 else 20.0) for i in range(24)]
        with self.assertRaises(UnsafeFinOpsCapacityError):
            CommitmentPortfolioOptimizer().optimize_commitment(samples, target_coverage_pct=96.0, sp_discount_rate=0.34, strict=True)

    def test_spot_arbitrage_resilience_and_stateful_block(self) -> None:
        pools = [
            {"instance_type": "c7i.xlarge", "az": "us-east-1a", "interruption_rate_pct": 3.0, "discount_pct": 62.0},
            {"instance_type": "c6i.xlarge", "az": "us-east-1b", "interruption_rate_pct": 4.0, "discount_pct": 58.0},
            {"instance_type": "m7i.xlarge", "az": "us-east-1c", "interruption_rate_pct": 2.5, "discount_pct": 60.0},
        ]
        ok = SpotArbitragePlanner().evaluate_fleet(pools, True, False, strict=True)
        self.assertTrue(ok["resilient"])
        self.assertEqual(ok["distinct_az_count"], 3)
        with self.assertRaises(UnsafeFinOpsCapacityError):
            SpotArbitragePlanner().evaluate_fleet(pools[:1], False, True, strict=True)

    def test_idle_waste_reclaimer_scores_clean_vs_wasteful(self) -> None:
        clean = IdleWasteReclaimer().calculate_reclamation(50.0, 10.0, 2000.0)
        self.assertTrue(clean["meets_efficiency_floor"])
        wasteful = IdleWasteReclaimer().calculate_reclamation(4000.0, 300.0, 10000.0)
        self.assertFalse(wasteful["meets_efficiency_floor"])
        self.assertGreater(wasteful["total_monthly_reclaimed_usd"], 4000.0)


for _cov in (55.0, 65.0, 75.0):
    for _disc in (0.28, 0.34, 0.42):
        def _mk_opt(c: float = _cov, d: float = _disc):
            def _t(self: unittest.TestCase) -> None:
                samples = [HourlyComputeSample(i, 120.0 + (i % 3) * 15.0) for i in range(24)]
                rep = CommitmentPortfolioOptimizer().optimize_commitment(samples, target_coverage_pct=c, sp_discount_rate=d, strict=True)
                self.assertGreaterEqual(rep["utilization_pct"], 90.0)
            return _t
        setattr(TestCommitmentSpotAndWasteEngine, f"test_commitment_grid_cov{int(_cov)}_disc{int(_disc*100)}", _mk_opt())


class TestFinOpsAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "sp_utilization_pct": 96.5,
            "effective_savings_rate_pct": 31.2,
            "spot_interruption_rate_pct": 1.8,
            "untagged_spend_pct": 0.4,
            "orphan_ebs_gb": 40.0,
            "idle_gpu_hours_daily": 0.5,
            "daily_burn_anomaly_pct": 4.2,
        }

    def test_ledger_chain_verifies_and_detects_tamper(self) -> None:
        ledger = CapacityFinOpsAttestationLedger("super-secret-finops-hmac-key-2027")
        ledger.append("finops-bot", "commit_compute_sp", {"hourly_usd": 42.5, "term": "1yr_no_upfront"})
        ledger.append("karpenter", "spot_rebalance_drain", {"az": "us-east-1b", "drained_pods": 18})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["details"]["hourly_usd"] = 999.0
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_raw_billing_credentials(self) -> None:
        ledger = CapacityFinOpsAttestationLedger("super-secret-finops-hmac-key-2027")
        with self.assertRaises(CapacityFinOpsSecurityError):
            ledger.append("ops", "bad_export", {"key": "cur_billing_secret_abc123456789"})
        self.assertTrue(contains_sensitive_finops_secret("AKIAIOSFODNN7EXAMPLE"))

    def test_healthy_gate_approves(self) -> None:
        res = CapacityFinOpsReleaseGate().evaluate(build_hardened_capacity_finops_policy(), self.healthy_tel, 98.5)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = CapacityFinOpsDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestFinOpsAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [40.0, 80.0], DRIFT_PAIRS), 424))
# 2 + 18 + 153 + 4 + 9 + 3 + 7 + 424 + 10 = 630 tests
for _idx, (_rid, _ebs, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, ebs: float = _ebs, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_capacity_finops_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            rec = IdleWasteReclaimer().calculate_reclamation(ebs, 10.0, 1000.0)
            gate = CapacityFinOpsReleaseGate().evaluate(p, tel, rec["capacity_efficiency_score_pct"])
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
        return _t
    setattr(TestFinOpsAttestationDriftAndGate, f"test_integrated_finops_gate_stress_{_idx:03d}", _mk_stress())

for _idx, _rid in enumerate(ERROR_RULES[:10], start=1):
    def _mk_low_eff(rid: str = _rid):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_capacity_finops_policy()
            RULE_MUTATIONS[rid](p)
            gate = CapacityFinOpsReleaseGate().evaluate(p, self.healthy_tel, 72.0)
            self.assertFalse(gate["approved"])
            self.assertIn("capacity_efficiency_below_95", gate["blocking_reasons"])
            self.assertIn(rid, gate["blocking_reasons"])
        return _t
    setattr(TestFinOpsAttestationDriftAndGate, f"test_low_efficiency_blocks_{_idx:02d}", _mk_low_eff())


if __name__ == "__main__":
    unittest.main()
