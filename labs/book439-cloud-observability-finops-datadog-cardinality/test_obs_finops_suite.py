#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 439 Cloud Observability FinOps."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from cardinality_and_log_finops_engine import (
    LogVolumeAndTraceSamplingOptimizer,
    MetricCardinalityAndSeriesPruner,
    ObsSpendChargebackAndBudgetLedger,
)
from obs_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    ObsFinOpsAttestationLedger,
    ObsFinOpsDriftMonitor,
    ObsFinOpsReleaseGate,
    ObsFinOpsSecurityError,
    build_healthy_telemetry,
    contains_sensitive_obs_secret,
)
from obs_finops_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_obs_finops_policy,
    build_hardened_obs_finops_policy,
    clone_and_mutate,
    export_obs_finops_sarif,
)


class TestObsFinOpsPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_obs_finops_policy(build_hardened_obs_finops_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("OBSF002")
        sarif = export_obs_finops_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "OBSF002")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_obs_finops_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestObsFinOpsPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_obs_finops_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_obs_finops_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestObsFinOpsPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestCardinalityLogAndChargeback(unittest.TestCase):
    def test_cardinality_pruner_computes_savings(self) -> None:
        metrics = [
            {"metric_name": "http_req_duration_ms", "raw_active_series": 18000, "post_drop_series": 320, "usd_per_100_series_month": 5.0},
            {"metric_name": "db_pool_wait_ms", "raw_active_series": 4000, "post_drop_series": 180, "usd_per_100_series_month": 5.0},
        ]
        rep = MetricCardinalityAndSeriesPruner().evaluate_cardinality(metrics)
        self.assertTrue(rep["cardinality_compliant"])
        self.assertGreaterEqual(rep["savings_pct"], 90.0)
        self.assertEqual(rep["offending_metrics"], [])

    def test_cardinality_pruner_rejects_empty_inputs(self) -> None:
        with self.assertRaises(ValueError):
            MetricCardinalityAndSeriesPruner().evaluate_cardinality([])

    def test_log_and_trace_ingest_optimizer(self) -> None:
        pipes = [
            {"pipeline_name": "edge-access-logs", "raw_daily_gb": 1200.0, "collector_drop_ratio": 0.68, "vendor_usd_per_gb": 1.85},
            {"pipeline_name": "checkout-apm-spans", "raw_daily_gb": 450.0, "collector_drop_ratio": 0.85, "vendor_usd_per_gb": 2.10},
        ]
        rep = LogVolumeAndTraceSamplingOptimizer().evaluate_ingest_reduction(pipes)
        self.assertTrue(rep["ingest_target_met"])
        self.assertGreaterEqual(rep["savings_pct"], 65.0)

    def test_micro_cent_obs_chargeback_zero_imbalance(self) -> None:
        svcs = [
            {"service": "checkout-api", "ingest_units": 420.5},
            {"service": "search-svc", "ingest_units": 310.0},
            {"service": "billing-worker", "ingest_units": 129.5},
        ]
        res = ObsSpendChargebackAndBudgetLedger().reconcile_obs_spend(94312.77, svcs)
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertEqual(res["allocated_micro_cents"], res["total_micro_cents"])


for _kept in (150, 280, 420):
    for _cnt in (1, 2, 3, 4, 5):
        def _mk_card(kept: int = _kept, cnt: int = _cnt):
            def _t(self: unittest.TestCase) -> None:
                metrics = [
                    {
                        "metric_name": f"svc_latency_m{i}",
                        "raw_active_series": 5000 + i * 500,
                        "post_drop_series": kept,
                        "usd_per_100_series_month": 5.0,
                    }
                    for i in range(cnt)
                ]
                rep = MetricCardinalityAndSeriesPruner().evaluate_cardinality(metrics)
                self.assertEqual(rep["metrics_audited"], cnt)
                self.assertTrue(rep["cardinality_compliant"])
            return _t
        setattr(TestCardinalityLogAndChargeback, f"test_card_kept_{_kept}_cnt_{_cnt}", _mk_card())


class TestObsLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = ObsFinOpsAttestationLedger("super-secret-obs-finops-hmac-key-2027")
        ledger.append("otel-bot", "enable_drop_rule", {"metric": "http_req", "series_cut": 17680})
        ledger.append("sre-lead", "cap_apm_retention", {"indexed_pct": 12.0})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["series_cut"] = 0
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_ddapi_token_and_ssn(self) -> None:
        ledger = ObsFinOpsAttestationLedger("super-secret-obs-finops-hmac-key-2027")
        with self.assertRaises(ObsFinOpsSecurityError):
            ledger.append("otel-bot", "bad", {"key": "ddapi_" + "AbCdEf0123456789GhIjKl"})
        self.assertTrue(contains_sensitive_obs_secret("123-45-6789"))

    def test_healthy_gate_approves(self) -> None:
        res = ObsFinOpsReleaseGate().evaluate(build_hardened_obs_finops_policy(), self.healthy_tel, 64.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_savings_blocks_gate(self) -> None:
        res = ObsFinOpsReleaseGate().evaluate(build_hardened_obs_finops_policy(), self.healthy_tel, 12.0)
        self.assertFalse(res["approved"])
        self.assertIn("SAVINGS_PCT_BELOW_30", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = ObsFinOpsDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestObsLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [300, 4800], DRIFT_PAIRS), 427))
for _idx, (_rid, _kept, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, kept: int = _kept, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_obs_finops_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            sav = MetricCardinalityAndSeriesPruner().evaluate_cardinality(
                [{"metric_name": "core_lat", "raw_active_series": 5000, "post_drop_series": kept, "usd_per_100_series_month": 5.0}]
            )["savings_pct"]
            gate = ObsFinOpsReleaseGate().evaluate(p, tel, sav)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestObsLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_k{_kept}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
