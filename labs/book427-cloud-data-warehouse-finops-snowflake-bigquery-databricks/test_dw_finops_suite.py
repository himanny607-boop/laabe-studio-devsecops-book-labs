#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 427 Cloud Data Warehouse FinOps."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from dw_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    DwFinopsAttestationLedger,
    DwFinopsDriftMonitor,
    DwFinopsReleaseGate,
    DwFinopsSecurityError,
    build_healthy_telemetry,
    contains_sensitive_dw_secret,
)
from dw_finops_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_dw_finops_policy,
    build_hardened_dw_policy,
    clone_and_mutate,
    export_dw_finops_sarif,
)
from warehouse_cost_attribution_engine import (
    DataWarehouseChargebackLedger,
    StorageLifecycleAndPartitionGuard,
    WarehouseCreditAndSlotOptimizer,
)


class TestDwFinopsPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_dw_finops_policy(build_hardened_dw_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("DWFO003")
        sarif = export_dw_finops_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "DWFO003")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_dw_finops_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestDwFinopsPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_dw_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_dw_finops_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestDwFinopsPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestDwCostAndChargebackEngines(unittest.TestCase):
    def test_compute_optimizer_evaluates_multi_engine_savings(self) -> None:
        workloads = [
            {"engine": "snowflake", "baseline_monthly_usd": 18000.0, "optimized_cost_ratio": 0.55, "auto_suspend_sec": 45},
            {"engine": "bigquery", "baseline_monthly_usd": 14000.0, "optimized_cost_ratio": 0.58, "auto_suspend_sec": 45},
            {"engine": "databricks", "baseline_monthly_usd": 12000.0, "optimized_cost_ratio": 0.52, "auto_suspend_sec": 45},
        ]
        rep = WarehouseCreditAndSlotOptimizer().evaluate_compute_savings(workloads)
        self.assertTrue(rep["savings_target_met"])
        self.assertGreaterEqual(rep["savings_pct"], 40.0)
        self.assertEqual(rep["engines_covered"], ["bigquery", "databricks", "snowflake"])

    def test_compute_optimizer_rejects_empty_inputs(self) -> None:
        with self.assertRaises(ValueError):
            WarehouseCreditAndSlotOptimizer().evaluate_compute_savings([])

    def test_storage_lifecycle_and_partition_pruning(self) -> None:
        tables = [
            {"table_name": "fct_orders", "active_gb": 4200.0, "stale_time_travel_vacuum_gb": 980.0, "retention_days": 5, "partition_pruning_pct": 93.0},
            {"table_name": "fct_events", "active_gb": 8500.0, "stale_time_travel_vacuum_gb": 2100.0, "retention_days": 7, "partition_pruning_pct": 89.0},
        ]
        rep = StorageLifecycleAndPartitionGuard().evaluate_storage_and_pruning(tables)
        self.assertTrue(rep["storage_hygiene_met"])
        self.assertEqual(rep["reclaimable_bloat_gb"], 3080.0)

    def test_micro_cent_chargeback_zero_imbalance(self) -> None:
        shares = [
            {"team": "growth-bi", "units": 33.3},
            {"team": "ml-features", "units": 41.7},
            {"team": "finance-etl", "units": 25.0},
        ]
        res = DataWarehouseChargebackLedger().reconcile_chargeback(42785.43, shares)
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertEqual(res["allocated_micro_cents"], res["total_micro_cents"])


for _ratio in (0.45, 0.55, 0.65):
    for _cnt in (1, 2, 3, 4, 5):
        def _mk_wl(ratio: float = _ratio, cnt: int = _cnt):
            def _t(self: unittest.TestCase) -> None:
                engines = ("snowflake", "bigquery", "databricks")
                wls = [
                    {
                        "engine": engines[i % 3],
                        "baseline_monthly_usd": 5000.0 + i * 1000.0,
                        "optimized_cost_ratio": ratio,
                        "auto_suspend_sec": 45,
                    }
                    for i in range(cnt)
                ]
                rep = WarehouseCreditAndSlotOptimizer().evaluate_compute_savings(wls)
                self.assertEqual(rep["workloads_evaluated"], cnt)
                self.assertTrue(rep["savings_target_met"])
            return _t
        setattr(TestDwCostAndChargebackEngines, f"test_wl_ratio_{int(_ratio*100)}_cnt_{_cnt}", _mk_wl())


class TestDwLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = DwFinopsAttestationLedger("super-secret-dw-finops-hmac-2027")
        ledger.append("finops-bot", "apply_auto_suspend", {"warehouse": "ANALYTICS_WH", "suspend_sec": 45})
        ledger.append("cfo-office", "reconcile_bill", {"imbalance": 0, "savings_pct": 44.2})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["suspend_sec"] = 3600
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_secrets_and_databricks_pat(self) -> None:
        ledger = DwFinopsAttestationLedger("super-secret-dw-finops-hmac-2027")
        with self.assertRaises(DwFinopsSecurityError):
            ledger.append("finops-bot", "bad", {"token": "dapi" + "0123456789abcdef0123"})
        self.assertTrue(contains_sensitive_dw_secret("123-45-6789"))

    def test_healthy_gate_approves(self) -> None:
        res = DwFinopsReleaseGate().evaluate(build_hardened_dw_policy(), self.healthy_tel, 44.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_savings_blocks_gate(self) -> None:
        res = DwFinopsReleaseGate().evaluate(build_hardened_dw_policy(), self.healthy_tel, 18.0)
        self.assertFalse(res["approved"])
        self.assertIn("SAVINGS_PCT_BELOW_30", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = DwFinopsDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestDwLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [0.45, 0.80], DRIFT_PAIRS), 427))
for _idx, (_rid, _opt_ratio, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, opt_ratio: float = _opt_ratio, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_dw_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            sav = WarehouseCreditAndSlotOptimizer().evaluate_compute_savings(
                [{"engine": "snowflake", "baseline_monthly_usd": 10000.0, "optimized_cost_ratio": opt_ratio, "auto_suspend_sec": 45}]
            )["savings_pct"]
            gate = DwFinopsReleaseGate().evaluate(p, tel, sav)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestDwLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_r{int(_opt_ratio*100)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
