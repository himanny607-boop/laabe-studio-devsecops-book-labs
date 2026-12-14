#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 348 Companion Lab (Lab #127) -- Comprehensive 502-Test Offline Unit Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only).
"""
from __future__ import annotations

import itertools
import unittest
from typing import Any, Callable, Dict, List

from db_finops_policy_auditor import (
    REQUIRED_FINOPS_TAGS,
    RULE_CATALOG,
    audit_db_finops_policy,
    build_hardened_reference_policy,
    clone_policy,
)
from postgres_rds_cost_optimizer import (
    PostgresPlanAndIndexAnalyzer,
    RDSRightsizingAdvisor,
)
from snowflake_finops_and_budget_governor import (
    FinOpsSavingsLedger,
    QueryCostBudgetGate,
    SnowflakeCreditEstimator,
    WAREHOUSE_CREDITS_PER_HOUR,
)


def _mut_dbfn001(p: Dict[str, Any]) -> None:
    p["postgresql"]["max_dead_tuple_pct"] = 28.5


def _mut_dbfn002(p: Dict[str, Any]) -> None:
    p["postgresql"]["unused_index_count"] = 4


def _mut_dbfn003(p: Dict[str, Any]) -> None:
    p["postgresql"]["max_xid_age_pct"] = 74.0


def _mut_dbfn004(p: Dict[str, Any]) -> None:
    p["postgresql"]["temp_spill_mb_per_hour"] = 2048.0


def _mut_dbfn005(p: Dict[str, Any]) -> None:
    p["postgresql"]["connection_pooler_enabled"] = False


def _mut_dbfn006(p: Dict[str, Any]) -> None:
    p["aws_rds"]["storage_type"] = "gp2"


def _mut_dbfn007(p: Dict[str, Any]) -> None:
    p["aws_rds"]["p95_cpu_pct"] = 8.5


def _mut_dbfn008(p: Dict[str, Any]) -> None:
    p["aws_rds"]["ri_coverage_pct"] = 35.0


def _mut_dbfn009(p: Dict[str, Any]) -> None:
    p["aws_rds"]["nonprod_multiaz_count"] = 2


def _mut_dbfn010(p: Dict[str, Any]) -> None:
    p["aws_rds"]["cross_az_egress_pct"] = 26.0


def _mut_dbfn011(p: Dict[str, Any]) -> None:
    p["snowflake"]["warehouses"][0]["auto_suspend_seconds"] = 600


def _mut_dbfn012(p: Dict[str, Any]) -> None:
    p["snowflake"]["warehouses"][0]["idle_credit_pct"] = 34.0


def _mut_dbfn013(p: Dict[str, Any]) -> None:
    p["snowflake"]["warehouses"][0]["resource_monitor_attached"] = False


def _mut_dbfn014(p: Dict[str, Any]) -> None:
    p["snowflake"]["warehouses"][0]["statement_timeout_seconds"] = 3600


def _mut_dbfn015(p: Dict[str, Any]) -> None:
    p["snowflake"]["avg_partition_pruning_ratio"] = 0.35


def _mut_dbfn016(p: Dict[str, Any]) -> None:
    p["snowflake"]["staging_tables_transient"] = False


def _mut_dbfn017(p: Dict[str, Any]) -> None:
    p["finops_governance"]["tags"]["cost_center"] = ""


def _mut_dbfn018(p: Dict[str, Any]) -> None:
    p["finops_governance"]["ci_query_cost_gate_enabled"] = False


MUTATORS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "DBFN001": _mut_dbfn001,
    "DBFN002": _mut_dbfn002,
    "DBFN003": _mut_dbfn003,
    "DBFN004": _mut_dbfn004,
    "DBFN005": _mut_dbfn005,
    "DBFN006": _mut_dbfn006,
    "DBFN007": _mut_dbfn007,
    "DBFN008": _mut_dbfn008,
    "DBFN009": _mut_dbfn009,
    "DBFN010": _mut_dbfn010,
    "DBFN011": _mut_dbfn011,
    "DBFN012": _mut_dbfn012,
    "DBFN013": _mut_dbfn013,
    "DBFN014": _mut_dbfn014,
    "DBFN015": _mut_dbfn015,
    "DBFN016": _mut_dbfn016,
    "DBFN017": _mut_dbfn017,
    "DBFN018": _mut_dbfn018,
}


class TestCloudDBFinOpsCore(unittest.TestCase):
    def test_baseline_policy_passes_all_18_rules(self) -> None:
        rep = audit_db_finops_policy(build_hardened_reference_policy())
        self.assertTrue(rep.compliant)
        self.assertEqual(rep.score, 100)
        self.assertEqual(len(rep.passed_rules), 18)
        self.assertEqual(len(rep.findings), 0)

    def test_baseline_sarif_valid(self) -> None:
        sarif = audit_db_finops_policy(build_hardened_reference_policy()).to_sarif()
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_all_18_mutated_yields_18_findings_zero_score(self) -> None:
        p = build_hardened_reference_policy()
        for fn in MUTATORS.values():
            fn(p)
        rep = audit_db_finops_policy(p)
        self.assertFalse(rep.compliant)
        self.assertEqual(len(rep.findings), 18)
        self.assertEqual(rep.score, 0)

    def test_report_dict_contract(self) -> None:
        d = audit_db_finops_policy(build_hardened_reference_policy()).to_dict()
        for k in ("environment_id", "compliant", "score", "finding_count", "passed_count", "findings", "passed_rules"):
            self.assertIn(k, d)

    def test_pg_redundant_and_unused_index_detector(self) -> None:
        analyzer = PostgresPlanAndIndexAnalyzer()
        recs = analyzer.detect_redundant_and_unused_indexes([
            {"name": "orders_pkey", "table": "orders", "columns": ["id"], "is_primary": True, "idx_scan": 0, "size_gb": 2.0},
            {"name": "idx_orders_unused", "table": "orders", "columns": ["notes"], "idx_scan": 0, "size_gb": 5.5},
            {"name": "idx_orders_cust", "table": "orders", "columns": ["customer_id"], "idx_scan": 2500, "size_gb": 3.2},
            {"name": "idx_orders_cust_dt", "table": "orders", "columns": ["customer_id", "created_at"], "idx_scan": 9900, "size_gb": 4.8},
        ])
        names = {r.index_name for r in recs}
        self.assertIn("idx_orders_unused", names)
        self.assertIn("idx_orders_cust", names)
        self.assertNotIn("orders_pkey", names)
        self.assertNotIn("idx_orders_cust_dt", names)

    def test_pg_explain_plan_optimized_index_scan(self) -> None:
        analyzer = PostgresPlanAndIndexAnalyzer()
        res = analyzer.analyze_explain_plan({
            "Node Type": "Index Scan",
            "Relation Name": "orders",
            "Plan Rows": 120,
            "Total Cost": 48.25,
        })
        self.assertTrue(res["optimized"])
        self.assertEqual(res["issue_count"], 0)

    def test_pg_explain_plan_detects_seq_scan_sort_hash_nested_loop(self) -> None:
        analyzer = PostgresPlanAndIndexAnalyzer()
        res = analyzer.analyze_explain_plan({
            "Node Type": "Nested Loop",
            "Plan Rows": 250_000,
            "Total Cost": 120_000.0,
            "Plans": [
                {"Node Type": "Seq Scan", "Relation Name": "events", "Plan Rows": 900_000},
                {"Node Type": "Sort", "Sort Space Type": "Disk", "Sort Space Used": 88400},
                {"Node Type": "Hash", "Hash Batches": 8},
            ],
        })
        self.assertFalse(res["optimized"])
        self.assertEqual(res["issue_count"], 4)

    def test_rds_advisor_rejects_invalid_hourly_and_ri_term(self) -> None:
        adv = RDSRightsizingAdvisor()
        with self.assertRaises(ValueError):
            adv.compute_optimization_plan(0.0, 40.0, True, True, True, 1)
        with self.assertRaises(ValueError):
            adv.compute_optimization_plan(1.0, 40.0, True, True, True, 5)

    def test_snowflake_estimator_rejects_invalid_size(self) -> None:
        est = SnowflakeCreditEstimator()
        with self.assertRaises(ValueError):
            est.warehouse_monthly_cost("MEGA", 4.0, 1.0)
        with self.assertRaises(ValueError):
            est.auto_suspend_savings("MEGA", 600, 60, 10)

    def test_savings_ledger_chain_and_tamper_detection(self) -> None:
        led = FinOpsSavingsLedger("finops-hmac-signing-key-2027")
        led.record_optimization("RDS", "gp2_to_gp3", 420.50, "sre", "2027-01-10T00:00:00Z")
        led.record_optimization("Snowflake", "auto_suspend_60s", 1180.00, "data", "2027-01-11T00:00:00Z")
        self.assertEqual(led.total_annualized_savings_usd(), 19206.0)
        ok, reason = led.verify_chain()
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")
        led.entries[0]["monthly_savings_usd"] = 9999.0
        ok2, reason2 = led.verify_chain()
        self.assertFalse(ok2)
        self.assertIn("hmac_mismatch", reason2)

    def test_savings_ledger_rejects_short_key_and_negative_savings(self) -> None:
        with self.assertRaises(ValueError):
            FinOpsSavingsLedger("short")
        led = FinOpsSavingsLedger("finops-hmac-signing-key-2027")
        with self.assertRaises(ValueError):
            led.record_optimization("RDS", "bad", -10.0, "sre", "2027-01-10T00:00:00Z")

    def test_query_gate_allows_clean_pruned_query(self) -> None:
        gate = QueryCostBudgetGate()
        dec = gate.evaluate_query(
            "SELECT customer_id, SUM(amount) FROM fact_orders WHERE order_date = '2027-01-10' GROUP BY 1",
            estimated_scan_gb=18.0,
            pruning_ratio=0.92,
            warehouse_size="SMALL",
            estimated_runtime_seconds=20.0,
        )
        self.assertTrue(dec.allowed)
        self.assertEqual(dec.violations, ())


class TestSingleRuleMutations(unittest.TestCase):
    pass


class TestPairwiseRuleCombinations(unittest.TestCase):
    pass


class TestSarifAndEdgeCases(unittest.TestCase):
    pass


class TestPostgresAndRDSOptimizerMatrix(unittest.TestCase):
    pass


class TestSnowflakeFinOpsMatrix(unittest.TestCase):
    pass


class TestQueryGateAndLedgerMatrix(unittest.TestCase):
    pass


# 18 single-rule mutation + 18 SARIF export = 36 tests
for _rid in sorted(RULE_CATALOG.keys()):
    def _make_single(rid: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            p = build_hardened_reference_policy()
            MUTATORS[rid](p)
            rep = audit_db_finops_policy(p)
            self.assertFalse(rep.compliant)
            self.assertIn(rid, [f.rule_id for f in rep.findings])
            self.assertNotIn(rid, rep.passed_rules)
            self.assertLess(rep.score, 100)
        return _test
    setattr(TestSingleRuleMutations, f"test_single_{_rid.lower()}", _make_single(_rid))

    def _make_sarif(rid: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            p = build_hardened_reference_policy()
            MUTATORS[rid](p)
            sarif = audit_db_finops_policy(p).to_sarif()
            results = sarif["runs"][0]["results"]
            self.assertTrue(any(r["ruleId"] == rid for r in results))
            for r in results:
                self.assertIn("platform", r["properties"])
                self.assertIn("severity", r["properties"])
        return _test
    setattr(TestSarifAndEdgeCases, f"test_sarif_{_rid.lower()}", _make_sarif(_rid))

# 153 pairwise combinations C(18, 2)
for _r1, _r2 in itertools.combinations(sorted(RULE_CATALOG.keys()), 2):
    def _make_pair(r1: str, r2: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            p = build_hardened_reference_policy()
            MUTATORS[r1](p)
            MUTATORS[r2](p)
            rep = audit_db_finops_policy(p)
            found = {f.rule_id for f in rep.findings}
            self.assertIn(r1, found)
            self.assertIn(r2, found)
            self.assertGreaterEqual(len(found), 2)
        return _test
    setattr(TestPairwiseRuleCombinations, f"test_pair_{_r1.lower()}_{_r2.lower()}", _make_pair(_r1, _r2))

# Secondary edge-case mutations (16 tests): duplicate index, stale snapshot, remote spill, clustering depth, tags, etc.
_SECONDARY_MUTATIONS: List[tuple[str, str, Callable[[Dict[str, Any]], None]]] = [
    ("dup_idx", "DBFN002", lambda p: p["postgresql"].__setitem__("duplicate_index_count", 2)),
    ("autovac_off", "DBFN003", lambda p: p["postgresql"].__setitem__("autovacuum_enabled", False)),
    ("cost_limit_low", "DBFN003", lambda p: p["postgresql"].__setitem__("autovacuum_cost_limit", 200)),
    ("idle_conn_high", "DBFN005", lambda p: p["postgresql"].__setitem__("idle_connection_pct", 42.0)),
    ("storage_io1", "DBFN006", lambda p: p["aws_rds"].__setitem__("storage_type", "io1")),
    ("iops_underused", "DBFN007", lambda p: p["aws_rds"].__setitem__("provisioned_iops_utilization_pct", 10.0)),
    ("non_graviton", "DBFN008", lambda p: p["aws_rds"].__setitem__("is_graviton", False)),
    ("stale_snap", "DBFN009", lambda p: p["aws_rds"].__setitem__("stale_manual_snapshots_over_30d", 5)),
    ("no_vpc_ep", "DBFN010", lambda p: p["aws_rds"].__setitem__("vpc_endpoints_enabled", False)),
    ("no_autoresume", "DBFN011", lambda p: p["snowflake"]["warehouses"][1].__setitem__("auto_resume", False)),
    ("remote_spill", "DBFN012", lambda p: p["snowflake"]["warehouses"][1].__setitem__("remote_spill_pct", 14.0)),
    ("rm_notify_high", "DBFN013", lambda p: p["snowflake"]["warehouses"][0].__setitem__("notify_pct", 90)),
    ("queue_timeout", "DBFN014", lambda p: p["snowflake"]["warehouses"][0].__setitem__("queued_timeout_seconds", 900)),
    ("cluster_depth", "DBFN015", lambda p: p["snowflake"].__setitem__("max_clustering_depth", 9.5)),
    ("tt_days_high", "DBFN016", lambda p: p["snowflake"].__setitem__("staging_time_travel_days", 14)),
    ("anomaly_high", "DBFN018", lambda p: p["finops_governance"].__setitem__("daily_anomaly_threshold_pct", 50.0)),
]
for _name, _exp_rule, _mfn in _SECONDARY_MUTATIONS:
    def _make_sec(exp_rule: str, mfn: Callable[[Dict[str, Any]], None]) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            p = build_hardened_reference_policy()
            mfn(p)
            rep = audit_db_finops_policy(p)
            self.assertIn(exp_rule, [f.rule_id for f in rep.findings])
        return _test
    setattr(TestSarifAndEdgeCases, f"test_secondary_{_name}", _make_sec(_exp_rule, _mfn))

# Missing FinOps tags individually (4 tests)
for _tag in sorted(REQUIRED_FINOPS_TAGS):
    def _make_tag(t: str) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            p = build_hardened_reference_policy()
            del p["finops_governance"]["tags"][t]
            rep = audit_db_finops_policy(p)
            self.assertIn("DBFN017", [f.rule_id for f in rep.findings])
        return _test
    setattr(TestSarifAndEdgeCases, f"test_missing_tag_{_tag}", _make_tag(_tag))

# PostgreSQL bloat reclaim matrix (25 tests: 5 table sizes x 5 dead tuple percentages)
for _s_idx, _size_gb in enumerate([50.0, 200.0, 500.0, 1200.0, 4000.0]):
    for _d_idx, _dead_pct in enumerate([3.0, 10.0, 25.0, 45.0, 70.0]):
        def _make_bloat(sz: float, dp: float) -> Callable[[unittest.TestCase], None]:
            def _test(self: unittest.TestCase) -> None:
                reclaim = PostgresPlanAndIndexAnalyzer().estimate_bloat_reclaim_gb(sz, dp)
                if dp <= 5.0:
                    self.assertEqual(reclaim, 0.0)
                else:
                    self.assertGreater(reclaim, 0.0)
                    self.assertLess(reclaim, sz)
            return _test
        setattr(TestPostgresAndRDSOptimizerMatrix, f"test_bloat_reclaim_{_s_idx}_{_d_idx}", _make_bloat(_size_gb, _dead_pct))

# RDS gp2->gp3 storage savings matrix (24 tests: 6 sizes x 4 IOPS levels)
for _g_idx, _gb in enumerate([200.0, 500.0, 1000.0, 2000.0, 5000.0, 10000.0]):
    for _i_idx, _iops in enumerate([3000, 4000, 6000, 12000]):
        def _make_gp3(gb: float, iops: int) -> Callable[[unittest.TestCase], None]:
            def _test(self: unittest.TestCase) -> None:
                res = RDSRightsizingAdvisor().gp2_to_gp3_monthly_savings(gb, iops)
                self.assertAlmostEqual(res["annual_savings_usd"], round(res["monthly_savings_usd"] * 12.0, 2), places=2)
                if iops <= 3000:
                    self.assertGreater(res["monthly_savings_usd"], 0.0)
            return _test
        setattr(TestPostgresAndRDSOptimizerMatrix, f"test_rds_gp2_gp3_{_g_idx}_{_i_idx}", _make_gp3(_gb, _iops))

# RDS compute optimization matrix: 3 CPU x 2 graviton x 2 multiAZ x 2 prod x 3 RI = 72 tests
_rcnt = 0
for _cpu in (12.0, 28.0, 55.0):
    for _grav in (False, True):
        for _maz in (False, True):
            for _prod in (False, True):
                for _ri in (0, 1, 3):
                    _rcnt += 1
                    def _make_rds_opt(cpu: float, grav: bool, maz: bool, prod: bool, ri: int) -> Callable[[unittest.TestCase], None]:
                        def _test(self: unittest.TestCase) -> None:
                            res = RDSRightsizingAdvisor().compute_optimization_plan(1.25, cpu, grav, maz, prod, ri)
                            self.assertGreaterEqual(res["baseline_monthly_usd"], res["optimized_monthly_usd"])
                            self.assertGreaterEqual(res["savings_pct"], 0.0)
                            if not grav:
                                self.assertIn("migrate_to_graviton_arm64", res["actions"])
                            if maz and not prod:
                                self.assertIn("disable_nonprod_multiaz", res["actions"])
                            if ri > 0:
                                self.assertIn(f"apply_{ri}yr_reserved_instance", res["actions"])
                        return _test
                    setattr(TestPostgresAndRDSOptimizerMatrix, f"test_rds_compute_opt_{_rcnt:03d}", _make_rds_opt(_cpu, _grav, _maz, _prod, _ri))

# Snowflake warehouse sizing & auto-suspend savings matrix: 8 sizes x 4 suspend deltas = 32 tests
for _wh_size in sorted(WAREHOUSE_CREDITS_PER_HOUR.keys()):
    for _s_idx, (_cur_s, _tgt_s) in enumerate([(600, 60), (300, 60), (180, 30), (60, 60)]):
        def _make_sf_wh(wh: str, cur_s: int, tgt_s: int) -> Callable[[unittest.TestCase], None]:
            def _test(self: unittest.TestCase) -> None:
                est = SnowflakeCreditEstimator()
                mc = est.warehouse_monthly_cost(wh, 6.0, 2.0, credit_price_usd=3.0)
                self.assertEqual(mc["credits_per_hour"], float(WAREHOUSE_CREDITS_PER_HOUR[wh]))
                self.assertGreater(mc["idle_waste_usd"], 0.0)
                sav = est.auto_suspend_savings(wh, cur_s, tgt_s, daily_resume_events=20)
                if cur_s > max(60, tgt_s):
                    self.assertGreater(sav["saved_usd_monthly"], 0.0)
                else:
                    self.assertEqual(sav["saved_usd_monthly"], 0.0)
            return _test
        setattr(TestSnowflakeFinOpsMatrix, f"test_sf_wh_{_wh_size.lower()}_{_s_idx}", _make_sf_wh(_wh_size, _cur_s, _tgt_s))

# Snowflake Time Travel & Fail-safe storage retention matrix: 4 churn x 4 TT days x 2 transient = 32 tests
_stcnt = 0
for _churn in (0.5, 2.0, 5.0, 12.0):
    for _tt in (0, 1, 14, 90):
        for _trans in (False, True):
            _stcnt += 1
            def _make_sf_st(ch: float, tt: int, tr: bool) -> Callable[[unittest.TestCase], None]:
                def _test(self: unittest.TestCase) -> None:
                    res = SnowflakeCreditEstimator().storage_retention_monthly_cost(10.0, ch, tt, tr)
                    if tr:
                        self.assertEqual(res["failsafe_tb"], 0.0)
                    else:
                        self.assertAlmostEqual(res["failsafe_tb"], round(ch * 7.0, 3), places=3)
                    self.assertGreater(res["monthly_usd"], 0.0)
                return _test
            setattr(TestSnowflakeFinOpsMatrix, f"test_sf_storage_{_stcnt:02d}", _make_sf_st(_churn, _tt, _trans))

# Query cost budget gate matrix: 4 SQL patterns x 3 scan sizes x 3 pruning x 2 warehouse = 72 tests
_SQL_SAMPLES = [
    ("clean_proj", "SELECT id, total FROM fact_sales WHERE dt = '2027-02-01'"),
    ("select_star", "SELECT * FROM fact_sales WHERE dt = '2027-02-01'"),
    ("cross_join", "SELECT a.id, b.id FROM fact_sales a CROSS JOIN dim_cust b"),
    ("star_cross", "SELECT * FROM fact_sales a CROSS JOIN dim_cust b"),
]
_qcnt = 0
for _sql_label, _sql_text in _SQL_SAMPLES:
    for _scan_gb in (15.0, 80.0, 420.0):
        for _prune in (0.88, 0.70, 0.30):
            for _wh_sz, _rt_sec in (("SMALL", 30.0), ("XLARGE", 400.0)):
                _qcnt += 1
                def _make_qgate(sql_txt: str, scan: float, pr: float, wh: str, rt: float) -> Callable[[unittest.TestCase], None]:
                    def _test(self: unittest.TestCase) -> None:
                        dec = QueryCostBudgetGate().evaluate_query(sql_txt, scan, pr, wh, rt)
                        exp_bad = (
                            dec.estimated_usd > 2.50
                            or scan > 250.0
                            or pr < 0.65
                            or ("SELECT *" in sql_txt and scan >= 50.0)
                            or ("CROSS JOIN" in sql_txt and scan >= 25.0)
                        )
                        self.assertEqual(dec.allowed, not exp_bad)
                    return _test
                setattr(TestQueryGateAndLedgerMatrix, f"test_query_gate_{_qcnt:03d}_{_sql_label}", _make_qgate(_sql_text, _scan_gb, _prune, _wh_sz, _rt_sec))

# Multi-entry FinOpsSavingsLedger chain verification (24 tests: lengths 2..25) -> total 502 tests!
for _ln in range(2, 26):
    def _make_led_chain(n: int) -> Callable[[unittest.TestCase], None]:
        def _test(self: unittest.TestCase) -> None:
            led = FinOpsSavingsLedger("finops-hmac-signing-key-2027")
            for i in range(n):
                led.record_optimization("Snowflake" if i % 2 else "AWS_RDS", f"opt_{i}", 100.0 + i * 25.0, "finops", f"2027-03-01T00:{i:02d}:00Z")
            ok, msg = led.verify_chain()
            self.assertTrue(ok)
            self.assertEqual(msg, "ok")
            self.assertEqual(len(led.entries), n)
            self.assertGreater(led.total_annualized_savings_usd(), 0.0)
        return _test
    setattr(TestQueryGateAndLedgerMatrix, f"test_savings_ledger_chain_{_ln:02d}", _make_led_chain(_ln))


if __name__ == "__main__":
    unittest.main()
