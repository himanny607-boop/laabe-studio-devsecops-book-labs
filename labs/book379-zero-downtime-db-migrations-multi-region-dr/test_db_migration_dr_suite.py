#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 379 Companion Lab (Lab #142) — 625 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from db_dr_attestation_ledger_and_gate import (
    DbDrAttestationLedger,
    DbDrDriftMonitor,
    DbDrReleaseGate,
    DbDrSecurityError,
    contains_sensitive_db_secret,
)
from db_migration_dr_policy_auditor import (
    RULE_CATALOG,
    audit_db_dr_policy,
    build_hardened_db_dr_policy,
)
from expand_contract_and_dr_engine import (
    BackfillBatchThrottleCalculator,
    ExpandContractMigrationPlanner,
    MigrationStep,
    MultiRegionReplicationSimulator,
    UnsafeMigrationError,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "ZDM001": lambda p: p["schema_migrations"].__setitem__("expand_contract_required", False),
    "ZDM002": lambda p: p["schema_migrations"].__setitem__("lock_timeout_ms", 15000),
    "ZDM003": lambda p: p["schema_migrations"].__setitem__("ddl_statement_timeout_ms", 60000),
    "ZDM004": lambda p: p["schema_migrations"].__setitem__("online_index_build_required", False),
    "ZDM005": lambda p: p["schema_migrations"].__setitem__("block_destructive_drop_in_deploy", False),
    "ZDM006": lambda p: p["schema_migrations"].__setitem__("dual_write_parity_check_required", False),
    "ZDM007": lambda p: p["replication_and_dr"].__setitem__("multi_region_replication_enabled", False),
    "ZDM008": lambda p: p["replication_and_dr"].__setitem__("rpo_target_seconds", 45),
    "ZDM009": lambda p: p["replication_and_dr"].__setitem__("rto_target_seconds", 300),
    "ZDM010": lambda p: p["replication_and_dr"].__setitem__("split_brain_fencing_enabled", False),
    "ZDM011": lambda p: p["backfill_and_locks"].__setitem__("lag_aware_backfill_throttle", False),
    "ZDM012": lambda p: p["backfill_and_locks"].__setitem__("max_backfill_batch_rows", 50000),
    "ZDM013": lambda p: p["backfill_and_locks"].__setitem__("min_checksum_parity_pct", 92.0),
    "ZDM014": lambda p: p["backfill_and_locks"].__setitem__("rollback_retention_hours", 4),
    "ZDM015": lambda p: p["backup_and_observability"].__setitem__("pitr_cross_region_immutable", False),
    "ZDM016": lambda p: p["backup_and_observability"].__setitem__("weekly_dr_restore_drill_enabled", False),
    "ZDM017": lambda p: p["replication_and_dr"].__setitem__("connection_drain_retry_enabled", False),
    "ZDM018": lambda p: p["backup_and_observability"].__setitem__("replication_lag_alert_ms", 9000),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "replication_lag_ms": lambda t: t.__setitem__("replication_lag_ms", 4200.0),
    "blocked_lock_waiters": lambda t: t.__setitem__("blocked_lock_waiters", 19),
    "deadlocks_per_min": lambda t: t.__setitem__("deadlocks_per_min", 6),
    "rpo_breach_events": lambda t: t.__setitem__("rpo_breach_events", 2),
    "split_brain_alerts": lambda t: t.__setitem__("split_brain_alerts", 1),
    "pitr_wal_age_seconds": lambda t: t.__setitem__("pitr_wal_age_seconds", 480.0),
    "pool_saturation_pct": lambda t: t.__setitem__("pool_saturation_pct", 97.5),
}


class TestDbDrPolicyBaseline(unittest.TestCase):
    def test_hardened_baseline_passes_100(self) -> None:
        rep = audit_db_dr_policy(build_hardened_db_dr_policy())
        self.assertTrue(rep["passed"])
        self.assertFalse(rep["blocking_failed"])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["total_rules"], 18)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 0)

    def test_empty_policy_fails_all_18(self) -> None:
        rep = audit_db_dr_policy({})
        self.assertFalse(rep["passed"])
        self.assertTrue(rep["blocking_failed"])
        self.assertEqual(rep["failed_rules"], 18)
        self.assertEqual(rep["score"], 0)


class TestDbDrRuleSingleAndPairwise(unittest.TestCase):
    pass


for _rid, _mut in RULE_MUTATIONS.items():
    def _mk_single(rid: str = _rid, mut: Callable[[Dict[str, Any]], None] = _mut):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_db_dr_policy()
            mut(p)
            rep = audit_db_dr_policy(p)
            self.assertFalse(rep["passed"])
            self.assertIn(rid, [f["rule_id"] for f in rep["findings"]])
            self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 1)
        return _t
    setattr(TestDbDrRuleSingleAndPairwise, f"test_single_{_rid}", _mk_single())

for _idx, (_r1, _r2) in enumerate(itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2), start=1):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_db_dr_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            rep = audit_db_dr_policy(p)
            self.assertEqual(rep["failed_rules"], 2)
            self.assertEqual({f["rule_id"] for f in rep["findings"]}, {r1, r2})
        return _t
    setattr(TestDbDrRuleSingleAndPairwise, f"test_pair_{_idx:03d}_{_r1}_{_r2}", _mk_pair())


class TestExpandContractReplicationAndThrottle(unittest.TestCase):
    def test_planner_blocks_unsafe_ddl_and_approves_expand_contract(self) -> None:
        unsafe_steps = [
            MigrationStep("s1", "CREATE_INDEX", 5_000_000, 1200, uses_concurrently=False),
            MigrationStep("s2", "DROP_COLUMN_CONTRACT", 5_000_000, 8000, uses_concurrently=True, has_expand_phase=False),
        ]
        planner = ExpandContractMigrationPlanner()
        with self.assertRaises(UnsafeMigrationError):
            planner.evaluate_plan(unsafe_steps, strict=True)
        rep = planner.evaluate_plan(unsafe_steps, strict=False)
        self.assertFalse(rep["safe"])
        self.assertEqual(rep["unsafe_count"], 2)

        safe_steps = [
            MigrationStep("s1", "ADD_NULLABLE", 5_000_000, 1000, uses_concurrently=True),
            MigrationStep("s2", "CREATE_INDEX", 5_000_000, 1500, uses_concurrently=True),
        ]
        self.assertTrue(planner.evaluate_plan(safe_steps, strict=True)["safe"])

    def test_multi_region_simulator_enforces_fencing_and_rpo_rto(self) -> None:
        sim = MultiRegionReplicationSimulator()
        ok = sim.evaluate_failover(3, 350.0, 5.0, 12.0, 14, 15)
        self.assertTrue(ok["sla_met"])
        self.assertEqual(ok["dr_readiness_pct"], 100.0)
        bad = sim.evaluate_failover(2, 9500.0, 15.0, 30.0, 15, 15)
        self.assertFalse(bad["sla_met"])
        self.assertFalse(bad["fencing_valid"])

    def test_backfill_throttler_scales_down_on_lag(self) -> None:
        calc = BackfillBatchThrottleCalculator()
        nom = calc.compute_schedule(1_000_000, 200.0)
        throttled = calc.compute_schedule(1_000_000, 1400.0)
        self.assertEqual(nom["mode"], "NOMINAL")
        self.assertEqual(throttled["mode"], "THROTTLED_HEAVY")
        self.assertLess(throttled["effective_batch_rows"], nom["effective_batch_rows"])


for _idx, (_regions, _lag, _rows) in enumerate(
    [(2, 200.0, 500_000), (3, 400.0, 1_000_000), (3, 850.0, 5_000_000), (3, 1200.0, 10_000_000),
     (4, 150.0, 25_000_000), (5, 300.0, 50_000_000), (3, 650.0, 100_000_000), (3, 950.0, 250_000_000)],
    start=1,
):
    def _mk_sim(reg: int = _regions, lag: float = _lag, rows: int = _rows):
        def _t(self: unittest.TestCase) -> None:
            dr = MultiRegionReplicationSimulator().evaluate_failover(reg, lag, 4.0, 10.0, 10, 11)
            sched = BackfillBatchThrottleCalculator().compute_schedule(rows, lag)
            self.assertTrue(dr["sla_met"])
            self.assertGreaterEqual(sched["total_batches"], 1)
        return _t
    setattr(TestExpandContractReplicationAndThrottle, f"test_dr_scale_matrix_{_idx:02d}", _mk_sim())


class TestDbDrAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "replication_lag_ms": 180.0,
            "blocked_lock_waiters": 0,
            "deadlocks_per_min": 0,
            "rpo_breach_events": 0,
            "split_brain_alerts": 0,
            "pitr_wal_age_seconds": 12.0,
            "pool_saturation_pct": 48.0,
        }

    def test_attestation_chain_and_secret_blocker(self) -> None:
        led = DbDrAttestationLedger("zdm_multi_region_hmac_secret_2027")
        led.append("db-migrator", "expand_phase_ready", {"table": "ledger_entries"})
        led.append("dr-bot", "verify_failover", {"version": "v2.40.0"})
        self.assertTrue(led.verify_chain())
        with self.assertRaises(DbDrSecurityError):
            led.append("bad-bot", "leak", {"dsn": "postgresql://admin:s3cr3tpass@db.prod:5432/core"})
        self.assertTrue(contains_sensitive_db_secret("db_rep_secret_abc123456789"))

    def test_healthy_gate_approves(self) -> None:
        res = DbDrReleaseGate().evaluate(build_hardened_db_dr_policy(), self.healthy_tel, 100.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = DbDrDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestDbDrAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [3, 5], DRIFT_PAIRS), 420))
# 2 + 18 + 153 + 3 + 8 + 2 + 7 + 420 + 12 = 625 tests
for _idx, (_rid, _reg, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, reg: int = _reg, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_db_dr_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            dr = MultiRegionReplicationSimulator().evaluate_failover(reg, 250.0, 4.0, 10.0, 1, 2)
            gate = DbDrReleaseGate().evaluate(p, tel, dr["dr_readiness_pct"])
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
        return _t
    setattr(TestDbDrAttestationDriftAndGate, f"test_integrated_db_dr_gate_stress_{_idx:03d}", _mk_stress())

for _idx, _rid in enumerate(ERROR_RULES[:10] + ["ZDM001", "ZDM008"], start=1):
    def _mk_low_dr(rid: str = _rid):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_db_dr_policy()
            RULE_MUTATIONS[rid](p)
            gate = DbDrReleaseGate().evaluate(p, self.healthy_tel, 65.0)
            self.assertFalse(gate["approved"])
            self.assertIn("dr_readiness_below_95", gate["blocking_reasons"])
            self.assertIn(rid, gate["blocking_reasons"])
        return _t
    setattr(TestDbDrAttestationDriftAndGate, f"test_low_dr_readiness_blocks_{_idx:02d}", _mk_low_dr())


if __name__ == "__main__":
    unittest.main()
