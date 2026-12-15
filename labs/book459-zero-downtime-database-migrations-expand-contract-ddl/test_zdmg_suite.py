#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 459 Zero-Downtime Database Migrations."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from db_migration_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_zdmg_policy,
    build_hardened_zdmg_policy,
    clone_and_mutate,
    export_zdmg_sarif,
)
from online_ddl_and_backfill_engine import (
    ChunkedBackfillAndLagThrottler,
    ExpandContractDdlPlanAuditor,
    MigrationCostAndShardMicroCentLedger,
)
from zdmg_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    ZdmgAttestationLedger,
    ZdmgDriftMonitor,
    ZdmgReleaseGate,
    ZdmgSecurityError,
    build_healthy_telemetry,
    contains_sensitive_db_credential,
)


class TestZdmgPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_zdmg_policy(build_hardened_zdmg_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("ZDMG003")
        sarif = export_zdmg_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "ZDMG003")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_zdmg_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestZdmgPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_zdmg_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_zdmg_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestZdmgPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestOnlineDdlAndBackfillEngine(unittest.TestCase):
    def test_expand_contract_ddl_plan_passes(self) -> None:
        rep = ExpandContractDdlPlanAuditor().evaluate_ddl_plan([
            {"step_id": "s1_idx", "operation": "CREATE_INDEX", "lock_timeout_ms": 1000, "statement_timeout_ms": 15000, "concurrent_index": True, "not_valid_two_step": True, "deprecation_hold_met": True},
            {"step_id": "s2_fk", "operation": "ADD_FK", "lock_timeout_ms": 1200, "statement_timeout_ms": 12000, "concurrent_index": True, "not_valid_two_step": True, "deprecation_hold_met": True},
        ])
        self.assertTrue(rep["ddl_plan_safe"])
        self.assertEqual(rep["violation_count"], 0)

    def test_blocking_ddl_plan_caught(self) -> None:
        rep = ExpandContractDdlPlanAuditor().evaluate_ddl_plan([
            {"step_id": "bad_idx", "operation": "CREATE_INDEX", "lock_timeout_ms": 15000, "statement_timeout_ms": 90000, "concurrent_index": False, "not_valid_two_step": False, "deprecation_hold_met": False},
            {"step_id": "bad_drop", "operation": "DROP_COLUMN", "lock_timeout_ms": 1000, "statement_timeout_ms": 10000, "concurrent_index": True, "not_valid_two_step": True, "deprecation_hold_met": False},
        ])
        self.assertFalse(rep["ddl_plan_safe"])
        self.assertEqual(rep["violation_count"], 3)

    def test_chunked_backfill_and_lag_throttler(self) -> None:
        eng = ChunkedBackfillAndLagThrottler()
        ok = eng.evaluate_batches([
            {"batch_id": "b1", "batch_rows": 5000, "replica_lag_ms": 280.0, "shadow_mismatch_rows": 0},
            {"batch_id": "b2", "batch_rows": 5000, "replica_lag_ms": 340.0, "shadow_mismatch_rows": 0},
        ])
        self.assertTrue(ok["backfill_compliant"])
        bad = eng.evaluate_batches([
            {"batch_id": "b3", "batch_rows": 25000, "replica_lag_ms": 2600.0, "shadow_mismatch_rows": 50},
        ])
        self.assertFalse(bad["backfill_compliant"])
        self.assertEqual(bad["throttled_batches"], 1)

    def test_shard_migration_micro_cent_ledger_zero_imbalance(self) -> None:
        shares = [
            {"shard_id": "shard-us-01", "backfill_rows_millions": 42.5},
            {"shard_id": "shard-eu-02", "backfill_rows_millions": 37.5},
            {"shard_id": "shard-ap-03", "backfill_rows_millions": 20.0},
        ]
        res = MigrationCostAndShardMicroCentLedger().reconcile_shard_migration_cost(3489.73, shares)
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertEqual(res["allocated_micro_cents"], res["total_micro_cents"])


for _batch in (1000, 2500, 5000):
    for _lag in (150.0, 350.0, 600.0, 850.0, 950.0):
        def _mk_bf(bs: int = _batch, lg: float = _lag):
            def _t(self: unittest.TestCase) -> None:
                rep = ChunkedBackfillAndLagThrottler().evaluate_batches([
                    {"batch_id": f"b_{bs}_{int(lg)}", "batch_rows": bs, "replica_lag_ms": lg, "shadow_mismatch_rows": 0}
                ])
                self.assertTrue(rep["backfill_compliant"])
                self.assertEqual(rep["total_rows_processed"], bs)
            return _t
        setattr(TestOnlineDdlAndBackfillEngine, f"test_bf_{_batch}_{int(_lag)}", _mk_bf())


class TestZdmgLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = ZdmgAttestationLedger("super-secret-zdmg-pg17-migration-key-2027")
        ledger.append("db-sre-bot", "apply_expand_ddl", {"migration": "202701_ledger_v2", "lock_timeout_ms": 1000})
        ledger.append("release-lead", "cutover_contract", {"migration": "202701_ledger_v2", "verified": True})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["lock_timeout_ms"] = 99999
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_db_credentials(self) -> None:
        ledger = ZdmgAttestationLedger("super-secret-zdmg-pg17-migration-key-2027")
        with self.assertRaises(ZdmgSecurityError):
            ledger.append("ops", "bad", {"dsn": "postgres://admin:S3cr3tPass@prod-db:5432/app"})
        self.assertTrue(contains_sensitive_db_credential("mysql://root:TopSecret99@db.internal:3306/core"))

    def test_healthy_gate_approves(self) -> None:
        res = ZdmgReleaseGate().evaluate(build_hardened_zdmg_policy(), self.healthy_tel, 100.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_partial_expand_contract_blocks_gate(self) -> None:
        res = ZdmgReleaseGate().evaluate(build_hardened_zdmg_policy(), self.healthy_tel, 92.0)
        self.assertFalse(res["approved"])
        self.assertIn("EXPAND_CONTRACT_COVERAGE_BELOW_100", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = ZdmgDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestZdmgLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [90.0, 100.0], DRIFT_PAIRS), 427))
for _idx, (_rid, _cov_pct, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, cov_pct: float = _cov_pct, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_zdmg_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            gate = ZdmgReleaseGate().evaluate(p, tel, cov_pct)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestZdmgLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_c{int(_cov_pct)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
