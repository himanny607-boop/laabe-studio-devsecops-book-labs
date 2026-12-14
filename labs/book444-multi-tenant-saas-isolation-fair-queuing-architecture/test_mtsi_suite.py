#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 444 Multi-Tenant SaaS Isolation & Fair-Queuing."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from fair_queuing_and_sharding_engine import (
    ShuffleShardingBlastRadiusPlanner,
    TenantCogsAndMarginLedger,
    WeightedFairQueueAndBreakerEngine,
)
from mtsi_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    MtsiAttestationLedger,
    MtsiDriftMonitor,
    MtsiReleaseGate,
    MtsiSecurityError,
    build_healthy_telemetry,
    contains_sensitive_mtsi_secret,
)
from tenant_isolation_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_mtsi_policy,
    build_hardened_mtsi_policy,
    clone_and_mutate,
    export_mtsi_sarif,
)


class TestMtsiPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_mtsi_policy(build_hardened_mtsi_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("MTSI001")
        sarif = export_mtsi_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "MTSI001")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_mtsi_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestMtsiPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_mtsi_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_mtsi_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestMtsiPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestShardingFairQueuingAndCogs(unittest.TestCase):
    def test_shuffle_sharding_caps_blast_radius(self) -> None:
        rep = ShuffleShardingBlastRadiusPlanner().evaluate_sharding(
            total_workers=32, shard_size=2, tenants=["acme-ent", "globex-pro", "initech-std"]
        )
        self.assertTrue(rep["blast_radius_compliant"])
        self.assertEqual(rep["single_tenant_worker_pct"], 6.25)
        self.assertEqual(rep["total_shuffle_combinations"], 496)

    def test_shuffle_sharding_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            ShuffleShardingBlastRadiusPlanner().evaluate_sharding(2, 2, ["acme"])

    def test_weighted_fair_queue_prevents_starvation_and_quarantines_abuser(self) -> None:
        queues = [
            {"tenant_id": "noisy-abuser", "pending_jobs": 50000, "tier_weight": 1.0, "exceeded_burst_cap": True},
            {"tenant_id": "ent-alpha", "pending_jobs": 40, "tier_weight": 4.0, "exceeded_burst_cap": False},
            {"tenant_id": "pro-beta", "pending_jobs": 40, "tier_weight": 2.0, "exceeded_burst_cap": False},
            {"tenant_id": "std-gamma", "pending_jobs": 40, "tier_weight": 2.0, "exceeded_burst_cap": False},
        ]
        rep = WeightedFairQueueAndBreakerEngine().evaluate_fair_dispatch(queues, worker_capacity_jobs=80)
        self.assertTrue(rep["fair_queuing_healthy"])
        self.assertEqual(rep["quarantined_abusers"], ["noisy-abuser"])
        self.assertEqual(rep["dispatched_per_tenant"]["noisy-abuser"], 0)
        self.assertEqual(rep["starved_healthy_tenants"], [])

    def test_micro_cent_tenant_cogs_zero_imbalance(self) -> None:
        usage = [
            {"tenant_id": "ent-alpha", "weighted_units": 612.4},
            {"tenant_id": "pro-beta", "weighted_units": 244.6},
            {"tenant_id": "std-gamma", "weighted_units": 143.0},
        ]
        res = TenantCogsAndMarginLedger().reconcile_tenant_cogs(78419.63, usage)
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertEqual(res["allocated_micro_cents"], res["total_micro_cents"])


for _workers in (16, 24, 32):
    for _cnt in (1, 2, 3, 4, 5):
        def _mk_shard(workers: int = _workers, cnt: int = _cnt):
            def _t(self: unittest.TestCase) -> None:
                tenants = [f"tenant-{i}" for i in range(cnt)]
                rep = ShuffleShardingBlastRadiusPlanner().evaluate_sharding(workers, 2, tenants)
                self.assertEqual(len(rep["assignments"]), cnt)
                self.assertTrue(rep["blast_radius_compliant"])
            return _t
        setattr(TestShardingFairQueuingAndCogs, f"test_shard_w_{_workers}_cnt_{_cnt}", _mk_shard())


class TestMtsiLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = MtsiAttestationLedger("super-secret-mtsi-isolation-hmac-key-2027")
        ledger.append("sre-bot", "quarantine_noisy_tenant", {"tenant": "t-99", "duration_s": 120})
        ledger.append("db-lead", "enforce_force_rls", {"table": "invoices"})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["duration_s"] = 0
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_github_token_and_ssn(self) -> None:
        ledger = MtsiAttestationLedger("super-secret-mtsi-isolation-hmac-key-2027")
        with self.assertRaises(MtsiSecurityError):
            ledger.append("sre-bot", "bad", {"tok": "ghp_" + "AbCdEf0123456789GhIjKl"})
        self.assertTrue(contains_sensitive_mtsi_secret("123-45-6789"))

    def test_healthy_gate_approves(self) -> None:
        res = MtsiReleaseGate().evaluate(build_hardened_mtsi_policy(), self.healthy_tel, 6.25)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_high_blast_radius_blocks_gate(self) -> None:
        res = MtsiReleaseGate().evaluate(build_hardened_mtsi_policy(), self.healthy_tel, 25.0)
        self.assertFalse(res["approved"])
        self.assertIn("BLAST_RADIUS_ABOVE_12_5_PCT", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = MtsiDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestMtsiLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [8, 32], DRIFT_PAIRS), 427))
for _idx, (_rid, _workers, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, workers: int = _workers, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_mtsi_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            blast = ShuffleShardingBlastRadiusPlanner().evaluate_sharding(
                total_workers=workers, shard_size=2, tenants=["t-a", "t-b"]
            )["single_tenant_worker_pct"]
            gate = MtsiReleaseGate().evaluate(p, tel, blast)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestMtsiLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_w{_workers}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
