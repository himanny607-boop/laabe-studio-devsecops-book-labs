#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 436 High-Scale PostgreSQL & API Bot-Defense."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from pg_bot_defense_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_pg_edge_policy,
    build_hardened_pg_edge_policy,
    clone_and_mutate,
    export_pg_edge_sarif,
)
from pg_edge_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    PgEdgeAttestationLedger,
    PgEdgeDriftMonitor,
    PgEdgeReleaseGate,
    PgEdgeSecurityError,
    build_healthy_telemetry,
    contains_sensitive_db_edge_secret,
)
from pgbouncer_replica_bot_engine import (
    ApiBotDefenseAndWafChallengeEvaluator,
    DbAndEdgeCostAttributionLedger,
    PgBouncerPoolAndReplicaLagOptimizer,
)


class TestPgEdgePolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_pg_edge_policy(build_hardened_pg_edge_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("PGED003")
        sarif = export_pg_edge_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "PGED003")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_pg_edge_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestPgEdgePolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_pg_edge_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_pg_edge_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestPgEdgePolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestPgBouncerBotAndCostEngines(unittest.TestCase):
    def test_pgbouncer_topology_optimizer_healthy(self) -> None:
        shards = [
            {"shard_name": "ledger-01", "client_connections": 2400, "server_connections": 120, "active_servers": 68, "replica_lag_p95_ms": 38.0},
            {"shard_name": "orders-02", "client_connections": 1800, "server_connections": 100, "active_servers": 54, "replica_lag_p95_ms": 44.0},
        ]
        rep = PgBouncerPoolAndReplicaLagOptimizer().evaluate_topology(shards)
        self.assertTrue(rep["topology_healthy"])
        self.assertGreaterEqual(rep["multiplexing_ratio"], 15.0)
        self.assertEqual(rep["lagging_shards"], [])

    def test_pgbouncer_topology_rejects_empty_inputs(self) -> None:
        with self.assertRaises(ValueError):
            PgBouncerPoolAndReplicaLagOptimizer().evaluate_topology([])

    def test_api_bot_defense_evaluator_saves_origin_queries(self) -> None:
        routes = [
            {"route_name": "/v1/auth/login", "bot_requests": 50000, "blocked_at_edge": 48500, "false_positive_pct": 0.09, "origin_queries_per_req": 4},
            {"route_name": "/v1/catalog/search", "bot_requests": 80000, "blocked_at_edge": 76800, "false_positive_pct": 0.14, "origin_queries_per_req": 6},
        ]
        rep = ApiBotDefenseAndWafChallengeEvaluator().evaluate_edge_shield(routes)
        self.assertTrue(rep["shield_target_met"])
        self.assertEqual(rep["origin_db_queries_saved"], 48500 * 4 + 76800 * 6)

    def test_micro_cent_cost_ledger_zero_imbalance(self) -> None:
        shares = [
            {"service": "checkout-db", "qps_weight": 44.5},
            {"service": "search-api", "qps_weight": 35.5},
            {"service": "auth-edge", "qps_weight": 20.0},
        ]
        res = DbAndEdgeCostAttributionLedger().reconcile_costs(31490.89, shares)
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertEqual(res["allocated_micro_cents"], res["total_micro_cents"])


for _clients in (1000, 1500, 2000):
    for _cnt in (1, 2, 3, 4, 5):
        def _mk_shard(clients: int = _clients, cnt: int = _cnt):
            def _t(self: unittest.TestCase) -> None:
                shards = [
                    {
                        "shard_name": f"pg-shard-{i}",
                        "client_connections": clients + i * 100,
                        "server_connections": 100,
                        "active_servers": 55,
                        "replica_lag_p95_ms": 35.0 + i * 5.0,
                    }
                    for i in range(cnt)
                ]
                rep = PgBouncerPoolAndReplicaLagOptimizer().evaluate_topology(shards)
                self.assertEqual(rep["shards_evaluated"], cnt)
                self.assertTrue(rep["topology_healthy"])
            return _t
        setattr(TestPgBouncerBotAndCostEngines, f"test_shard_c{_clients}_cnt_{_cnt}", _mk_shard())


class TestPgEdgeLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = PgEdgeAttestationLedger("super-secret-pg-edge-hmac-key-2027")
        ledger.append("db-sre", "tune_pgbouncer_pool", {"max_client_conn": 4000, "default_pool": 100})
        ledger.append("edge-sec", "enable_ja4_shield", {"intercept_pct": 97.4, "fp_pct": 0.08})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["default_pool"] = 9999
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_pg_dsn_password_and_ssn(self) -> None:
        ledger = PgEdgeAttestationLedger("super-secret-pg-edge-hmac-key-2027")
        with self.assertRaises(PgEdgeSecurityError):
            ledger.append("db-sre", "bad", {"dsn": "postgresql://appuser:SuperSecretPass99@10.0.1.5:5432/prod"})
        self.assertTrue(contains_sensitive_db_edge_secret("123-45-6789"))

    def test_healthy_gate_approves(self) -> None:
        res = PgEdgeReleaseGate().evaluate(build_hardened_pg_edge_policy(), self.healthy_tel, 96.8)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_bot_intercept_blocks_gate(self) -> None:
        res = PgEdgeReleaseGate().evaluate(build_hardened_pg_edge_policy(), self.healthy_tel, 71.0)
        self.assertFalse(res["approved"])
        self.assertIn("EDGE_INTERCEPT_BELOW_92", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = PgEdgeDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestPgEdgeLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [48500, 30000], DRIFT_PAIRS), 427))
for _idx, (_rid, _blocked, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, blocked: int = _blocked, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_pg_edge_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            pct = ApiBotDefenseAndWafChallengeEvaluator().evaluate_edge_shield(
                [{"route_name": "/v1/api", "bot_requests": 50000, "blocked_at_edge": blocked, "false_positive_pct": 0.1, "origin_queries_per_req": 4}]
            )["edge_intercept_pct"]
            gate = PgEdgeReleaseGate().evaluate(p, tel, pct)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestPgEdgeLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_b{_blocked}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
