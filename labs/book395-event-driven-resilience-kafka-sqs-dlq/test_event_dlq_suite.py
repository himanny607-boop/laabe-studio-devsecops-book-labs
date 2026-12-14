#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 395 Companion Lab (Lab #150 🏆 150th Edition) — 630 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from event_attestation_ledger_and_gate import (
    EventAttestationLedger,
    EventResilienceDriftMonitor,
    EventResilienceReleaseGate,
    EventResilienceSecurityError,
    contains_sensitive_event_secret,
)
from event_dlq_policy_auditor import (
    RULE_CATALOG,
    audit_event_dlq_policy,
    build_hardened_event_dlq_policy,
)
from kafka_sqs_dlq_resilience_engine import (
    ConsumerIdempotencyAndReplayEngine,
    PartitionBackpressurePlanner,
    PartitionTrafficSample,
    SqsVisibilityAndDlqCalculator,
    UnsafeEventResilienceError,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "EVDLQ001": lambda p: p["broker_and_producer"].__setitem__("acks_all_min_isr_enforced", False),
    "EVDLQ002": lambda p: p["broker_and_producer"].__setitem__("idempotent_producer_enabled", False),
    "EVDLQ003": lambda p: p["broker_and_producer"].__setitem__("max_poll_interval_bound_ms", 900000),
    "EVDLQ004": lambda p: p["dlq_and_consumer"].__setitem__("dlq_topic_and_sqs_redrive_enabled", False),
    "EVDLQ005": lambda p: p["dlq_and_consumer"].__setitem__("sqs_max_receive_count", 25),
    "EVDLQ006": lambda p: p["dlq_and_consumer"].__setitem__("visibility_timeout_to_handler_ratio", 2.0),
    "EVDLQ007": lambda p: p["dlq_and_consumer"].__setitem__("exponential_backoff_jitter_enabled", False),
    "EVDLQ008": lambda p: p["dlq_and_consumer"].__setitem__("consumer_idempotency_dedup_store_enabled", False),
    "EVDLQ009": lambda p: p["broker_and_producer"].__setitem__("schema_registry_compatibility_mode", "NONE"),
    "EVDLQ010": lambda p: p["broker_and_producer"].__setitem__("outbox_cdc_transactional_enabled", False),
    "EVDLQ011": lambda p: p["replay_and_slo"].__setitem__("partition_skew_alert_threshold_pct", 45.0),
    "EVDLQ012": lambda p: p["replay_and_slo"].__setitem__("dlq_retention_hours_min", 24),
    "EVDLQ013": lambda p: p["dlq_and_consumer"].__setitem__("poison_pill_quarantine_isolated", False),
    "EVDLQ014": lambda p: p["replay_and_slo"].__setitem__("dlq_replay_rate_limit_enforced", False),
    "EVDLQ015": lambda p: p["replay_and_slo"].__setitem__("consumer_lag_slo_seconds_max", 240.0),
    "EVDLQ016": lambda p: p["broker_and_producer"].__setitem__("kms_encryption_in_transit_and_rest", False),
    "EVDLQ017": lambda p: p["replay_and_slo"].__setitem__("mandatory_event_ownership_tags", False),
    "EVDLQ018": lambda p: p["replay_and_slo"].__setitem__("automated_dlq_replay_drill_days_max", 120),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "consumer_lag_p99_sec": lambda t: t.__setitem__("consumer_lag_p99_sec", 95.0),
    "dlq_inflow_rate_pct": lambda t: t.__setitem__("dlq_inflow_rate_pct", 4.5),
    "rebalance_per_hour": lambda t: t.__setitem__("rebalance_per_hour", 11.0),
    "visibility_timeout_ratio": lambda t: t.__setitem__("visibility_timeout_ratio", 2.5),
    "partition_skew_pct": lambda t: t.__setitem__("partition_skew_pct", 34.0),
    "dedup_hit_integrity_pct": lambda t: t.__setitem__("dedup_hit_integrity_pct", 92.0),
    "dlq_oldest_age_hours": lambda t: t.__setitem__("dlq_oldest_age_hours", 72.0),
}


class TestEventDlqPolicyAuditor(unittest.TestCase):
    def test_hardened_baseline_passes_all_18_rules_and_sarif(self) -> None:
        rep = audit_event_dlq_policy(build_hardened_event_dlq_policy())
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["score"], 100.0)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["tool"]["driver"]["rules"]), 18)

    def test_empty_policy_triggers_all_18_rules(self) -> None:
        rep = audit_event_dlq_policy({})
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["error_count"] + rep["warning_count"], 18)


for _rid, _mut in RULE_MUTATIONS.items():
    def _mk_single(rid: str = _rid, mut: Callable[[Dict[str, Any]], None] = _mut):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_event_dlq_policy()
            mut(p)
            rep = audit_event_dlq_policy(p)
            self.assertFalse(rep["passed"])
            self.assertIn(rid, {f["rule_id"] for f in rep["findings"]})
        return _t
    setattr(TestEventDlqPolicyAuditor, f"test_single_rule_{_rid}", _mk_single())

for _ra, _rb in itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2):
    def _mk_pair(ra: str = _ra, rb: str = _rb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_event_dlq_policy()
            RULE_MUTATIONS[ra](p)
            RULE_MUTATIONS[rb](p)
            rep = audit_event_dlq_policy(p)
            ids = {f["rule_id"] for f in rep["findings"]}
            self.assertIn(ra, ids)
            self.assertIn(rb, ids)
        return _t
    setattr(TestEventDlqPolicyAuditor, f"test_pair_{_ra}_{_rb}", _mk_pair())


class TestKafkaSqsDlqResilienceEngines(unittest.TestCase):
    def test_partition_backpressure_planner_healthy(self) -> None:
        samples = [PartitionTrafficSample(i, 400.0 + (i % 3) * 15.0) for i in range(6)]
        rep = PartitionBackpressurePlanner().analyze(samples, 700.0, 6000, strict=True)
        self.assertLessEqual(rep["skew_pct"], 15.0)
        self.assertGreater(rep["net_drain_mps"], 0.0)

    def test_partition_backpressure_rejects_hot_skew(self) -> None:
        samples = [PartitionTrafficSample(0, 900.0), PartitionTrafficSample(1, 50.0), PartitionTrafficSample(2, 50.0)]
        with self.assertRaises(UnsafeEventResilienceError):
            PartitionBackpressurePlanner().analyze(samples, 600.0, 1000, strict=True)

    def test_sqs_visibility_calculator_and_strict_guard(self) -> None:
        ok = SqsVisibilityAndDlqCalculator().evaluate(4.0, 30.0, 3, strict=True)
        self.assertTrue(ok["quarantine_safe"])
        with self.assertRaises(UnsafeEventResilienceError):
            SqsVisibilityAndDlqCalculator().evaluate(10.0, 20.0, 3, strict=True)

    def test_consumer_idempotency_replay_engine(self) -> None:
        msgs = ["evt-1", "evt-2", "evt-2", "poison-9", "evt-3"]
        rep = ConsumerIdempotencyAndReplayEngine().simulate_replay(msgs, {"evt-1"}, {"poison-9"}, 25.0)
        self.assertEqual(rep["replayed_count"], 2)
        self.assertEqual(rep["dedup_skipped"], 2)
        self.assertEqual(rep["quarantined_poison"], 1)
        self.assertGreaterEqual(rep["resilience_readiness_score_pct"], 80.0)


for _rate in (250.0, 350.0, 450.0):
    for _cap in (650.0, 800.0, 950.0):
        def _mk_part(rate: float = _rate, cap: float = _cap):
            def _t(self: unittest.TestCase) -> None:
                samples = [PartitionTrafficSample(i, rate) for i in range(4)]
                rep = PartitionBackpressurePlanner().analyze(samples, cap, 2000, strict=True)
                self.assertGreater(rep["net_drain_mps"], 0.0)
            return _t
        setattr(TestKafkaSqsDlqResilienceEngines, f"test_partition_grid_r{int(_rate)}_c{int(_cap)}", _mk_part())


class TestEventAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "consumer_lag_p99_sec": 8.0,
            "dlq_inflow_rate_pct": 0.15,
            "rebalance_per_hour": 0.5,
            "visibility_timeout_ratio": 8.0,
            "partition_skew_pct": 7.5,
            "dedup_hit_integrity_pct": 99.98,
            "dlq_oldest_age_hours": 3.0,
        }

    def test_ledger_chain_verifies_and_detects_tamper(self) -> None:
        ledger = EventAttestationLedger("super-secret-event-hmac-key-2027")
        ledger.append("sre-bot", "replay_dlq_batch", {"queue": "orders-dlq", "replayed": 140})
        ledger.append("schema-ci", "promote_avro_v12", {"subject": "orders-value", "compat": "FULL"})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["details"]["replayed"] = 9999
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_raw_broker_secrets(self) -> None:
        ledger = EventAttestationLedger("super-secret-event-hmac-key-2027")
        with self.assertRaises(EventResilienceSecurityError):
            ledger.append("ops", "bad_cfg", {"pw": "sasl_password_abc123456789"})
        self.assertTrue(contains_sensitive_event_secret("AKIAIOSFODNN7EXAMPLE"))

    def test_healthy_gate_approves(self) -> None:
        res = EventResilienceReleaseGate().evaluate(build_hardened_event_dlq_policy(), self.healthy_tel, 96.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = EventResilienceDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestEventAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# len(ERROR_RULES) == 12; 12 * 2 * 21 = 504 -> islice 424 for exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [3, 4], DRIFT_PAIRS), 424))
# 2 + 18 + 153 + 4 + 9 + 3 + 7 + 424 + 10 = 630 tests
for _idx, (_rid, _rcv, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, rcv: int = _rcv, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_event_dlq_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            sqs = SqsVisibilityAndDlqCalculator().evaluate(3.0, 24.0, rcv, strict=True)
            score = 96.0 if sqs["quarantine_safe"] else 50.0
            gate = EventResilienceReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
        return _t
    setattr(TestEventAttestationDriftAndGate, f"test_integrated_event_gate_stress_{_idx:03d}", _mk_stress())

for _idx, _rid in enumerate(ERROR_RULES[:10], start=1):
    def _mk_low_eff(rid: str = _rid):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_event_dlq_policy()
            RULE_MUTATIONS[rid](p)
            gate = EventResilienceReleaseGate().evaluate(p, self.healthy_tel, 62.0)
            self.assertFalse(gate["approved"])
            self.assertIn("resilience_readiness_below_88", gate["blocking_reasons"])
            self.assertIn(rid, gate["blocking_reasons"])
        return _t
    setattr(TestEventAttestationDriftAndGate, f"test_low_readiness_blocks_{_idx:02d}", _mk_low_eff())


if __name__ == "__main__":
    unittest.main()
