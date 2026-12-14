#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 367 Companion Lab (Lab #136) — 620 Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import json
import unittest
from copy import deepcopy
from typing import Any, Callable, Dict

from double_entry_ledger_and_outbox_engine import (
    DoubleEntryLedger,
    IdempotencyConflictError,
    LedgerImbalanceError,
    LedgerLeg,
    WebhookReliabilityCalculator,
    WebhookSignerAndOutboxRelay,
)
from webhook_attestation_ledger_and_gate import (
    WebhookAttestationLedger,
    WebhookDriftMonitor,
    WebhookLedgerReleaseGate,
    WebhookSecurityError,
    contains_sensitive_webhook_payload,
)
from webhook_idempotency_policy_auditor import (
    RULE_CATALOG,
    audit_webhook_ledger_policy,
    build_hardened_webhook_ledger_policy,
)

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "WHLD001": lambda p: p["webhook_security"].__setitem__("hmac_sha256_required", False),
    "WHLD002": lambda p: p["webhook_security"].__setitem__("constant_time_compare", False),
    "WHLD003": lambda p: p["webhook_security"].__setitem__("replay_window_max_seconds", 900),
    "WHLD004": lambda p: p["webhook_security"].__setitem__("dual_secret_rotation_enabled", False),
    "WHLD005": lambda p: p["webhook_security"].__setitem__("tls_1_3_enforced", False),
    "WHLD006": lambda p: p["idempotency"].__setitem__("idempotency_key_required", False),
    "WHLD007": lambda p: p["idempotency"].__setitem__("scope_includes_tenant_route_method", False),
    "WHLD008": lambda p: p["idempotency"].__setitem__("payload_sha256_conflict_409", False),
    "WHLD009": lambda p: p["idempotency"].__setitem__("lock_lease_ttl_seconds", 600),
    "WHLD010": lambda p: p["idempotency"].__setitem__("retention_window_hours", 4),
    "WHLD011": lambda p: p["payment_ledger"].__setitem__("double_entry_enforced", False),
    "WHLD012": lambda p: p["payment_ledger"].__setitem__("integer_minor_units_only", False),
    "WHLD013": lambda p: p["payment_ledger"].__setitem__("append_only_immutable", False),
    "WHLD014": lambda p: p["payment_ledger"].__setitem__("monotonic_sequence_check", False),
    "WHLD015": lambda p: p["outbox_and_dlq"].__setitem__("transactional_outbox_enabled", False),
    "WHLD016": lambda p: p["outbox_and_dlq"].__setitem__("exponential_backoff_with_jitter", False),
    "WHLD017": lambda p: p["outbox_and_dlq"].__setitem__("dlq_quarantine_and_replay", False),
    "WHLD018": lambda p: p["outbox_and_dlq"].__setitem__("pii_pan_redacted_in_logs", False),
}

DRIFT_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "signature_fail_rate_pct": lambda t: t.__setitem__("signature_fail_rate_pct", 4.2),
    "replay_attempt_rate_pct": lambda t: t.__setitem__("replay_attempt_rate_pct", 1.8),
    "dlq_backlog_count": lambda t: t.__setitem__("dlq_backlog_count", 140),
    "outbox_lag_seconds": lambda t: t.__setitem__("outbox_lag_seconds", 48.0),
    "ledger_imbalance_count": lambda t: t.__setitem__("ledger_imbalance_count", 1),
    "idempotency_collision_pct": lambda t: t.__setitem__("idempotency_collision_pct", 0.9),
    "p99_webhook_dispatch_ms": lambda t: t.__setitem__("p99_webhook_dispatch_ms", 2650.0),
}


class TestPolicyBaseline(unittest.TestCase):
    def test_hardened_baseline_passes_100(self) -> None:
        rep = audit_webhook_ledger_policy(build_hardened_webhook_ledger_policy())
        self.assertTrue(rep["passed"])
        self.assertFalse(rep["blocking_failed"])
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["total_rules"], 18)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 0)

    def test_empty_policy_fails_all_18(self) -> None:
        rep = audit_webhook_ledger_policy({})
        self.assertFalse(rep["passed"])
        self.assertTrue(rep["blocking_failed"])
        self.assertEqual(rep["failed_rules"], 18)
        self.assertEqual(rep["score"], 0)
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 18)


class TestRuleCatalogSingleAndPairwise(unittest.TestCase):
    pass


for _rid, _mut in RULE_MUTATIONS.items():
    def _mk_single(rid: str = _rid, mut: Callable[[Dict[str, Any]], None] = _mut):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_webhook_ledger_policy()
            mut(p)
            rep = audit_webhook_ledger_policy(p)
            self.assertFalse(rep["passed"])
            self.assertIn(rid, [f["rule_id"] for f in rep["findings"]])
            self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 1)
        return _t
    setattr(TestRuleCatalogSingleAndPairwise, f"test_single_{_rid}", _mk_single())

for _idx, (_r1, _r2) in enumerate(itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2), start=1):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_webhook_ledger_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            rep = audit_webhook_ledger_policy(p)
            self.assertEqual(rep["failed_rules"], 2)
            ids = {f["rule_id"] for f in rep["findings"]}
            self.assertEqual(ids, {r1, r2})
        return _t
    setattr(TestRuleCatalogSingleAndPairwise, f"test_pair_{_idx:03d}_{_r1}_{_r2}", _mk_pair())


class TestLedgerOutboxAndSigner(unittest.TestCase):
    def test_double_entry_and_idempotent_replay(self) -> None:
        ledger = DoubleEntryLedger()
        legs = [
            LedgerLeg("merchant_clearing", "DEBIT", 14999, "USD"),
            LedgerLeg("merchant_payable", "CREDIT", 14550, "USD"),
            LedgerLeg("platform_fee", "CREDIT", 449, "USD"),
        ]
        e1, replayed1 = ledger.post_transaction("t_acme", "/v1/charges", "idem-001", legs)
        e2, replayed2 = ledger.post_transaction("t_acme", "/v1/charges", "idem-001", legs)
        self.assertFalse(replayed1)
        self.assertTrue(replayed2)
        self.assertEqual(e1.tx_id, e2.tx_id)
        self.assertEqual(ledger.net_trial_balance("USD"), 0)
        self.assertEqual(len(ledger.outbox_events()), 1)

    def test_idempotency_conflict_409(self) -> None:
        ledger = DoubleEntryLedger()
        ledger.post_transaction(
            "t_acme", "/v1/charges", "idem-002",
            [LedgerLeg("a", "DEBIT", 500), LedgerLeg("b", "CREDIT", 500)],
        )
        with self.assertRaises(IdempotencyConflictError):
            ledger.post_transaction(
                "t_acme", "/v1/charges", "idem-002",
                [LedgerLeg("a", "DEBIT", 900), LedgerLeg("b", "CREDIT", 900)],
            )

    def test_imbalance_rejected(self) -> None:
        ledger = DoubleEntryLedger()
        with self.assertRaises(LedgerImbalanceError):
            ledger.post_transaction(
                "t_acme", "/v1/charges", "idem-bad",
                [LedgerLeg("a", "DEBIT", 500), LedgerLeg("b", "CREDIT", 499)],
            )

    def test_webhook_hmac_rotation_and_replay_guard(self) -> None:
        signer = WebhookSignerAndOutboxRelay("whsec_new_secret_key_123456", "whsec_old_secret_key_654321", replay_window_s=300)
        old_signer = WebhookSignerAndOutboxRelay("whsec_old_secret_key_654321")
        payload = b'{"id":"evt_1","amount":4990}'
        hdr_new = signer.sign(1765700000, payload)
        hdr_old = old_signer.sign(1765700000, payload)
        self.assertTrue(signer.verify(hdr_new, payload, 1765700100))
        self.assertTrue(signer.verify(hdr_old, payload, 1765700100))
        self.assertFalse(signer.verify(hdr_new, payload, 1765700500))
        self.assertFalse(signer.verify(hdr_new, b'{"tampered":true}', 1765700100))

    def test_outbox_dlq_escalation(self) -> None:
        relay = WebhookSignerAndOutboxRelay("whsec_new_secret_key_123456")
        evt = {"event_id": "evt_9", "attempts": 0, "status": "PENDING"}
        for _ in range(4):
            self.assertEqual(relay.dispatch_step(evt, receiver_ok=False, max_attempts=5), "RETRY_SCHEDULED")
        self.assertEqual(relay.dispatch_step(evt, receiver_ok=False, max_attempts=5), "DLQ")
        self.assertEqual(len(relay.dlq), 1)


for _idx, _amt in enumerate([100, 499, 1299, 4999, 12500, 89900, 250000, 999999], start=1):
    def _mk_ledger_case(amt: int = _amt, idx: int = _idx):
        def _t(self: unittest.TestCase) -> None:
            ledger = DoubleEntryLedger()
            fee = max(1, amt // 30)
            net = amt - fee
            e, rep = ledger.post_transaction(
                f"tenant_{idx}", "/v1/payouts", f"k_{idx}",
                [LedgerLeg("clearing", "DEBIT", amt), LedgerLeg("merchant", "CREDIT", net), LedgerLeg("fee", "CREDIT", fee)],
            )
            self.assertFalse(rep)
            self.assertEqual(ledger.net_trial_balance("USD"), 0)
            self.assertEqual(ledger.balance_of("clearing"), amt)
            self.assertEqual(e.seq, 1)
        return _t
    setattr(TestLedgerOutboxAndSigner, f"test_ledger_amount_matrix_{_idx:02d}", _mk_ledger_case())


class TestAttestationDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = {
            "signature_fail_rate_pct": 0.1,
            "replay_attempt_rate_pct": 0.02,
            "dlq_backlog_count": 2,
            "outbox_lag_seconds": 1.4,
            "ledger_imbalance_count": 0,
            "idempotency_collision_pct": 0.01,
            "p99_webhook_dispatch_ms": 240.0,
        }

    def test_attestation_chain_and_secret_blocker(self) -> None:
        led = WebhookAttestationLedger("super_strong_hmac_key_2027")
        led.append("ci-bot", "deploy", {"version": "v2.37.0"})
        led.append("gate", "verify", {"tests": 620})
        self.assertTrue(led.verify_chain())
        with self.assertRaises(WebhookSecurityError):
            led.append("bad-bot", "leak", {"secret": "whsec_abcdef1234567890abcdef"})
        self.assertTrue(contains_sensitive_webhook_payload("sk_live_1234567890abcdef1234"))

    def test_healthy_gate_approves(self) -> None:
        res = WebhookLedgerReleaseGate().evaluate(build_hardened_webhook_ledger_policy(), self.healthy_tel, 99.99)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = WebhookDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestAttestationDriftAndGate, f"test_single_drift_{_s}", _mk_drift())

# 18 error/warning rules x 2 amounts x 21 drift pairs -> slice 425 integrated stress tests -> total 620 tests
ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
for _idx, (_rid, _amt, (_sa, _sb)) in enumerate(
    itertools.islice(
        itertools.product(ERROR_RULES, [4999, 19900], DRIFT_PAIRS),
        425,
    ),
    start=1,
):
    def _mk_stress(rid: str = _rid, amt: int = _amt, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_webhook_ledger_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            sla = WebhookReliabilityCalculator().evaluate_sla(1_000_000, amt / 100.0)
            gate = WebhookLedgerReleaseGate().evaluate(p, tel, sla["delivery_success_pct"])
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(sa, gate["blocking_reasons"])
            self.assertIn(sb, gate["blocking_reasons"])
            self.assertGreater(sla["prevented_loss_usd"], 0.0)
        return _t
    setattr(TestAttestationDriftAndGate, f"test_integrated_webhook_gate_stress_{_idx:03d}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
