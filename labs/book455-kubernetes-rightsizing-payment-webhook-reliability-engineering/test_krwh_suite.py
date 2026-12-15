#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 455 K8s Rightsizing & Payment Webhook Reliability."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from k8s_rightsizing_and_webhook_engine import (
    FinopsAndPaymentMicroCentLedger,
    KubernetesWorkloadRightsizingEngine,
    PaymentWebhookIdempotencyEngine,
)
from k8s_webhook_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_krwh_policy,
    build_hardened_krwh_policy,
    clone_and_mutate,
    export_krwh_sarif,
)
from krwh_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    KrwhAttestationLedger,
    KrwhDriftMonitor,
    KrwhReleaseGate,
    KrwhSecurityError,
    build_healthy_telemetry,
    contains_sensitive_krwh_secret,
)


class TestKrwhPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_krwh_policy(build_hardened_krwh_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("KRWH005")
        sarif = export_krwh_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "KRWH005")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_krwh_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestKrwhPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_krwh_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_krwh_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestKrwhPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestK8sRightsizingAndWebhookEngine(unittest.TestCase):
    def test_k8s_rightsizing_and_karpenter_savings(self) -> None:
        rep = KubernetesWorkloadRightsizingEngine().evaluate_workloads([
            {
                "deployment": "checkout-api",
                "replicas": 12,
                "requested_cpu_cores": 1.0,
                "p95_cpu_cores": 0.65,
                "requested_mem_gb": 2.0,
                "p95_mem_gb": 1.3,
                "limit_to_request_ratio": 1.5,
                "has_pdb": True,
                "karpenter_spot_enabled": True,
            }
        ])
        self.assertTrue(rep["rightsizing_compliant"])
        self.assertGreater(rep["savings_pct"], 50.0)

    def test_k8s_overprovisioned_violations_caught(self) -> None:
        rep = KubernetesWorkloadRightsizingEngine().evaluate_workloads([
            {
                "deployment": "bloated-worker",
                "replicas": 4,
                "requested_cpu_cores": 4.0,
                "p95_cpu_cores": 0.5,
                "requested_mem_gb": 16.0,
                "p95_mem_gb": 2.0,
                "limit_to_request_ratio": 5.0,
                "has_pdb": False,
                "karpenter_spot_enabled": False,
            }
        ])
        self.assertFalse(rep["rightsizing_compliant"])
        self.assertEqual(rep["violation_count"], 3)

    def test_webhook_hmac_dedup_and_replay_defense(self) -> None:
        eng = PaymentWebhookIdempotencyEngine()
        secret = "whsec_test_stripe_secret_key_2027"
        now_ts = 1_790_000_000
        b1 = '{"id":"evt_101","amount":4990}'
        b2 = '{"id":"evt_102","amount":1999}'
        sig1 = eng.sign_payload(secret, now_ts - 15, b1)
        sig_stale = eng.sign_payload(secret, now_ts - 900, b2)
        rep = eng.process_webhooks(
            [
                {"event_id": "evt_101", "timestamp": now_ts - 15, "raw_body": b1, "signature": sig1, "amount_micro_cents": 4_990_000_000},
                {"event_id": "evt_101", "timestamp": now_ts - 15, "raw_body": b1, "signature": sig1, "amount_micro_cents": 4_990_000_000},
                {"event_id": "evt_102", "timestamp": now_ts - 900, "raw_body": b2, "signature": sig_stale, "amount_micro_cents": 1_999_000_000},
            ],
            secret,
            now_ts,
        )
        self.assertEqual(rep["accepted_unique_count"], 1)
        self.assertEqual(rep["deduplicated_replay_count"], 1)
        self.assertEqual(rep["rejected_count"], 1)
        self.assertFalse(rep["webhook_integrity_clean"])

    def test_namespace_micro_cent_ledger_zero_imbalance(self) -> None:
        shares = [
            {"namespace": "payments-core", "weighted_cpu_mem_tx_units": 510.75},
            {"namespace": "webhook-ingress", "weighted_cpu_mem_tx_units": 289.25},
            {"namespace": "checkout-worker", "weighted_cpu_mem_tx_units": 200.0},
        ]
        res = FinopsAndPaymentMicroCentLedger().reconcile_namespace_and_settlement_spend(18423.67, shares)
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertEqual(res["allocated_micro_cents"], res["total_micro_cents"])


for _rep in (4, 8, 16):
    for _cpu in (0.4, 0.8, 1.2, 2.0, 4.0):
        def _mk_wl(r: int = _rep, c: float = _cpu):
            def _t(self: unittest.TestCase) -> None:
                rep = KubernetesWorkloadRightsizingEngine().evaluate_workloads([
                    {
                        "deployment": f"svc-r{r}-c{int(c*10)}",
                        "replicas": r,
                        "requested_cpu_cores": c,
                        "p95_cpu_cores": c * 0.72,
                        "requested_mem_gb": c * 2.0,
                        "p95_mem_gb": c * 1.45,
                        "limit_to_request_ratio": 1.5,
                        "has_pdb": True,
                        "karpenter_spot_enabled": True,
                    }
                ])
                self.assertTrue(rep["rightsizing_compliant"])
                self.assertGreater(rep["monthly_savings_usd"], 0.0)
            return _t
        setattr(TestK8sRightsizingAndWebhookEngine, f"test_wl_r{ _rep }_c{int(_cpu*10)}", _mk_wl())


class TestKrwhLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = KrwhAttestationLedger("super-secret-krwh-k8s-webhook-key-2027")
        ledger.append("k8s-finops-bot", "apply_vpa_patch", {"deployment": "checkout-api", "cpu_req": 0.75})
        ledger.append("payments-sre", "replay_dlq_event", {"event_id": "evt_991", "status": "ok"})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["cpu_req"] = 32.0
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_webhook_secrets(self) -> None:
        ledger = KrwhAttestationLedger("super-secret-krwh-k8s-webhook-key-2027")
        with self.assertRaises(KrwhSecurityError):
            ledger.append("ops", "bad", {"sec": "whsec_" + "AbCdEfGh1234567890"})
        self.assertTrue(contains_sensitive_krwh_secret("sk_live_" + "AbCdEfGh1234567890"))

    def test_healthy_gate_approves(self) -> None:
        res = KrwhReleaseGate().evaluate(build_hardened_krwh_policy(), self.healthy_tel, 100.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_partial_idempotency_blocks_gate(self) -> None:
        res = KrwhReleaseGate().evaluate(build_hardened_krwh_policy(), self.healthy_tel, 88.0)
        self.assertFalse(res["approved"])
        self.assertIn("IDEMPOTENCY_COVERAGE_BELOW_100", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = KrwhDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestKrwhLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [80.0, 100.0], DRIFT_PAIRS), 427))
for _idx, (_rid, _idem_pct, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, idem_pct: float = _idem_pct, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_krwh_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            gate = KrwhReleaseGate().evaluate(p, tel, idem_pct)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestKrwhLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_i{int(_idem_pct)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
