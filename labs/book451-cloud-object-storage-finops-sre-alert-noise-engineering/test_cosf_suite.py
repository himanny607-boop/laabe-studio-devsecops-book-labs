#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 451 Cloud Object-Storage FinOps & SRE Alert-Noise."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from cosf_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    CosfAttestationLedger,
    CosfDriftMonitor,
    CosfReleaseGate,
    CosfSecurityError,
    build_healthy_telemetry,
    contains_sensitive_cosf_secret,
)
from object_storage_sre_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_cosf_policy,
    build_hardened_cosf_policy,
    clone_and_mutate,
    export_cosf_sarif,
)
from storage_lifecycle_and_alert_noise_engine import (
    ObjectStorageLifecycleAndEgressOptimizer,
    SreBurnRateAndAlertNoiseFilter,
    StorageAndOncallMicroCentLedger,
)


class TestCosfPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_cosf_policy(build_hardened_cosf_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("COSF005")
        sarif = export_cosf_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "COSF005")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_cosf_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestCosfPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_cosf_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_cosf_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestCosfPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestStorageLifecycleAndNoiseEngine(unittest.TestCase):
    def test_bucket_lifecycle_and_r2_egress_savings(self) -> None:
        rep = ObjectStorageLifecycleAndEgressOptimizer().evaluate_buckets([
            {
                "bucket_name": "media-prod",
                "hot_gb": 5000.0,
                "cold_gb": 20000.0,
                "archive_gb": 80000.0,
                "orphan_multipart_gb": 400.0,
                "monthly_egress_gb": 12000.0,
                "multipart_abort_days": 3,
                "zero_egress_cdn_enabled": True,
            }
        ])
        self.assertTrue(rep["finops_compliant"])
        self.assertGreater(rep["savings_pct"], 50.0)

    def test_bucket_violations_caught(self) -> None:
        rep = ObjectStorageLifecycleAndEgressOptimizer().evaluate_buckets([
            {
                "bucket_name": "leaky-bucket",
                "hot_gb": 1000.0,
                "cold_gb": 0.0,
                "archive_gb": 0.0,
                "orphan_multipart_gb": 100.0,
                "monthly_egress_gb": 2500.0,
                "multipart_abort_days": 30,
                "zero_egress_cdn_enabled": False,
            }
        ])
        self.assertFalse(rep["finops_compliant"])
        self.assertEqual(rep["violation_count"], 2)

    def test_sre_burn_rate_filter_suppresses_noise(self) -> None:
        alerts = [
            {"alert_id": "a1", "fingerprint": "slo-api-5xx", "burn_rate_1h": 18.2, "burn_rate_5m": 22.0, "runbook_url": "https://runbooks.laabe.example/api-5xx", "requires_human_action": True, "inhibited_by_parent": False},
            {"alert_id": "a2", "fingerprint": "slo-api-5xx", "burn_rate_1h": 18.2, "burn_rate_5m": 22.0, "runbook_url": "https://runbooks.laabe.example/api-5xx", "requires_human_action": True, "inhibited_by_parent": False},
            {"alert_id": "a3", "fingerprint": "cpu-spike", "burn_rate_1h": 2.1, "burn_rate_5m": 4.0, "runbook_url": "", "requires_human_action": False, "inhibited_by_parent": False},
            {"alert_id": "a4", "fingerprint": "downstream-db", "burn_rate_1h": 20.0, "burn_rate_5m": 20.0, "runbook_url": "https://runbooks.laabe.example/db", "requires_human_action": True, "inhibited_by_parent": True},
        ]
        rep = SreBurnRateAndAlertNoiseFilter().evaluate_alert_stream(alerts)
        self.assertTrue(rep["noise_hygiene_clean"])
        self.assertEqual(rep["pages_emitted"], 1)
        self.assertEqual(rep["suppressed_noise_count"], 3)

    def test_storage_micro_cent_ledger_zero_imbalance(self) -> None:
        shares = [
            {"team_id": "ml-datasets", "weighted_tb_and_egress_units": 540.25},
            {"team_id": "media-cdn", "weighted_tb_and_egress_units": 309.75},
            {"team_id": "backup-vault", "weighted_tb_and_egress_units": 150.0},
        ]
        res = StorageAndOncallMicroCentLedger().reconcile_team_storage_spend(14987.43, shares)
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertEqual(res["allocated_micro_cents"], res["total_micro_cents"])


for _hot in (1000.0, 2500.0, 5000.0):
    for _days in (1, 2, 3, 5, 7):
        def _mk_bkt(h: float = _hot, d: int = _days):
            def _t(self: unittest.TestCase) -> None:
                rep = ObjectStorageLifecycleAndEgressOptimizer().evaluate_buckets([
                    {
                        "bucket_name": f"bkt-{int(h)}-{d}",
                        "hot_gb": h,
                        "cold_gb": h * 2.0,
                        "archive_gb": h * 4.0,
                        "orphan_multipart_gb": 10.0,
                        "monthly_egress_gb": 1000.0,
                        "multipart_abort_days": d,
                        "zero_egress_cdn_enabled": True,
                    }
                ])
                self.assertTrue(rep["finops_compliant"])
                self.assertGreater(rep["monthly_savings_usd"], 0.0)
            return _t
        setattr(TestStorageLifecycleAndNoiseEngine, f"test_bucket_h{int(_hot)}_d{_days}", _mk_bkt())


class TestCosfLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = CosfAttestationLedger("super-secret-cosf-storage-sre-key-2027")
        ledger.append("finops-bot", "apply_lifecycle", {"bucket": "media-prod", "abort_days": 3})
        ledger.append("sre-lead", "silence_noisy_rule", {"rule": "disk_info_warn"})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["abort_days"] = 999
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_cloud_keys(self) -> None:
        ledger = CosfAttestationLedger("super-secret-cosf-storage-sre-key-2027")
        with self.assertRaises(CosfSecurityError):
            ledger.append("ops", "bad", {"key": "AKIAIOSFODNN7EXAMPLE"})
        self.assertTrue(contains_sensitive_cosf_secret("xoxb-" + "1234567890" + "-abcdefghij123456"))

    def test_healthy_gate_approves(self) -> None:
        res = CosfReleaseGate().evaluate(build_hardened_cosf_policy(), self.healthy_tel, 92.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_actionable_ratio_blocks_gate(self) -> None:
        res = CosfReleaseGate().evaluate(build_hardened_cosf_policy(), self.healthy_tel, 64.0)
        self.assertFalse(res["approved"])
        self.assertIn("ACTIONABLE_PAGE_RATIO_BELOW_85", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = CosfDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestCosfLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [70.0, 92.0], DRIFT_PAIRS), 427))
for _idx, (_rid, _act_pct, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, act_pct: float = _act_pct, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_cosf_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            gate = CosfReleaseGate().evaluate(p, tel, act_pct)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestCosfLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_a{int(_act_pct)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
