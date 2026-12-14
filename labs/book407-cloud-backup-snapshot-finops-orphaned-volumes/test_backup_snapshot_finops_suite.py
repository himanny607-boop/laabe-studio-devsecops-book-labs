#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 407 Cloud Backup & Snapshot FinOps."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from backup_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    BackupAttestationLedger,
    BackupFinOpsDriftMonitor,
    BackupFinOpsReleaseGate,
    BackupSecurityError,
    build_healthy_telemetry,
    contains_sensitive_backup_secret,
)
from backup_snapshot_cost_engine import (
    CrossRegionBackupArbitragePlanner,
    OrphanedVolumeDetector,
    SnapshotRetentionCostModel,
)
from backup_snapshot_finops_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_backup_policy,
    build_hardened_backup_policy,
    clone_and_mutate,
    export_backup_sarif,
)


class TestBackupPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_backup_policy(build_hardened_backup_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("BKUP003")
        sarif = export_backup_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "BKUP003")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_backup_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestBackupPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_backup_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_backup_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestBackupPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestBackupCostAndOrphanEngine(unittest.TestCase):
    def test_orphan_volume_detector_calculates_waste(self) -> None:
        vols = [
            {"volume_id": "vol-1", "size_gb": 500, "attached": False, "unattached_days": 18},
            {"volume_id": "vol-2", "size_gb": 200, "attached": True, "unattached_days": 0},
            {"volume_id": "vol-3", "size_gb": 100, "attached": False, "unattached_days": 2},
        ]
        rep = OrphanedVolumeDetector().analyze(vols, ttl_days=7)
        self.assertEqual(rep["orphan_count"], 1)
        self.assertEqual(rep["reclaimable_gb"], 500.0)
        self.assertGreater(rep["annual_savings_usd"], 400.0)

    def test_orphan_detector_invalid_ttl_raises(self) -> None:
        with self.assertRaises(ValueError):
            OrphanedVolumeDetector().analyze([], ttl_days=-1)

    def test_retention_cost_model_achieves_finops_target(self) -> None:
        res = SnapshotRetentionCostModel().evaluate(1000.0, 2.5, 90, archive_after_days=30, dedup_ratio=2.0)
        self.assertTrue(res["meets_finops_target"])
        self.assertLess(res["optimized_monthly_usd"], res["unoptimized_monthly_usd"])

    def test_cross_region_arbitrage_restricts_dev(self) -> None:
        planner = CrossRegionBackupArbitragePlanner()
        t0 = planner.plan("tier0", 10.0, 2.0)
        dev = planner.plan("dev", 10.0, 2.0)
        self.assertTrue(t0["replicate_cross_region"])
        self.assertFalse(dev["replicate_cross_region"])
        self.assertGreater(dev["avoided_dr_waste_usd"], 500.0)


for _chg in (1.0, 2.5, 5.0):
    for _ret in (30, 60, 90, 180, 365):
        def _mk_ret(chg: float = _chg, ret: int = _ret):
            def _t(self: unittest.TestCase) -> None:
                res = SnapshotRetentionCostModel().evaluate(500.0, chg, ret, archive_after_days=30, dedup_ratio=2.0)
                self.assertTrue(res["meets_finops_target"])
            return _t
        setattr(TestBackupCostAndOrphanEngine, f"test_ret_model_{str(_chg).replace('.', '_')}_{_ret}", _mk_ret())


class TestBackupLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = BackupAttestationLedger("super-secret-backup-finops-hmac-2027")
        ledger.append("finops", "sweep", {"orphans_deleted": 4})
        ledger.append("sre", "restore_drill", {"rto_minutes": 11})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["orphans_deleted"] = 0
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_secrets(self) -> None:
        ledger = BackupAttestationLedger("super-secret-backup-finops-hmac-2027")
        with self.assertRaises(BackupSecurityError):
            ledger.append("finops", "bad", {"key": "AKIAIOSFODNN7EXAMPLE"})
        self.assertTrue(contains_sensitive_backup_secret("ghp_abcdef1234567890"))

    def test_healthy_gate_approves(self) -> None:
        res = BackupFinOpsReleaseGate().evaluate(build_hardened_backup_policy(), self.healthy_tel, 96.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_savings_score_blocks_gate(self) -> None:
        res = BackupFinOpsReleaseGate().evaluate(build_hardened_backup_policy(), self.healthy_tel, 60.0)
        self.assertFalse(res["approved"])
        self.assertIn("SAVINGS_SCORE_BELOW_80", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = BackupFinOpsDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestBackupLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, ["tier0", "dev"], DRIFT_PAIRS), 427))
for _idx, (_rid, _tier, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, tier: str = _tier, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_backup_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            arb = CrossRegionBackupArbitragePlanner().plan(tier, 8.0, 1.5)
            score = 95.0 if arb["vault_strategy"] else 50.0
            gate = BackupFinOpsReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestBackupLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_{_tier}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
