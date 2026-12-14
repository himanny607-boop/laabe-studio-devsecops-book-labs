#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 443 Cloud Commitment FinOps & Secrets-Zero."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from cfzs_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    CfzsAttestationLedger,
    CfzsDriftMonitor,
    CfzsReleaseGate,
    CfzsSecurityError,
    build_healthy_telemetry,
    contains_sensitive_cfzs_secret,
)
from commitment_finops_and_vault_engine import (
    CommitmentChargebackAndAmortizationLedger,
    SavingsPlanUtilizationOptimizer,
    VaultDynamicLeaseAndRotationEngine,
)
from commitment_secrets_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_cfzs_policy,
    build_hardened_cfzs_policy,
    clone_and_mutate,
    export_cfzs_sarif,
)


class TestCfzsPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_cfzs_policy(build_hardened_cfzs_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("CFZS003")
        sarif = export_cfzs_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "CFZS003")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_cfzs_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestCfzsPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_cfzs_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_cfzs_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestCfzsPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestCommitmentVaultAndChargeback(unittest.TestCase):
    def test_commitment_optimizer_computes_esr(self) -> None:
        plans = [
            {"commitment_id": "sp-compute-1y-a", "committed_hourly_usd": 42.0, "used_hourly_usd": 41.2, "ondemand_equiv_hourly_usd": 65.0},
            {"commitment_id": "sp-ec2-1y-b", "committed_hourly_usd": 18.0, "used_hourly_usd": 17.5, "ondemand_equiv_hourly_usd": 29.0},
        ]
        rep = SavingsPlanUtilizationOptimizer().evaluate_commitments(plans)
        self.assertTrue(rep["commitment_healthy"])
        self.assertGreaterEqual(rep["utilization_pct"], 95.0)
        self.assertGreaterEqual(rep["effective_savings_rate_pct"], 34.0)

    def test_commitment_optimizer_rejects_empty_inputs(self) -> None:
        with self.assertRaises(ValueError):
            SavingsPlanUtilizationOptimizer().evaluate_commitments([])

    def test_vault_dynamic_lease_and_rotation_engine(self) -> None:
        leases = [
            {"mount_path": "aws/sts/deploy", "lease_ttl_minutes": 20, "days_since_rotation": 5, "is_dynamic_oidc_or_vault": True},
            {"mount_path": "database/creds/prod", "lease_ttl_minutes": 30, "days_since_rotation": 7, "is_dynamic_oidc_or_vault": True},
        ]
        rep = VaultDynamicLeaseAndRotationEngine().evaluate_leases(leases)
        self.assertTrue(rep["secrets_zero_compliant"])
        self.assertEqual(rep["static_credential_mounts"], 0)

    def test_micro_cent_amortization_zero_imbalance(self) -> None:
        teams = [
            {"team": "checkout-core", "consumed_compute_units": 510.25},
            {"team": "ml-inference", "consumed_compute_units": 325.75},
            {"team": "data-platform", "consumed_compute_units": 164.0},
        ]
        res = CommitmentChargebackAndAmortizationLedger().reconcile_amortized_spend(148920.43, teams)
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertEqual(res["allocated_micro_cents"], res["total_micro_cents"])


for _used in (90, 94, 98):
    for _cnt in (1, 2, 3, 4, 5):
        def _mk_sp(used: int = _used, cnt: int = _cnt):
            def _t(self: unittest.TestCase) -> None:
                plans = [
                    {
                        "commitment_id": f"sp-1y-{i}",
                        "committed_hourly_usd": 100.0,
                        "used_hourly_usd": float(used),
                        "ondemand_equiv_hourly_usd": 152.0,
                    }
                    for i in range(cnt)
                ]
                rep = SavingsPlanUtilizationOptimizer().evaluate_commitments(plans)
                self.assertEqual(rep["commitments_audited"], cnt)
                self.assertTrue(rep["commitment_healthy"])
            return _t
        setattr(TestCommitmentVaultAndChargeback, f"test_sp_used_{_used}_cnt_{_cnt}", _mk_sp())


class TestCfzsLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = CfzsAttestationLedger("super-secret-cfzs-finops-vault-key-2027")
        ledger.append("finops-bot", "purchase_1y_compute_sp", {"hourly_usd": 42.0, "esr_pct": 34.5})
        ledger.append("secops-lead", "rotate_vault_kms", {"ttl_min": 30})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["hourly_usd"] = 999.0
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_vault_token_and_akia(self) -> None:
        ledger = CfzsAttestationLedger("super-secret-cfzs-finops-vault-key-2027")
        with self.assertRaises(CfzsSecurityError):
            ledger.append("secops-bot", "bad", {"tok": "hvs." + "AbCdEf0123456789GhIjKl"})
        self.assertTrue(contains_sensitive_cfzs_secret("AKIAIOSFODNN7EXAMPLE"))

    def test_healthy_gate_approves(self) -> None:
        res = CfzsReleaseGate().evaluate(build_hardened_cfzs_policy(), self.healthy_tel, 34.5)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_esr_blocks_gate(self) -> None:
        res = CfzsReleaseGate().evaluate(build_hardened_cfzs_policy(), self.healthy_tel, 14.0)
        self.assertFalse(res["approved"])
        self.assertIn("ESR_BELOW_28_PCT", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = CfzsDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestCfzsLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [55.0, 96.0], DRIFT_PAIRS), 427))
for _idx, (_rid, _used, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, used: float = _used, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_cfzs_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            esr = SavingsPlanUtilizationOptimizer().evaluate_commitments(
                [{"commitment_id": "sp-core", "committed_hourly_usd": 100.0, "used_hourly_usd": used, "ondemand_equiv_hourly_usd": 152.0}]
            )["effective_savings_rate_pct"]
            gate = CfzsReleaseGate().evaluate(p, tel, esr)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestCfzsLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_u{int(_used)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
