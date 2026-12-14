#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 432 Automated Privacy & EU AI-Act Engineering."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from dsar_consent_ai_act_engine import (
    ConsentAndRopaCoverageCalculator,
    DsarAndCryptoErasureEngine,
    EuAiActAndPiiLineageEvaluator,
)
from privacy_ai_act_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_privacy_ai_act_policy,
    build_hardened_privacy_policy,
    clone_and_mutate,
    export_privacy_ai_act_sarif,
)
from privacy_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    PrivacyAiActReleaseGate,
    PrivacyAttestationLedger,
    PrivacyComplianceSecurityError,
    PrivacyDriftMonitor,
    build_healthy_telemetry,
    contains_sensitive_pii_or_secret,
)


class TestPrivacyPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_privacy_ai_act_policy(build_hardened_privacy_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("PRVA005")
        sarif = export_privacy_ai_act_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "PRVA005")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_privacy_ai_act_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestPrivacyPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_privacy_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_privacy_ai_act_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestPrivacyPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestDsarAndEuAiActEngines(unittest.TestCase):
    def test_dsar_crypto_erasure_sla_passes(self) -> None:
        reqs = [
            {"request_id": "dsar-101", "framework": "gdpr", "elapsed_days": 9, "crypto_erased": True, "subprocessors_notified": True},
            {"request_id": "dsar-102", "framework": "ccpa", "elapsed_days": 14, "crypto_erased": True, "subprocessors_notified": True},
            {"request_id": "dsar-103", "framework": "cpra", "elapsed_days": 11, "crypto_erased": True, "subprocessors_notified": True},
        ]
        rep = DsarAndCryptoErasureEngine().evaluate_dsar_requests(reqs)
        self.assertTrue(rep["dsar_sla_met"])
        self.assertEqual(rep["frameworks_covered"], ["ccpa", "cpra", "gdpr"])

    def test_dsar_engine_rejects_empty_inputs(self) -> None:
        with self.assertRaises(ValueError):
            DsarAndCryptoErasureEngine().evaluate_dsar_requests([])

    def test_eu_ai_act_and_pii_lineage_evaluator(self) -> None:
        systems = [
            {"system_id": "credit-scorer", "annex_iii_tier": "high_risk", "fria_completed": True, "human_kill_switch": True, "pii_leak_count": 0, "training_opt_out_honored": True},
            {"system_id": "support-bot", "annex_iii_tier": "limited_risk", "fria_completed": True, "human_kill_switch": True, "pii_leak_count": 0, "training_opt_out_honored": True},
        ]
        rep = EuAiActAndPiiLineageEvaluator().evaluate_ai_systems(systems)
        self.assertTrue(rep["ai_act_compliant"])
        self.assertEqual(rep["high_risk_systems"], 1)

    def test_consent_and_ropa_readiness_calculator(self) -> None:
        domains = [
            {"domain": "eu-storefront", "consent_parity_pct": 99.0, "gpc_honored_pct": 100.0, "ropa_coverage_pct": 97.0},
            {"domain": "us-saas-app", "consent_parity_pct": 98.0, "gpc_honored_pct": 99.5, "ropa_coverage_pct": 96.0},
        ]
        res = ConsentAndRopaCoverageCalculator().compute_readiness(domains)
        self.assertTrue(res["privacy_ready"])
        self.assertGreaterEqual(res["readiness_score"], 95.0)


for _pct in (92.0, 96.0, 99.0):
    for _cnt in (1, 2, 3, 4, 5):
        def _mk_dom(pct: float = _pct, cnt: int = _cnt):
            def _t(self: unittest.TestCase) -> None:
                doms = [
                    {
                        "domain": f"region-{i}",
                        "consent_parity_pct": pct,
                        "gpc_honored_pct": pct,
                        "ropa_coverage_pct": pct,
                    }
                    for i in range(cnt)
                ]
                rep = ConsentAndRopaCoverageCalculator().compute_readiness(doms)
                self.assertEqual(rep["domains_evaluated"], cnt)
                self.assertTrue(rep["privacy_ready"])
            return _t
        setattr(TestDsarAndEuAiActEngines, f"test_readiness_pct_{int(_pct)}_cnt_{_cnt}", _mk_dom())


class TestPrivacyLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = PrivacyAttestationLedger("super-secret-privacy-ai-act-hmac-2027")
        ledger.append("dpo-automation", "crypto_erase_dek", {"subject_hash": "sha256:9f2c", "days": 9})
        ledger.append("ai-gov", "register_fria", {"model": "credit-scorer-v2", "art5_ok": True})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["days"] = 99
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_ssn_and_hf_tokens(self) -> None:
        ledger = PrivacyAttestationLedger("super-secret-privacy-ai-act-hmac-2027")
        with self.assertRaises(PrivacyComplianceSecurityError):
            ledger.append("dpo-automation", "bad", {"ssn": "123-45-6789"})
        self.assertTrue(contains_sensitive_pii_or_secret("hf_" + "AbCdEf0123456789XyZ"))

    def test_healthy_gate_approves(self) -> None:
        res = PrivacyAiActReleaseGate().evaluate(build_hardened_privacy_policy(), self.healthy_tel, 96.5)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_readiness_blocks_gate(self) -> None:
        res = PrivacyAiActReleaseGate().evaluate(build_hardened_privacy_policy(), self.healthy_tel, 74.0)
        self.assertFalse(res["approved"])
        self.assertIn("PRIVACY_READINESS_BELOW_90", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = PrivacyDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestPrivacyLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [78.0, 96.5], DRIFT_PAIRS), 427))
for _idx, (_rid, _readiness, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, readiness: float = _readiness, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_privacy_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            gate = PrivacyAiActReleaseGate().evaluate(p, tel, readiness)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestPrivacyLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_r{int(_readiness)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
