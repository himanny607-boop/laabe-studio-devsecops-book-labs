#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 423 Continuous SOC2 & ISO-27001 Compliance Engineering."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from compliance_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    ComplianceAttestationLedger,
    ComplianceDriftMonitor,
    ComplianceReleaseGate,
    ComplianceSecurityError,
    build_healthy_telemetry,
    contains_sensitive_compliance_secret,
)
from compliance_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_compliance_policy,
    build_hardened_compliance_policy,
    clone_and_mutate,
    export_compliance_sarif,
)
from evidence_mapping_sla_engine import (
    AccessReviewAndOffboardingEvaluator,
    ContinuousAuditReadinessCalculator,
    ControlEvidenceMapper,
)


class TestCompliancePolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_compliance_policy(build_hardened_compliance_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("COMP005")
        sarif = export_compliance_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "COMP005")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_compliance_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestCompliancePolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_compliance_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_compliance_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestCompliancePolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestComplianceMappingAndSlaEngines(unittest.TestCase):
    def test_evidence_mapper_dedups_and_hashes(self) -> None:
        arts = [
            {"artifact_id": "ev-1", "soc2_control": "CC6.1", "iso27001_control": "A.5.15", "age_hours": 3.0, "digest_seed": "okta-mfa-1"},
            {"artifact_id": "ev-1", "soc2_control": "CC6.1", "iso27001_control": "A.5.15", "age_hours": 3.0, "digest_seed": "okta-mfa-1"},
            {"artifact_id": "ev-2", "soc2_control": "CC8.1", "iso27001_control": "A.8.32", "age_hours": 6.0, "digest_seed": "gh-branch-prot"},
        ]
        rep = ControlEvidenceMapper().evaluate_evidence(arts, max_freshness_hours=24.0)
        self.assertEqual(rep["unique_artifacts"], 2)
        self.assertEqual(rep["duplicate_artifacts_dropped"], 1)
        self.assertTrue(rep["evidence_sla_met"])
        self.assertEqual(rep["freshness_pct"], 100.0)

    def test_evidence_mapper_rejects_empty_inputs(self) -> None:
        with self.assertRaises(ValueError):
            ControlEvidenceMapper().evaluate_evidence([], max_freshness_hours=24.0)

    def test_offboarding_and_access_review_sla(self) -> None:
        ev = [{"user_id": "emp-101", "revocation_hours": 1.2}, {"user_id": "emp-102", "revocation_hours": 2.8}]
        gr = [{"grant_id": "g-1", "days_since_recert": 35}, {"grant_id": "g-2", "days_since_recert": 75}]
        res = AccessReviewAndOffboardingEvaluator().evaluate_identities(ev, gr)
        self.assertTrue(res["identity_sla_compliant"])
        self.assertEqual(res["late_offboarding_users"], [])

    def test_readiness_calculator_healthy_and_critical_penalty(self) -> None:
        calc = ContinuousAuditReadinessCalculator()
        ok = calc.calculate_readiness(automated_controls=56, manual_controls=4, passing_controls=60, open_critical_exceptions=0)
        self.assertTrue(ok["audit_ready"])
        self.assertGreaterEqual(ok["readiness_score"], 95.0)
        bad = calc.calculate_readiness(automated_controls=40, manual_controls=20, passing_controls=50, open_critical_exceptions=1)
        self.assertFalse(bad["audit_ready"])


for _age in (2.0, 12.0, 24.0):
    for _cnt in (1, 2, 3, 4, 5):
        def _mk_ev(age: float = _age, cnt: int = _cnt):
            def _t(self: unittest.TestCase) -> None:
                arts = [
                    {
                        "artifact_id": f"a-{i}",
                        "soc2_control": f"CC{6 + (i % 3)}.1",
                        "iso27001_control": f"A.8.{10 + i}",
                        "age_hours": age,
                        "digest_seed": f"seed-{i}",
                    }
                    for i in range(cnt)
                ]
                rep = ControlEvidenceMapper().evaluate_evidence(arts, max_freshness_hours=24.0)
                self.assertEqual(rep["unique_artifacts"], cnt)
                self.assertTrue(rep["evidence_sla_met"])
            return _t
        setattr(TestComplianceMappingAndSlaEngines, f"test_ev_age_{int(_age)}_cnt_{_cnt}", _mk_ev())


class TestComplianceLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = ComplianceAttestationLedger("super-secret-soc2-iso-hmac-2027")
        ledger.append("grc-collector", "collect_cc6_evidence", {"controls": 18, "freshness_h": 4.5})
        ledger.append("ciso-office", "sign_soc2_attestation", {"iso27001": "2022", "score": 100})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["controls"] = 999
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_secrets_and_ssn(self) -> None:
        ledger = ComplianceAttestationLedger("super-secret-soc2-iso-hmac-2027")
        with self.assertRaises(ComplianceSecurityError):
            ledger.append("grc-collector", "bad", {"api_key": "sk_live_" + "AbCdEfGhIjKlMnOpQr"})
        self.assertTrue(contains_sensitive_compliance_secret("123-45-6789"))

    def test_healthy_gate_approves(self) -> None:
        res = ComplianceReleaseGate().evaluate(build_hardened_compliance_policy(), self.healthy_tel, 96.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_readiness_score_blocks_gate(self) -> None:
        res = ComplianceReleaseGate().evaluate(build_hardened_compliance_policy(), self.healthy_tel, 72.0)
        self.assertFalse(res["approved"])
        self.assertIn("READINESS_SCORE_BELOW_88", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = ComplianceDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestComplianceLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [32, 56], DRIFT_PAIRS), 427))
for _idx, (_rid, _auto_cnt, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, auto_cnt: int = _auto_cnt, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_compliance_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            readiness = ContinuousAuditReadinessCalculator().calculate_readiness(auto_cnt, 60 - auto_cnt, 58 if auto_cnt == 56 else 44, 0)
            score = readiness["readiness_score"]
            gate = ComplianceReleaseGate().evaluate(p, tel, score)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestComplianceLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_a{_auto_cnt}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
