#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 460 B2B SaaS Trust-Center & Q&A Automation."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from tcqa_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    TcqaAttestationLedger,
    TcqaDriftMonitor,
    TcqaReleaseGate,
    TcqaSecurityError,
    build_healthy_telemetry,
    contains_sensitive_trust_secret,
)
from trust_center_and_qa_engine import (
    EnterpriseDealSecurityMicroCentLedger,
    GroundedQuestionnaireRagEngine,
    NdaVaultAccessAndWatermarkEngine,
)
from trust_center_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_tcqa_policy,
    build_hardened_tcqa_policy,
    clone_and_mutate,
    export_tcqa_sarif,
)


class TestTcqaPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_tcqa_policy(build_hardened_tcqa_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("TCQA004")
        sarif = export_tcqa_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "TCQA004")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_tcqa_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestTcqaPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_tcqa_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_tcqa_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestTcqaPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestTrustCenterAndQaEngine(unittest.TestCase):
    def test_nda_vault_access_and_watermarking(self) -> None:
        eng = NdaVaultAccessAndWatermarkEngine()
        ok = eng.evaluate_access_requests([
            {"request_id": "req_01", "buyer_email": "ciso@acme.com", "nda_signed": True, "tenant_acl_ok": True, "approval_minutes": 2.5},
        ])
        self.assertTrue(ok["vault_compliant"])
        self.assertEqual(len(ok["watermarks_issued"]), 1)
        bad = eng.evaluate_access_requests([
            {"request_id": "req_02", "buyer_email": "sec@globex.io", "nda_signed": False, "tenant_acl_ok": False, "approval_minutes": 40.0},
        ])
        self.assertFalse(bad["vault_compliant"])
        self.assertEqual(bad["violation_count"], 3)

    def test_grounded_questionnaire_rag_enforces_citations_and_signoff(self) -> None:
        eng = GroundedQuestionnaireRagEngine()
        ok = eng.evaluate_questionnaire_items([
            {"question_id": "Q-101", "citation_ids": ["SOC2-CC6.1", "ENC-02"], "confidence": 0.96, "human_approved": True, "contains_unverified_claim": False},
        ])
        self.assertTrue(ok["questionnaire_ready"])
        self.assertEqual(ok["approved_items"], 1)
        bad = eng.evaluate_questionnaire_items([
            {"question_id": "Q-102", "citation_ids": [], "confidence": 0.65, "human_approved": False, "contains_unverified_claim": True},
        ])
        self.assertFalse(bad["questionnaire_ready"])
        self.assertEqual(bad["routed_to_sme_count"], 1)
        self.assertEqual(bad["violation_count"], 4)

    def test_deal_security_micro_cent_ledger_zero_imbalance(self) -> None:
        shares = [
            {"deal_id": "ENT-ACME-450K", "weighted_qa_items": 320.0},
            {"deal_id": "ENT-GLOBEX-280K", "weighted_qa_items": 210.5},
            {"deal_id": "ENT-INITECH-190K", "weighted_qa_items": 169.5},
        ]
        res = EnterpriseDealSecurityMicroCentLedger().reconcile_deal_review_attribution(2415.89, shares)
        self.assertTrue(res["reconciled"])
        self.assertEqual(res["imbalance_micro_cents"], 0)
        self.assertEqual(res["allocated_micro_cents"], res["total_micro_cents"])

    def test_rag_empty_raises(self) -> None:
        with self.assertRaises(ValueError):
            GroundedQuestionnaireRagEngine().evaluate_questionnaire_items([])


for _conf in (0.91, 0.95, 0.99):
    for _mins in (1.0, 4.0, 8.0, 11.0, 14.0):
        def _mk_tc(cf: float = _conf, mn: float = _mins):
            def _t(self: unittest.TestCase) -> None:
                v_rep = NdaVaultAccessAndWatermarkEngine().evaluate_access_requests([
                    {"request_id": f"r_{int(cf*100)}_{int(mn)}", "buyer_email": "buyer@enterprise.com", "nda_signed": True, "tenant_acl_ok": True, "approval_minutes": mn},
                ])
                q_rep = GroundedQuestionnaireRagEngine().evaluate_questionnaire_items([
                    {"question_id": f"Q_{int(cf*100)}_{int(mn)}", "citation_ids": ["CTRL-1"], "confidence": cf, "human_approved": True, "contains_unverified_claim": False},
                ])
                self.assertTrue(v_rep["vault_compliant"])
                self.assertTrue(q_rep["questionnaire_ready"])
            return _t
        setattr(TestTrustCenterAndQaEngine, f"test_tc_c{int(_conf*100)}_m{int(_mins)}", _mk_tc())


class TestTcqaLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = TcqaAttestationLedger("super-secret-tcqa-trust-center-key-2027")
        ledger.append("grc-lead", "approve_nda_vault", {"deal_id": "ENT-ACME", "buyer": "ciso@acme.com"})
        ledger.append("appsec-sme", "signoff_sig_lite", {"deal_id": "ENT-ACME", "items": 210})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["buyer"] = "tampered@evil.com"
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_secrets(self) -> None:
        ledger = TcqaAttestationLedger("super-secret-tcqa-trust-center-key-2027")
        with self.assertRaises(TcqaSecurityError):
            ledger.append("ops", "bad", {"key": "AKIA" + "IOSFODNN7EXAMPLE"})
        self.assertTrue(contains_sensitive_trust_secret("sk_live_" + "AbCdEfGh1234567890"))

    def test_healthy_gate_approves(self) -> None:
        res = TcqaReleaseGate().evaluate(build_hardened_tcqa_policy(), self.healthy_tel, 100.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_partial_human_signoff_blocks_gate(self) -> None:
        res = TcqaReleaseGate().evaluate(build_hardened_tcqa_policy(), self.healthy_tel, 85.0)
        self.assertFalse(res["approved"])
        self.assertIn("HUMAN_SIGNOFF_COVERAGE_BELOW_100", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = TcqaDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestTcqaLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [90.0, 100.0], DRIFT_PAIRS), 427))
for _idx, (_rid, _sig_pct, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, sig_pct: float = _sig_pct, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_tcqa_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            gate = TcqaReleaseGate().evaluate(p, tel, sig_pct)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestTcqaLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_s{int(_sig_pct)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
