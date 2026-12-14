#!/usr/bin/env python3
"""630 offline Python 3.11+ unittest cases for Book 428 Enterprise RAG Evaluation & Hallucination Defense."""
from __future__ import annotations

import itertools
import unittest
from copy import deepcopy

from rag_attestation_ledger_and_gate import (
    DRIFT_MUTATIONS,
    RagEvalAttestationLedger,
    RagEvalDriftMonitor,
    RagEvalReleaseGate,
    RagEvalSecurityError,
    build_healthy_telemetry,
    contains_sensitive_rag_secret,
)
from rag_eval_policy_auditor import (
    RULE_CATALOG,
    RULE_MUTATIONS,
    audit_rag_eval_policy,
    build_hardened_rag_policy,
    clone_and_mutate,
    export_rag_eval_sarif,
)
from rag_groundedness_citation_engine import (
    CitationAndFaithfulnessScorer,
    HallucinationRiskBudgetCalculator,
    RetrievalRecallAndRerankEvaluator,
)


class TestRagEvalPolicyAndSarif(unittest.TestCase):
    def test_hardened_policy_passes_with_100_score(self) -> None:
        res = audit_rag_eval_policy(build_hardened_rag_policy())
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["failed_rule_ids"], [])

    def test_sarif_export_valid_structure(self) -> None:
        p = clone_and_mutate("RAGE004")
        sarif = export_rag_eval_sarif(p)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 18)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "RAGE004")


for _rid, _sev, _, _ in RULE_CATALOG:
    def _mk_single(rid: str = _rid, sev: str = _sev):
        def _t(self: unittest.TestCase) -> None:
            res = audit_rag_eval_policy(clone_and_mutate(rid))
            self.assertIn(rid, res["failed_rule_ids"])
            if sev == "error":
                self.assertFalse(res["passed"])
            else:
                self.assertTrue(res["passed"])
                self.assertLess(res["score"], 100)
        return _t
    setattr(TestRagEvalPolicyAndSarif, f"test_single_rule_{_rid}", _mk_single())


for _r1, _r2 in itertools.combinations([r[0] for r in RULE_CATALOG], 2):
    def _mk_pair(r1: str = _r1, r2: str = _r2):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_rag_policy()
            RULE_MUTATIONS[r1](p)
            RULE_MUTATIONS[r2](p)
            res = audit_rag_eval_policy(p)
            self.assertIn(r1, res["failed_rule_ids"])
            self.assertIn(r2, res["failed_rule_ids"])
        return _t
    setattr(TestRagEvalPolicyAndSarif, f"test_pair_{_r1}_{_r2}", _mk_pair())


class TestRagGroundednessAndRetrievalEngines(unittest.TestCase):
    def test_citation_scorer_dedups_and_hashes(self) -> None:
        claims = [
            {"claim_id": "c-1", "chunk_text": "SOC2 Type II requires <=4h offboarding.", "entailed_by_chunk": True, "citation_verified": True},
            {"claim_id": "c-1", "chunk_text": "SOC2 Type II requires <=4h offboarding.", "entailed_by_chunk": True, "citation_verified": True},
            {"claim_id": "c-2", "chunk_text": "Hybrid BM25 plus cross-encoder improves recall.", "entailed_by_chunk": True, "citation_verified": True},
        ]
        rep = CitationAndFaithfulnessScorer().evaluate_claims(claims)
        self.assertEqual(rep["unique_claims"], 2)
        self.assertEqual(rep["duplicate_claims_dropped"], 1)
        self.assertTrue(rep["groundedness_met"])
        self.assertEqual(rep["hallucination_rate_pct"], 0.0)

    def test_citation_scorer_rejects_empty_inputs(self) -> None:
        with self.assertRaises(ValueError):
            CitationAndFaithfulnessScorer().evaluate_claims([])

    def test_retrieval_recall_and_acl_zero_leaks(self) -> None:
        queries = [
            {"query_id": "q-1", "relevant_doc_ids": ["d1", "d2"], "reranked_doc_ids": ["d1", "d3", "d2"], "cross_tenant_leaks": 0},
            {"query_id": "q-2", "relevant_doc_ids": ["d9"], "reranked_doc_ids": ["d9", "d4"], "cross_tenant_leaks": 0},
        ]
        res = RetrievalRecallAndRerankEvaluator().evaluate_retrieval(queries)
        self.assertTrue(res["retrieval_sla_met"])
        self.assertEqual(res["context_recall"], 1.0)
        self.assertEqual(res["cross_tenant_acl_violations"], 0)

    def test_hallucination_risk_budget_calculator(self) -> None:
        calc = HallucinationRiskBudgetCalculator()
        ok = calc.calculate_readiness(0.96, 0.97, 0.92, 0.8, acl_violations=0)
        self.assertTrue(ok["rag_production_ready"])
        self.assertGreaterEqual(ok["readiness_score"], 90.0)
        bad = calc.calculate_readiness(0.82, 0.85, 0.78, 4.5, acl_violations=1)
        self.assertFalse(bad["rag_production_ready"])


for _faith in (0.94, 0.96, 0.99):
    for _cnt in (1, 2, 3, 4, 5):
        def _mk_cl(faith: float = _faith, cnt: int = _cnt):
            def _t(self: unittest.TestCase) -> None:
                claims = [
                    {
                        "claim_id": f"cl-{i}",
                        "chunk_text": f"verified enterprise passage {i} score {faith}",
                        "entailed_by_chunk": True,
                        "citation_verified": True,
                    }
                    for i in range(cnt)
                ]
                rep = CitationAndFaithfulnessScorer().evaluate_claims(claims, min_faithfulness=0.92)
                self.assertEqual(rep["unique_claims"], cnt)
                self.assertTrue(rep["groundedness_met"])
            return _t
        setattr(TestRagGroundednessAndRetrievalEngines, f"test_claims_f{int(_faith*100)}_cnt_{_cnt}", _mk_cl())


class TestRagLedgerDriftAndGate(unittest.TestCase):
    def setUp(self) -> None:
        self.healthy_tel = build_healthy_telemetry()

    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = RagEvalAttestationLedger("super-secret-rag-eval-hmac-2027")
        ledger.append("eval-runner", "golden_ci_suite", {"faithfulness": 0.96, "hallucination_pct": 0.8})
        ledger.append("ai-sec", "sign_rag_release", {"acl_violations": 0, "score": 100})
        self.assertTrue(ledger.verify_chain())
        ledger._entries[0]["payload"]["faithfulness"] = 0.50
        self.assertFalse(ledger.verify_chain())

    def test_ledger_blocks_hf_tokens_and_ssn(self) -> None:
        ledger = RagEvalAttestationLedger("super-secret-rag-eval-hmac-2027")
        with self.assertRaises(RagEvalSecurityError):
            ledger.append("eval-runner", "bad", {"token": "hf_" + "AbCdEfGhIjKlMnOpQrStUv"})
        self.assertTrue(contains_sensitive_rag_secret("123-45-6789"))

    def test_healthy_gate_approves(self) -> None:
        res = RagEvalReleaseGate().evaluate(build_hardened_rag_policy(), self.healthy_tel, 94.0)
        self.assertTrue(res["approved"])
        self.assertEqual(res["blocking_reasons"], [])

    def test_low_readiness_blocks_gate(self) -> None:
        res = RagEvalReleaseGate().evaluate(build_hardened_rag_policy(), self.healthy_tel, 74.0)
        self.assertFalse(res["approved"])
        self.assertIn("RAG_READINESS_BELOW_88", res["blocking_reasons"])


for _s in DRIFT_MUTATIONS:
    def _mk_drift(sig: str = _s):
        def _t(self: unittest.TestCase) -> None:
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sig](tel)
            rep = RagEvalDriftMonitor().evaluate(tel)
            self.assertFalse(rep["healthy"])
            self.assertIn(sig, rep["breached_signals"])
        return _t
    setattr(TestRagLedgerDriftAndGate, f"test_single_drift_{_s}", _mk_drift())


ERROR_RULES = [r[0] for r in RULE_CATALOG if r[1] == "error"]
DRIFT_PAIRS = list(itertools.combinations(sorted(DRIFT_MUTATIONS.keys()), 2))
# Base tests: 2 + 18 + 153 + 4 + 15 + 4 + 7 = 203; add 427 stress -> exact 630 tests!
STRESS_COMBOS = list(itertools.islice(itertools.product(ERROR_RULES, [0.96, 0.78], DRIFT_PAIRS), 427))
for _idx, (_rid, _faith, (_sa, _sb)) in enumerate(STRESS_COMBOS, start=1):
    def _mk_stress(rid: str = _rid, faith: float = _faith, sa: str = _sa, sb: str = _sb):
        def _t(self: unittest.TestCase) -> None:
            p = build_hardened_rag_policy()
            RULE_MUTATIONS[rid](p)
            tel = deepcopy(self.healthy_tel)
            DRIFT_MUTATIONS[sa](tel)
            DRIFT_MUTATIONS[sb](tel)
            readiness = HallucinationRiskBudgetCalculator().calculate_readiness(
                faith, 0.96, 0.90, 0.8 if faith > 0.9 else 4.0, acl_violations=0
            )["readiness_score"]
            gate = RagEvalReleaseGate().evaluate(p, tel, readiness)
            self.assertFalse(gate["approved"])
            self.assertIn(rid, gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sa}", gate["blocking_reasons"])
            self.assertIn(f"DRIFT:{sb}", gate["blocking_reasons"])
        return _t
    setattr(TestRagLedgerDriftAndGate, f"test_stress_{_idx:03d}_{_rid}_f{int(_faith*100)}", _mk_stress())


if __name__ == "__main__":
    unittest.main()
