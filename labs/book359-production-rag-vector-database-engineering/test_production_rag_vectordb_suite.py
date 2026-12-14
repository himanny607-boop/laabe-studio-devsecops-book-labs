#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 359 Companion Lab (Lab #132) — 565+ Offline Unit Test Suite
Zero third-party dependencies (Python 3.11+ unittest stdlib only). MIT License.
"""
from __future__ import annotations

import itertools
import unittest
from typing import Any, Callable, Dict, List

from rag_attestation_ledger_and_gate import RagAttestationLedger, RagReleaseGate, RagRuntimeDriftDetector, RagSecurityViolationError, contains_sensitive_rag_payload
from rag_pipeline_policy_auditor import RULE_CATALOG, audit_rag_policy, build_hardened_rag_policy
from vector_retrieval_and_economics_engine import FaithfulnessAndHallucinationScorer, HybridRRFFusionEngine, IndexConfig, VectorIndexSizingCalculator

RULE_MUTATIONS: Dict[str, Callable[[Dict[str, Any]], None]] = {
    "RAGP001": lambda p: p["retrieval"].__setitem__("hybrid_bm25_dense_enabled", False),
    "RAGP002": lambda p: p["security"].__setitem__("pre_query_acl_filter_enforced", False),
    "RAGP003": lambda p: p["ingestion"].__setitem__("chunk_tokens", 128),
    "RAGP004": lambda p: p["retrieval"].__setitem__("parent_doc_expansion_enabled", False),
    "RAGP005": lambda p: p["grounding_and_budget"].__setitem__("min_faithfulness_score", 0.72),
    "RAGP006": lambda p: p["grounding_and_budget"].__setitem__("abstain_on_low_evidence", False),
    "RAGP007": lambda p: p["vectordb"].__setitem__("hnsw_recall_at_10", 0.89),
    "RAGP008": lambda p: p["retrieval"].__setitem__("p95_retrieval_latency_ms", 420),
    "RAGP009": lambda p: p["vectordb"].__setitem__("quantization_mode", "fp32"),
    "RAGP010": lambda p: p["retrieval"].__setitem__("reranker_top_k_candidates", 90),
    "RAGP011": lambda p: p["security"].__setitem__("prompt_injection_delimiter_guard", False),
    "RAGP012": lambda p: p["security"].__setitem__("pre_embed_pii_secret_scrubber", False),
    "RAGP013": lambda p: p["vectordb"].__setitem__("semantic_cache_hit_ratio", 0.12),
    "RAGP014": lambda p: p["grounding_and_budget"].__setitem__("max_context_tokens_per_query", 32000),
    "RAGP015": lambda p: p["ingestion"].__setitem__("cdc_tombstone_sync_hours", 72),
    "RAGP016": lambda p: p["vectordb"].__setitem__("replication_factor", 1),
    "RAGP017": lambda p: p["grounding_and_budget"].__setitem__("golden_eval_drop_pct", 5.5),
    "RAGP018": lambda p: p["ingestion"].__setitem__("embedding_model_pinned", False),
}

ALT_MUTATIONS: List[tuple[str, str, Callable[[Dict[str, Any]], None]]] = [
    ("RAGP001", "zero_rrf_k", lambda p: p["retrieval"].__setitem__("rrf_k", 0)),
    ("RAGP003", "low_overlap", lambda p: p["ingestion"].__setitem__("chunk_overlap_pct", 4.0)),
    ("RAGP005", "citation_disabled", lambda p: p["grounding_and_budget"].__setitem__("citation_verification_enabled", False)),
    ("RAGP009", "matryoshka_too_wide", lambda p: p["vectordb"].__setitem__("matryoshka_dim", 3072)),
    ("RAGP013", "cache_not_tenant_scoped", lambda p: p["vectordb"].__setitem__("cache_tenant_scoped", False)),
    ("RAGP016", "pitr_disabled", lambda p: p["vectordb"].__setitem__("pitr_snapshot_enabled", False)),
]


class TestRagPolicyBaselineAndSarif(unittest.TestCase):
    def test_hardened_baseline_passes_score_100(self) -> None:
        rep = audit_rag_policy(build_hardened_rag_policy())
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["rag_score"], 100)
        self.assertEqual(rep["total_rules"], 18)
        self.assertEqual(rep["sarif"]["version"], "2.1.0")
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 0)

    def test_all_18_mutations_combined_triggers_all_rules(self) -> None:
        pol = build_hardened_rag_policy()
        for mut in RULE_MUTATIONS.values():
            mut(pol)
        rep = audit_rag_policy(pol)
        self.assertFalse(rep["passed"])
        self.assertEqual(rep["finding_count"], 18)
        self.assertEqual(rep["rag_score"], 0)
        self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 18)

    def test_exact_boundary_thresholds_pass(self) -> None:
        pol = build_hardened_rag_policy()
        pol["retrieval"].update({"rrf_k": 1, "reranker_top_k_candidates": 40, "p95_retrieval_latency_ms": 220})
        pol["ingestion"].update({"chunk_tokens": 256, "chunk_overlap_pct": 10.0, "cdc_tombstone_sync_hours": 24})
        pol["vectordb"].update({"hnsw_recall_at_10": 0.95, "matryoshka_dim": 1024, "replication_factor": 2, "semantic_cache_hit_ratio": 0.35})
        pol["grounding_and_budget"].update({"min_faithfulness_score": 0.88, "max_context_tokens_per_query": 16000, "golden_eval_drop_pct": 2.0})
        self.assertTrue(audit_rag_policy(pol)["passed"])


class TestSingleRuleIsolation(unittest.TestCase):
    pass


def _attach_single_rule_tests() -> None:
    for rid, mut in RULE_MUTATIONS.items():
        def make_fn(rule_id: str, mutator: Callable[[Dict[str, Any]], None]) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                pol = build_hardened_rag_policy()
                mutator(pol)
                rep = audit_rag_policy(pol)
                self.assertEqual([f["rule_id"] for f in rep["findings"]], [rule_id])
                self.assertEqual(rep["findings"][0]["severity"], RULE_CATALOG[rule_id]["severity"])
            return test_fn
        setattr(TestSingleRuleIsolation, f"test_isolated_{rid}", make_fn(rid, mut))
    for rid, label, mut in ALT_MUTATIONS:
        def make_alt(rule_id: str, mutator: Callable[[Dict[str, Any]], None]) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                pol = build_hardened_rag_policy()
                mutator(pol)
                self.assertEqual([f["rule_id"] for f in audit_rag_policy(pol)["findings"]], [rule_id])
            return test_fn
        setattr(TestSingleRuleIsolation, f"test_alt_{rid}_{label}", make_alt(rid, mut))


_attach_single_rule_tests()


class TestPairwiseRuleCombinations(unittest.TestCase):
    pass


def _attach_pairwise_tests() -> None:
    for idx, (r1, r2) in enumerate(itertools.combinations(sorted(RULE_MUTATIONS.keys()), 2)):
        def make_pair(a: str, b: str) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                pol = build_hardened_rag_policy()
                RULE_MUTATIONS[a](pol)
                RULE_MUTATIONS[b](pol)
                rep = audit_rag_policy(pol)
                self.assertEqual(sorted(f["rule_id"] for f in rep["findings"]), [a, b])
                self.assertEqual(len(rep["sarif"]["runs"][0]["results"]), 2)
            return test_fn
        setattr(TestPairwiseRuleCombinations, f"test_pair_{idx:03d}_{r1}_{r2}", make_pair(r1, r2))


_attach_pairwise_tests()


class TestVectorSizingMatrix(unittest.TestCase):
    pass


def _attach_sizing_matrix_tests() -> None:
    calc = VectorIndexSizingCalculator()
    for n_vec in (100_000, 1_000_000, 10_000_000):
        for dim in (384, 768, 1536):
            for prec in ("fp32", "fp16", "int8", "binary"):
                for ef in (32, 64, 128, 256):
                    def make_fn(nv: int, dm: int, pr: str, efs: int) -> Callable[[unittest.TestCase], None]:
                        def test_fn(self: unittest.TestCase) -> None:
                            res = calc.estimate_footprint(IndexConfig(nv, dm, pr, 16, efs))
                            self.assertGreater(res["total_ram_gb"], 0.0)
                            self.assertGreaterEqual(res["estimated_recall_at_10"], 0.80)
                            self.assertLessEqual(res["estimated_recall_at_10"], 0.995)
                            self.assertGreater(res["estimated_p95_ms"], 0.0)
                        return test_fn
                    setattr(TestVectorSizingMatrix, f"test_size_n{n_vec}_d{dim}_{prec}_ef{ef}", make_fn(n_vec, dim, prec, ef))


_attach_sizing_matrix_tests()


class TestHybridRRFSweep(unittest.TestCase):
    pass


def _attach_rrf_sweep_tests() -> None:
    engine = HybridRRFFusionEngine()
    for k_val in (10, 30, 60, 100):
        for top_n in (2, 3, 5):
            for idx, (bm25, dense) in enumerate([
                (["a", "b", "c", "d"], ["b", "a", "e", "f"]),
                (["doc1", "doc2", "doc3"], ["doc3", "doc4", "doc1"]),
                (["x1", "x2", "x3", "x4", "x5"], ["x5", "x4", "x3", "x2", "x1"]),
                (["k1", "k2", "k3"], ["m1", "m2", "k1"]),
                (["p1", "p2", "p3", "p4"], ["p2", "p3", "p4", "p5"]),
                (["q1", "q2", "q3"], ["q1", "q2", "q3"]),
                (["r1", "r2", "r3", "r4"], ["r4", "r1", "r2", "r3"]),
                (["s1", "s2", "s3"], ["s2", "s1", "s4"]),
            ]):
                def make_fn(kv: int, tn: int, b: List[str], d: List[str]) -> Callable[[unittest.TestCase], None]:
                    def test_fn(self: unittest.TestCase) -> None:
                        out = engine.fuse(b, d, k=kv, top_n=tn)
                        self.assertEqual(len(out), min(tn, len(set(b) | set(d))))
                        self.assertGreaterEqual(out[0]["rrf_score"], out[-1]["rrf_score"])
                    return test_fn
                setattr(TestHybridRRFSweep, f"test_rrf_k{k_val}_n{top_n}_c{idx}", make_fn(k_val, top_n, bm25, dense))


_attach_rrf_sweep_tests()


class TestQuantizationHybridAndFaithfulness(unittest.TestCase):
    def test_matryoshka_int8_saves_over_85_pct_ram(self) -> None:
        res = VectorIndexSizingCalculator().compare_quantization_savings(5_000_000, 1536, 512, "int8")
        self.assertGreater(res["ram_reduction_pct"], 85.0)
        self.assertGreater(res["cost_savings_pct"], 85.0)

    def test_hybrid_rrf_boosts_dual_match_document(self) -> None:
        fused = HybridRRFFusionEngine().fuse(["d1", "d2", "d3"], ["d4", "d2", "d1"], k=60, top_n=3)
        self.assertIn(fused[0]["doc_id"], {"d1", "d2"})
        self.assertGreater(fused[0]["rrf_score"], fused[2]["rrf_score"])

    def test_faithfulness_abstains_on_contradiction_or_low_support(self) -> None:
        scorer = FaithfulnessAndHallucinationScorer()
        self.assertEqual(scorer.score_response(10, 9, 0)["decision"], "ANSWER_WITH_CITATIONS")
        self.assertEqual(scorer.score_response(10, 9, 1)["decision"], "ABSTAIN")
        self.assertEqual(scorer.score_response(10, 7, 0)["decision"], "ABSTAIN")
        self.assertEqual(scorer.score_response(0, 0, 0)["decision"], "ABSTAIN")


class TestFaithfulnessSweep(unittest.TestCase):
    pass


def _attach_faithfulness_sweep() -> None:
    scorer = FaithfulnessAndHallucinationScorer()
    for total in (5, 10, 20):
        for sup_ratio in (0.6, 0.8, 0.9, 1.0):
            for contr in (0, 1):
                sup = int(total * sup_ratio)
                def make_fn(t: int, s: int, c: int) -> Callable[[unittest.TestCase], None]:
                    def test_fn(self: unittest.TestCase) -> None:
                        res = scorer.score_response(t, s, c)
                        if (s / t) >= 0.88 and c == 0:
                            self.assertEqual(res["decision"], "ANSWER_WITH_CITATIONS")
                        else:
                            self.assertEqual(res["decision"], "ABSTAIN")
                    return test_fn
                setattr(TestFaithfulnessSweep, f"test_faith_t{total}_s{sup}_c{contr}", make_fn(total, sup, contr))


_attach_faithfulness_sweep()


class TestLedgerSecurityAndDriftMatrix(unittest.TestCase):
    def test_ledger_chain_and_tamper_detection(self) -> None:
        ledger = RagAttestationLedger(b"0123456789abcdef0123456789abcdef")
        for i in range(1, 6):
            ledger.append_event("RAG_CITATION", f"tenant-{i}", {"faithfulness": 0.94, "chunks": 4 + i}, 1797200000 + i)
        self.assertTrue(ledger.verify_chain())
        ledger._entries[1]["metadata"]["faithfulness"] = 0.11
        self.assertFalse(ledger.verify_chain())

    def test_non_monotonic_timestamp_and_short_key_rejected(self) -> None:
        with self.assertRaises(ValueError):
            RagAttestationLedger(b"short")
        ledger = RagAttestationLedger(b"0123456789abcdef0123456789abcdef")
        ledger.append_event("INDEX_SYNC", "t1", {"docs": 500}, 1797200100)
        with self.assertRaises(ValueError):
            ledger.append_event("INDEX_SYNC", "t1", {"docs": 501}, 1797200050)

    def test_release_gate_allows_and_blocks(self) -> None:
        rep_ok = audit_rag_policy(build_hardened_rag_policy())
        ledger = RagAttestationLedger(b"0123456789abcdef0123456789abcdef")
        ledger.append_event("GATE_INIT", "prod", {"recall": 0.97}, 1797200000)
        self.assertEqual(RagReleaseGate().evaluate_release(audit_report=rep_ok, ledger=ledger, runtime_signals={"faithfulness_score": 0.93})["decision"], "ALLOW")

        pol_bad = build_hardened_rag_policy()
        pol_bad["security"]["pre_query_acl_filter_enforced"] = False
        rep_bad = audit_rag_policy(pol_bad)
        self.assertEqual(RagReleaseGate().evaluate_release(audit_report=rep_bad, ledger=ledger, runtime_signals={"faithfulness_score": 0.93})["decision"], "BLOCK")


class TestSensitivePayloadSweep(unittest.TestCase):
    pass


def _attach_sensitive_tests() -> None:
    samples = [
        ("openai", "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
        ("aws", "AKIAIOSFODNN7EXAMPLE"),
        ("jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"),
        ("ssn", "123-45-6789"),
        ("pem", "-----BEGIN RSA PRIVATE KEY-----"),
    ]
    for idx, (lbl, val) in enumerate(samples):
        def make_fn(secret: str) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                self.assertTrue(contains_sensitive_rag_payload({"chunk": secret}))
                ledger = RagAttestationLedger(b"0123456789abcdef0123456789abcdef")
                with self.assertRaises(RagSecurityViolationError):
                    ledger.append_event("INGEST", "t1", {"chunk": secret}, 1797200000)
            return test_fn
        setattr(TestSensitivePayloadSweep, f"test_reject_sensitive_{idx}_{lbl}", make_fn(val))


_attach_sensitive_tests()


class TestDriftSignalBitmaskMatrix(unittest.TestCase):
    pass


def _attach_drift_matrix_tests() -> None:
    det = RagRuntimeDriftDetector()
    signal_cases = [
        ("faithfulness_score", 0.65, "FAITHFULNESS_COLLAPSE"),
        ("cross_tenant_acl_leak_count", 1.0, "CROSS_TENANT_ACL_BREACH"),
        ("p95_retrieval_ms", 480.0, "RETRIEVAL_LATENCY_SPIKE"),
        ("hnsw_recall_at_10", 0.85, "HNSW_RECALL_DEGRADATION"),
        ("cdc_staleness_hours", 48.0, "STALE_INDEX_DRIFT"),
        ("semantic_cache_hit_ratio", 0.10, "CACHE_HIT_DROP"),
        ("injection_guard_bypass_count", 2.0, "PROMPT_INJECTION_BYPASS"),
    ]
    for mask in range(128):
        def make_fn(m: int) -> Callable[[unittest.TestCase], None]:
            def test_fn(self: unittest.TestCase) -> None:
                sigs: Dict[str, float] = {
                    "faithfulness_score": 0.93, "cross_tenant_acl_leak_count": 0.0,
                    "p95_retrieval_ms": 140.0, "hnsw_recall_at_10": 0.97,
                    "cdc_staleness_hours": 2.0, "semantic_cache_hit_ratio": 0.45,
                    "injection_guard_bypass_count": 0.0,
                }
                expected: List[str] = []
                for bit, (k, bad, name) in enumerate(signal_cases):
                    if m & (1 << bit):
                        sigs[k] = bad
                        expected.append(name)
                res = det.evaluate(sigs)
                self.assertEqual(res["triggered_signals"], expected)
                if "CROSS_TENANT_ACL_BREACH" in expected or "PROMPT_INJECTION_BYPASS" in expected or len(expected) >= 3:
                    self.assertEqual(res["action"], "QUARANTINE_AND_ABSTAIN")
                elif "FAITHFULNESS_COLLAPSE" in expected or len(expected) == 2:
                    self.assertEqual(res["action"], "FORCE_EXACT_RERANK")
                elif len(expected) == 1:
                    self.assertEqual(res["action"], "DEGRADE_WARNING")
                else:
                    self.assertEqual(res["action"], "NOMINAL")
            return test_fn
        setattr(TestDriftSignalBitmaskMatrix, f"test_drift_mask_{mask:03d}", make_fn(mask))


_attach_drift_matrix_tests()


if __name__ == "__main__":
    unittest.main()
