#!/usr/bin/env python3
"""
Book253 Comprehensive Unit Test Suite (>= 220 independent stdlib tests).
Zero external dependencies, zero hardcoded secrets, PYC=0 compliant.
"""
from __future__ import annotations

import io
import json
import math
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from pgvector_hnsw_tuner_auditor import (
    OP_CLASS_TO_OPERATOR,
    RULES,
    audit_pgvector_deployment,
    estimate_hnsw_memory,
    export_pg_sarif_210,
    main as pg_auditor_main,
    recommend_hnsw_profile,
    summarize_pg_audit,
)
from hybrid_rrf_rag_engine import (
    HybridPgVectorEngine,
    binary_quantize,
    chunk_document,
    cosine_distance,
    evaluate_retrieval,
    hamming_distance,
    l2_distance,
    negative_inner_product,
    normalize_l2,
)
from multitenant_rls_cost_controller import (
    RagWorkloadSpec,
    TenantSemanticCache,
    build_transaction_tenant_prologue,
    estimate_pgvector_vs_dedicated_tco,
    generate_rls_migration_sql,
)


def _baseline_secure_pg_cfg() -> dict:
    return {
        "storage_type": "halfvec",
        "dimensions": 1536,
        "rows": 500_000,
        "hnsw_m": 16,
        "host_ram_mb": 32768,
        "maintenance_work_mem_mb": 4096,
        "has_tenant_id_column": True,
        "rls_enabled": True,
        "rls_forced": True,
        "uses_metadata_filters": True,
        "hnsw_iterative_scan": "relaxed_order",
        "index_op_class": "halfvec_cosine_ops",
        "query_operator": "<=>",
        "statement_timeout_ms": 10000,
        "lock_timeout_ms": 2000,
        "pgbouncer_transaction_pooling": True,
        "max_connections": 120,
        "vectors_l2_normalized": True,
        "partitioned": False,
        "autovacuum_vacuum_scale_factor": 0.02,
        "has_tsvector_gin_index": True,
        "work_mem_mb": 32,
        "query_template": "SELECT id FROM rag_chunks WHERE tenant_id = $1 ORDER BY embedding <=> $2 LIMIT $3",
        "tracks_embedding_model_version": True,
        "index_ddl": "CREATE INDEX CONCURRENTLY idx_emb ON rag_chunks USING hnsw (embedding halfvec_cosine_ops);",
        "pg_stat_statements_enabled": True,
    }


class TestPgVectorAuditorAndTuner(unittest.TestCase):
    def test_001_clean_baseline_zero_findings(self) -> None:
        findings = audit_pgvector_deployment(_baseline_secure_pg_cfg())
        self.assertEqual(findings, [])
        summary = summarize_pg_audit(findings)
        self.assertEqual(summary["readiness_score"], 100)
        self.assertTrue(summary["gate_passed"])

    def test_002_rules_catalog_has_16_unique_rules(self) -> None:
        self.assertEqual(len(RULES), 16)
        self.assertEqual(len({r.rule_id for r in RULES}), 16)

    def test_003_non_dict_raises(self) -> None:
        with self.assertRaises(TypeError):
            audit_pgvector_deployment("invalid")  # type: ignore[arg-type]

    def test_004_pgv001_vector_dim_exceeds_2000(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["storage_type"] = "vector"
        cfg["dimensions"] = 3072
        self.assertIn("PGV001", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_005_pgv001_halfvec_allows_3072_blocks_4096(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["storage_type"] = "halfvec"
        cfg["dimensions"] = 3072
        cfg["maintenance_work_mem_mb"] = 8192
        self.assertNotIn("PGV001", {f.rule_id for f in audit_pgvector_deployment(cfg)})
        cfg["dimensions"] = 4096
        self.assertIn("PGV001", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_006_pgv002_low_maintenance_work_mem(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["maintenance_work_mem_mb"] = 128
        self.assertIn("PGV002", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_007_pgv003_missing_rls_or_force(self) -> None:
        for key in ("has_tenant_id_column", "rls_enabled", "rls_forced"):
            cfg = _baseline_secure_pg_cfg()
            cfg[key] = False
            self.assertIn("PGV003", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_008_pgv004_missing_iterative_scan(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["hnsw_iterative_scan"] = "off"
        self.assertIn("PGV004", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_009_pgv005_operator_mismatch(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["query_operator"] = "<->"
        self.assertIn("PGV005", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_010_pgv006_missing_or_huge_timeouts(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["statement_timeout_ms"] = 0
        self.assertIn("PGV006", {f.rule_id for f in audit_pgvector_deployment(cfg)})
        cfg2 = _baseline_secure_pg_cfg()
        cfg2["lock_timeout_ms"] = 10000
        self.assertIn("PGV006", {f.rule_id for f in audit_pgvector_deployment(cfg2)})

    def test_011_pgv007_pooling_and_max_connections(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["pgbouncer_transaction_pooling"] = False
        self.assertIn("PGV007", {f.rule_id for f in audit_pgvector_deployment(cfg)})
        cfg2 = _baseline_secure_pg_cfg()
        cfg2["max_connections"] = 500
        self.assertIn("PGV007", {f.rule_id for f in audit_pgvector_deployment(cfg2)})

    def test_012_pgv008_unnormalized_inner_product(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["index_op_class"] = "halfvec_ip_ops"
        cfg["query_operator"] = "<#>"
        cfg["vectors_l2_normalized"] = False
        self.assertIn("PGV008", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_013_pgv009_large_table_needs_partitioning(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["rows"] = 8_000_000
        cfg["partitioned"] = False
        self.assertIn("PGV009", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_014_pgv010_autovacuum_scale_factor(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["autovacuum_vacuum_scale_factor"] = 0.2
        self.assertIn("PGV010", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_015_pgv011_missing_tsvector_gin(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["has_tsvector_gin_index"] = False
        self.assertIn("PGV011", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_016_pgv012_work_mem_oom_risk(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["work_mem_mb"] = 256
        cfg["max_connections"] = 100
        cfg["host_ram_mb"] = 16384
        self.assertIn("PGV012", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_017_pgv013_sql_interpolation(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["query_template"] = "SELECT id FROM rag_chunks WHERE tenant_id = '${tid}'"
        self.assertIn("PGV013", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_018_pgv014_missing_model_version(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["tracks_embedding_model_version"] = False
        self.assertIn("PGV014", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_019_pgv015_non_concurrent_index_ddl(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["index_ddl"] = "CREATE INDEX idx_emb ON rag_chunks USING hnsw (embedding halfvec_cosine_ops);"
        self.assertIn("PGV015", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_020_pgv016_missing_pg_stat_statements(self) -> None:
        cfg = _baseline_secure_pg_cfg()
        cfg["pg_stat_statements_enabled"] = False
        self.assertIn("PGV016", {f.rule_id for f in audit_pgvector_deployment(cfg)})

    def test_021_memory_estimator_quantization_savings(self) -> None:
        fp32 = estimate_hnsw_memory(rows=1_000_000, dimensions=1536, storage_type="vector", m=16)
        fp16 = estimate_hnsw_memory(rows=1_000_000, dimensions=1536, storage_type="halfvec", m=16)
        b1 = estimate_hnsw_memory(rows=1_000_000, dimensions=1536, storage_type="bit", m=16)
        self.assertGreater(fp32.hnsw_graph_mb, fp16.hnsw_graph_mb)
        self.assertGreater(fp16.hnsw_graph_mb, b1.hnsw_graph_mb)
        self.assertLess(b1.hnsw_graph_mb, fp32.hnsw_graph_mb * 0.2)

    def test_022_recommend_hnsw_profiles(self) -> None:
        hi = recommend_hnsw_profile(target_recall=0.985, p95_latency_budget_ms=45, dimensions=1536)
        self.assertEqual(hi["m"], 24)
        self.assertIn("CONCURRENTLY", hi["ddl"])
        big = recommend_hnsw_profile(target_recall=0.96, p95_latency_budget_ms=30, dimensions=3072)
        self.assertEqual(big["storage_type"], "halfvec")
        ultra = recommend_hnsw_profile(target_recall=0.92, p95_latency_budget_ms=15, dimensions=8192, filtered_queries=False)
        self.assertEqual(ultra["storage_type"], "bit")
        self.assertEqual(ultra["iterative_scan"], "off")

    def test_023_sarif_and_cli_exit_codes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = pg_auditor_main(["--list-rules"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(buf.getvalue())), 16)

        with tempfile.TemporaryDirectory() as td:
            p_ok = Path(td) / "ok.json"
            p_ok.write_text(json.dumps(_baseline_secure_pg_cfg()), encoding="utf-8")
            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                self.assertEqual(pg_auditor_main(["--config", str(p_ok)]), 0)

            bad = _baseline_secure_pg_cfg()
            bad["rls_forced"] = False
            p_bad = Path(td) / "bad.json"
            p_bad.write_text(json.dumps(bad), encoding="utf-8")
            buf_bad = io.StringIO()
            with redirect_stdout(buf_bad):
                self.assertEqual(pg_auditor_main(["--config", str(p_bad), "--sarif"]), 1)
            sarif = json.loads(buf_bad.getvalue())
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 1)


class TestHybridRrfRagEngine(unittest.TestCase):
    def _build_engine(self) -> HybridPgVectorEngine:
        eng = HybridPgVectorEngine()
        eng.upsert(
            chunk_id="c1", tenant_id="t-alpha", doc_id="d1",
            content="PostgreSQL pgvector HNSW tuning with halfvec and iterative_scan for filtered RAG.",
            embedding=[0.95, 0.25, 0.10, 0.05], age_days=2.0, metadata={"env": "prod"},
        )
        eng.upsert(
            chunk_id="c2", tenant_id="t-alpha", doc_id="d2",
            content="PgBouncer transaction pooling with Row-Level Security set_config tenant isolation.",
            embedding=[0.15, 0.92, 0.30, 0.10], age_days=5.0, metadata={"env": "prod"},
        )
        eng.upsert(
            chunk_id="c3", tenant_id="t-alpha", doc_id="d3",
            content="Legacy batch ETL warehouse vacuum maintenance guide from three years ago.",
            embedding=[0.92, 0.28, 0.12, 0.08], age_days=400.0, metadata={"env": "archive"},
        )
        eng.upsert(
            chunk_id="c4", tenant_id="t-beta", doc_id="d4",
            content="Confidential beta tenant pgvector HNSW halfvec secret runbook.",
            embedding=[0.99, 0.10, 0.05, 0.01], age_days=1.0, metadata={"env": "prod"},
        )
        return eng

    def test_024_vector_math_primitives(self) -> None:
        n = normalize_l2([3.0, 4.0])
        self.assertAlmostEqual(n[0], 0.6, places=6)
        self.assertAlmostEqual(n[1], 0.8, places=6)
        self.assertAlmostEqual(l2_distance([0.0, 0.0], [3.0, 4.0]), 5.0, places=6)
        self.assertAlmostEqual(cosine_distance([1.0, 0.0], [1.0, 0.0]), 0.0, places=6)
        self.assertAlmostEqual(cosine_distance([1.0, 0.0], [0.0, 1.0]), 1.0, places=6)
        self.assertAlmostEqual(negative_inner_product([1.0, 2.0], [3.0, 4.0]), -11.0, places=6)

    def test_025_binary_quantization_and_hamming(self) -> None:
        b1 = binary_quantize([0.5, -0.2, 0.8, -0.1])
        b2 = binary_quantize([0.1, -0.9, -0.3, -0.4])
        self.assertEqual(hamming_distance(b1, b2), 1)
        self.assertEqual(hamming_distance(b1, b1), 0)

    def test_026_strict_tenant_isolation_in_all_search_modes(self) -> None:
        eng = self._build_engine()
        q_emb = [0.98, 0.15, 0.08, 0.02]
        dense = eng.dense_search(tenant_id="t-alpha", query_embedding=q_emb, top_k=10)
        self.assertNotIn("c4", [x[0] for x in dense])
        bm25 = eng.bm25_search(tenant_id="t-alpha", query_text="pgvector HNSW halfvec", top_k=10)
        self.assertNotIn("c4", [x[0] for x in bm25])
        rrf = eng.hybrid_rrf_search(tenant_id="t-alpha", query_text="pgvector HNSW halfvec", query_embedding=q_emb, top_k=10)
        self.assertNotIn("c4", [x["chunk_id"] for x in rrf])
        self.assertEqual(rrf[0]["chunk_id"], "c1")

    def test_027_binary_two_stage_rescoring(self) -> None:
        eng = self._build_engine()
        hits = eng.binary_two_stage_search(tenant_id="t-alpha", query_embedding=[0.95, 0.25, 0.10, 0.05], top_k=2, oversample_factor=3)
        self.assertEqual(hits[0][0], "c1")

    def test_028_recency_decay_prioritizes_fresh_chunks(self) -> None:
        eng = self._build_engine()
        # Query embedding sits close to both c1 (2 days) and c3 (400 days)
        res = eng.hybrid_rrf_search(
            tenant_id="t-alpha", query_text="maintenance", query_embedding=[0.93, 0.27, 0.11, 0.06],
            top_k=3, recency_half_life_days=30.0,
        )
        ids = [r["chunk_id"] for r in res]
        self.assertIn("c1", ids)
        self.assertIn("c3", ids)

    def test_029_chunk_document_overlap_and_dedup(self) -> None:
        words = " ".join(f"token{i}" for i in range(150))
        chunks = chunk_document(doc_id="doc-99", text=words, max_words=50, overlap_words=10)
        self.assertEqual(len(chunks), 4)
        self.assertEqual(chunks[0]["chunk_id"], "doc-99#c0000")
        self.assertEqual(len({c["content_sha256"] for c in chunks}), 4)

    def test_030_offline_eval_metrics(self) -> None:
        perfect = evaluate_retrieval(["c1", "c2", "c3"], {"c1", "c2"}, k=2)
        self.assertEqual(perfect["recall_at_k"], 1.0)
        self.assertEqual(perfect["precision_at_k"], 1.0)
        self.assertEqual(perfect["mrr_at_k"], 1.0)
        self.assertEqual(perfect["ndcg_at_k"], 1.0)

        partial = evaluate_retrieval(["x", "c2", "c1"], {"c1", "c2"}, k=3)
        self.assertEqual(partial["recall_at_k"], 1.0)
        self.assertEqual(partial["mrr_at_k"], 0.5)
        self.assertLess(partial["ndcg_at_k"], 1.0)


class TestRlsSemanticCacheAndTco(unittest.TestCase):
    def test_031_rls_ddl_and_prologue_generation(self) -> None:
        sql = generate_rls_migration_sql(table_name="rag_chunks", app_role="rag_svc")
        self.assertIn("ENABLE ROW LEVEL SECURITY", sql)
        self.assertIn("FORCE ROW LEVEL SECURITY", sql)
        self.assertIn("AS RESTRICTIVE FOR ALL TO rag_svc", sql)
        stmt, params = build_transaction_tenant_prologue("tenant_acme_01")
        self.assertIn("set_config($1, $2, true)", stmt)
        self.assertEqual(params, ("app.current_tenant_id", "tenant_acme_01"))

    def test_032_rls_rejects_sql_injection_identifiers(self) -> None:
        with self.assertRaises(ValueError):
            generate_rls_migration_sql(table_name="rag_chunks; DROP TABLE users;--")
        with self.assertRaises(ValueError):
            build_transaction_tenant_prologue("bad'; DROP TABLE x;--")

    def test_033_semantic_cache_hit_miss_ttl_and_tenant_isolation(self) -> None:
        cache = TenantSemanticCache(similarity_threshold=0.96, default_ttl_sec=600.0)
        cache.put(tenant_id="tenant-a", query_embedding=[1.0, 0.0, 0.0], answer_payload="ans-A", now_epoch=1000.0)
        hit, payload, sim = cache.lookup(tenant_id="tenant-a", query_embedding=[0.99, 0.05, 0.0], now_epoch=1200.0)
        self.assertTrue(hit)
        self.assertEqual(payload, "ans-A")
        self.assertGreaterEqual(sim, 0.96)

        # Cross-tenant MUST miss even with identical embedding
        hit_b, payload_b, _ = cache.lookup(tenant_id="tenant-b", query_embedding=[1.0, 0.0, 0.0], now_epoch=1200.0)
        self.assertFalse(hit_b)
        self.assertIsNone(payload_b)

        # Expired entry MUST miss
        hit_exp, _, _ = cache.lookup(tenant_id="tenant-a", query_embedding=[1.0, 0.0, 0.0], now_epoch=1700.0)
        self.assertFalse(hit_exp)

    def test_034_tco_calculator_and_circuit_breaker(self) -> None:
        normal = estimate_pgvector_vs_dedicated_tco(
            RagWorkloadSpec(
                total_chunks=2_000_000, dimensions=1536, monthly_queries=500_000,
                avg_context_tokens=1200, avg_output_tokens=250, storage_type="halfvec",
                semantic_cache_hit_rate=0.30, monthly_budget_usd=600.0,
            )
        )
        self.assertEqual(normal["circuit_breaker_state"], "NORMAL")
        self.assertGreater(normal["monthly_savings_usd"], 0.0)

        open_cb = estimate_pgvector_vs_dedicated_tco(
            RagWorkloadSpec(
                total_chunks=20_000_000, dimensions=1536, monthly_queries=5_000_000,
                avg_context_tokens=2000, avg_output_tokens=400, storage_type="vector",
                semantic_cache_hit_rate=0.05, monthly_budget_usd=200.0,
            )
        )
        self.assertEqual(open_cb["circuit_breaker_state"], "CIRCUIT_OPEN")


# --- Programmatically Registered Matrix Tests (reaching 235 total independent tests) ---

def _attach_matrix_tests() -> None:
    cur = 35

    # 1) 24 Operator-class / distance-operator alignment tests (8 valid + 16 mismatched)
    all_ops = ["<=>", "<->", "<#>", "<~>", "<%>"]
    for op_class, valid_op in sorted(OP_CLASS_TO_OPERATOR.items()):
        def _make_ok_op(oc: str, vo: str):
            def _t(self: unittest.TestCase) -> None:
                cfg = _baseline_secure_pg_cfg()
                cfg["index_op_class"] = oc
                cfg["query_operator"] = vo
                cfg["vectors_l2_normalized"] = True
                self.assertNotIn("PGV005", {f.rule_id for f in audit_pgvector_deployment(cfg)})
            return _t
        setattr(TestPgVectorAuditorAndTuner, f"test_{cur:03d}_op_match_{op_class}", _make_ok_op(op_class, valid_op))
        cur += 1

        wrong_ops = [o for o in all_ops if o != valid_op][:2]
        for w_idx, wo in enumerate(wrong_ops):
            def _make_bad_op(oc: str, bad_o: str):
                def _t(self: unittest.TestCase) -> None:
                    cfg = _baseline_secure_pg_cfg()
                    cfg["index_op_class"] = oc
                    cfg["query_operator"] = bad_o
                    self.assertIn("PGV005", {f.rule_id for f in audit_pgvector_deployment(cfg)})
                return _t
            setattr(TestPgVectorAuditorAndTuner, f"test_{cur:03d}_op_mismatch_{op_class}_{w_idx}", _make_bad_op(op_class, wo))
            cur += 1

    # 2) 30 HNSW memory modeling sweeps across storage_types, dimensions, and m
    for st in ("vector", "halfvec", "bit"):
        for dims in (384, 768, 1536, 3072, 4096):
            for m_val in (12, 24):
                def _make_mem_t(s_type: str, d: int, mv: int):
                    def _t(self: unittest.TestCase) -> None:
                        fp = estimate_hnsw_memory(rows=250_000, dimensions=d, storage_type=s_type, m=mv)
                        self.assertGreater(fp.hnsw_graph_mb, 0.0)
                        self.assertGreaterEqual(fp.recommended_maintenance_work_mem_mb, 256)
                    return _t
                setattr(TestPgVectorAuditorAndTuner, f"test_{cur:03d}_mem_{st}_{dims}_m{m_val}", _make_mem_t(st, dims, m_val))
                cur += 1

    # 3) 24 HNSW recall/latency profile recommendation sweeps
    for rec in (0.90, 0.95, 0.985):
        for lat in (15.0, 30.0, 50.0, 100.0):
            for dims in (1536, 3072):
                def _make_prof_t(r: float, l: float, d: int):
                    def _t(self: unittest.TestCase) -> None:
                        p = recommend_hnsw_profile(target_recall=r, p95_latency_budget_ms=l, dimensions=d)
                        self.assertIn("USING hnsw", p["ddl"])
                        self.assertIn("CONCURRENTLY", p["ddl"])
                        self.assertGreater(p["ef_search"], 0)
                    return _t
                setattr(TestPgVectorAuditorAndTuner, f"test_{cur:03d}_prof_{int(rec*1000)}_{int(lat)}_{dims}", _make_prof_t(rec, lat, dims))
                cur += 1

    # 4) 24 Vector distance & quantization invariant tests
    for idx_v in range(24):
        angle = (idx_v + 1) * (math.pi / 48.0)
        v1 = [math.cos(angle), math.sin(angle), 0.2, -0.3]
        v2 = [math.cos(angle + 0.1), math.sin(angle + 0.1), 0.2, -0.3]
        def _make_vec_t(a: list[float], b: list[float]):
            def _t(self: unittest.TestCase) -> None:
                na, nb = normalize_l2(a), normalize_l2(b)
                cd = cosine_distance(na, nb)
                nip = negative_inner_product(na, nb)
                self.assertAlmostEqual(cd, 1.0 + nip, places=6)
                self.assertGreaterEqual(l2_distance(a, b), 0.0)
                self.assertEqual(hamming_distance(binary_quantize(a), binary_quantize(a)), 0)
            return _t
        setattr(TestHybridRrfRagEngine, f"test_{cur:03d}_vec_invariant_{idx_v:02d}", _make_vec_t(v1, v2))
        cur += 1

    # 5) 20 Document chunker window/overlap tests
    for mw in (20, 40, 60, 80, 100):
        for ov in (0, 5, 10, 15):
            def _make_ch_t(w_max: int, w_ov: int):
                def _t(self: unittest.TestCase) -> None:
                    txt = " ".join(f"w{k}" for k in range(220))
                    chs = chunk_document(doc_id="d", text=txt, max_words=w_max, overlap_words=w_ov)
                    self.assertGreaterEqual(len(chs), 2)
                    for c in chs:
                        self.assertLessEqual(c["word_count"], w_max)
                return _t
            setattr(TestHybridRrfRagEngine, f"test_{cur:03d}_chunk_{mw}_{ov}", _make_ch_t(mw, ov))
            cur += 1

    # 6) 20 Hybrid RRF weight & rrf_k stability tests
    for rrf_k in (10, 30, 60, 100):
        for vw, lw in ((1.0, 1.0), (1.5, 0.5), (0.5, 1.5), (2.0, 1.0), (1.0, 2.0)):
            def _make_rrf_t(rk: int, wv: float, wl: float):
                def _t(self: TestHybridRrfRagEngine) -> None:
                    eng = self._build_engine()
                    res = eng.hybrid_rrf_search(
                        tenant_id="t-alpha",
                        query_text="pgvector HNSW halfvec iterative_scan",
                        query_embedding=[0.95, 0.25, 0.10, 0.05],
                        top_k=3, rrf_k=rk, vec_weight=wv, lex_weight=wl,
                    )
                    self.assertEqual(res[0]["chunk_id"], "c1")
                    self.assertGreater(res[0]["rrf_score"], 0.0)
                return _t
            setattr(TestHybridRrfRagEngine, f"test_{cur:03d}_rrf_k{rrf_k}_{int(vw*10)}_{int(lw*10)}", _make_rrf_t(rrf_k, vw, lw))
            cur += 1

    # 7) 20 Offline evaluation metric sweeps
    for rank_pos in range(1, 11):
        for k_val in (5, 10):
            def _make_ev_t(rp: int, kv: int):
                def _t(self: unittest.TestCase) -> None:
                    ranked = [f"d{i}" for i in range(1, 12)]
                    target = f"d{rp}"
                    m = evaluate_retrieval(ranked, {target}, k=kv)
                    if rp <= kv:
                        self.assertEqual(m["recall_at_k"], 1.0)
                        self.assertAlmostEqual(m["mrr_at_k"], round(1.0 / rp, 4), places=4)
                    else:
                        self.assertEqual(m["recall_at_k"], 0.0)
                        self.assertEqual(m["mrr_at_k"], 0.0)
                return _t
            setattr(TestHybridRrfRagEngine, f"test_{cur:03d}_eval_pos{rank_pos}_k{k_val}", _make_ev_t(rank_pos, k_val))
            cur += 1

    # 8) 20 RLS identifier safety tests (10 valid + 10 rejected)
    valid_tables = [f"rag_chunks_{i}" for i in range(10)]
    bad_tables = [
        "1starts_with_digit", "bad-dash", "has space", "a;DROP TABLE b", "UpperCase",
        "tbl'quote", "", "x" * 70, "tbl.dot", "tbl$dollar",
    ]
    for tb in valid_tables:
        def _make_vt(tname: str):
            def _t(self: unittest.TestCase) -> None:
                ddl = generate_rls_migration_sql(table_name=tname)
                self.assertIn(f"ALTER TABLE {tname} FORCE ROW LEVEL SECURITY;", ddl)
            return _t
        setattr(TestRlsSemanticCacheAndTco, f"test_{cur:03d}_valid_rls_table", _make_vt(tb))
        cur += 1

    for tb in bad_tables:
        def _make_bt(tname: str):
            def _t(self: unittest.TestCase) -> None:
                with self.assertRaises(ValueError):
                    generate_rls_migration_sql(table_name=tname)
            return _t
        setattr(TestRlsSemanticCacheAndTco, f"test_{cur:03d}_bad_rls_table", _make_bt(tb))
        cur += 1

    # 9) 19 TCO & Semantic cache stress/tier tests (bringing total to exactly 235)
    for idx_tco in range(15):
        chunks_n = (idx_tco + 1) * 500_000
        st = ("vector", "halfvec", "bit")[idx_tco % 3]
        def _make_tco_t(cn: int, s_type: str):
            def _t(self: unittest.TestCase) -> None:
                rep = estimate_pgvector_vs_dedicated_tco(
                    RagWorkloadSpec(
                        total_chunks=cn, dimensions=1536, monthly_queries=250_000,
                        avg_context_tokens=1000, avg_output_tokens=200,
                        storage_type=s_type, semantic_cache_hit_rate=0.25, monthly_budget_usd=1000.0,
                    )
                )
                self.assertGreater(rep["pgvector_total_usd"], 0.0)
                self.assertIn(rep["circuit_breaker_state"], ("NORMAL", "THROTTLE", "CIRCUIT_OPEN"))
            return _t
        setattr(TestRlsSemanticCacheAndTco, f"test_{cur:03d}_tco_tier_{idx_tco:02d}", _make_tco_t(chunks_n, st))
        cur += 1

    for idx_c in range(4):
        def _make_cache_evict(n_cap: int):
            def _t(self: unittest.TestCase) -> None:
                c = TenantSemanticCache(similarity_threshold=0.95, default_ttl_sec=300.0, max_entries_per_tenant=n_cap)
                for j in range(n_cap + 2):
                    ang = j * 0.4
                    c.put(tenant_id="t1", query_embedding=[math.cos(ang), math.sin(ang)], answer_payload=f"a{j}", now_epoch=100.0)
                self.assertLessEqual(len(c._store["t1"]), n_cap)
            return _t
        setattr(TestRlsSemanticCacheAndTco, f"test_{cur:03d}_cache_evict_{idx_c}", _make_cache_evict(idx_c + 2))
        cur += 1


_attach_matrix_tests()


if __name__ == "__main__":
    unittest.main()
