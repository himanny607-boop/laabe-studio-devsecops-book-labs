"""
test_offline_rag_core.py — 36 Comprehensive Zero-Dependency Unit Tests
Companion test suite for "Offline RAG & Local Knowledge Systems With SQLite FTS5"
Run with: PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest -v test_offline_rag_core.py
"""

from __future__ import annotations

import dataclasses
import math
import sqlite3
import tempfile
import unittest
from pathlib import Path

from offline_rag_core import (
    CitationAnchor,
    DocumentInput,
    EvalQuery,
    EvalSummary,
    LocalKnowledgeVault,
    RAGEvaluator,
    StructureAwareChunker,
    compute_lexical_proximity_bonus,
    compute_sha256,
    dcg_at_k,
    deduplicate_doc_ranking,
    estimate_token_count,
    extract_query_terms,
    ndcg_at_k,
    normalize_text,
    percentile,
    precision_at_k,
    recall_at_k,
    reciprocal_rank,
    sanitize_fts5_query,
)


SAMPLE_DOCS = [
    DocumentInput(
        doc_id="doc-wal",
        title="SQLite Write-Ahead Logging Operations",
        source_path="ops/sqlite_wal_guide.md",
        doc_type="runbook",
        tags=("sqlite", "wal", "concurrency"),
        content=(
            "# SQLite Write-Ahead Logging\n\n"
            "Write-Ahead Logging allows concurrent readers alongside a single writer.\n\n"
            "## Checkpointing Strategy\n\n"
            "Configure PRAGMA journal_mode = WAL and PRAGMA synchronous = NORMAL for "
            "predictable durability without stalling interactive queries. Periodic "
            "PASSIVE checkpoints prevent unbounded WAL file growth during heavy ingest.\n\n"
            "```sql\n"
            "PRAGMA journal_mode = WAL;\n"
            "PRAGMA wal_autocheckpoint = 1000;\n"
            "```\n"
        ),
    ),
    DocumentInput(
        doc_id="doc-fts5",
        title="SQLite FTS5 BM25 Ranking and Tokenizers",
        source_path="search/fts5_bm25_tuning.md",
        doc_type="architecture",
        tags=("sqlite", "fts5", "bm25"),
        content=(
            "# SQLite FTS5 Internals\n\n"
            "FTS5 builds an inverted index stored inside shadow tables.\n\n"
            "## Column Weights in BM25\n\n"
            "The bm25() auxiliary function accepts one floating-point weight per indexed "
            "column. Boosting document titles by 4.0 and section headers by 2.5 sharply "
            "improves MRR and NDCG on technical documentation corpora.\n\n"
            "## Porter Stemming\n\n"
            "Combining porter with unicode61 remove_diacritics 2 normalizes inflected "
            "verbs and accented European characters offline.\n"
        ),
    ),
    DocumentInput(
        doc_id="doc-chunking",
        title="Structure-Aware Document Chunking",
        source_path="ingest/chunking_patterns.md",
        doc_type="architecture",
        tags=("chunking", "markdown", "grounding"),
        content=(
            "# Structure-Aware Chunking\n\n"
            "Naive fixed-character windows slice through fenced code blocks and erase "
            "heading hierarchy.\n\n"
            "## Deterministic Offsets and Citation Grounding\n\n"
            "By storing char_start, char_end, and chunk_sha256 for every chunk, offline "
            "RAG pipelines verify every claim directly against the immutable local source.\n"
        ),
    ),
    DocumentInput(
        doc_id="doc-eval",
        title="Offline RAG Evaluation Metrics",
        source_path="eval/retrieval_metrics.md",
        doc_type="guide",
        tags=("evaluation", "ndcg", "mrr", "recall"),
        content=(
            "# Retrieval Evaluation Harness\n\n"
            "Never tune chunk size or BM25 column weights without a ground-truth suite.\n\n"
            "## Recall, MRR, and NDCG\n\n"
            "Recall@K measures coverage of relevant documents, MRR captures top-rank speed, "
            "and NDCG@K rewards placing grade-3 canonical references ahead of grade-1 mentions.\n"
        ),
    ),
    DocumentInput(
        doc_id="doc-backup",
        title="Atomic SQLite Backups and Disaster Recovery",
        source_path="ops/atomic_backups.md",
        doc_type="runbook",
        tags=("sqlite", "backup", "recovery"),
        content=(
            "# Atomic Snapshot Backups\n\n"
            "Copying a live WAL database with raw file copy commands risks torn pages.\n\n"
            "## Online Backup API\n\n"
            "Use sqlite3 Connection.backup into a staging file and finalize with atomic "
            "os.replace so concurrent readers always observe a consistent snapshot.\n"
        ),
    ),
]


class TestNormalizationAndChunking(unittest.TestCase):
    def test_01_normalize_text_line_endings_and_nfc(self) -> None:
        raw = "  Café\r\nLine two   \rLine three\t "
        norm = normalize_text(raw)
        self.assertEqual(norm, "Café\nLine two\nLine three")

    def test_02_normalize_text_empty(self) -> None:
        self.assertEqual(normalize_text(""), "")

    def test_03_compute_sha256_deterministic(self) -> None:
        h1 = compute_sha256("offline-rag")
        h2 = compute_sha256(b"offline-rag")
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

    def test_04_estimate_token_count_positive_and_zero(self) -> None:
        self.assertEqual(estimate_token_count(""), 0)
        self.assertGreaterEqual(estimate_token_count("SQLite FTS5 BM25 retrieval engine"), 5)

    def test_05_chunker_validates_arguments(self) -> None:
        with self.assertRaises(ValueError):
            StructureAwareChunker(max_chars=50)
        with self.assertRaises(ValueError):
            StructureAwareChunker(max_chars=200, overlap_chars=200)
        with self.assertRaises(ValueError):
            StructureAwareChunker(max_chars=200, overlap_chars=-1)

    def test_06_chunker_preserves_heading_breadcrumbs(self) -> None:
        doc = SAMPLE_DOCS[0]
        chunks = StructureAwareChunker(max_chars=500, overlap_chars=60).chunk_document(doc)
        paths = [c.section_path for c in chunks]
        self.assertIn("SQLite Write-Ahead Logging", paths)
        self.assertIn("SQLite Write-Ahead Logging > Checkpointing Strategy", paths)

    def test_07_chunker_keeps_fenced_code_intact(self) -> None:
        doc = SAMPLE_DOCS[0]
        chunks = StructureAwareChunker(max_chars=400, overlap_chars=50).chunk_document(doc)
        code_chunks = [c for c in chunks if "```sql" in c.content]
        self.assertEqual(len(code_chunks), 1)
        self.assertIn("PRAGMA wal_autocheckpoint = 1000;", code_chunks[0].content)
        self.assertTrue(code_chunks[0].content.strip().endswith("```"))

    def test_08_chunker_splits_oversized_paragraph_with_overlap(self) -> None:
        long_para = " ".join(f"Sentence number {i} discusses SQLite FTS5 indexing." for i in range(40))
        doc = DocumentInput(doc_id="long", title="Long", source_path="long.md", content=f"# Intro\n\n{long_para}")
        chunks = StructureAwareChunker(max_chars=260, overlap_chars=60).chunk_document(doc)
        self.assertGreaterEqual(len(chunks), 4)
        for c in chunks:
            self.assertLessEqual(len(c.content), 260)
            self.assertGreater(c.char_end, c.char_start)

    def test_09_chunker_exact_character_offsets_match_normalized_source(self) -> None:
        doc = SAMPLE_DOCS[1]
        norm = normalize_text(doc.content)
        chunks = StructureAwareChunker(max_chars=300, overlap_chars=40).chunk_document(doc)
        self.assertGreaterEqual(len(chunks), 2)
        for c in chunks:
            self.assertGreaterEqual(c.char_start, 0)
            self.assertLessEqual(c.char_end, len(norm))
            self.assertIn(c.content.split("\n")[0], norm[c.char_start : c.char_end])

    def test_10_chunker_empty_document_returns_empty_list(self) -> None:
        doc = DocumentInput(doc_id="empty", title="Empty", source_path="empty.md", content="   \n\n  ")
        self.assertEqual(StructureAwareChunker().chunk_document(doc), [])

    def test_11_chunk_ids_are_deterministic(self) -> None:
        chunker = StructureAwareChunker(max_chars=320, overlap_chars=50)
        c1 = chunker.chunk_document(SAMPLE_DOCS[2])
        c2 = chunker.chunk_document(SAMPLE_DOCS[2])
        self.assertEqual([c.chunk_id for c in c1], [c.chunk_id for c in c2])


class TestQuerySanitizationAndProximity(unittest.TestCase):
    def test_12_extract_query_terms_deduplicates_and_lowercases(self) -> None:
        terms = extract_query_terms("SQLite WAL, sqlite wal! FTS5-bm25")
        self.assertEqual(terms, ["sqlite", "wal", "fts5", "bm25"])

    def test_13_sanitize_fts5_query_quotes_reserved_operators(self) -> None:
        sanitized = sanitize_fts5_query("NOT wal NEAR/3 OR (broken:syntax*)", mode="or")
        self.assertIn('"not"', sanitized)
        self.assertIn('"wal"', sanitized)
        self.assertIn('"near"', sanitized)
        self.assertNotIn("(", sanitized)
        self.assertNotIn("*", sanitized)

    def test_14_sanitize_fts5_query_preserves_balanced_phrases(self) -> None:
        sanitized = sanitize_fts5_query('"write ahead" checkpointing', mode="and")
        self.assertEqual(sanitized, '"write ahead" AND "checkpointing"')

    def test_15_sanitize_fts5_query_handles_blank_and_punctuation(self) -> None:
        self.assertEqual(sanitize_fts5_query("   "), "")
        self.assertEqual(sanitize_fts5_query("!!! ??? ---"), "")

    def test_16_lexical_proximity_prefers_tighter_span_and_title_match(self) -> None:
        terms = ["bm25", "weights"]
        tight = compute_lexical_proximity_bonus(
            terms, "BM25 Weights", "Tuning", "Tuning bm25 weights improves ranking immediately."
        )
        loose = compute_lexical_proximity_bonus(
            terms, "General Notes", "Misc", "bm25 appears early " + ("filler " * 30) + "and weights late."
        )
        self.assertGreater(tight, loose)


class TestLocalKnowledgeVault(unittest.TestCase):
    def setUp(self) -> None:
        self.vault = LocalKnowledgeVault(":memory:", chunker=StructureAwareChunker(max_chars=450, overlap_chars=60))
        for doc in SAMPLE_DOCS:
            self.vault.upsert_document(doc)

    def tearDown(self) -> None:
        self.vault.close()

    def test_17_upsert_inserts_all_documents_and_chunks(self) -> None:
        st = self.vault.stats()
        self.assertEqual(st["documents"], len(SAMPLE_DOCS))
        self.assertGreaterEqual(st["chunks"], len(SAMPLE_DOCS))
        self.assertGreater(st["estimated_tokens"], 100)

    def test_18_upsert_skips_unchanged_document(self) -> None:
        res = self.vault.upsert_document(SAMPLE_DOCS[0])
        self.assertEqual(res["status"], "unchanged")
        self.assertEqual(res["chunks_written"], 0)

    def test_19_upsert_updates_modified_document_and_reindexes(self) -> None:
        updated = dataclasses.replace(
            SAMPLE_DOCS[0],
            content="# SQLite WAL\n\nAdded quantum_checkpoint_token diagnostic marker for testing updates.",
        )
        res = self.vault.upsert_document(updated)
        self.assertEqual(res["status"], "updated")
        hits = self.vault.search("quantum_checkpoint_token", top_k=3)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].doc_id, "doc-wal")

    def test_20_delete_document_cascades_chunks_and_fts(self) -> None:
        deleted = self.vault.delete_document("doc-backup")
        self.assertTrue(deleted)
        self.assertFalse(self.vault.delete_document("doc-backup"))
        hits = self.vault.search("torn pages os.replace", top_k=5)
        self.assertNotIn("doc-backup", [h.doc_id for h in hits])

    def test_21_search_ranks_exact_domain_document_first(self) -> None:
        hits = self.vault.search("BM25 column weights Porter stemming", top_k=3)
        self.assertGreaterEqual(len(hits), 1)
        self.assertEqual(hits[0].doc_id, "doc-fts5")

    def test_22_search_filters_by_doc_type(self) -> None:
        hits = self.vault.search("SQLite", top_k=5, doc_type="runbook")
        self.assertGreaterEqual(len(hits), 1)
        for h in hits:
            self.assertEqual(h.doc_type, "runbook")

    def test_23_search_filters_by_source_prefix(self) -> None:
        hits = self.vault.search("SQLite backup checkpoint", top_k=5, source_prefix="ops/")
        self.assertGreaterEqual(len(hits), 1)
        for h in hits:
            self.assertTrue(h.source_path.startswith("ops/"))

    def test_24_search_filters_by_tag(self) -> None:
        hits = self.vault.search("SQLite", top_k=5, tag="bm25")
        self.assertGreaterEqual(len(hits), 1)
        self.assertEqual(deduplicate_doc_ranking(hits), ["doc-fts5"])

    def test_25_search_and_mode_requires_all_terms(self) -> None:
        hits_ok = self.vault.search("char_start chunk_sha256", top_k=5, match_mode="and")
        self.assertEqual([h.doc_id for h in hits_ok], ["doc-chunking"])
        hits_none = self.vault.search("char_start wal_autocheckpoint", top_k=5, match_mode="and")
        self.assertEqual(hits_none, [])

    def test_26_search_survives_malformed_user_syntax(self) -> None:
        adversarial = '"""sqlite:AND OR NEAR/99 ((((wal--***'
        hits = self.vault.search(adversarial, top_k=3)
        self.assertIsInstance(hits, list)
        self.assertGreaterEqual(len(hits), 1)

    def test_27_citation_anchor_verification_succeeds_for_valid_hits(self) -> None:
        hits = self.vault.search("deterministic offsets citation grounding", top_k=2)
        anchors = self.vault.build_citations(hits)
        self.assertGreaterEqual(len(anchors), 1)
        ok, reason = self.vault.verify_citation(anchors[0])
        self.assertTrue(ok)
        self.assertEqual(reason, "verified")

    def test_28_citation_verification_detects_tampered_sha_and_offsets(self) -> None:
        hits = self.vault.search("deterministic offsets citation grounding", top_k=1)
        anchor = self.vault.build_citations(hits)[0]
        bad_sha = dataclasses.replace(anchor, chunk_sha256="0" * 64)
        ok_sha, reason_sha = self.vault.verify_citation(bad_sha)
        self.assertFalse(ok_sha)
        self.assertEqual(reason_sha, "sha256_mismatch")

        bad_off = dataclasses.replace(anchor, char_end=anchor.char_end + 5)
        ok_off, reason_off = self.vault.verify_citation(bad_off)
        self.assertFalse(ok_off)
        self.assertEqual(reason_off, "offset_mismatch")

    def test_29_pack_context_window_respects_token_budget_and_diversity(self) -> None:
        hits = self.vault.search("SQLite WAL FTS5 BM25 backup chunking", top_k=10)
        packed = self.vault.pack_context_window(hits, max_tokens=220, max_chunks_per_doc=1)
        self.assertLessEqual(packed["used_tokens"], 220)
        doc_ids = [c.doc_id for c in packed["citations"]]
        self.assertEqual(len(doc_ids), len(set(doc_ids)))
        self.assertIn("[C1]", packed["context_text"])

    def test_30_fts_rebuild_optimize_and_integrity_audit(self) -> None:
        self.vault.rebuild_fts_index()
        self.vault.optimize_fts_index()
        report = self.vault.audit_integrity()
        self.assertTrue(report["ok"])
        self.assertEqual(report["sqlite_integrity"], "ok")
        self.assertTrue(report["fts5_integrity_ok"])

    def test_31_atomic_backup_produces_valid_standalone_vault(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            src_db = Path(tmpdir) / "live.sqlite"
            bak_db = Path(tmpdir) / "backup" / "snapshot.sqlite"
            with LocalKnowledgeVault(src_db) as live:
                for doc in SAMPLE_DOCS:
                    live.upsert_document(doc)
                out = live.atomic_backup(bak_db)
                self.assertEqual(out, bak_db)
                self.assertTrue(bak_db.exists())
                self.assertFalse(bak_db.with_suffix(".sqlite.tmp").exists())
            with LocalKnowledgeVault(bak_db) as restored:
                self.assertEqual(restored.stats()["documents"], len(SAMPLE_DOCS))
                self.assertTrue(restored.audit_integrity()["ok"])
                hits = restored.search("atomic os.replace backup", top_k=2)
                self.assertEqual(hits[0].doc_id, "doc-backup")


class TestOfflineEvaluationAndRegressionGate(unittest.TestCase):
    def test_32_recall_and_precision_at_k_math(self) -> None:
        retrieved = ["d1", "d2", "d3", "d4"]
        rel = {"d2": 2.0, "d4": 1.0, "d9": 3.0}
        self.assertAlmostEqual(recall_at_k(retrieved, rel, k=3), 1.0 / 3.0)
        self.assertAlmostEqual(recall_at_k(retrieved, rel, k=4), 2.0 / 3.0)
        self.assertAlmostEqual(precision_at_k(retrieved, rel, k=4), 0.5)

    def test_33_reciprocal_rank_and_ndcg_at_k_math(self) -> None:
        rel = {"d_best": 3.0, "d_good": 1.0}
        self.assertAlmostEqual(reciprocal_rank(["d_miss", "d_good", "d_best"], rel, k=3), 0.5)
        self.assertAlmostEqual(ndcg_at_k(["d_best", "d_good"], rel, k=2), 1.0)
        suboptimal = ndcg_at_k(["d_good", "d_best"], rel, k=2)
        self.assertLess(suboptimal, 1.0)
        self.assertGreater(suboptimal, 0.5)
        self.assertAlmostEqual(dcg_at_k([3.0], 1), 7.0)

    def test_34_percentile_and_doc_deduplication(self) -> None:
        self.assertAlmostEqual(percentile([1.0, 2.0, 3.0, 4.0, 5.0], 50.0), 3.0)
        self.assertAlmostEqual(percentile([1.0, 2.0, 3.0, 4.0, 5.0], 95.0), 4.8)
        with LocalKnowledgeVault(":memory:") as vault:
            vault.upsert_document(SAMPLE_DOCS[1])
            hits = vault.search("FTS5 BM25 Porter", top_k=5)
            deduped = deduplicate_doc_ranking(hits)
            self.assertEqual(len(deduped), len(set(deduped)))

    def test_35_rag_evaluator_end_to_end_benchmark(self) -> None:
        with LocalKnowledgeVault(":memory:") as vault:
            for doc in SAMPLE_DOCS:
                vault.upsert_document(doc)
            suite = [
                EvalQuery("q1", "WAL checkpointing concurrent readers", {"doc-wal": 3.0}),
                EvalQuery("q2", "BM25 column weights Porter stemming", {"doc-fts5": 3.0}),
                EvalQuery("q3", "char_start chunk_sha256 citation grounding", {"doc-chunking": 3.0}),
                EvalQuery("q4", "Recall MRR NDCG ground truth suite", {"doc-eval": 3.0}),
                EvalQuery("q5", "atomic os.replace backup torn pages", {"doc-backup": 3.0}),
            ]
            summary = RAGEvaluator(vault).evaluate(suite, k=3)
            self.assertEqual(summary.total_queries, 5)
            self.assertAlmostEqual(summary.mean_recall_at_k, 1.0)
            self.assertAlmostEqual(summary.mrr, 1.0)
            self.assertAlmostEqual(summary.mean_ndcg_at_k, 1.0)
            self.assertAlmostEqual(summary.hit_rate_at_k, 1.0)
            self.assertGreaterEqual(summary.p95_latency_ms, summary.p50_latency_ms)

    def test_36_regression_gate_passes_and_catches_degradation(self) -> None:
        base = EvalSummary(5, 10, 0.92, 0.45, 0.88, 0.90, 0.95, 1.2, 2.5, ())
        good = EvalSummary(5, 10, 0.91, 0.44, 0.89, 0.90, 0.95, 1.1, 2.4, ())
        bad = EvalSummary(5, 10, 0.85, 0.40, 0.80, 0.84, 0.90, 1.3, 2.6, ())
        res_pass = RAGEvaluator.check_regression_gate(base, good, max_drop=0.02)
        self.assertTrue(res_pass["passed"])
        self.assertEqual(res_pass["regressions"], [])

        res_fail = RAGEvaluator.check_regression_gate(base, bad, max_drop=0.02)
        self.assertFalse(res_fail["passed"])
        self.assertEqual(set(res_fail["regressions"]), {"recall_delta", "mrr_delta", "ndcg_delta"})


if __name__ == "__main__":
    unittest.main()
