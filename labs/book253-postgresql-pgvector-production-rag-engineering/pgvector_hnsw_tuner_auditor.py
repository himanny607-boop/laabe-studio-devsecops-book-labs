#!/usr/bin/env python3
"""
Book253 Module 1 — PostgreSQL & pgvector HNSW Tuner, Memory Modeler & Production Auditor.
Zero-dependency Python 3.11+ engine implementing:
  - Exact storage & HNSW graph memory estimation for vector (FP32), halfvec (FP16), and bit (1-bit)
  - HNSW parameter tuner (m, ef_construction, ef_search, iterative_scan) + production DDL generator
  - 16-rule (PGV001-PGV016) PostgreSQL + pgvector production config & SQL safety auditor
  - JSON and OASIS SARIF 2.1.0 CLI output
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import math
import re
import sys
from pathlib import Path
from typing import Any


@dataclasses.dataclass(frozen=True)
class PgVectorRule:
    rule_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    category: str
    title: str
    remediation: str


RULES: tuple[PgVectorRule, ...] = (
    PgVectorRule(
        "PGV001", "CRITICAL", "indexing",
        "HNSW index on FP32 vector exceeds 2,000-dimension pgvector limit",
        "Cast high-dimensional embeddings (>2000 dims) to halfvec (<=4000 dims) or binary bit (<=64000 dims), or reduce via Matryoshka truncation.",
    ),
    PgVectorRule(
        "PGV002", "HIGH", "memory",
        "maintenance_work_mem is smaller than estimated HNSW graph build footprint",
        "Raise maintenance_work_mem above 1.25x estimated HNSW graph RAM during index creation to avoid 10x disk-spill slowdowns.",
    ),
    PgVectorRule(
        "PGV003", "CRITICAL", "multitenancy",
        "Vector chunks table missing tenant_id column or PostgreSQL Row-Level Security (RLS)",
        "Add NOT NULL tenant_id and execute ENABLE + FORCE ROW LEVEL SECURITY with app.current_tenant_id policies.",
    ),
    PgVectorRule(
        "PGV004", "HIGH", "recall",
        "Selective metadata WHERE filter used without hnsw.iterative_scan enabled",
        "Enable `SET LOCAL hnsw.iterative_scan = relaxed_order;` (or `strict_order`) to prevent empty/short top-K recall under filters.",
    ),
    PgVectorRule(
        "PGV005", "CRITICAL", "query_plan",
        "HNSW index operator class mismatches query distance operator (forces full sequential scan)",
        "Align ops class and operator: vector_cosine_ops <-> <=>, vector_l2_ops <-> <->, vector_ip_ops <-> <#>.",
    ),
    PgVectorRule(
        "PGV006", "HIGH", "resilience",
        "Missing or excessive statement_timeout (> 30s) / lock_timeout (> 5s)",
        "Set `statement_timeout <= 15000ms` and `lock_timeout <= 5000ms` on RAG application roles.",
    ),
    PgVectorRule(
        "PGV007", "HIGH", "pooling",
        "Missing PgBouncer transaction pooling or excessive max_connections (> 300)",
        "Place PgBouncer in transaction mode in front of Postgres and keep max_connections bounded (<= 200).",
    ),
    PgVectorRule(
        "PGV008", "MEDIUM", "embedding_math",
        "Inner-product operator <#> used on unnormalized embeddings",
        "L2-normalize vectors prior to insertion before using vector_ip_ops (<#>) for cosine equivalence.",
    ),
    PgVectorRule(
        "PGV009", "MEDIUM", "scaling",
        "Large vector table (> 5M rows) lacks declarative partitioning by tenant_id or created_at",
        "Partition vector tables exceeding 5M rows to bound HNSW graph build memory and autovacuum latency.",
    ),
    PgVectorRule(
        "PGV010", "MEDIUM", "maintenance",
        "autovacuum_vacuum_scale_factor too high (> 0.05) for churn-heavy vector table",
        "Tune table-level `autovacuum_vacuum_scale_factor = 0.02` so dead vector tuples do not bloat HNSW traversals.",
    ),
    PgVectorRule(
        "PGV011", "MEDIUM", "hybrid_search",
        "Missing generated tsvector column or GIN index for native hybrid lexical+vector RRF search",
        "Add a STORED generated `tsv tsvector` column backed by a GIN index for single-database hybrid search.",
    ),
    PgVectorRule(
        "PGV012", "HIGH", "memory",
        "work_mem * max_connections exceeds 50% of available host RAM (OOM risk)",
        "Lower work_mem or cap max_connections via PgBouncer so concurrent sorts/hashes cannot trigger Linux OOM killer.",
    ),
    PgVectorRule(
        "PGV013", "CRITICAL", "security",
        "Dynamic SQL string interpolation detected in vector query template",
        "Always bind embeddings, tenant IDs, and query text via parameterized placeholders ($1, $2).",
    ),
    PgVectorRule(
        "PGV014", "HIGH", "governance",
        "Embedding model_version or dimension metadata omitted from table schema",
        "Track embedding_model and embedding_dim explicitly to prevent silent mixed-space vector corruption during upgrades.",
    ),
    PgVectorRule(
        "PGV015", "HIGH", "availability",
        "Production HNSW index DDL omits CONCURRENTLY (blocks concurrent writes)",
        "Use `CREATE INDEX CONCURRENTLY` for live production vector tables to avoid ACCESS EXCLUSIVE write stalls.",
    ),
    PgVectorRule(
        "PGV016", "LOW", "observability",
        "pg_stat_statements extension not enabled for slow RAG query telemetry",
        "Enable `pg_stat_statements` in `shared_preload_libraries` to track p95/p99 vector retrieval latency.",
    ),
)

RULE_INDEX: dict[str, PgVectorRule] = {r.rule_id: r for r in RULES}

BYTES_PER_DIM = {"vector": 4.0, "halfvec": 2.0, "bit": 0.125}
MAX_HNSW_DIM = {"vector": 2000, "halfvec": 4000, "bit": 64000}

OP_CLASS_TO_OPERATOR = {
    "vector_cosine_ops": "<=>",
    "halfvec_cosine_ops": "<=>",
    "vector_l2_ops": "<->",
    "halfvec_l2_ops": "<->",
    "vector_ip_ops": "<#>",
    "halfvec_ip_ops": "<#>",
    "bit_hamming_ops": "<~>",
    "bit_jaccard_ops": "<%>",
}

SQL_INJECTION_RE = re.compile(r"(\$\{[^}]+\}|f['\"]|%s\s*%\s*|\+\s*user_query|\+\s*tenant)", re.IGNORECASE)


@dataclasses.dataclass(frozen=True)
class HnswFootprint:
    rows: int
    dimensions: int
    storage_type: str
    m: int
    raw_vector_mb: float
    hnsw_graph_mb: float
    recommended_maintenance_work_mem_mb: int
    recommended_shared_buffers_mb: int
    fits_in_ram: bool


def estimate_hnsw_memory(
    *,
    rows: int,
    dimensions: int,
    storage_type: str = "halfvec",
    m: int = 16,
    available_ram_mb: int = 16384,
) -> HnswFootprint:
    """Estimate pgvector table + HNSW graph RAM footprint with deterministic safety margins."""
    st = storage_type.lower()
    if st not in BYTES_PER_DIM:
        raise ValueError(f"Unsupported storage_type '{storage_type}'; choose vector, halfvec, or bit")
    if rows <= 0 or dimensions <= 0 or m < 4 or m > 64 or available_ram_mb <= 0:
        raise ValueError("rows, dimensions, available_ram_mb must be > 0 and m in 4..64")

    vec_bytes_per_row = math.ceil(dimensions * BYTES_PER_DIM[st]) + 24  # tuple header + varlena
    # HNSW graph node overhead: vector copy + ~2*m*8 bytes bidirectional neighbor pointers + ~64B page/level overhead
    graph_bytes_per_row = math.ceil(dimensions * BYTES_PER_DIM[st]) + (m * 16) + 64
    raw_mb = (rows * vec_bytes_per_row) / (1024 * 1024)
    graph_mb = (rows * graph_bytes_per_row * 1.15) / (1024 * 1024)  # 15% page fragmentation factor
    rec_maint = max(256, int(math.ceil(graph_mb * 1.25 / 64.0) * 64))
    rec_shared = max(512, int(min(available_ram_mb * 0.4, math.ceil(graph_mb * 1.1 / 128.0) * 128)))
    fits = graph_mb <= (available_ram_mb * 0.65)
    return HnswFootprint(
        rows=rows,
        dimensions=dimensions,
        storage_type=st,
        m=m,
        raw_vector_mb=round(raw_mb, 2),
        hnsw_graph_mb=round(graph_mb, 2),
        recommended_maintenance_work_mem_mb=rec_maint,
        recommended_shared_buffers_mb=rec_shared,
        fits_in_ram=fits,
    )


def recommend_hnsw_profile(
    *,
    target_recall: float,
    p95_latency_budget_ms: float,
    dimensions: int,
    filtered_queries: bool = True,
) -> dict[str, Any]:
    """Recommend HNSW m, ef_construction, ef_search, storage_type, and iterative_scan DDL."""
    if not (0.50 <= target_recall <= 0.999):
        raise ValueError("target_recall must be between 0.50 and 0.999")
    if p95_latency_budget_ms <= 0 or dimensions <= 0:
        raise ValueError("p95_latency_budget_ms and dimensions must be > 0")

    if target_recall >= 0.98 and p95_latency_budget_ms >= 35:
        m, ef_con, ef_search = 24, 128, 120
    elif target_recall >= 0.95:
        m, ef_con, ef_search = 16, 64, 80
    else:
        m, ef_con, ef_search = 12, 48, 40

    if dimensions > 4000:
        storage_type, op_class = "bit", "bit_hamming_ops"
    elif dimensions > 2000 or p95_latency_budget_ms < 25:
        storage_type, op_class = "halfvec", "halfvec_cosine_ops"
    else:
        storage_type, op_class = "vector", "vector_cosine_ops"

    iter_scan = "relaxed_order" if filtered_queries else "off"
    ddl = (
        f"CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_rag_chunks_emb_hnsw "
        f"ON rag_chunks USING hnsw ((embedding::{storage_type}({dimensions})) {op_class}) "
        f"WITH (m = {m}, ef_construction = {ef_con});"
    )
    return {
        "storage_type": storage_type,
        "op_class": op_class,
        "m": m,
        "ef_construction": ef_con,
        "ef_search": ef_search,
        "iterative_scan": iter_scan,
        "ddl": ddl,
    }


@dataclasses.dataclass(frozen=True)
class PgAuditFinding:
    rule_id: str
    severity: str
    category: str
    message: str
    location: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return dataclasses.asdict(self)


def _add(findings: list[PgAuditFinding], rule_id: str, message: str, location: str) -> None:
    r = RULE_INDEX[rule_id]
    findings.append(PgAuditFinding(r.rule_id, r.severity, r.category, message, location, r.remediation))


def audit_pgvector_deployment(cfg: dict[str, Any], *, target: str = "pgvector_prod.json") -> list[PgAuditFinding]:
    """Audit a PostgreSQL + pgvector production RAG deployment spec against PGV001-PGV016."""
    if not isinstance(cfg, dict):
        raise TypeError("cfg must be a dict")
    findings: list[PgAuditFinding] = []

    st = str(cfg.get("storage_type", "vector")).lower()
    dims = int(cfg.get("dimensions", 1536))
    rows = int(cfg.get("rows", 100_000))
    m = int(cfg.get("hnsw_m", 16))
    ram_mb = int(cfg.get("host_ram_mb", 16384))

    # PGV001: dimension ceiling per storage type
    max_dim = MAX_HNSW_DIM.get(st, 2000)
    if dims > max_dim:
        _add(findings, "PGV001", f"dimensions={dims} exceeds HNSW limit ({max_dim}) for storage_type='{st}'", f"{target}:dimensions")

    # PGV002: maintenance_work_mem vs HNSW build graph
    if st in BYTES_PER_DIM and dims > 0 and rows > 0 and 4 <= m <= 64:
        fp = estimate_hnsw_memory(rows=rows, dimensions=dims, storage_type=st, m=m, available_ram_mb=max(1, ram_mb))
        mwm = int(cfg.get("maintenance_work_mem_mb", 64))
        if mwm < fp.hnsw_graph_mb:
            _add(findings, "PGV002", f"maintenance_work_mem_mb={mwm} < estimated HNSW graph {fp.hnsw_graph_mb} MB", f"{target}:maintenance_work_mem_mb")

    # PGV003: multi-tenant RLS
    if not cfg.get("has_tenant_id_column") or not cfg.get("rls_enabled") or not cfg.get("rls_forced"):
        _add(findings, "PGV003", "Missing tenant_id column or ENABLE+FORCE ROW LEVEL SECURITY", f"{target}:multitenancy")

    # PGV004: iterative_scan under selective filters
    if cfg.get("uses_metadata_filters", True) and str(cfg.get("hnsw_iterative_scan", "off")).lower() not in ("relaxed_order", "strict_order"):
        _add(findings, "PGV004", "Selective WHERE filters configured without hnsw.iterative_scan", f"{target}:hnsw_iterative_scan")

    # PGV005: operator class matches query distance operator
    op_class = str(cfg.get("index_op_class", ""))
    query_op = str(cfg.get("query_operator", ""))
    expected_op = OP_CLASS_TO_OPERATOR.get(op_class)
    if not expected_op or query_op != expected_op:
        _add(findings, "PGV005", f"Index op_class '{op_class}' expects '{expected_op}' but query uses '{query_op}'", f"{target}:index_op_class")

    # PGV006: statement_timeout & lock_timeout
    stmt_t = int(cfg.get("statement_timeout_ms", 0))
    lock_t = int(cfg.get("lock_timeout_ms", 0))
    if stmt_t <= 0 or stmt_t > 30000 or lock_t <= 0 or lock_t > 5000:
        _add(findings, "PGV006", f"Unsafe timeouts: statement_timeout_ms={stmt_t}, lock_timeout_ms={lock_t}", f"{target}:timeouts")

    # PGV007: PgBouncer & max_connections
    max_conn = int(cfg.get("max_connections", 500))
    if not cfg.get("pgbouncer_transaction_pooling") or max_conn > 300:
        _add(findings, "PGV007", f"pgbouncer_transaction_pooling={cfg.get('pgbouncer_transaction_pooling')}, max_connections={max_conn}", f"{target}:pooling")

    # PGV008: inner product normalization
    if query_op == "<#>" and not cfg.get("vectors_l2_normalized", False):
        _add(findings, "PGV008", "Inner-product <#> used without vectors_l2_normalized=true", f"{target}:vectors_l2_normalized")

    # PGV009: partitioning above 5M rows
    if rows > 5_000_000 and not cfg.get("partitioned", False):
        _add(findings, "PGV009", f"Table has {rows:,} rows (>5M) without declarative partitioning", f"{target}:partitioned")

    # PGV010: autovacuum_vacuum_scale_factor
    av_sf = float(cfg.get("autovacuum_vacuum_scale_factor", 0.2))
    if av_sf > 0.05:
        _add(findings, "PGV010", f"autovacuum_vacuum_scale_factor={av_sf} > 0.05 risks HNSW dead-tuple bloat", f"{target}:autovacuum_vacuum_scale_factor")

    # PGV011: hybrid FTS tsvector + GIN
    if not cfg.get("has_tsvector_gin_index", False):
        _add(findings, "PGV011", "Missing generated tsvector + GIN index for hybrid search", f"{target}:has_tsvector_gin_index")

    # PGV012: work_mem * max_connections vs RAM
    work_mem_mb = int(cfg.get("work_mem_mb", 64))
    if (work_mem_mb * max_conn) > (ram_mb * 0.5):
        _add(findings, "PGV012", f"work_mem({work_mem_mb}MB) * max_connections({max_conn}) exceeds 50% of {ram_mb}MB RAM", f"{target}:work_mem_mb")

    # PGV013: SQL template injection scan
    query_tpl = str(cfg.get("query_template", ""))
    if query_tpl and SQL_INJECTION_RE.search(query_tpl):
        _add(findings, "PGV013", "Unparameterized SQL interpolation detected in query_template", f"{target}:query_template")

    # PGV014: embedding model governance metadata
    if not cfg.get("tracks_embedding_model_version", False):
        _add(findings, "PGV014", "Schema does not persist embedding_model / version metadata", f"{target}:tracks_embedding_model_version")

    # PGV015: CONCURRENTLY index creation
    index_ddl = str(cfg.get("index_ddl", ""))
    if index_ddl and "CREATE INDEX" in index_ddl.upper() and "CONCURRENTLY" not in index_ddl.upper():
        _add(findings, "PGV015", "HNSW index DDL omits CONCURRENTLY", f"{target}:index_ddl")

    # PGV016: pg_stat_statements
    if not cfg.get("pg_stat_statements_enabled", False):
        _add(findings, "PGV016", "pg_stat_statements telemetry is not enabled", f"{target}:pg_stat_statements_enabled")

    return findings


def summarize_pg_audit(findings: list[PgAuditFinding]) -> dict[str, Any]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    score = max(0, 100 - counts["CRITICAL"] * 25 - counts["HIGH"] * 12 - counts["MEDIUM"] * 5 - counts["LOW"] * 2)
    return {
        "total_findings": len(findings),
        "severity_counts": counts,
        "readiness_score": score,
        "gate_passed": counts["CRITICAL"] == 0 and counts["HIGH"] == 0,
    }


def export_pg_sarif_210(findings: list[PgAuditFinding], *, tool_version: str = "2027.1.0") -> dict[str, Any]:
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabePgVectorRagAuditor",
                        "version": tool_version,
                        "rules": [
                            {
                                "id": r.rule_id,
                                "name": r.rule_id,
                                "shortDescription": {"text": r.title},
                                "help": {"text": r.remediation},
                                "properties": {"severity": r.severity, "category": r.category},
                            }
                            for r in RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": level_map.get(f.severity, "warning"),
                        "message": {"text": f"{f.message} | Remediation: {f.remediation}"},
                        "locations": [
                            {
                                "physicalLocation": {"artifactLocation": {"uri": f.location.split(":")[0]}},
                                "logicalLocations": [{"fullyQualifiedName": f.location}],
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PostgreSQL & pgvector Production RAG Auditor (PGV001-PGV016)")
    parser.add_argument("--list-rules", action="store_true", help="List all 16 audit rules")
    parser.add_argument("--config", type=str, help="Path to JSON pgvector deployment config")
    parser.add_argument("--sarif", action="store_true", help="Output OASIS SARIF 2.1.0")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps([dataclasses.asdict(r) for r in RULES], indent=2))
        return 0
    if args.config:
        cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
        findings = audit_pgvector_deployment(cfg, target=args.config)
        if args.sarif:
            print(json.dumps(export_pg_sarif_210(findings), indent=2))
        else:
            print(json.dumps({"summary": summarize_pg_audit(findings), "findings": [f.to_dict() for f in findings]}, indent=2))
        return 0 if summarize_pg_audit(findings)["gate_passed"] else 1
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
