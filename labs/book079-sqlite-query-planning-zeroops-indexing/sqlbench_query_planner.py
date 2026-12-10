#!/usr/bin/env python3
"""
sqlbench_query_planner.py — Zero-Dependency SQLite Query Plan, VDBE Bytecode & Index Auditor.
Pure Python 3.11+ standard library. Companion production codebase for:
"SQLite Query Planning & Zero-Ops Indexing Handbook" (Laabe Studio).
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


@dataclasses.dataclass(frozen=True)
class PlanNode:
    """Single row from SQLite EXPLAIN QUERY PLAN output."""
    node_id: int
    parent_id: int
    detail: str


@dataclasses.dataclass(frozen=True)
class QueryPlanReport:
    """Structured analysis of an EXPLAIN QUERY PLAN execution tree."""
    sql: str
    nodes: Tuple[PlanNode, ...]
    full_table_scans: Tuple[str, ...]
    temp_btrees: Tuple[str, ...]
    automatic_indexes: Tuple[str, ...]
    covering_indexes: Tuple[str, ...]
    index_searches: Tuple[str, ...]
    pk_lookups: Tuple[str, ...]
    uses_index: bool
    is_covering_only: bool
    warnings: Tuple[str, ...]
    score: int  # 0..100 (100 = optimal)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sql": self.sql,
            "nodes": [dataclasses.asdict(n) for n in self.nodes],
            "full_table_scans": list(self.full_table_scans),
            "temp_btrees": list(self.temp_btrees),
            "automatic_indexes": list(self.automatic_indexes),
            "covering_indexes": list(self.covering_indexes),
            "index_searches": list(self.index_searches),
            "pk_lookups": list(self.pk_lookups),
            "uses_index": self.uses_index,
            "is_covering_only": self.is_covering_only,
            "warnings": list(self.warnings),
            "score": self.score,
        }


@dataclasses.dataclass(frozen=True)
class VdbeSummary:
    """Summary of SQLite EXPLAIN virtual database engine (VDBE) bytecode."""
    total_opcodes: int
    open_read_count: int
    seek_count: int
    sorter_open_count: int
    idx_rowid_count: int
    rewind_count: int
    table_lookups_avoided: bool


@dataclasses.dataclass(frozen=True)
class IndexMeta:
    """Schema metadata for a single SQLite index."""
    table: str
    name: str
    unique: bool
    origin: str  # 'c' (CREATE INDEX), 'u' (UNIQUE), 'pk' (PRIMARY KEY)
    partial: bool
    key_columns: Tuple[str, ...]
    all_columns: Tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class SchemaAuditReport:
    """Schema-wide indexing hygiene audit."""
    tables: Tuple[str, ...]
    indexes: Tuple[IndexMeta, ...]
    duplicate_indexes: Tuple[Tuple[str, str, str], ...]  # (table, idx_a, idx_b)
    redundant_prefix_indexes: Tuple[Tuple[str, str, str], ...]  # (table, narrower, broader)
    unindexed_foreign_keys: Tuple[Tuple[str, str, str], ...]  # (table, fk_col, ref_table)

    @property
    def issue_count(self) -> int:
        return (
            len(self.duplicate_indexes)
            + len(self.redundant_prefix_indexes)
            + len(self.unindexed_foreign_keys)
        )


@dataclasses.dataclass(frozen=True)
class GatePolicy:
    """CI thresholds for query plan gating."""
    max_full_scans: int = 0
    max_temp_btrees: int = 0
    max_automatic_indexes: int = 0
    min_plan_score: int = 80


@dataclasses.dataclass(frozen=True)
class GateEvaluation:
    """Result of evaluating a workload against a GatePolicy."""
    passed: bool
    exit_code: int
    reports: Tuple[QueryPlanReport, ...]
    violations: Tuple[str, ...]
    schema_fingerprint: str


_SCAN_RE = re.compile(r"\bSCAN\s+(?:TABLE\s+)?([A-Za-z0-9_\"`]+)", re.IGNORECASE)
_COVERING_RE = re.compile(r"USING\s+COVERING\s+INDEX\s+([A-Za-z0-9_\"`]+)", re.IGNORECASE)
_INDEX_RE = re.compile(r"USING\s+INDEX\s+([A-Za-z0-9_\"`]+)", re.IGNORECASE)
_AUTO_INDEX_RE = re.compile(r"AUTOMATIC\s+(?:PARTIAL\s+)?(?:COVERING\s+)?INDEX", re.IGNORECASE)
_TEMP_BTREE_RE = re.compile(r"USE\s+TEMP\s+B-TREE\s+FOR\s+([A-Z\s]+)", re.IGNORECASE)
_PK_RE = re.compile(r"USING\s+(?:INTEGER\s+)?PRIMARY\s+KEY", re.IGNORECASE)


def _strip_quotes(ident: str) -> str:
    return ident.strip().strip('"').strip("`").strip("'")


def analyze_query_plan(
    conn: sqlite3.Connection,
    sql: str,
    params: Sequence[Any] = (),
) -> QueryPlanReport:
    """Run EXPLAIN QUERY PLAN and classify access paths, covering usage, and risks."""
    cur = conn.execute(f"EXPLAIN QUERY PLAN {sql}", tuple(params))
    raw_rows = cur.fetchall()
    nodes: List[PlanNode] = []
    full_scans: List[str] = []
    temp_btrees: List[str] = []
    auto_indexes: List[str] = []
    covering_indexes: List[str] = []
    index_searches: List[str] = []
    pk_lookups: List[str] = []
    warnings: List[str] = []

    for row in raw_rows:
        # SQLite 3.24+ returns (id, parent, notused, detail)
        node = PlanNode(node_id=int(row[0]), parent_id=int(row[1]), detail=str(row[3]))
        nodes.append(node)
        detail = node.detail

        if _AUTO_INDEX_RE.search(detail):
            auto_indexes.append(detail)
            warnings.append(f"Ephemeral automatic index created at runtime: {detail}")

        m_cov = _COVERING_RE.search(detail)
        if m_cov:
            covering_indexes.append(_strip_quotes(m_cov.group(1)))
        else:
            m_idx = _INDEX_RE.search(detail)
            if m_idx:
                index_searches.append(_strip_quotes(m_idx.group(1)))

        if _PK_RE.search(detail):
            pk_lookups.append(detail)

        m_tmp = _TEMP_BTREE_RE.search(detail)
        if m_tmp:
            purpose = m_tmp.group(1).strip()
            temp_btrees.append(purpose)
            warnings.append(f"Temporary B-Tree allocation required for {purpose}")

        # A SCAN without USING COVERING INDEX is a full-table scan (unless it's a CTE/subquery scan with index)
        m_scan = _SCAN_RE.search(detail)
        if m_scan and not m_cov and "CONSTANT ROW" not in detail.upper():
            target = _strip_quotes(m_scan.group(1))
            if target.upper() not in ("SUBQUERY", "CTE"):
                full_scans.append(target)
                warnings.append(f"Full table scan detected on '{target}': {detail}")

    uses_index = bool(covering_indexes or index_searches or pk_lookups)
    # Covering-only means at least one covering index is used, and zero non-covering index searches or full scans
    is_covering_only = bool(covering_indexes) and not full_scans and not index_searches

    score = 100
    score -= 35 * len(full_scans)
    score -= 20 * len(temp_btrees)
    score -= 25 * len(auto_indexes)
    if not uses_index and nodes:
        score -= 10
    score = max(0, min(100, score))

    return QueryPlanReport(
        sql=sql.strip(),
        nodes=tuple(nodes),
        full_table_scans=tuple(full_scans),
        temp_btrees=tuple(temp_btrees),
        automatic_indexes=tuple(auto_indexes),
        covering_indexes=tuple(covering_indexes),
        index_searches=tuple(index_searches),
        pk_lookups=tuple(pk_lookups),
        uses_index=uses_index,
        is_covering_only=is_covering_only,
        warnings=tuple(warnings),
        score=score,
    )


def inspect_vdbe_bytecode(
    conn: sqlite3.Connection,
    sql: str,
    params: Sequence[Any] = (),
) -> VdbeSummary:
    """Inspect SQLite VDBE bytecode via EXPLAIN to verify covering behavior at opcode level."""
    rows = conn.execute(f"EXPLAIN {sql}", tuple(params)).fetchall()
    open_read = 0
    seeks = 0
    sorters = 0
    idx_rowid = 0
    rewinds = 0
    for r in rows:
        op = str(r[1])
        if op == "OpenRead":
            open_read += 1
        elif op in ("SeekGE", "SeekGT", "SeekLE", "SeekLT", "SeekRowid", "IdxGE", "IdxGT"):
            seeks += 1
        elif op == "SorterOpen":
            sorters += 1
        elif op in ("IdxRowid", "DeferredSeek"):
            idx_rowid += 1
        elif op == "Rewind":
            rewinds += 1

    # When a query reads only a covering index, DeferredSeek/IdxRowid back to the table B-Tree is avoided
    return VdbeSummary(
        total_opcodes=len(rows),
        open_read_count=open_read,
        seek_count=seeks,
        sorter_open_count=sorters,
        idx_rowid_count=idx_rowid,
        rewind_count=rewinds,
        table_lookups_avoided=(idx_rowid == 0 and open_read >= 1),
    )


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def audit_schema_indexes(conn: sqlite3.Connection) -> SchemaAuditReport:
    """Audit all user tables for duplicate indexes, redundant left-prefix indexes, and unindexed FKs."""
    tables = tuple(
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
    )
    all_indexes: List[IndexMeta] = []
    duplicates: List[Tuple[str, str, str]] = []
    redundant: List[Tuple[str, str, str]] = []
    unindexed_fks: List[Tuple[str, str, str]] = []

    for tbl in tables:
        q_tbl = _quote_ident(tbl)
        idx_rows = conn.execute(f"PRAGMA index_list({q_tbl})").fetchall()
        tbl_indexes: List[IndexMeta] = []
        for idx_row in idx_rows:
            idx_name = str(idx_row[1])
            unique = bool(idx_row[2])
            origin = str(idx_row[3])
            partial = bool(idx_row[4])
            xinfo = conn.execute(f"PRAGMA index_xinfo({_quote_ident(idx_name)})").fetchall()
            key_cols = tuple(str(x[2]) for x in xinfo if x[2] is not None and int(x[5]) == 1)
            all_cols = tuple(str(x[2]) for x in xinfo if x[2] is not None)
            meta = IndexMeta(
                table=tbl,
                name=idx_name,
                unique=unique,
                origin=origin,
                partial=partial,
                key_columns=key_cols,
                all_columns=all_cols,
            )
            tbl_indexes.append(meta)
            all_indexes.append(meta)

        # Pairwise duplicate and redundant-prefix check (non-partial indexes only)
        for i in range(len(tbl_indexes)):
            for j in range(i + 1, len(tbl_indexes)):
                a = tbl_indexes[i]
                b = tbl_indexes[j]
                if a.partial or b.partial or not a.key_columns or not b.key_columns:
                    continue
                if a.key_columns == b.key_columns:
                    duplicates.append((tbl, a.name, b.name))
                elif (
                    len(a.key_columns) < len(b.key_columns)
                    and b.key_columns[: len(a.key_columns)] == a.key_columns
                    and not a.unique
                ):
                    redundant.append((tbl, a.name, b.name))
                elif (
                    len(b.key_columns) < len(a.key_columns)
                    and a.key_columns[: len(b.key_columns)] == b.key_columns
                    and not b.unique
                ):
                    redundant.append((tbl, b.name, a.name))

        # Check foreign keys have a leading-column index
        fk_rows = conn.execute(f"PRAGMA foreign_key_list({q_tbl})").fetchall()
        leading_cols = {m.key_columns[0] for m in tbl_indexes if m.key_columns}
        # Also include INTEGER PRIMARY KEY column if present
        pk_cols = {
            str(c[1])
            for c in conn.execute(f"PRAGMA table_info({q_tbl})").fetchall()
            if int(c[5]) == 1
        }
        covered_leaders = leading_cols | pk_cols
        seen_fks = set()
        for fk in fk_rows:
            ref_tbl = str(fk[2])
            from_col = str(fk[3])
            key = (tbl, from_col, ref_tbl)
            if from_col not in covered_leaders and key not in seen_fks:
                seen_fks.add(key)
                unindexed_fks.append(key)

    return SchemaAuditReport(
        tables=tables,
        indexes=tuple(all_indexes),
        duplicate_indexes=tuple(duplicates),
        redundant_prefix_indexes=tuple(redundant),
        unindexed_foreign_keys=tuple(unindexed_fks),
    )


def recommend_covering_index(
    table: str,
    equality_cols: Sequence[str] = (),
    sort_or_range_cols: Sequence[str] = (),
    payload_cols: Sequence[str] = (),
    where_clause: Optional[str] = None,
    index_name: Optional[str] = None,
) -> str:
    """
    Generate an optimal SQLite covering index DDL following the ESR+Cover rule:
    1. Equality predicates first
    2. Sort / Range predicates second
    3. Remaining SELECT payload columns appended to achieve USING COVERING INDEX
    """
    ordered: List[str] = []
    for col in (*equality_cols, *sort_or_range_cols, *payload_cols):
        c = col.strip()
        if c and c not in ordered:
            ordered.append(c)
    if not ordered:
        raise ValueError("At least one column is required to build a covering index.")

    idx = index_name or f"idx_{table}_" + "_".join(ordered[:4]) + "_cov"
    cols_sql = ", ".join(ordered)
    ddl = f"CREATE INDEX IF NOT EXISTS {idx} ON {table} ({cols_sql})"
    if where_clause:
        ddl += f" WHERE {where_clause.strip()}"
    return ddl + ";"


def compute_schema_fingerprint(conn: sqlite3.Connection) -> str:
    """Compute a deterministic SHA-256 hash of the entire SQLite schema (tables, indexes, views, triggers)."""
    rows = conn.execute(
        "SELECT type, name, COALESCE(sql, '') FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()
    canonical = "\n".join(f"{r[0]}|{r[1]}|{r[2]}" for r in rows)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def benchmark_query(
    conn: sqlite3.Connection,
    sql: str,
    params: Sequence[Any] = (),
    iterations: int = 25,
) -> Dict[str, Any]:
    """Run a deterministic micro-benchmark returning p50/p95/min/max latency in milliseconds."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    samples_ms: List[float] = []
    row_count = 0
    for _ in range(iterations):
        t0 = time.perf_counter()
        rows = conn.execute(sql, tuple(params)).fetchall()
        dt = (time.perf_counter() - t0) * 1000.0
        samples_ms.append(dt)
        row_count = len(rows)
    samples_ms.sort()
    p50 = samples_ms[len(samples_ms) // 2]
    p95 = samples_ms[min(len(samples_ms) - 1, int(len(samples_ms) * 0.95))]
    return {
        "iterations": iterations,
        "row_count": row_count,
        "min_ms": round(samples_ms[0], 4),
        "p50_ms": round(p50, 4),
        "p95_ms": round(p95, 4),
        "max_ms": round(samples_ms[-1], 4),
    }


def evaluate_query_gate(
    conn: sqlite3.Connection,
    queries: Iterable[Tuple[str, Sequence[Any]]],
    policy: Optional[GatePolicy] = None,
) -> GateEvaluation:
    """Evaluate a suite of SQL queries against a CI GatePolicy."""
    pol = policy or GatePolicy()
    reports: List[QueryPlanReport] = []
    violations: List[str] = []

    for idx, (sql, params) in enumerate(queries, start=1):
        rep = analyze_query_plan(conn, sql, params)
        reports.append(rep)
        if len(rep.full_table_scans) > pol.max_full_scans:
            violations.append(f"Q{idx}: {len(rep.full_table_scans)} full table scan(s) > {pol.max_full_scans}")
        if len(rep.temp_btrees) > pol.max_temp_btrees:
            violations.append(f"Q{idx}: {len(rep.temp_btrees)} temp B-Tree(s) > {pol.max_temp_btrees}")
        if len(rep.automatic_indexes) > pol.max_automatic_indexes:
            violations.append(f"Q{idx}: {len(rep.automatic_indexes)} automatic index(es) > {pol.max_automatic_indexes}")
        if rep.score < pol.min_plan_score:
            violations.append(f"Q{idx}: plan score {rep.score} < {pol.min_plan_score}")

    passed = len(violations) == 0
    return GateEvaluation(
        passed=passed,
        exit_code=0 if passed else 2,
        reports=tuple(reports),
        violations=tuple(violations),
        schema_fingerprint=compute_schema_fingerprint(conn),
    )


def render_gate_markdown(evaluation: GateEvaluation) -> str:
    """Render a clean Markdown scorecard suitable for CI job summaries."""
    status = "PASS" if evaluation.passed else "FAIL"
    lines = [
        f"## SQLBench Query Plan CI Gate — `{status}`",
        "",
        f"- **Schema SHA-256:** `{evaluation.schema_fingerprint[:16]}...`",
        f"- **Queries Audited:** `{len(evaluation.reports)}`",
        f"- **Violations:** `{len(evaluation.violations)}`",
        "",
        "| # | Score | Covering | Full Scans | Temp B-Trees | Plan Summary |",
        "| :---: | :---: | :---: | :---: | :---: | :--- |",
    ]
    for i, r in enumerate(evaluation.reports, start=1):
        detail = r.nodes[0].detail if r.nodes else "-"
        cov = "YES" if r.is_covering_only else ("PARTIAL" if r.covering_indexes else "NO")
        lines.append(
            f"| Q{i} | {r.score} | {cov} | {len(r.full_table_scans)} | {len(r.temp_btrees)} | `{detail}` |"
        )
    if evaluation.violations:
        lines.append("")
        lines.append("### Gate Violations")
        for v in evaluation.violations:
            lines.append(f"- {v}")
    return "\n".join(lines) + "\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SQLBench Zero-Dependency SQLite Query Plan CI Gate")
    parser.add_argument("--db", required=True, help="Path to SQLite database file")
    parser.add_argument("--query", action="append", required=True, help="SQL query to audit (repeatable)")
    parser.add_argument("--max-full-scans", type=int, default=0)
    parser.add_argument("--max-temp-btrees", type=int, default=0)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    conn = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    try:
        policy = GatePolicy(
            max_full_scans=args.max_full_scans,
            max_temp_btrees=args.max_temp_btrees,
        )
        evaluation = evaluate_query_gate(conn, [(q, ()) for q in args.query], policy)
        if args.json_out:
            payload = {
                "passed": evaluation.passed,
                "schema_fingerprint": evaluation.schema_fingerprint,
                "violations": list(evaluation.violations),
                "reports": [r.to_dict() for r in evaluation.reports],
            }
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        else:
            print(render_gate_markdown(evaluation))
        return evaluation.exit_code
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
