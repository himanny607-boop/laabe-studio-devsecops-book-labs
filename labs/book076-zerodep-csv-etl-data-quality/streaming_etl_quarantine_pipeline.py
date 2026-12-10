#!/usr/bin/env python3
"""
streaming_etl_quarantine_pipeline.py
Zero-dependency Python 3.11+ streaming ETL engine with:
- Quarantine Pattern isolation (JSONL dead-letter records + SHA-256 payload hashes)
- Composite primary-key deduplication (in-memory & SQLite WAL spill-to-disk modes)
- Deterministic tie-breaking (first_wins, last_wins, max_version)
- Lightweight ETL CI quality gate evaluation and cryptographic lineage manifests.

Part of: Zero-Dependency CSV ETL & Data Quality Engineering (Laabe Studio).
"""

from __future__ import annotations

import csv
import datetime
import decimal
import hashlib
import io
import json
import sqlite3
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Sequence

from csvguard_contract_engine import (
    HygieneAudit,
    SchemaContract,
    Violation,
    audit_file,
    iter_tabular_rows,
    validate_and_coerce_row,
    validate_headers,
)


DedupStrategy = Literal["first_wins", "last_wins", "max_version"]


def _json_safe(value: Any) -> Any:
    """Serialize coerced Python types (Decimal, date, datetime) deterministically for JSON/CSV."""
    if isinstance(value, decimal.Decimal):
        return str(value)
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    return value


def _serialize_row(row: dict[str, Any]) -> dict[str, Any]:
    return {k: _json_safe(v) for k, v in row.items()}


def _composite_key_hash(row: dict[str, Any], key_cols: Sequence[str]) -> str:
    """Compute a collision-resistant canonical SHA-256 hash of a composite primary key."""
    key_tuple = [_json_safe(row.get(col)) for col in key_cols]
    raw = json.dumps(key_tuple, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class QuarantineRecord:
    """Immutable audit record emitted whenever an input row violates contract rules."""

    source_file: str
    line_number: int
    raw_payload: dict[str, Any]
    raw_sha256: str
    violations: tuple[Violation, ...]
    quarantined_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_file": self.source_file,
            "line_number": self.line_number,
            "raw_sha256": self.raw_sha256,
            "quarantined_at_utc": self.quarantined_at_utc,
            "violations": [v.to_dict() for v in self.violations],
            "raw_payload": self.raw_payload,
        }


class CompositeKeyDeduplicator:
    """
    Deterministic composite-key deduplication engine supporting both:
    - In-memory dictionary mode (fast for <= 500k unique keys)
    - SQLite WAL spill-to-disk mode (bounded RAM for multi-million-row batches)
    """

    def __init__(
        self,
        key_columns: Sequence[str],
        *,
        strategy: DedupStrategy = "first_wins",
        version_column: str | None = None,
        spill_to_sqlite: bool = False,
        sqlite_path: Path | None = None,
    ) -> None:
        if strategy == "max_version" and not version_column:
            raise ValueError("strategy='max_version' requires version_column")
        self.key_columns = tuple(key_columns)
        self.strategy = strategy
        self.version_column = version_column
        self.spill_to_sqlite = spill_to_sqlite
        self._mem: dict[str, tuple[int, str, dict[str, Any]]] = {}
        self._duplicates_suppressed = 0
        self._seq = 0
        self._conn: sqlite3.Connection | None = None
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None

        if spill_to_sqlite:
            if sqlite_path is None:
                self._temp_dir = tempfile.TemporaryDirectory(prefix="csvguard_dedup_")
                db_file = Path(self._temp_dir.name) / "dedup_state.sqlite3"
            else:
                db_file = sqlite_path
            self._conn = sqlite3.connect(str(db_file))
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dedup_index (
                    key_hash TEXT PRIMARY KEY,
                    seq INTEGER NOT NULL,
                    version_rank TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def _version_rank(self, row: dict[str, Any]) -> str:
        if not self.version_column:
            return ""
        val = row.get(self.version_column)
        if isinstance(val, int):
            return f"{val:020d}"
        if isinstance(val, (datetime.datetime, datetime.date)):
            return val.isoformat()
        return str(val or "")

    def observe(self, row: dict[str, Any]) -> tuple[bool, dict[str, Any] | None]:
        """
        Submit a validated row to the deduplicator.
        Returns (accepted_as_winner, displaced_or_duplicate_row_or_None).
        """
        if not self.key_columns:
            self._seq += 1
            return True, None

        self._seq += 1
        khash = _composite_key_hash(row, self.key_columns)
        vrank = self._version_rank(row)
        serialized = _serialize_row(row)

        if not self.spill_to_sqlite:
            existing = self._mem.get(khash)
            if existing is None:
                self._mem[khash] = (self._seq, vrank, serialized)
                return True, None

            self._duplicates_suppressed += 1
            _, prev_rank, prev_row = existing
            if self.strategy == "first_wins":
                return False, serialized
            if self.strategy == "last_wins":
                self._mem[khash] = (self._seq, vrank, serialized)
                return True, prev_row
            # max_version: strictly greater wins; ties preserve first-seen deterministically
            if vrank > prev_rank:
                self._mem[khash] = (self._seq, vrank, serialized)
                return True, prev_row
            return False, serialized

        assert self._conn is not None
        cur = self._conn.execute(
            "SELECT seq, version_rank, payload_json FROM dedup_index WHERE key_hash = ?",
            (khash,),
        )
        hit = cur.fetchone()
        payload_str = json.dumps(serialized, sort_keys=True, separators=(",", ":"))
        if hit is None:
            self._conn.execute(
                "INSERT INTO dedup_index (key_hash, seq, version_rank, payload_json) VALUES (?, ?, ?, ?)",
                (khash, self._seq, vrank, payload_str),
            )
            return True, None

        self._duplicates_suppressed += 1
        _, prev_rank, prev_json = hit
        prev_row = json.loads(prev_json)
        if self.strategy == "first_wins":
            return False, serialized
        if self.strategy == "last_wins" or (self.strategy == "max_version" and vrank > prev_rank):
            self._conn.execute(
                "UPDATE dedup_index SET seq = ?, version_rank = ?, payload_json = ? WHERE key_hash = ?",
                (self._seq, vrank, payload_str, khash),
            )
            return True, prev_row
        return False, serialized

    def iter_winners(self) -> list[dict[str, Any]]:
        """Return winning rows in deterministic sequence order."""
        if not self.spill_to_sqlite:
            items = sorted(self._mem.values(), key=lambda x: x[0])
            return [row for _, _, row in items]

        assert self._conn is not None
        self._conn.commit()
        cur = self._conn.execute("SELECT payload_json FROM dedup_index ORDER BY seq ASC")
        return [json.loads(r[0]) for r in cur.fetchall()]

    @property
    def duplicates_suppressed(self) -> int:
        return self._duplicates_suppressed

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
        if self._temp_dir is not None:
            self._temp_dir.cleanup()
            self._temp_dir = None


@dataclass(frozen=True)
class GatePolicy:
    """Declarative CI/CD quality gate thresholds enforced after every ETL batch."""

    max_quarantine_rate: float = 0.02
    max_duplicate_rate: float = 0.05
    allow_utf8_bom: bool = True
    allow_mixed_newlines: bool = False
    fail_on_header_violation: bool = True
    min_clean_rows: int = 1


@dataclass(frozen=True)
class PipelineMetrics:
    """Complete execution metrics and cryptographic lineage summary for an ETL run."""

    source_file: str
    source_sha256: str
    contract_name: str
    contract_version: str
    contract_fingerprint: str
    hygiene: HygieneAudit
    header_violations: tuple[Violation, ...]
    total_rows_read: int
    clean_rows_emitted: int
    quarantined_rows: int
    duplicates_suppressed: int
    violation_counts: dict[str, int]
    clean_output_sha256: str
    quarantine_output_sha256: str

    @property
    def quarantine_rate(self) -> float:
        return self.quarantined_rows / self.total_rows_read if self.total_rows_read else 0.0

    @property
    def duplicate_rate(self) -> float:
        return self.duplicates_suppressed / self.total_rows_read if self.total_rows_read else 0.0


@dataclass(frozen=True)
class GateEvaluation:
    """Pass/fail CI gate result with machine-readable failure reasons."""

    passed: bool
    exit_code: int
    reasons: tuple[str, ...]
    metrics: PipelineMetrics


class StreamingETLPipeline:
    """
    Single-pass streaming CSV/TSV/JSONL ingestion, contract enforcement,
    quarantine isolation, and composite-key deduplication pipeline.
    """

    def __init__(
        self,
        contract: SchemaContract,
        *,
        dedup_strategy: DedupStrategy = "first_wins",
        version_column: str | None = None,
        spill_to_sqlite: bool = False,
        quarantine_duplicates: bool = False,
    ) -> None:
        self.contract = contract
        self.dedup_strategy = dedup_strategy
        self.version_column = version_column
        self.spill_to_sqlite = spill_to_sqlite
        self.quarantine_duplicates = quarantine_duplicates

    def run(
        self,
        input_path: Path,
        clean_output_path: Path,
        quarantine_output_path: Path,
        *,
        output_format: Literal["csv", "jsonl"] = "csv",
    ) -> PipelineMetrics:
        hygiene = audit_file(input_path)
        raw_bytes = input_path.read_bytes()
        text_body = (raw_bytes[3:] if hygiene.has_utf8_bom else raw_bytes).decode(
            hygiene.encoding, errors="replace"
        )
        stream = io.StringIO(text_body, newline="")

        headers, row_iter = iter_tabular_rows(
            stream,
            fmt=hygiene.detected_format,
            delimiter=hygiene.delimiter or ",",
            quotechar=hygiene.quotechar,
        )

        header_violations: list[Violation] = []
        if hygiene.detected_format != "jsonl":
            header_violations = validate_headers(headers, self.contract)

        violation_counts: Counter[str] = Counter()
        for w in hygiene.warnings:
            violation_counts[w.code] += 1
        for hv in header_violations:
            violation_counts[hv.code] += 1

        quarantine_output_path.parent.mkdir(parents=True, exist_ok=True)
        clean_output_path.parent.mkdir(parents=True, exist_ok=True)

        dedup = CompositeKeyDeduplicator(
            self.contract.primary_key,
            strategy=self.dedup_strategy,
            version_column=self.version_column,
            spill_to_sqlite=self.spill_to_sqlite,
        )

        total_rows = 0
        quarantined_rows = 0
        clean_rows_direct: list[dict[str, Any]] = []
        now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        try:
            with quarantine_output_path.open("w", encoding="utf-8", newline="\n") as qf:
                if not header_violations:
                    for line_no, raw_row, obs_arity, exp_arity in row_iter:
                        total_rows += 1
                        if "__malformed__" in raw_row:
                            v = Violation("CG-006", "__row__", "Malformed JSON object line", str(raw_row["__malformed__"]))
                            violation_counts[v.code] += 1
                            qrec = self._make_quarantine(input_path.name, line_no, raw_row, (v,), now_utc)
                            qf.write(json.dumps(qrec.to_dict(), sort_keys=True) + "\n")
                            quarantined_rows += 1
                            continue

                        coerced, errs = validate_and_coerce_row(
                            raw_row,
                            self.contract,
                            observed_arity=obs_arity if hygiene.detected_format != "jsonl" else None,
                            expected_arity=exp_arity if hygiene.detected_format != "jsonl" else None,
                        )
                        if errs:
                            for e in errs:
                                violation_counts[e.code] += 1
                            qrec = self._make_quarantine(input_path.name, line_no, raw_row, tuple(errs), now_utc)
                            qf.write(json.dumps(qrec.to_dict(), sort_keys=True) + "\n")
                            quarantined_rows += 1
                            continue

                        if self.contract.primary_key:
                            accepted, displaced = dedup.observe(coerced)
                            if displaced is not None:
                                violation_counts["CG-009"] += 1
                                if self.quarantine_duplicates:
                                    dup_v = Violation(
                                        "CG-009",
                                        "+".join(self.contract.primary_key),
                                        f"Suppressed duplicate by strategy={self.dedup_strategy}",
                                    )
                                    qrec = self._make_quarantine(input_path.name, line_no, displaced, (dup_v,), now_utc)
                                    qf.write(json.dumps(qrec.to_dict(), sort_keys=True) + "\n")
                                    quarantined_rows += 1
                        else:
                            clean_rows_direct.append(_serialize_row(coerced))

            clean_rows = dedup.iter_winners() if self.contract.primary_key else clean_rows_direct
            dups = dedup.duplicates_suppressed
        finally:
            dedup.close()

        # Emit canonical clean output (UTF-8 without BOM, LF line endings)
        out_cols = list(self.contract.required_names)
        if output_format == "jsonl":
            with clean_output_path.open("w", encoding="utf-8", newline="\n") as cf:
                for row in clean_rows:
                    cf.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
        else:
            with clean_output_path.open("w", encoding="utf-8", newline="") as cf:
                writer = csv.DictWriter(cf, fieldnames=out_cols, extrasaction="ignore", lineterminator="\n")
                writer.writeheader()
                for row in clean_rows:
                    writer.writerow({k: "" if row.get(k) is None else row.get(k) for k in out_cols})

        clean_sha = hashlib.sha256(clean_output_path.read_bytes()).hexdigest()
        quar_sha = hashlib.sha256(quarantine_output_path.read_bytes()).hexdigest()

        return PipelineMetrics(
            source_file=input_path.name,
            source_sha256=hygiene.sha256,
            contract_name=self.contract.contract_name,
            contract_version=self.contract.version,
            contract_fingerprint=self.contract.fingerprint(),
            hygiene=hygiene,
            header_violations=tuple(header_violations),
            total_rows_read=total_rows,
            clean_rows_emitted=len(clean_rows),
            quarantined_rows=quarantined_rows,
            duplicates_suppressed=dups,
            violation_counts=dict(sorted(violation_counts.items())),
            clean_output_sha256=clean_sha,
            quarantine_output_sha256=quar_sha,
        )

    @staticmethod
    def _make_quarantine(
        source_name: str,
        line_no: int,
        raw_row: dict[str, Any],
        violations: tuple[Violation, ...],
        ts_utc: str,
    ) -> QuarantineRecord:
        payload_bytes = json.dumps(raw_row, sort_keys=True, default=str).encode("utf-8")
        return QuarantineRecord(
            source_file=source_name,
            line_number=line_no,
            raw_payload=raw_row,
            raw_sha256=hashlib.sha256(payload_bytes).hexdigest(),
            violations=violations,
            quarantined_at_utc=ts_utc,
        )


def evaluate_ci_gate(metrics: PipelineMetrics, policy: GatePolicy) -> GateEvaluation:
    """Evaluate ETL batch metrics against declarative CI quality thresholds."""
    reasons: list[str] = []

    if policy.fail_on_header_violation and metrics.header_violations:
        reasons.append(f"Header schema failure ({len(metrics.header_violations)} CG-003 violations)")

    if not policy.allow_utf8_bom and metrics.hygiene.has_utf8_bom:
        reasons.append("CG-001: UTF-8 BOM disallowed by policy")

    if not policy.allow_mixed_newlines and metrics.hygiene.newline_style == "MIXED":
        reasons.append("CG-002: Mixed line endings disallowed by policy")

    if metrics.hygiene.has_nul_bytes:
        reasons.append("CG-001: Embedded NUL bytes detected in source payload")

    if metrics.clean_rows_emitted < policy.min_clean_rows:
        reasons.append(
            f"CG-010: Clean rows emitted ({metrics.clean_rows_emitted}) < min_clean_rows ({policy.min_clean_rows})"
        )

    if metrics.quarantine_rate > policy.max_quarantine_rate:
        reasons.append(
            f"CG-010: Quarantine rate {metrics.quarantine_rate:.4%} exceeds ceiling {policy.max_quarantine_rate:.4%}"
        )

    if metrics.duplicate_rate > policy.max_duplicate_rate:
        reasons.append(
            f"CG-010: Duplicate rate {metrics.duplicate_rate:.4%} exceeds ceiling {policy.max_duplicate_rate:.4%}"
        )

    passed = len(reasons) == 0
    return GateEvaluation(
        passed=passed,
        exit_code=0 if passed else 2,
        reasons=tuple(reasons),
        metrics=metrics,
    )


def build_lineage_manifest(evaluation: GateEvaluation) -> dict[str, Any]:
    """Emit a deterministic, cryptographically verifiable ETL lineage manifest."""
    m = evaluation.metrics
    return {
        "schema": "laabe.csvguard.lineage.v1",
        "gate_passed": evaluation.passed,
        "exit_code": evaluation.exit_code,
        "failure_reasons": list(evaluation.reasons),
        "contract": {
            "name": m.contract_name,
            "version": m.contract_version,
            "fingerprint_sha256": m.contract_fingerprint,
        },
        "artifacts": {
            "source_file": m.source_file,
            "source_sha256": m.source_sha256,
            "clean_output_sha256": m.clean_output_sha256,
            "quarantine_output_sha256": m.quarantine_output_sha256,
        },
        "counts": {
            "total_rows_read": m.total_rows_read,
            "clean_rows_emitted": m.clean_rows_emitted,
            "quarantined_rows": m.quarantined_rows,
            "duplicates_suppressed": m.duplicates_suppressed,
            "quarantine_rate": round(m.quarantine_rate, 6),
            "duplicate_rate": round(m.duplicate_rate, 6),
        },
        "violation_counts": m.violation_counts,
    }


def render_gate_markdown(evaluation: GateEvaluation) -> str:
    """Format a concise Markdown summary suitable for GitHub Actions job summaries."""
    m = evaluation.metrics
    status = "PASS" if evaluation.passed else "FAIL"
    lines = [
        f"## CSVGuard ETL CI Gate Report — **{status}**",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Source File | `{m.source_file}` |",
        f"| Contract | `{m.contract_name}` (`v{m.contract_version}`) |",
        f"| Contract SHA-256 | `{m.contract_fingerprint[:16]}...` |",
        f"| Total Rows Read | `{m.total_rows_read}` |",
        f"| Clean Rows Emitted | `{m.clean_rows_emitted}` |",
        f"| Quarantined Rows | `{m.quarantined_rows}` (`{m.quarantine_rate:.2%}`) |",
        f"| Duplicates Suppressed | `{m.duplicates_suppressed}` (`{m.duplicate_rate:.2%}`) |",
        f"| Clean Output SHA-256 | `{m.clean_output_sha256[:16]}...` |",
    ]
    if evaluation.reasons:
        lines.append("")
        lines.append("### Gate Failure Reasons")
        for r in evaluation.reasons:
            lines.append(f"- {r}")
    return "\n".join(lines) + "\n"
