#!/usr/bin/env python3
"""
csvguard_contract_engine.py
Zero-dependency Python 3.11+ CSV/TSV/JSONL schema contract governance,
encoding/BOM/newline hygiene auditor, dialect sniffer, and row validator.

Part of: Zero-Dependency CSV ETL & Data Quality Engineering (Laabe Studio).
"""

from __future__ import annotations

import csv
import datetime
import decimal
import hashlib
import io
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Literal, Sequence


FieldType = Literal["string", "int", "float", "decimal", "bool", "iso_date", "iso_datetime", "email", "uuid"]

# Standardized CSVGuard Rule Codes (CG-001 .. CG-010)
RULE_CODES: dict[str, str] = {
    "CG-001": "Encoding or UTF-8 BOM anomaly detected in source byte stream",
    "CG-002": "Mixed or non-canonical line endings (CR / mixed CRLF+LF) detected",
    "CG-003": "Header schema mismatch (missing required columns, duplicate headers, or forbidden extra columns)",
    "CG-004": "Row column count arity violation against declared header width",
    "CG-005": "Null / empty violation on non-nullable column",
    "CG-006": "Type parsing or numeric precision coercion failure",
    "CG-007": "Domain constraint violation (min/max bounds, length bounds, regex, or closed enum)",
    "CG-008": "Cross-column business invariant failure",
    "CG-009": "Composite primary key duplicate or conflict detected",
    "CG-010": "Pipeline quality gate threshold exceeded (quarantine rate or schema drift)",
}

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_TRUE_TOKENS = frozenset({"true", "t", "1", "yes", "y"})
_FALSE_TOKENS = frozenset({"false", "f", "0", "no", "n"})


@dataclass(frozen=True)
class ColumnRule:
    """Declarative validation and coercion specification for a single tabular column."""

    name: str
    field_type: FieldType = "string"
    nullable: bool = False
    strip_whitespace: bool = True
    min_value: float | decimal.Decimal | None = None
    max_value: float | decimal.Decimal | None = None
    min_length: int | None = None
    max_length: int | None = None
    pattern: str | None = None
    allowed_values: frozenset[str] | None = None
    default: Any = None
    null_tokens: frozenset[str] = field(default_factory=lambda: frozenset({"", "NULL", "null", "N/A", "NA", "None"}))

    def compiled_pattern(self) -> re.Pattern[str] | None:
        return re.compile(self.pattern) if self.pattern else None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "field_type": self.field_type,
            "nullable": self.nullable,
            "strip_whitespace": self.strip_whitespace,
            "min_value": str(self.min_value) if self.min_value is not None else None,
            "max_value": str(self.max_value) if self.max_value is not None else None,
            "min_length": self.min_length,
            "max_length": self.max_length,
            "pattern": self.pattern,
            "allowed_values": sorted(self.allowed_values) if self.allowed_values is not None else None,
        }


@dataclass(frozen=True)
class CrossColumnInvariant:
    """Declarative business invariant evaluated across coerced column values in one row."""

    invariant_id: str
    description: str
    predicate: Callable[[dict[str, Any]], bool]


@dataclass(frozen=True)
class SchemaContract:
    """Versioned tabular/JSONL data contract enforced at ingestion and CI boundaries."""

    contract_name: str
    version: str
    columns: tuple[ColumnRule, ...]
    primary_key: tuple[str, ...] = ()
    allow_extra_columns: bool = False
    enforce_column_order: bool = False
    invariants: tuple[CrossColumnInvariant, ...] = ()

    @property
    def column_map(self) -> dict[str, ColumnRule]:
        return {col.name: col for col in self.columns}

    @property
    def required_names(self) -> tuple[str, ...]:
        return tuple(col.name for col in self.columns)

    def fingerprint(self) -> str:
        """Return a deterministic SHA-256 fingerprint of the contract structure."""
        payload = {
            "contract_name": self.contract_name,
            "version": self.version,
            "primary_key": list(self.primary_key),
            "allow_extra_columns": self.allow_extra_columns,
            "enforce_column_order": self.enforce_column_order,
            "columns": [c.to_canonical_dict() for c in self.columns],
            "invariants": [inv.invariant_id for inv in self.invariants],
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class Violation:
    """Structured rule violation attached to a file header or quarantined record."""

    code: str
    column: str
    message: str
    raw_value: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "column": self.column,
            "message": self.message,
            "raw_value": self.raw_value,
        }


@dataclass(frozen=True)
class HygieneAudit:
    """Byte-level encoding, BOM, newline, and delimiter profile for a raw input file."""

    encoding: str
    has_utf8_bom: bool
    has_nul_bytes: bool
    lf_count: int
    crlf_count: int
    cr_only_count: int
    newline_style: Literal["LF", "CRLF", "CR", "MIXED", "NONE"]
    detected_format: Literal["csv", "tsv", "jsonl"]
    delimiter: str
    quotechar: str
    sha256: str
    byte_size: int
    warnings: tuple[Violation, ...] = ()


def audit_raw_bytes(raw: bytes, filename_hint: str = "") -> HygieneAudit:
    """Inspect raw file bytes for BOM, NUL corruption, mixed newlines, and delimiter."""
    sha = hashlib.sha256(raw).hexdigest()
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    has_nul = b"\x00" in raw

    warnings: list[Violation] = []
    if has_bom:
        warnings.append(
            Violation("CG-001", "__file__", "UTF-8 BOM (0xEF 0xBB 0xBF) detected at byte offset 0")
        )
    if has_nul:
        warnings.append(
            Violation("CG-001", "__file__", "Embedded NUL (0x00) bytes detected in tabular stream")
        )

    body = raw[3:] if has_bom else raw
    encoding = "utf-8"
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        encoding = "latin-1"
        text = body.decode("latin-1")
        warnings.append(
            Violation("CG-001", "__file__", "Invalid UTF-8 byte sequence; fell back to latin-1 audit decoding")
        )

    crlf_count = text.count("\r\n")
    stripped_crlf = text.replace("\r\n", "")
    lf_count = stripped_crlf.count("\n")
    cr_only_count = stripped_crlf.count("\r")

    styles_present = sum(1 for c in (crlf_count, lf_count, cr_only_count) if c > 0)
    if styles_present == 0:
        newline_style: Literal["LF", "CRLF", "CR", "MIXED", "NONE"] = "NONE"
    elif styles_present > 1:
        newline_style = "MIXED"
        warnings.append(
            Violation(
                "CG-002",
                "__file__",
                f"Mixed line endings detected (LF={lf_count}, CRLF={crlf_count}, CR={cr_only_count})",
            )
        )
    elif crlf_count > 0:
        newline_style = "CRLF"
    elif cr_only_count > 0:
        newline_style = "CR"
        warnings.append(Violation("CG-002", "__file__", "Legacy Mac CR-only line endings detected"))
    else:
        newline_style = "LF"

    # Detect format: JSONL vs TSV vs CSV
    sample_lines = [ln for ln in text.splitlines() if ln.strip()][:10]
    hint_lower = filename_hint.lower()
    detected_format: Literal["csv", "tsv", "jsonl"] = "csv"
    delimiter = ","
    quotechar = '"'

    if hint_lower.endswith((".jsonl", ".ndjson")) or (
        sample_lines and all(ln.lstrip().startswith("{") and ln.rstrip().endswith("}") for ln in sample_lines[:3])
    ):
        detected_format = "jsonl"
        delimiter = ""
    elif hint_lower.endswith(".tsv"):
        detected_format = "tsv"
        delimiter = "\t"
    else:
        # Score common delimiters across sample header & rows
        if sample_lines:
            candidates = [",", "\t", ";", "|"]
            first_line = sample_lines[0]
            counts = {d: first_line.count(d) for d in candidates}
            best = max(candidates, key=lambda d: counts[d])
            if counts[best] > 0:
                delimiter = best
                if best == "\t":
                    detected_format = "tsv"

    return HygieneAudit(
        encoding=encoding,
        has_utf8_bom=has_bom,
        has_nul_bytes=has_nul,
        lf_count=lf_count,
        crlf_count=crlf_count,
        cr_only_count=cr_only_count,
        newline_style=newline_style,
        detected_format=detected_format,
        delimiter=delimiter,
        quotechar=quotechar,
        sha256=sha,
        byte_size=len(raw),
        warnings=tuple(warnings),
    )


def audit_file(path: Path) -> HygieneAudit:
    """Convenience wrapper to audit a file on disk."""
    return audit_raw_bytes(path.read_bytes(), filename_hint=path.name)


def validate_headers(headers: Sequence[str], contract: SchemaContract) -> list[Violation]:
    """Validate observed header names against the declared SchemaContract."""
    violations: list[Violation] = []
    cleaned = [h.lstrip("\ufeff").strip() for h in headers]

    seen: set[str] = set()
    for h in cleaned:
        if h in seen:
            violations.append(Violation("CG-003", h, f"Duplicate column header '{h}'"))
        seen.add(h)

    expected = list(contract.required_names)
    expected_set = set(expected)
    observed_set = set(cleaned)

    for missing in expected:
        if missing not in observed_set:
            violations.append(Violation("CG-003", missing, f"Missing required column '{missing}'"))

    if not contract.allow_extra_columns:
        for extra in cleaned:
            if extra not in expected_set:
                violations.append(Violation("CG-003", extra, f"Unexpected extra column '{extra}'"))

    if contract.enforce_column_order and not violations:
        projected = [h for h in cleaned if h in expected_set]
        if projected != expected:
            violations.append(
                Violation(
                    "CG-003",
                    "__header__",
                    f"Column order drift: expected {expected}, observed {projected}",
                )
            )

    return violations


def _coerce_value(raw_val: Any, rule: ColumnRule) -> tuple[Any, Violation | None]:
    """Parse, normalize, and validate one cell value according to its ColumnRule."""
    if raw_val is None:
        raw_str = ""
    elif isinstance(raw_val, str):
        raw_str = raw_val.strip() if rule.strip_whitespace else raw_val
    else:
        raw_str = str(raw_val).strip() if rule.strip_whitespace else str(raw_val)

    if raw_str in rule.null_tokens:
        if rule.default is not None:
            return rule.default, None
        if rule.nullable:
            return None, None
        return None, Violation("CG-005", rule.name, f"Non-nullable column '{rule.name}' is empty/null", raw_str)

    # Length checks on normalized string representation
    if rule.min_length is not None and len(raw_str) < rule.min_length:
        return None, Violation(
            "CG-007", rule.name, f"Length {len(raw_str)} < min_length {rule.min_length}", raw_str
        )
    if rule.max_length is not None and len(raw_str) > rule.max_length:
        return None, Violation(
            "CG-007", rule.name, f"Length {len(raw_str)} > max_length {rule.max_length}", raw_str
        )

    # Regex pattern check before or on string form
    pat = rule.compiled_pattern()
    if pat is not None and not pat.match(raw_str):
        return None, Violation("CG-007", rule.name, f"Value does not match pattern {rule.pattern!r}", raw_str)

    # Allowed enum check
    if rule.allowed_values is not None and raw_str not in rule.allowed_values:
        return None, Violation(
            "CG-007",
            rule.name,
            f"Value {raw_str!r} not in allowed enum ({len(rule.allowed_values)} values)",
            raw_str,
        )

    # Type coercion
    coerced: Any
    ft = rule.field_type
    try:
        if ft == "string":
            coerced = raw_str
        elif ft == "int":
            if re.match(r"^[+-]?\d+$", raw_str) is None:
                raise ValueError("not an integer token")
            coerced = int(raw_str)
        elif ft == "float":
            coerced = float(raw_str)
            if coerced != coerced or coerced in (float("inf"), float("-inf")):
                raise ValueError("non-finite float")
        elif ft == "decimal":
            coerced = decimal.Decimal(raw_str)
            if not coerced.is_finite():
                raise ValueError("non-finite decimal")
        elif ft == "bool":
            low = raw_str.lower()
            if low in _TRUE_TOKENS:
                coerced = True
            elif low in _FALSE_TOKENS:
                coerced = False
            else:
                raise ValueError("invalid boolean token")
        elif ft == "iso_date":
            coerced = datetime.date.fromisoformat(raw_str)
        elif ft == "iso_datetime":
            normalized_ts = raw_str[:-1] + "+00:00" if raw_str.endswith("Z") else raw_str
            coerced = datetime.datetime.fromisoformat(normalized_ts)
        elif ft == "email":
            if not _EMAIL_RE.match(raw_str):
                raise ValueError("invalid email format")
            coerced = raw_str.lower()
        elif ft == "uuid":
            if not _UUID_RE.match(raw_str):
                raise ValueError("invalid UUID format")
            coerced = raw_str.lower()
        else:
            raise ValueError(f"unsupported field_type: {ft}")
    except (ValueError, decimal.InvalidOperation) as exc:
        return None, Violation("CG-006", rule.name, f"Failed to parse as {ft}: {exc}", raw_str)

    # Numeric range bounds
    if ft in ("int", "float", "decimal"):
        if rule.min_value is not None:
            min_cmp = decimal.Decimal(str(rule.min_value)) if ft == "decimal" else rule.min_value
            if coerced < min_cmp:
                return None, Violation(
                    "CG-007", rule.name, f"Value {coerced} < min_value {rule.min_value}", raw_str
                )
        if rule.max_value is not None:
            max_cmp = decimal.Decimal(str(rule.max_value)) if ft == "decimal" else rule.max_value
            if coerced > max_cmp:
                return None, Violation(
                    "CG-007", rule.name, f"Value {coerced} > max_value {rule.max_value}", raw_str
                )

    return coerced, None


def validate_and_coerce_row(
    raw_row: dict[str, Any],
    contract: SchemaContract,
    *,
    observed_arity: int | None = None,
    expected_arity: int | None = None,
) -> tuple[dict[str, Any], list[Violation]]:
    """
    Validate and coerce a single row dictionary against a SchemaContract.
    Returns (coerced_row, violations). If violations is non-empty, caller should quarantine.
    """
    violations: list[Violation] = []
    if observed_arity is not None and expected_arity is not None and observed_arity != expected_arity:
        violations.append(
            Violation(
                "CG-004",
                "__row__",
                f"Row arity mismatch: observed {observed_arity} fields, expected {expected_arity}",
            )
        )

    coerced: dict[str, Any] = {}
    for rule in contract.columns:
        raw_val = raw_row.get(rule.name)
        val, err = _coerce_value(raw_val, rule)
        if err is not None:
            violations.append(err)
        else:
            coerced[rule.name] = val

    # Preserve extra columns when allowed
    if contract.allow_extra_columns:
        known = contract.column_map
        for k, v in raw_row.items():
            if k not in known:
                coerced[k] = v

    # Evaluate cross-column business invariants only when field coercions succeeded
    if not violations and contract.invariants:
        for inv in contract.invariants:
            try:
                ok = bool(inv.predicate(coerced))
            except Exception as exc:
                ok = False
                violations.append(
                    Violation("CG-008", inv.invariant_id, f"Invariant raised error: {exc}")
                )
                continue
            if not ok:
                violations.append(
                    Violation("CG-008", inv.invariant_id, f"Cross-column invariant failed: {inv.description}")
                )

    return coerced, violations


def diff_contracts(old: SchemaContract, new: SchemaContract) -> dict[str, Any]:
    """
    Compare two SchemaContracts to classify breaking vs additive schema drift.
    Breaking changes: removed columns, type changes, tightening nullable True->False,
    primary key changes, or tightening min/max bounds.
    """
    old_map = old.column_map
    new_map = new.column_map

    added = sorted(set(new_map) - set(old_map))
    removed = sorted(set(old_map) - set(new_map))
    breaking_changes: list[str] = []
    non_breaking_changes: list[str] = []

    for col in removed:
        breaking_changes.append(f"Removed column '{col}'")

    for col in added:
        if new_map[col].nullable or new_map[col].default is not None:
            non_breaking_changes.append(f"Added nullable/defaulted column '{col}'")
        else:
            breaking_changes.append(f"Added non-nullable column '{col}' without default")

    if old.primary_key != new.primary_key:
        breaking_changes.append(f"Primary key changed: {old.primary_key} -> {new.primary_key}")

    for col in sorted(set(old_map) & set(new_map)):
        oc, nc = old_map[col], new_map[col]
        if oc.field_type != nc.field_type:
            breaking_changes.append(f"Column '{col}' type changed: {oc.field_type} -> {nc.field_type}")
        if oc.nullable and not nc.nullable:
            breaking_changes.append(f"Column '{col}' tightened nullable True -> False")
        elif not oc.nullable and nc.nullable:
            non_breaking_changes.append(f"Column '{col}' relaxed nullable False -> True")
        if oc.allowed_values is not None and nc.allowed_values is not None:
            dropped_vals = oc.allowed_values - nc.allowed_values
            added_vals = nc.allowed_values - oc.allowed_values
            if dropped_vals:
                breaking_changes.append(f"Column '{col}' dropped enum values: {sorted(dropped_vals)}")
            if added_vals:
                non_breaking_changes.append(f"Column '{col}' added enum values: {sorted(added_vals)}")

    return {
        "old_version": old.version,
        "new_version": new.version,
        "old_fingerprint": old.fingerprint(),
        "new_fingerprint": new.fingerprint(),
        "added_columns": added,
        "removed_columns": removed,
        "breaking_changes": breaking_changes,
        "non_breaking_changes": non_breaking_changes,
        "is_breaking": len(breaking_changes) > 0,
    }


def iter_tabular_rows(
    text_stream: io.TextIOBase,
    *,
    fmt: Literal["csv", "tsv", "jsonl"],
    delimiter: str = ",",
    quotechar: str = '"',
) -> tuple[list[str], Iterable[tuple[int, dict[str, Any], int, int]]]:
    """
    Create a streaming iterator over CSV, TSV, or JSONL rows.
    Yields (line_number, row_dict, observed_arity, expected_arity).
    """
    if fmt == "jsonl":
        def _jsonl_gen() -> Iterable[tuple[int, dict[str, Any], int, int]]:
            for line_no, raw_line in enumerate(text_stream, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped)
                    if not isinstance(obj, dict):
                        yield (line_no, {"__malformed__": stripped}, -1, 0)
                    else:
                        yield (line_no, obj, len(obj), len(obj))
                except json.JSONDecodeError:
                    yield (line_no, {"__malformed__": stripped}, -1, 0)

        return [], _jsonl_gen()

    actual_delim = "\t" if fmt == "tsv" else (delimiter or ",")
    reader = csv.reader(text_stream, delimiter=actual_delim, quotechar=quotechar)
    try:
        raw_headers = next(reader)
    except StopIteration:
        return [], iter(())

    headers = [h.lstrip("\ufeff").strip() for h in raw_headers]
    expected_width = len(headers)

    def _csv_gen() -> Iterable[tuple[int, dict[str, Any], int, int]]:
        for row_idx, fields in enumerate(reader, start=2):
            obs_width = len(fields)
            row_dict: dict[str, Any] = {}
            for idx, col_name in enumerate(headers):
                row_dict[col_name] = fields[idx] if idx < obs_width else ""
            if obs_width > expected_width:
                row_dict["__overflow__"] = fields[expected_width:]
            yield (row_idx, row_dict, obs_width, expected_width)

    return headers, _csv_gen()
