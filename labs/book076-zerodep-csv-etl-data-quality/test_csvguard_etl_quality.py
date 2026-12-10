#!/usr/bin/env python3
"""
test_csvguard_etl_quality.py
Comprehensive 42-test unit test suite for Book76 zero-dependency CSV ETL
and Data Quality Engineering reference codebase.

Run without generating .pyc bytecode:
    python3 -B -m unittest discover -s code_samples -v
"""

from __future__ import annotations

import datetime
import decimal
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from csvguard_contract_engine import (
    ColumnRule,
    CrossColumnInvariant,
    SchemaContract,
    audit_file,
    audit_raw_bytes,
    diff_contracts,
    iter_tabular_rows,
    validate_and_coerce_row,
    validate_headers,
)
from streaming_etl_quarantine_pipeline import (
    CompositeKeyDeduplicator,
    GatePolicy,
    StreamingETLPipeline,
    build_lineage_manifest,
    evaluate_ci_gate,
    render_gate_markdown,
)


def make_orders_contract(
    *,
    allow_extra: bool = False,
    enforce_order: bool = False,
    primary_key: tuple[str, ...] = ("tenant_id", "order_id"),
) -> SchemaContract:
    return SchemaContract(
        contract_name="commerce_orders",
        version="1.0.0",
        primary_key=primary_key,
        allow_extra_columns=allow_extra,
        enforce_column_order=enforce_order,
        columns=(
            ColumnRule("tenant_id", "string", nullable=False, pattern=r"^T-\d{3}$"),
            ColumnRule("order_id", "uuid", nullable=False),
            ColumnRule("customer_email", "email", nullable=False),
            ColumnRule("currency", "string", nullable=False, allowed_values=frozenset({"USD", "EUR", "GBP", "JPY"})),
            ColumnRule("subtotal", "decimal", nullable=False, min_value=decimal.Decimal("0.00")),
            ColumnRule("discount", "decimal", nullable=False, min_value=decimal.Decimal("0.00"), default=decimal.Decimal("0.00")),
            ColumnRule("net_total", "decimal", nullable=False, min_value=decimal.Decimal("0.00")),
            ColumnRule("quantity", "int", nullable=False, min_value=1, max_value=10000),
            ColumnRule("is_refunded", "bool", nullable=False, default=False),
            ColumnRule("order_date", "iso_date", nullable=False),
            ColumnRule("updated_at", "iso_datetime", nullable=False),
            ColumnRule("notes", "string", nullable=True, max_length=120),
        ),
        invariants=(
            CrossColumnInvariant(
                "INV-NET-TOTAL",
                "net_total must equal subtotal - discount",
                lambda r: r["net_total"] == (r["subtotal"] - r["discount"]),
            ),
            CrossColumnInvariant(
                "INV-DISCOUNT-CAP",
                "discount cannot exceed subtotal",
                lambda r: r["discount"] <= r["subtotal"],
            ),
        ),
    )


class TestHygieneAndDialectAudit(unittest.TestCase):
    def test_01_detects_clean_utf8_lf_csv(self) -> None:
        raw = b"a,b,c\n1,2,3\n4,5,6\n"
        audit = audit_raw_bytes(raw, "clean.csv")
        self.assertEqual(audit.encoding, "utf-8")
        self.assertFalse(audit.has_utf8_bom)
        self.assertEqual(audit.newline_style, "LF")
        self.assertEqual(audit.detected_format, "csv")
        self.assertEqual(audit.delimiter, ",")
        self.assertEqual(len(audit.warnings), 0)

    def test_02_detects_utf8_bom_warning(self) -> None:
        raw = b"\xef\xbb\xbfa,b\n1,2\n"
        audit = audit_raw_bytes(raw, "excel_export.csv")
        self.assertTrue(audit.has_utf8_bom)
        self.assertTrue(any(w.code == "CG-001" for w in audit.warnings))

    def test_03_detects_nul_byte_corruption(self) -> None:
        raw = b"a,b\n1,\x002\n"
        audit = audit_raw_bytes(raw, "corrupt.csv")
        self.assertTrue(audit.has_nul_bytes)
        self.assertTrue(any(w.code == "CG-001" for w in audit.warnings))

    def test_04_detects_latin1_fallback(self) -> None:
        raw = b"city,price\nM\xfcnchen,12.50\n"
        audit = audit_raw_bytes(raw, "eu.csv")
        self.assertEqual(audit.encoding, "latin-1")
        self.assertTrue(any(w.code == "CG-001" for w in audit.warnings))

    def test_05_detects_mixed_newlines(self) -> None:
        raw = b"a,b\r\n1,2\n3,4\r\n"
        audit = audit_raw_bytes(raw, "mixed.csv")
        self.assertEqual(audit.newline_style, "MIXED")
        self.assertEqual(audit.crlf_count, 2)
        self.assertEqual(audit.lf_count, 1)
        self.assertTrue(any(w.code == "CG-002" for w in audit.warnings))

    def test_06_detects_pure_crlf_without_mixed_warning(self) -> None:
        raw = b"a,b\r\n1,2\r\n"
        audit = audit_raw_bytes(raw, "windows.csv")
        self.assertEqual(audit.newline_style, "CRLF")
        self.assertFalse(any(w.code == "CG-002" for w in audit.warnings))

    def test_07_detects_legacy_cr_only(self) -> None:
        raw = b"a,b\r1,2\r"
        audit = audit_raw_bytes(raw, "legacy.csv")
        self.assertEqual(audit.newline_style, "CR")
        self.assertTrue(any(w.code == "CG-002" for w in audit.warnings))

    def test_08_detects_tsv_by_extension_and_tab(self) -> None:
        raw = b"id\tname\tamount\n1\tAlpha\t10.00\n"
        audit = audit_raw_bytes(raw, "feed.tsv")
        self.assertEqual(audit.detected_format, "tsv")
        self.assertEqual(audit.delimiter, "\t")

    def test_09_detects_semicolon_eu_delimiter(self) -> None:
        raw = b"id;name;amount\n1;Alpha;10.00\n"
        audit = audit_raw_bytes(raw, "eu_export.csv")
        self.assertEqual(audit.delimiter, ";")

    def test_10_detects_jsonl_format(self) -> None:
        raw = b'{"id": 1, "name": "A"}\n{"id": 2, "name": "B"}\n'
        audit = audit_raw_bytes(raw, "events.jsonl")
        self.assertEqual(audit.detected_format, "jsonl")
        self.assertEqual(audit.delimiter, "")


class TestHeadersAndRowValidation(unittest.TestCase):
    def setUp(self) -> None:
        self.contract = make_orders_contract()
        self.valid_raw = {
            "tenant_id": "T-101",
            "order_id": "123e4567-e89b-12d3-a456-426614174000",
            "customer_email": "Alice@Example.COM ",
            "currency": "USD",
            "subtotal": "100.00",
            "discount": "15.00",
            "net_total": "85.00",
            "quantity": "3",
            "is_refunded": "false",
            "order_date": "2026-11-15",
            "updated_at": "2026-11-15T12:30:00Z",
            "notes": "Priority fulfillment",
        }

    def test_11_header_validation_passes_exact_columns(self) -> None:
        errs = validate_headers(list(self.contract.required_names), self.contract)
        self.assertEqual(errs, [])

    def test_12_header_validation_catches_missing_and_extra(self) -> None:
        headers = [c for c in self.contract.required_names if c != "currency"] + ["rogue_col"]
        errs = validate_headers(headers, self.contract)
        codes = [e.code for e in errs]
        self.assertEqual(codes.count("CG-003"), 2)

    def test_13_header_validation_catches_duplicate_column(self) -> None:
        headers = list(self.contract.required_names) + ["tenant_id"]
        errs = validate_headers(headers, self.contract)
        self.assertTrue(any("Duplicate" in e.message for e in errs))

    def test_14_header_validation_enforces_column_order_when_enabled(self) -> None:
        strict = make_orders_contract(enforce_order=True)
        swapped = list(strict.required_names)
        swapped[0], swapped[1] = swapped[1], swapped[0]
        errs = validate_headers(swapped, strict)
        self.assertEqual(len(errs), 1)
        self.assertIn("order drift", errs[0].message)

    def test_15_valid_row_coerces_types_accurately(self) -> None:
        coerced, errs = validate_and_coerce_row(self.valid_raw, self.contract)
        self.assertEqual(errs, [])
        self.assertEqual(coerced["customer_email"], "alice@example.com")
        self.assertEqual(coerced["subtotal"], decimal.Decimal("100.00"))
        self.assertEqual(coerced["quantity"], 3)
        self.assertIs(coerced["is_refunded"], False)
        self.assertEqual(coerced["order_date"], datetime.date(2026, 11, 15))
        self.assertIsInstance(coerced["updated_at"], datetime.datetime)

    def test_16_nullable_column_accepts_null_tokens(self) -> None:
        row = dict(self.valid_raw, notes="N/A")
        coerced, errs = validate_and_coerce_row(row, self.contract)
        self.assertEqual(errs, [])
        self.assertIsNone(coerced["notes"])

    def test_17_non_nullable_column_rejects_empty(self) -> None:
        row = dict(self.valid_raw, customer_email="NULL")
        _, errs = validate_and_coerce_row(row, self.contract)
        self.assertTrue(any(e.code == "CG-005" and e.column == "customer_email" for e in errs))

    def test_18_default_applied_when_null_token_present(self) -> None:
        row = dict(self.valid_raw, discount="", net_total="100.00", is_refunded="")
        coerced, errs = validate_and_coerce_row(row, self.contract)
        self.assertEqual(errs, [])
        self.assertEqual(coerced["discount"], decimal.Decimal("0.00"))
        self.assertIs(coerced["is_refunded"], False)

    def test_19_rejects_invalid_uuid_and_email(self) -> None:
        row = dict(self.valid_raw, order_id="not-a-uuid", customer_email="broken@")
        _, errs = validate_and_coerce_row(row, self.contract)
        self.assertEqual(len(errs), 2)
        self.assertTrue(all(e.code == "CG-006" for e in errs))

    def test_20_rejects_non_finite_float_and_bad_int(self) -> None:
        mini = SchemaContract(
            "metrics",
            "1.0",
            columns=(ColumnRule("score", "float"), ColumnRule("cnt", "int")),
        )
        _, errs = validate_and_coerce_row({"score": "NaN", "cnt": "12.5"}, mini)
        self.assertEqual(len(errs), 2)
        self.assertTrue(all(e.code == "CG-006" for e in errs))

    def test_21_rejects_enum_and_regex_violations(self) -> None:
        row = dict(self.valid_raw, tenant_id="BAD-1", currency="BTC")
        _, errs = validate_and_coerce_row(row, self.contract)
        self.assertEqual(len(errs), 2)
        self.assertTrue(all(e.code == "CG-007" for e in errs))

    def test_22_rejects_numeric_bounds_and_max_length(self) -> None:
        row = dict(self.valid_raw, quantity="0", notes="x" * 121)
        _, errs = validate_and_coerce_row(row, self.contract)
        self.assertEqual(len(errs), 2)
        self.assertTrue(all(e.code == "CG-007" for e in errs))

    def test_23_rejects_cross_column_invariant_failure(self) -> None:
        row = dict(self.valid_raw, subtotal="100.00", discount="10.00", net_total="95.00")
        _, errs = validate_and_coerce_row(row, self.contract)
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0].code, "CG-008")
        self.assertEqual(errs[0].column, "INV-NET-TOTAL")

    def test_24_rejects_row_arity_mismatch(self) -> None:
        _, errs = validate_and_coerce_row(
            self.valid_raw, self.contract, observed_arity=10, expected_arity=12
        )
        self.assertTrue(any(e.code == "CG-004" for e in errs))

    def test_25_allow_extra_columns_preserves_passthrough_fields(self) -> None:
        relaxed = make_orders_contract(allow_extra=True)
        row = dict(self.valid_raw, utm_source="organic_tools")
        coerced, errs = validate_and_coerce_row(row, relaxed)
        self.assertEqual(errs, [])
        self.assertEqual(coerced["utm_source"], "organic_tools")

    def test_26_contract_fingerprint_is_deterministic(self) -> None:
        c1 = make_orders_contract()
        c2 = make_orders_contract()
        self.assertEqual(c1.fingerprint(), c2.fingerprint())
        self.assertEqual(len(c1.fingerprint()), 64)

    def test_27_contract_diff_distinguishes_breaking_vs_additive(self) -> None:
        old = SchemaContract(
            "ledger",
            "1.0",
            primary_key=("id",),
            columns=(
                ColumnRule("id", "int", nullable=False),
                ColumnRule("status", "string", allowed_values=frozenset({"OPEN", "CLOSED"})),
                ColumnRule("memo", "string", nullable=True),
            ),
        )
        new_safe = SchemaContract(
            "ledger",
            "1.1",
            primary_key=("id",),
            columns=(
                ColumnRule("id", "int", nullable=False),
                ColumnRule("status", "string", allowed_values=frozenset({"OPEN", "CLOSED", "VOID"})),
                ColumnRule("memo", "string", nullable=True),
                ColumnRule("tag", "string", nullable=True),
            ),
        )
        d_safe = diff_contracts(old, new_safe)
        self.assertFalse(d_safe["is_breaking"])
        self.assertEqual(d_safe["added_columns"], ["tag"])

        new_break = SchemaContract(
            "ledger",
            "2.0",
            primary_key=("id",),
            columns=(
                ColumnRule("id", "string", nullable=False),
                ColumnRule("status", "string", allowed_values=frozenset({"OPEN"})),
                ColumnRule("memo", "string", nullable=False),
            ),
        )
        d_break = diff_contracts(old, new_break)
        self.assertTrue(d_break["is_breaking"])
        self.assertGreaterEqual(len(d_break["breaking_changes"]), 3)


class TestCompositeDeduplicator(unittest.TestCase):
    def test_28_memory_first_wins(self) -> None:
        d = CompositeKeyDeduplicator(("tenant", "id"), strategy="first_wins")
        ok1, disp1 = d.observe({"tenant": "A", "id": 1, "val": "v1"})
        ok2, disp2 = d.observe({"tenant": "A", "id": 1, "val": "v2"})
        self.assertTrue(ok1)
        self.assertIsNone(disp1)
        self.assertFalse(ok2)
        self.assertEqual(disp2["val"], "v2")
        self.assertEqual(d.duplicates_suppressed, 1)
        self.assertEqual(d.iter_winners(), [{"tenant": "A", "id": 1, "val": "v1"}])

    def test_29_memory_last_wins(self) -> None:
        d = CompositeKeyDeduplicator(("tenant", "id"), strategy="last_wins")
        d.observe({"tenant": "A", "id": 1, "val": "v1"})
        ok2, disp2 = d.observe({"tenant": "A", "id": 1, "val": "v2"})
        self.assertTrue(ok2)
        self.assertEqual(disp2["val"], "v1")
        self.assertEqual(d.iter_winners()[0]["val"], "v2")

    def test_30_memory_max_version_wins_and_tie_preserves_first(self) -> None:
        d = CompositeKeyDeduplicator(("id",), strategy="max_version", version_column="rev")
        d.observe({"id": "K1", "rev": 2, "payload": "rev2"})
        ok_hi, _ = d.observe({"id": "K1", "rev": 5, "payload": "rev5"})
        ok_lo, _ = d.observe({"id": "K1", "rev": 3, "payload": "rev3"})
        ok_tie, _ = d.observe({"id": "K1", "rev": 5, "payload": "rev5_dup"})
        self.assertTrue(ok_hi)
        self.assertFalse(ok_lo)
        self.assertFalse(ok_tie)
        self.assertEqual(d.iter_winners(), [{"id": "K1", "rev": 5, "payload": "rev5"}])
        self.assertEqual(d.duplicates_suppressed, 3)

    def test_31_sqlite_wal_spill_mode_matches_memory_semantics(self) -> None:
        d = CompositeKeyDeduplicator(
            ("tenant", "id"),
            strategy="max_version",
            version_column="updated_at",
            spill_to_sqlite=True,
        )
        try:
            d.observe({"tenant": "T1", "id": "X", "updated_at": "2026-01-01T00:00:00Z", "amt": "10"})
            d.observe({"tenant": "T1", "id": "X", "updated_at": "2026-01-02T00:00:00Z", "amt": "20"})
            d.observe({"tenant": "T1", "id": "X", "updated_at": "2026-01-01T12:00:00Z", "amt": "15"})
            d.observe({"tenant": "T2", "id": "Y", "updated_at": "2026-01-01T00:00:00Z", "amt": "99"})
            winners = d.iter_winners()
            self.assertEqual(len(winners), 2)
            by_key = {(w["tenant"], w["id"]): w for w in winners}
            self.assertEqual(by_key[("T1", "X")]["amt"], "20")
            self.assertEqual(by_key[("T2", "Y")]["amt"], "99")
            self.assertEqual(d.duplicates_suppressed, 2)
        finally:
            d.close()

    def test_32_max_version_requires_version_column(self) -> None:
        with self.assertRaises(ValueError):
            CompositeKeyDeduplicator(("id",), strategy="max_version")


class TestEndToEndStreamingPipelineAndCIGate(unittest.TestCase):
    def setUp(self) -> None:
        self.contract = make_orders_contract()
        self.tmp = tempfile.TemporaryDirectory(prefix="book76_test_")
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _csv_header(self) -> str:
        return ",".join(self.contract.required_names)

    def test_33_end_to_end_csv_clean_quarantine_and_dedup(self) -> None:
        src = self.root / "orders.csv"
        clean_out = self.root / "clean.csv"
        quar_out = self.root / "quarantine.jsonl"

        lines = [
            self._csv_header(),
            'T-101,123e4567-e89b-12d3-a456-426614174001,a@example.com,USD,100.00,10.00,90.00,2,false,2026-10-01,2026-10-01T10:00:00Z,"ok, quoted"',
            'T-101,123e4567-e89b-12d3-a456-426614174001,a@example.com,USD,100.00,10.00,90.00,2,false,2026-10-01,2026-10-01T12:00:00Z,"newer rev"',
            'T-102,123e4567-e89b-12d3-a456-426614174002,bad-email,USD,50.00,0.00,50.00,1,false,2026-10-02,2026-10-02T09:00:00Z,bad row',
            'T-103,123e4567-e89b-12d3-a456-426614174003,c@example.com,EUR,80.00,5.00,75.00,1,true,2026-10-03,2026-10-03T08:00:00Z,NULL',
        ]
        src.write_text("\n".join(lines) + "\n", encoding="utf-8")

        pipe = StreamingETLPipeline(
            self.contract, dedup_strategy="max_version", version_column="updated_at"
        )
        metrics = pipe.run(src, clean_out, quar_out, output_format="csv")

        self.assertEqual(metrics.total_rows_read, 4)
        self.assertEqual(metrics.clean_rows_emitted, 2)
        self.assertEqual(metrics.quarantined_rows, 1)
        self.assertEqual(metrics.duplicates_suppressed, 1)

        q_lines = [json.loads(ln) for ln in quar_out.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(q_lines), 1)
        self.assertEqual(q_lines[0]["line_number"], 4)
        self.assertEqual(q_lines[0]["violations"][0]["code"], "CG-006")
        self.assertEqual(len(q_lines[0]["raw_sha256"]), 64)

        clean_text = clean_out.read_text(encoding="utf-8")
        self.assertIn("newer rev", clean_text)
        self.assertNotIn("bad-email", clean_text)

    def test_34_end_to_end_tsv_with_bom_stripped(self) -> None:
        src = self.root / "orders.tsv"
        clean_out = self.root / "clean.jsonl"
        quar_out = self.root / "quar.jsonl"
        hdr = "\t".join(self.contract.required_names)
        row = "\t".join([
            "T-200",
            "123e4567-e89b-12d3-a456-426614174010",
            "ops@laabe.io",
            "GBP",
            "40.00",
            "0.00",
            "40.00",
            "1",
            "no",
            "2026-11-01",
            "2026-11-01T00:00:00Z",
            "",
        ])
        src.write_bytes(b"\xef\xbb\xbf" + f"{hdr}\n{row}\n".encode("utf-8"))

        pipe = StreamingETLPipeline(self.contract)
        metrics = pipe.run(src, clean_out, quar_out, output_format="jsonl")
        self.assertTrue(metrics.hygiene.has_utf8_bom)
        self.assertEqual(metrics.clean_rows_emitted, 1)
        self.assertEqual(metrics.quarantined_rows, 0)
        emitted = json.loads(clean_out.read_text(encoding="utf-8").strip())
        self.assertEqual(emitted["currency"], "GBP")
        self.assertIsNone(emitted["notes"])

    def test_35_end_to_end_jsonl_handles_malformed_json_line(self) -> None:
        src = self.root / "stream.jsonl"
        clean_out = self.root / "clean.jsonl"
        quar_out = self.root / "quar.jsonl"
        good = {
            "tenant_id": "T-300",
            "order_id": "123e4567-e89b-12d3-a456-426614174099",
            "customer_email": "dev@example.org",
            "currency": "JPY",
            "subtotal": "5000",
            "discount": "500",
            "net_total": "4500",
            "quantity": "5",
            "is_refunded": "0",
            "order_date": "2026-11-20",
            "updated_at": "2026-11-20T14:00:00+00:00",
            "notes": None,
        }
        src.write_text(json.dumps(good) + "\n{broken json line\n", encoding="utf-8")

        pipe = StreamingETLPipeline(self.contract, spill_to_sqlite=True)
        metrics = pipe.run(src, clean_out, quar_out, output_format="jsonl")
        self.assertEqual(metrics.total_rows_read, 2)
        self.assertEqual(metrics.clean_rows_emitted, 1)
        self.assertEqual(metrics.quarantined_rows, 1)

    def test_36_ci_gate_passes_within_thresholds(self) -> None:
        src = self.root / "ok.csv"
        src.write_text(
            self._csv_header()
            + "\nT-101,123e4567-e89b-12d3-a456-426614174001,a@example.com,USD,10.00,0.00,10.00,1,false,2026-10-01,2026-10-01T10:00:00Z,ok\n",
            encoding="utf-8",
        )
        metrics = StreamingETLPipeline(self.contract).run(
            src, self.root / "c.csv", self.root / "q.jsonl"
        )
        ev = evaluate_ci_gate(metrics, GatePolicy(max_quarantine_rate=0.01))
        self.assertTrue(ev.passed)
        self.assertEqual(ev.exit_code, 0)
        self.assertEqual(ev.reasons, ())

    def test_37_ci_gate_blocks_on_excess_quarantine_rate(self) -> None:
        src = self.root / "noisy.csv"
        src.write_text(
            self._csv_header()
            + "\nT-101,123e4567-e89b-12d3-a456-426614174001,a@example.com,USD,10.00,0.00,10.00,1,false,2026-10-01,2026-10-01T10:00:00Z,ok\n"
            + "T-BAD,not-uuid,bad,USD,-1,0,0,0,maybe,2026-99-99,bad,ok\n",
            encoding="utf-8",
        )
        metrics = StreamingETLPipeline(self.contract).run(
            src, self.root / "c.csv", self.root / "q.jsonl"
        )
        ev = evaluate_ci_gate(metrics, GatePolicy(max_quarantine_rate=0.05))
        self.assertFalse(ev.passed)
        self.assertEqual(ev.exit_code, 2)
        self.assertTrue(any("Quarantine rate" in r for r in ev.reasons))

    def test_38_ci_gate_blocks_on_header_violation(self) -> None:
        src = self.root / "bad_hdr.csv"
        src.write_text("col_a,col_b\n1,2\n", encoding="utf-8")
        metrics = StreamingETLPipeline(self.contract).run(
            src, self.root / "c.csv", self.root / "q.jsonl"
        )
        ev = evaluate_ci_gate(metrics, GatePolicy(fail_on_header_violation=True))
        self.assertFalse(ev.passed)
        self.assertTrue(any("CG-003" in r for r in ev.reasons))

    def test_39_ci_gate_blocks_bom_and_mixed_newlines_when_strict(self) -> None:
        src = self.root / "strict.csv"
        payload = (
            b"\xef\xbb\xbf"
            + self._csv_header().encode("utf-8")
            + b"\r\nT-101,123e4567-e89b-12d3-a456-426614174001,a@example.com,USD,10.00,0.00,10.00,1,false,2026-10-01,2026-10-01T10:00:00Z,ok\n"
        )
        src.write_bytes(payload)
        metrics = StreamingETLPipeline(self.contract).run(
            src, self.root / "c.csv", self.root / "q.jsonl"
        )
        ev = evaluate_ci_gate(metrics, GatePolicy(allow_utf8_bom=False, allow_mixed_newlines=False))
        self.assertFalse(ev.passed)
        self.assertTrue(any("CG-001" in r for r in ev.reasons))
        self.assertTrue(any("CG-002" in r for r in ev.reasons))

    def test_40_quarantine_duplicates_flag_emits_cg009_records(self) -> None:
        src = self.root / "dups.csv"
        row = "T-101,123e4567-e89b-12d3-a456-426614174001,a@example.com,USD,10.00,0.00,10.00,1,false,2026-10-01,2026-10-01T10:00:00Z,ok"
        src.write_text(f"{self._csv_header()}\n{row}\n{row}\n", encoding="utf-8")
        pipe = StreamingETLPipeline(self.contract, quarantine_duplicates=True)
        qpath = self.root / "q.jsonl"
        metrics = pipe.run(src, self.root / "c.csv", qpath)
        self.assertEqual(metrics.duplicates_suppressed, 1)
        self.assertEqual(metrics.quarantined_rows, 1)
        qobj = json.loads(qpath.read_text(encoding="utf-8").strip())
        self.assertEqual(qobj["violations"][0]["code"], "CG-009")

    def test_41_lineage_manifest_and_markdown_summary(self) -> None:
        src = self.root / "manifest.csv"
        src.write_text(
            self._csv_header()
            + "\nT-101,123e4567-e89b-12d3-a456-426614174001,a@example.com,USD,25.00,5.00,20.00,1,false,2026-10-01,2026-10-01T10:00:00Z,ok\n",
            encoding="utf-8",
        )
        metrics = StreamingETLPipeline(self.contract).run(
            src, self.root / "c.csv", self.root / "q.jsonl"
        )
        ev = evaluate_ci_gate(metrics, GatePolicy())
        manifest = build_lineage_manifest(ev)
        self.assertEqual(manifest["schema"], "laabe.csvguard.lineage.v1")
        self.assertTrue(manifest["gate_passed"])
        self.assertEqual(len(manifest["artifacts"]["clean_output_sha256"]), 64)
        md = render_gate_markdown(ev)
        self.assertIn("CSVGuard ETL CI Gate Report — **PASS**", md)
        self.assertIn("commerce_orders", md)

    def test_42_iter_tabular_rows_handles_empty_stream_gracefully(self) -> None:
        headers, rows = iter_tabular_rows(io.StringIO(""), fmt="csv")
        self.assertEqual(headers, [])
        self.assertEqual(list(rows), [])


if __name__ == "__main__":
    unittest.main()
