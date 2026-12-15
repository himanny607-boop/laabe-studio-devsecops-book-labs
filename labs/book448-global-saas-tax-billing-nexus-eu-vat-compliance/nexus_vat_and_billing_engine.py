#!/usr/bin/env python3
"""US Economic Nexus tracker, EU VAT OSS/VIES validator & integer micro-cent tax billing ledger."""
from __future__ import annotations

import re
from typing import Any

EU_STANDARD_VAT_RATES: dict[str, float] = {
    "DE": 19.0,
    "FR": 20.0,
    "ES": 21.0,
    "NL": 21.0,
    "IT": 22.0,
    "IE": 23.0,
    "SE": 25.0,
}

VAT_ID_RE = re.compile(r"^[A-Z]{2}[A-Z0-9]{8,12}$")


class UsEconomicNexusThresholdEngine:
    """Monitors rolling 12-month US state sales & transaction thresholds for economic nexus."""

    def evaluate_states(self, state_ledgers: list[dict[str, Any]]) -> dict[str, Any]:
        if not state_ledgers:
            raise ValueError("Non-empty state_ledgers required")

        approaching: list[str] = []
        breached_unregistered: list[str] = []
        compliant_registered: list[str] = []

        for st in state_ledgers:
            code = str(st.get("state", "")).strip().upper()
            sales = float(st.get("rolling_12m_sales_usd", -1.0))
            txns = int(st.get("rolling_12m_txns", -1))
            sales_limit = float(st.get("sales_threshold_usd", 100000.0))
            txn_limit = int(st.get("txn_threshold", 200))
            registered = bool(st.get("tax_registered", False))
            if not code or sales < 0 or txns < 0 or sales_limit <= 0 or txn_limit < 0:
                raise ValueError("Invalid US state nexus telemetry record")

            sales_ratio = sales / sales_limit
            txn_ratio = (txns / txn_limit) if txn_limit > 0 else 0.0
            peak_ratio = max(sales_ratio, txn_ratio)

            if peak_ratio >= 1.0:
                if registered:
                    compliant_registered.append(code)
                else:
                    breached_unregistered.append(code)
            elif peak_ratio >= 0.80 and not registered:
                approaching.append(code)

        return {
            "states_audited": len(state_ledgers),
            "approaching_states": approaching,
            "breached_unregistered_states": breached_unregistered,
            "compliant_registered_states": compliant_registered,
            "nexus_compliant": len(breached_unregistered) == 0,
        }


class EuVatMossReverseChargeValidator:
    """Validates EU B2C dual location proofs and B2B VIES reverse-charge VAT exemptions."""

    def evaluate_invoices(self, invoices: list[dict[str, Any]]) -> dict[str, Any]:
        if not invoices:
            raise ValueError("Non-empty invoices required")

        invalid_invoices: list[str] = []
        seen_seq: set[int] = set()
        reverse_charged = 0
        b2c_taxed = 0

        for inv in invoices:
            inv_id = str(inv.get("invoice_id", "")).strip()
            seq = int(inv.get("sequence_num", -1))
            country = str(inv.get("country", "")).strip().upper()
            is_b2b = bool(inv.get("is_b2b", False))
            vat_id = str(inv.get("vat_id", "")).strip().upper()
            vies_valid = bool(inv.get("vies_valid", False))
            proofs = list(inv.get("location_proofs", []))
            applied_rate = float(inv.get("applied_vat_rate_pct", -1.0))

            if not inv_id or seq <= 0 or country not in EU_STANDARD_VAT_RATES or applied_rate < 0:
                raise ValueError("Invalid EU VAT invoice record")
            if seq in seen_seq:
                invalid_invoices.append(f"{inv_id}:DUPLICATE_SEQ")
                continue
            seen_seq.add(seq)

            matching_proofs = sum(1 for p in proofs if str(p).strip().upper() == country)
            if matching_proofs < 2:
                invalid_invoices.append(f"{inv_id}:INSUFFICIENT_PROOFS")
                continue

            if is_b2b:
                if not VAT_ID_RE.match(vat_id) or not vies_valid or applied_rate != 0.0:
                    invalid_invoices.append(f"{inv_id}:INVALID_REVERSE_CHARGE")
                else:
                    reverse_charged += 1
            else:
                expected_rate = EU_STANDARD_VAT_RATES[country]
                if abs(applied_rate - expected_rate) > 1e-6:
                    invalid_invoices.append(f"{inv_id}:WRONG_VAT_RATE")
                else:
                    b2c_taxed += 1

        return {
            "invoices_evaluated": len(invoices),
            "b2b_reverse_charged": reverse_charged,
            "b2c_oss_taxed": b2c_taxed,
            "invalid_invoices": invalid_invoices,
            "eu_vat_compliant": len(invalid_invoices) == 0,
        }


class IntegerMicroCentTaxAndBillingLedger:
    """Computes exact integer micro-cent SaaS tax and multi-jurisdiction split reconciliation."""

    def reconcile_tax_settlement(
        self,
        net_subtotal_usd: float,
        tax_rate_pct: float,
        jurisdiction_splits: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if net_subtotal_usd <= 0 or tax_rate_pct < 0 or not jurisdiction_splits:
            raise ValueError("Positive subtotal, non-negative tax_rate_pct, and splits required")

        subtotal_mc = int(round(net_subtotal_usd * 1_000_000))
        tax_mc = int(round(subtotal_mc * (tax_rate_pct / 100.0)))
        gross_mc = subtotal_mc + tax_mc

        total_weight = sum(float(j.get("share_weight", 0.0)) for j in jurisdiction_splits)
        if total_weight <= 0:
            raise ValueError("Total jurisdiction share_weight must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, j in enumerate(jurisdiction_splits):
            jname = str(j.get("jurisdiction", "")).strip()
            w = float(j.get("share_weight", -1.0))
            if not jname or w < 0:
                raise ValueError("Each split requires jurisdiction and share_weight >= 0")
            if idx < len(jurisdiction_splits) - 1:
                share = int((w / total_weight) * tax_mc)
                allocations[jname] = allocations.get(jname, 0) + share
                allocated += share
            else:
                remainder = tax_mc - allocated
                allocations[jname] = allocations.get(jname, 0) + remainder
                allocated += remainder

        imbalance = tax_mc - sum(allocations.values())
        return {
            "subtotal_micro_cents": subtotal_mc,
            "tax_micro_cents": tax_mc,
            "gross_micro_cents": gross_mc,
            "allocated_tax_micro_cents": sum(allocations.values()),
            "imbalance_micro_cents": imbalance,
            "jurisdiction_allocations_mc": allocations,
            "reconciled": imbalance == 0,
        }
