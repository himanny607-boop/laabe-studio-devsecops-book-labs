#!/usr/bin/env python3
"""Token metering aggregator, double-entry billing ledger & NRR cohort expansion calculator."""
from __future__ import annotations

from typing import Any


class TokenMeteringAggregator:
    """Idempotent usage-event deduplicator & deterministic micro-cent rating engine."""

    def aggregate(
        self,
        events: list[dict[str, Any]],
        unit_price_micro_cents: int,
    ) -> dict[str, Any]:
        if not events or unit_price_micro_cents <= 0:
            raise ValueError("Non-empty events and positive unit_price_micro_cents required")

        seen_ids: set[str] = set()
        accepted_units = 0
        duplicate_count = 0

        for ev in events:
            eid = str(ev.get("event_id", "")).strip()
            units = int(ev.get("units", 0))
            if not eid or units < 0:
                raise ValueError("Each event must include non-empty event_id and non-negative units")
            if eid in seen_ids:
                duplicate_count += 1
                continue
            seen_ids.add(eid)
            accepted_units += units

        total_micro_cents = accepted_units * unit_price_micro_cents
        billable_cents = (total_micro_cents + 999) // 1000
        return {
            "unique_events": len(seen_ids),
            "duplicate_events_dropped": duplicate_count,
            "accepted_units": accepted_units,
            "total_micro_cents": total_micro_cents,
            "billable_cents": billable_cents,
            "idempotent_clean": True,
        }


class DoubleEntryBillingLedger:
    """Immutable integer-cents double-entry invoice & credit ledger."""

    def __init__(self) -> None:
        self._postings: list[dict[str, Any]] = []

    def post_entry(
        self,
        tx_id: str,
        debit_account: str,
        credit_account: str,
        amount_cents: int,
    ) -> dict[str, Any]:
        if not tx_id or not debit_account or not credit_account or debit_account == credit_account:
            raise ValueError("Distinct debit/credit accounts and non-empty tx_id required")
        if amount_cents <= 0:
            raise ValueError("amount_cents must be positive integer")

        rec = {
            "tx_id": tx_id,
            "debit_account": debit_account,
            "credit_account": credit_account,
            "debit_cents": amount_cents,
            "credit_cents": amount_cents,
        }
        self._postings.append(rec)
        return rec

    def trial_balance(self) -> dict[str, Any]:
        total_debits = sum(p["debit_cents"] for p in self._postings)
        total_credits = sum(p["credit_cents"] for p in self._postings)
        return {
            "entry_count": len(self._postings),
            "total_debits_cents": total_debits,
            "total_credits_cents": total_credits,
            "imbalance_cents": abs(total_debits - total_credits),
            "balanced": total_debits == total_credits,
        }


class NrrCohortExpansionCalculator:
    """Computes GRR, NRR, and AI gross margin economics across annual SaaS cohorts."""

    def evaluate(
        self,
        starting_arr_usd: float,
        expansion_arr_usd: float,
        contraction_arr_usd: float,
        churned_arr_usd: float,
        ai_cogs_usd: float,
    ) -> dict[str, Any]:
        if starting_arr_usd <= 0 or min(expansion_arr_usd, contraction_arr_usd, churned_arr_usd, ai_cogs_usd) < 0:
            raise ValueError("Positive starting_arr_usd and non-negative flows required")

        ending_arr = starting_arr_usd + expansion_arr_usd - contraction_arr_usd - churned_arr_usd
        retained_base = max(0.0, starting_arr_usd - contraction_arr_usd - churned_arr_usd)
        grr_pct = round((retained_base / starting_arr_usd) * 100.0, 2)
        nrr_pct = round((ending_arr / starting_arr_usd) * 100.0, 2)
        gross_margin_pct = round(((ending_arr - ai_cogs_usd) / max(1.0, ending_arr)) * 100.0, 2)
        return {
            "ending_arr_usd": round(ending_arr, 2),
            "grr_pct": grr_pct,
            "nrr_pct": nrr_pct,
            "ai_gross_margin_pct": gross_margin_pct,
            "elite_saas_health": nrr_pct >= 115.0 and grr_pct >= 90.0 and gross_margin_pct >= 65.0,
        }
