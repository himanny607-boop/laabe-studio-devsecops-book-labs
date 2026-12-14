#!/usr/bin/env python3
"""
Book308 (Lab #107): Append-Only Double-Entry Billing Ledger, Deferred Revenue Amortization,
Daily PSP Settlement Reconciliation & HMAC-SHA256 Audit Chain.
Zero-dependency Python 3.11+ financial engineering laboratory (integer minor units only).
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class LedgerLine:
    account: str
    direction: str  # "DEBIT" or "CREDIT"
    amount_cents: int
    currency: str = "USD"

    def __post_init__(self) -> None:
        if self.direction not in ("DEBIT", "CREDIT"):
            raise ValueError(f"Invalid direction: {self.direction}")
        if not isinstance(self.amount_cents, int) or isinstance(self.amount_cents, bool) or self.amount_cents <= 0:
            raise ValueError("amount_cents must be a positive integer")
        if len(self.currency) != 3 or not self.currency.isalpha():
            raise ValueError("currency must be a 3-letter ISO code")


@dataclass(frozen=True)
class JournalEntry:
    entry_id: str
    timestamp: int
    reference_id: str
    description: str
    lines: tuple[LedgerLine, ...]
    prev_hash: str
    chain_hmac: str


class DoubleEntryBillingLedger:
    """Append-only double-entry ledger enforcing per-currency sum(debit)==sum(credit) and HMAC chaining."""

    def __init__(self, hmac_secret: bytes) -> None:
        if len(hmac_secret) < 16:
            raise ValueError("hmac_secret must be at least 16 bytes")
        self._secret = hmac_secret
        self._entries: list[JournalEntry] = []
        self._entry_ids: set[str] = set()

    def post(self, entry_id: str, timestamp: int, reference_id: str, description: str, lines: list[LedgerLine]) -> JournalEntry:
        if entry_id in self._entry_ids:
            raise ValueError(f"Duplicate entry_id: {entry_id}")
        if len(lines) < 2:
            raise ValueError("Journal entry requires at least 2 lines")

        totals: dict[str, dict[str, int]] = {}
        for ln in lines:
            cur = ln.currency.upper()
            totals.setdefault(cur, {"DEBIT": 0, "CREDIT": 0})
            totals[cur][ln.direction] += ln.amount_cents

        for cur, dc in totals.items():
            if dc["DEBIT"] != dc["CREDIT"]:
                raise ValueError(f"Unbalanced journal entry for {cur}: debit={dc['DEBIT']} credit={dc['CREDIT']}")

        prev_hash = self._entries[-1].chain_hmac if self._entries else "0" * 64
        payload = {
            "entry_id": entry_id,
            "timestamp": timestamp,
            "reference_id": reference_id,
            "description": description,
            "lines": [
                {"account": l.account, "direction": l.direction, "amount_cents": l.amount_cents, "currency": l.currency.upper()}
                for l in lines
            ],
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        mac = hmac.new(self._secret, canonical, hashlib.sha256).hexdigest()
        je = JournalEntry(
            entry_id=entry_id,
            timestamp=timestamp,
            reference_id=reference_id,
            description=description,
            lines=tuple(lines),
            prev_hash=prev_hash,
            chain_hmac=mac,
        )
        self._entries.append(je)
        self._entry_ids.add(entry_id)
        return je

    def record_invoice_payment(
        self,
        *,
        entry_id: str,
        timestamp: int,
        invoice_id: str,
        net_revenue_cents: int,
        tax_cents: int,
        psp_fee_cents: int,
        currency: str = "USD",
        deferred: bool = False,
    ) -> JournalEntry:
        gross = net_revenue_cents + tax_cents
        clearing_net = gross - psp_fee_cents
        if clearing_net <= 0:
            raise ValueError("psp_fee_cents exceeds gross invoice amount")
        lines = [
            LedgerLine("ASSET:PSP_CLEARING", "DEBIT", clearing_net, currency),
            LedgerLine("EXPENSE:PSP_FEES", "DEBIT", psp_fee_cents, currency),
            LedgerLine("LIABILITY:DEFERRED_REVENUE" if deferred else "REVENUE:SAAS_SUBSCRIPTIONS", "CREDIT", net_revenue_cents, currency),
        ]
        if tax_cents > 0:
            lines.append(LedgerLine("LIABILITY:TAX_PAYABLE", "CREDIT", tax_cents, currency))
        return self.post(entry_id, timestamp, invoice_id, f"Invoice payment {invoice_id}", lines)

    def record_credit_note_refund(
        self,
        *,
        entry_id: str,
        timestamp: int,
        credit_note_id: str,
        refund_revenue_cents: int,
        refund_tax_cents: int,
        currency: str = "USD",
    ) -> JournalEntry:
        total = refund_revenue_cents + refund_tax_cents
        lines = [
            LedgerLine("CONTRA_REVENUE:REFUNDS", "DEBIT", refund_revenue_cents, currency),
            LedgerLine("ASSET:PSP_CLEARING", "CREDIT", total, currency),
        ]
        if refund_tax_cents > 0:
            lines.append(LedgerLine("LIABILITY:TAX_PAYABLE", "DEBIT", refund_tax_cents, currency))
        return self.post(entry_id, timestamp, credit_note_id, f"Credit note refund {credit_note_id}", lines)

    def record_dispute_hold(
        self,
        *,
        entry_id: str,
        timestamp: int,
        dispute_id: str,
        amount_cents: int,
        dispute_fee_cents: int = 1500,
        currency: str = "USD",
    ) -> JournalEntry:
        lines = [
            LedgerLine("ASSET:DISPUTE_RESERVE", "DEBIT", amount_cents, currency),
            LedgerLine("EXPENSE:DISPUTE_FEES", "DEBIT", dispute_fee_cents, currency),
            LedgerLine("ASSET:PSP_CLEARING", "CREDIT", amount_cents + dispute_fee_cents, currency),
        ]
        return self.post(entry_id, timestamp, dispute_id, f"Dispute reserve hold {dispute_id}", lines)

    def account_balance(self, account: str, currency: str = "USD") -> int:
        """Returns signed balance (DEBIT - CREDIT) in integer minor units."""
        cur = currency.upper()
        bal = 0
        for je in self._entries:
            for ln in je.lines:
                if ln.account == account and ln.currency.upper() == cur:
                    bal += ln.amount_cents if ln.direction == "DEBIT" else -ln.amount_cents
        return bal

    def trial_balance(self, currency: str = "USD") -> dict[str, Any]:
        cur = currency.upper()
        debits = 0
        credits = 0
        accounts: dict[str, int] = {}
        for je in self._entries:
            for ln in je.lines:
                if ln.currency.upper() != cur:
                    continue
                if ln.direction == "DEBIT":
                    debits += ln.amount_cents
                    accounts[ln.account] = accounts.get(ln.account, 0) + ln.amount_cents
                else:
                    credits += ln.amount_cents
                    accounts[ln.account] = accounts.get(ln.account, 0) - ln.amount_cents
        return {"currency": cur, "total_debits": debits, "total_credits": credits, "balanced": debits == credits, "accounts": accounts}

    def verify_chain(self) -> dict[str, Any]:
        expected_prev = "0" * 64
        for idx, je in enumerate(self._entries, 1):
            if je.prev_hash != expected_prev:
                return {"valid": False, "failed_index": idx, "reason": "broken_prev_hash"}
            payload = {
                "entry_id": je.entry_id,
                "timestamp": je.timestamp,
                "reference_id": je.reference_id,
                "description": je.description,
                "lines": [
                    {"account": l.account, "direction": l.direction, "amount_cents": l.amount_cents, "currency": l.currency.upper()}
                    for l in je.lines
                ],
                "prev_hash": je.prev_hash,
            }
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            mac = hmac.new(self._secret, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(mac, je.chain_hmac):
                return {"valid": False, "failed_index": idx, "reason": "hmac_mismatch"}
            expected_prev = mac
        return {"valid": True, "entry_count": len(self._entries)}


def build_deferred_revenue_schedule(total_cents: int, months: int) -> list[int]:
    """Exact penny-preserving monthly amortization schedule (sum(schedule) == total_cents)."""
    if total_cents <= 0 or months <= 0:
        raise ValueError("total_cents and months must be positive")
    base = total_cents // months
    rem = total_cents % months
    return [base + (1 if i < rem else 0) for i in range(months)]


class PspSettlementReconciler:
    """Zero-cent tolerance reconciler comparing internal ledger clearing rows against PSP payout reports."""

    def reconcile(
        self,
        *,
        ledger_txns: dict[str, int],
        psp_txns: dict[str, int],
        tolerance_cents: int = 0,
    ) -> dict[str, Any]:
        missing_in_ledger: list[dict[str, Any]] = []
        missing_in_psp: list[dict[str, Any]] = []
        amount_mismatches: list[dict[str, Any]] = []
        matched_count = 0

        all_ids = sorted(set(ledger_txns.keys()) | set(psp_txns.keys()))
        for tid in all_ids:
            in_l = tid in ledger_txns
            in_p = tid in psp_txns
            if in_p and not in_l:
                missing_in_ledger.append({"txn_id": tid, "psp_cents": psp_txns[tid]})
            elif in_l and not in_p:
                missing_in_psp.append({"txn_id": tid, "ledger_cents": ledger_txns[tid]})
            else:
                diff = psp_txns[tid] - ledger_txns[tid]
                if abs(diff) > tolerance_cents:
                    amount_mismatches.append(
                        {"txn_id": tid, "ledger_cents": ledger_txns[tid], "psp_cents": psp_txns[tid], "diff_cents": diff}
                    )
                else:
                    matched_count += 1

        net_variance = sum(psp_txns.values()) - sum(ledger_txns.values())
        reconciled = not (missing_in_ledger or missing_in_psp or amount_mismatches) and abs(net_variance) <= tolerance_cents
        return {
            "reconciled": reconciled,
            "matched_count": matched_count,
            "missing_in_ledger": missing_in_ledger,
            "missing_in_psp": missing_in_psp,
            "amount_mismatches": amount_mismatches,
            "net_variance_cents": net_variance,
        }
