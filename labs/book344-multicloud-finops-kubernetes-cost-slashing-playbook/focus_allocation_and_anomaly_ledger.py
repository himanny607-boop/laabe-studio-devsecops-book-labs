#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 344 Companion Lab (Lab #125) -- Module 3:
FOCUS 1.0 Multi-Cloud Cost Normalizer, Spend Anomaly Circuit-Breaker,
and Tamper-Evident HMAC-SHA256 Chargeback Ledger (Pure Python 3.11+ stdlib).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Sequence, Tuple

REQUIRED_FOCUS_TAGS = ("cost_center", "env", "owner", "service")
CLOUD_CRED_RE = re.compile(r"(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|sk-[A-Za-z0-9]{20,}|DefaultEndpointsProtocol=)")


@dataclass(frozen=True)
class FOCUSRecord:
    provider: str
    service_name: str
    region: str
    billed_cost: float
    effective_cost: float
    cost_center: str
    env: str
    owner: str
    service: str
    tag_compliant: bool


class FOCUSCostNormalizer:
    """Normalizes AWS CUR, GCP Billing, and Azure Cost rows into FOCUS 1.0 records."""

    VALID_PROVIDERS = {"aws", "gcp", "azure"}

    def normalize(self, raw_row: Dict[str, Any]) -> FOCUSRecord:
        provider = str(raw_row.get("provider") or "").strip().lower()
        if provider not in self.VALID_PROVIDERS:
            raise ValueError(f"Unsupported cloud provider: {provider!r}")
        billed = float(raw_row.get("billed_cost", 0.0))
        effective = float(raw_row.get("effective_cost", billed))
        if billed < 0 or effective < 0:
            raise ValueError("Costs must be non-negative")
        tags = raw_row.get("tags") or {}
        compliant = all(bool(str(tags.get(k, "")).strip()) for k in REQUIRED_FOCUS_TAGS)
        return FOCUSRecord(
            provider=provider,
            service_name=str(raw_row.get("service_name") or "unknown"),
            region=str(raw_row.get("region") or "global"),
            billed_cost=round(billed, 4),
            effective_cost=round(effective, 4),
            cost_center=str(tags.get("cost_center") or "UNALLOCATED").strip() or "UNALLOCATED",
            env=str(tags.get("env") or "unknown").strip() or "unknown",
            owner=str(tags.get("owner") or "unknown").strip() or "unknown",
            service=str(tags.get("service") or "unknown").strip() or "unknown",
            tag_compliant=compliant,
        )

    def summarize_allocation(self, records: Sequence[FOCUSRecord]) -> Dict[str, Any]:
        total = sum(r.effective_cost for r in records)
        allocated = sum(r.effective_cost for r in records if r.tag_compliant)
        by_provider: Dict[str, float] = {}
        by_cc: Dict[str, float] = {}
        for r in records:
            by_provider[r.provider] = round(by_provider.get(r.provider, 0.0) + r.effective_cost, 2)
            by_cc[r.cost_center] = round(by_cc.get(r.cost_center, 0.0) + r.effective_cost, 2)
        ratio = round((allocated / total) if total > 0 else 1.0, 4)
        return {
            "total_effective_usd": round(total, 2),
            "allocated_usd": round(allocated, 2),
            "unallocated_usd": round(total - allocated, 2),
            "allocation_ratio": ratio,
            "by_provider": by_provider,
            "by_cost_center": by_cc,
        }


class SpendAnomalyCircuitBreaker:
    """Detects daily multi-cloud spend spikes and trips non-prod hard budget stops."""

    def __init__(self, warn_pct: float = 10.0, open_pct: float = 15.0, hard_daily_cap_usd: float = 5000.0) -> None:
        if not (0 < warn_pct < open_pct):
            raise ValueError("Require 0 < warn_pct < open_pct")
        self.warn_pct = warn_pct
        self.open_pct = open_pct
        self.hard_daily_cap_usd = hard_daily_cap_usd
        self.state = "NORMAL"  # NORMAL | WARN | CIRCUIT_OPEN

    def evaluate_day(self, baseline_daily_usd: float, actual_daily_usd: float, env: str = "prod") -> Tuple[str, float, str]:
        if baseline_daily_usd <= 0 or actual_daily_usd < 0:
            raise ValueError("baseline must be > 0 and actual >= 0")
        delta_pct = round(((actual_daily_usd - baseline_daily_usd) / baseline_daily_usd) * 100.0, 2)
        if actual_daily_usd >= self.hard_daily_cap_usd or delta_pct >= self.open_pct:
            self.state = "CIRCUIT_OPEN"
            action = "HALT_NONPROD_SCALE_TO_ZERO" if env != "prod" else "PAGE_FINOPS_ONCALL"
            return self.state, delta_pct, action
        if delta_pct >= self.warn_pct:
            self.state = "WARN"
            return self.state, delta_pct, "EMIT_HTTPS_WEBHOOK"
        self.state = "NORMAL"
        return self.state, delta_pct, "ALLOW"


class FinOpsChargebackLedger:
    """Append-only HMAC-SHA256 chained multi-cloud FinOps chargeback ledger."""

    GENESIS_HASH = "0" * 64

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 16:
            raise ValueError("hmac_key must be at least 16 bytes")
        self._key = hmac_key
        self._entries: List[Dict[str, Any]] = []

    def record(
        self,
        billing_period: str,
        provider: str,
        cost_center: str,
        effective_usd: float,
        savings_usd: float,
        focus_version: str = "1.0",
        note: str = "",
    ) -> Dict[str, Any]:
        if CLOUD_CRED_RE.search(note) or CLOUD_CRED_RE.search(cost_center):
            raise ValueError("DENY: cloud credential leakage detected in chargeback ledger")
        if effective_usd < 0 or savings_usd < 0:
            raise ValueError("Amounts must be non-negative")
        prev_hmac = self._entries[-1]["chain_hmac"] if self._entries else self.GENESIS_HASH
        body = {
            "seq": len(self._entries) + 1,
            "billing_period": billing_period,
            "provider": provider,
            "cost_center": cost_center,
            "effective_usd": round(effective_usd, 2),
            "savings_usd": round(savings_usd, 2),
            "focus_version": focus_version,
            "note": note,
            "prev_hmac": prev_hmac,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        rec = dict(body)
        rec["chain_hmac"] = digest
        self._entries.append(rec)
        return rec

    def verify_chain(self) -> Tuple[bool, str]:
        expected_prev = self.GENESIS_HASH
        for idx, rec in enumerate(self._entries, 1):
            if rec.get("seq") != idx:
                return False, f"sequence gap at {idx}"
            if rec.get("prev_hmac") != expected_prev:
                return False, f"prev_hmac mismatch at {idx}"
            body = {k: v for k, v in rec.items() if k != "chain_hmac"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calc = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(calc, str(rec.get("chain_hmac", ""))):
                return False, f"tampered chain_hmac at seq {idx}"
            expected_prev = calc
        return True, f"VERIFIED:{len(self._entries)}"

    def totals_by_cost_center(self) -> Dict[str, Dict[str, float]]:
        out: Dict[str, Dict[str, float]] = {}
        for r in self._entries:
            cc = r["cost_center"]
            b = out.setdefault(cc, {"effective_usd": 0.0, "savings_usd": 0.0})
            b["effective_usd"] = round(b["effective_usd"] + r["effective_usd"], 2)
            b["savings_usd"] = round(b["savings_usd"] + r["savings_usd"], 2)
        return out
