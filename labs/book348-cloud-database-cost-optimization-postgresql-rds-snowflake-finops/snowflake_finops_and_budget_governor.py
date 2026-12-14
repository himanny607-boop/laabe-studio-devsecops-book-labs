#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 348 Companion Lab (Lab #127) -- Snowflake Credit FinOps Estimator, Query Budget Gate & Savings Ledger
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

WAREHOUSE_CREDITS_PER_HOUR: Dict[str, int] = {
    "XSMALL": 1,
    "SMALL": 2,
    "MEDIUM": 4,
    "LARGE": 8,
    "XLARGE": 16,
    "2XLARGE": 32,
    "3XLARGE": 64,
    "4XLARGE": 128,
}


class SnowflakeCreditEstimator:
    """Models Snowflake compute credits, auto-suspend savings, pruning reductions, and storage retention cost."""

    def warehouse_monthly_cost(
        self,
        size: str,
        active_hours_per_day: float,
        idle_hours_per_day: float,
        credit_price_usd: float = 3.00,
        days: int = 30,
    ) -> Dict[str, float]:
        key = size.upper()
        if key not in WAREHOUSE_CREDITS_PER_HOUR:
            raise ValueError(f"Unsupported warehouse size: {size}")
        cph = WAREHOUSE_CREDITS_PER_HOUR[key]
        active_credits = cph * active_hours_per_day * days
        idle_credits = cph * idle_hours_per_day * days
        total_credits = active_credits + idle_credits
        return {
            "credits_per_hour": float(cph),
            "active_credits": round(active_credits, 2),
            "idle_credits": round(idle_credits, 2),
            "total_credits": round(total_credits, 2),
            "total_usd": round(total_credits * credit_price_usd, 2),
            "idle_waste_usd": round(idle_credits * credit_price_usd, 2),
        }

    def auto_suspend_savings(
        self,
        size: str,
        current_suspend_sec: int,
        target_suspend_sec: int,
        daily_resume_events: int,
        credit_price_usd: float = 3.00,
    ) -> Dict[str, float]:
        key = size.upper()
        if key not in WAREHOUSE_CREDITS_PER_HOUR:
            raise ValueError(f"Unsupported warehouse size: {size}")
        cph = WAREHOUSE_CREDITS_PER_HOUR[key]
        # Snowflake bills minimum 60 seconds per resume; seconds beyond 60 are pure reducible idle burn.
        cur_billable_idle = max(60, current_suspend_sec)
        tgt_billable_idle = max(60, target_suspend_sec)
        saved_sec_per_event = max(0, cur_billable_idle - tgt_billable_idle)
        saved_hours_month = (saved_sec_per_event * daily_resume_events * 30.0) / 3600.0
        saved_credits = saved_hours_month * cph
        return {
            "saved_credits_monthly": round(saved_credits, 2),
            "saved_usd_monthly": round(saved_credits * credit_price_usd, 2),
            "saved_usd_annual": round(saved_credits * credit_price_usd * 12.0, 2),
        }

    def storage_retention_monthly_cost(
        self,
        active_tb: float,
        daily_churn_tb: float,
        time_travel_days: int,
        is_transient: bool,
        usd_per_tb_month: float = 23.0,
    ) -> Dict[str, float]:
        tt_tb = daily_churn_tb * max(0, time_travel_days)
        failsafe_tb = 0.0 if is_transient else (daily_churn_tb * 7.0)
        total_tb = active_tb + tt_tb + failsafe_tb
        return {
            "active_tb": round(active_tb, 3),
            "time_travel_tb": round(tt_tb, 3),
            "failsafe_tb": round(failsafe_tb, 3),
            "total_billed_tb": round(total_tb, 3),
            "monthly_usd": round(total_tb * usd_per_tb_month, 2),
        }


@dataclass(frozen=True)
class QueryBudgetDecision:
    allowed: bool
    estimated_usd: float
    violations: Tuple[str, ...]


class QueryCostBudgetGate:
    """CI/CD SQL query cost regression gate for Snowflake and PostgreSQL analytical workloads."""

    def __init__(
        self,
        max_query_usd: float = 2.50,
        max_scan_gb: float = 250.0,
        min_pruning_ratio: float = 0.65,
        forbid_select_star_on_large: bool = True,
    ) -> None:
        self.max_query_usd = max_query_usd
        self.max_scan_gb = max_scan_gb
        self.min_pruning_ratio = min_pruning_ratio
        self.forbid_select_star_on_large = forbid_select_star_on_large

    def evaluate_query(
        self,
        sql: str,
        estimated_scan_gb: float,
        pruning_ratio: float,
        warehouse_size: str = "MEDIUM",
        estimated_runtime_seconds: float = 30.0,
        credit_price_usd: float = 3.00,
    ) -> QueryBudgetDecision:
        key = warehouse_size.upper()
        cph = WAREHOUSE_CREDITS_PER_HOUR.get(key, 4)
        credits = cph * (max(1.0, estimated_runtime_seconds) / 3600.0)
        est_usd = round(credits * credit_price_usd, 4)
        violations: List[str] = []

        if est_usd > self.max_query_usd:
            violations.append(f"cost_exceeds_budget:{est_usd}>{self.max_query_usd}")
        if estimated_scan_gb > self.max_scan_gb:
            violations.append(f"scan_exceeds_limit:{estimated_scan_gb}GB>{self.max_scan_gb}GB")
        if pruning_ratio < self.min_pruning_ratio:
            violations.append(f"poor_partition_pruning:{pruning_ratio:.2f}<{self.min_pruning_ratio:.2f}")
        sql_norm = " ".join(sql.upper().split())
        if self.forbid_select_star_on_large and "SELECT *" in sql_norm and estimated_scan_gb >= 50.0:
            violations.append("forbidden_select_star_on_large_scan")
        if "CROSS JOIN" in sql_norm and estimated_scan_gb >= 25.0:
            violations.append("forbidden_unbounded_cross_join")

        return QueryBudgetDecision(
            allowed=(len(violations) == 0),
            estimated_usd=est_usd,
            violations=tuple(violations),
        )


class FinOpsSavingsLedger:
    """Append-only HMAC-SHA256 ledger tracking verified monthly database FinOps savings."""

    def __init__(self, signing_key: str) -> None:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be >= 16 chars")
        self._key = signing_key.encode("utf-8")
        self._entries: List[Dict[str, Any]] = []

    def record_optimization(
        self,
        engine: str,
        action: str,
        monthly_savings_usd: float,
        owner: str,
        timestamp_utc: str,
    ) -> Dict[str, Any]:
        if monthly_savings_usd < 0:
            raise ValueError("monthly_savings_usd cannot be negative")
        prev_hash = self._entries[-1]["entry_hmac"] if self._entries else "0" * 64
        body = {
            "seq": len(self._entries) + 1,
            "engine": engine,
            "action": action,
            "monthly_savings_usd": round(monthly_savings_usd, 2),
            "owner": owner,
            "timestamp_utc": timestamp_utc,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        rec = dict(body)
        rec["entry_hmac"] = sig
        self._entries.append(rec)
        return dict(rec)

    def total_annualized_savings_usd(self) -> float:
        return round(sum(e["monthly_savings_usd"] for e in self._entries) * 12.0, 2)

    def verify_chain(self) -> Tuple[bool, str]:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self._entries, start=1):
            if rec.get("seq") != idx:
                return (False, f"seq_mismatch:{idx}")
            if rec.get("prev_hash") != expected_prev:
                return (False, f"prev_hash_mismatch:{idx}")
            body = {k: v for k, v in rec.items() if k != "entry_hmac"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calc = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(calc, str(rec.get("entry_hmac", ""))):
                return (False, f"hmac_mismatch:{idx}")
            expected_prev = calc
        return (True, "ok")

    @property
    def entries(self) -> List[Dict[str, Any]]:
        return self._entries
