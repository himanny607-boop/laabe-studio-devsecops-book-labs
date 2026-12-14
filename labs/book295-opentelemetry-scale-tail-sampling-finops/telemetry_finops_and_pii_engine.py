#!/usr/bin/env python3
"""
Book295 Companion Lab -- Module 3: Telemetry PII Redactor, Observability FinOps Calculator,
Multi-Window SLO Burn-Rate Engine & HMAC-SHA256 Telemetry Audit Chain.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from decimal import Decimal, ROUND_HALF_EVEN
from typing import Any


def _luhn_valid(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if not (13 <= len(nums) <= 19):
        return False
    total = 0
    parity = len(nums) % 2
    for idx, d in enumerate(nums):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
BEARER_RE = re.compile(r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*")
API_KEY_RE = re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b")
PAN_CANDIDATE_RE = re.compile(r"\b(?:\d[ \-]?){13,19}\b")


class TelemetryPIIRedactor:
    """Zero-dependency PII & secret scrubber for OpenTelemetry span/log attributes with HMAC pseudonymization."""

    def __init__(self, hmac_key: str, max_attribute_length: int = 1024, max_attributes: int = 64) -> None:
        if len(hmac_key) < 8:
            raise ValueError("hmac_key must be >= 8 chars")
        if max_attribute_length < 16 or max_attributes < 1:
            raise ValueError("Invalid truncation bounds")
        self._key = hmac_key.encode("utf-8")
        self.max_attribute_length = max_attribute_length
        self.max_attributes = max_attributes

    def pseudonymize(self, raw_value: str) -> str:
        digest = hmac.new(self._key, raw_value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
        return f"pseudo_{digest}"

    def scrub_string(self, text: str) -> tuple[str, list[str]]:
        hits: list[str] = []
        out = text
        for tag, rx, repl in [
            ("JWT", JWT_RE, "[REDACTED_JWT]"),
            ("BEARER", BEARER_RE, "[REDACTED_AUTH]"),
            ("API_KEY", API_KEY_RE, "[REDACTED_KEY]"),
            ("SSN", SSN_RE, "[REDACTED_SSN]"),
            ("EMAIL", EMAIL_RE, "[REDACTED_EMAIL]"),
        ]:
            if rx.search(out):
                hits.append(tag)
                out = rx.sub(repl, out)

        def _pan_sub(m: re.Match[str]) -> str:
            raw = m.group(0)
            digits = "".join(ch for ch in raw if ch.isdigit())
            if _luhn_valid(digits):
                hits.append("PAN")
                return "[REDACTED_PAN]"
            return raw

        out = PAN_CANDIDATE_RE.sub(_pan_sub, out)
        if len(out) > self.max_attribute_length:
            out = out[: self.max_attribute_length] + "...[TRUNC]"
            hits.append("TRUNCATED")
        return out, sorted(set(hits))

    def scrub_attributes(self, attrs: dict[str, Any], pseudonymize_keys: set[str] | None = None) -> dict[str, Any]:
        pkeys = set(pseudonymize_keys or set())
        cleaned: dict[str, Any] = {}
        all_hits: list[str] = []
        dropped_count = 0
        for idx, k in enumerate(sorted(attrs.keys())):
            if idx >= self.max_attributes:
                dropped_count += 1
                continue
            v = attrs[k]
            if k in pkeys and isinstance(v, str):
                cleaned[k] = self.pseudonymize(v)
                all_hits.append("PSEUDONYMIZED")
            elif isinstance(v, str):
                sc, h = self.scrub_string(v)
                cleaned[k] = sc
                all_hits.extend(h)
            else:
                cleaned[k] = v
        return {"attributes": cleaned, "redactions": sorted(set(all_hits)), "dropped_overflow_attrs": dropped_count}


class ObservabilityFinOpsCalculator:
    """Calculates monthly traces/metrics/logs/egress spend, tail-sampling ROI, circuit breakers, and penny-exact showback."""

    def __init__(
        self,
        monthly_usd_cap: float = 15000.0,
        trace_usd_per_gb: float = 1.70,
        log_usd_per_gb: float = 1.20,
        metric_usd_per_1k_series: float = 4.50,
        egress_usd_per_gb: float = 0.02,
    ) -> None:
        if monthly_usd_cap <= 0:
            raise ValueError("monthly_usd_cap must be > 0")
        self.monthly_usd_cap = Decimal(str(monthly_usd_per_cap := monthly_usd_cap))
        self.trace_usd_per_gb = Decimal(str(trace_usd_per_gb))
        self.log_usd_per_gb = Decimal(str(log_usd_per_gb))
        self.metric_usd_per_1k_series = Decimal(str(metric_usd_per_1k_series))
        self.egress_usd_per_gb = Decimal(str(egress_usd_per_gb))

    @staticmethod
    def _q(val: Decimal) -> float:
        return float(val.quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN))

    def estimate_monthly_spend(
        self,
        raw_trace_gb_per_day: float,
        tail_keep_ratio: float,
        raw_log_gb_per_day: float,
        active_metric_series: int,
        compression_ratio: float = 0.25,
    ) -> dict[str, Any]:
        if raw_trace_gb_per_day < 0 or raw_log_gb_per_day < 0 or active_metric_series < 0:
            raise ValueError("Usage inputs must be >= 0")
        if not (0.0 <= tail_keep_ratio <= 1.0) or not (0.05 <= compression_ratio <= 1.0):
            raise ValueError("Invalid ratio bounds")

        days = Decimal("30")
        trace_kept_gb = Decimal(str(raw_trace_gb_per_day)) * Decimal(str(tail_keep_ratio)) * days
        log_gb = Decimal(str(raw_log_gb_per_day)) * days
        egress_gb = (trace_kept_gb + log_gb) * Decimal(str(compression_ratio))

        trace_usd = trace_kept_gb * self.trace_usd_per_gb
        log_usd = log_gb * self.log_usd_per_gb
        metric_usd = (Decimal(str(active_metric_series)) / Decimal("1000")) * self.metric_usd_per_1k_series
        egress_usd = egress_gb * self.egress_usd_per_gb
        total = trace_usd + log_usd + metric_usd + egress_usd

        baseline_trace_usd = Decimal(str(raw_trace_gb_per_day)) * days * self.trace_usd_per_gb
        tail_savings = max(Decimal("0"), baseline_trace_usd - trace_usd)

        util = total / self.monthly_usd_cap
        if util >= Decimal("1.0"):
            breaker_state = "HARD_CAP_SHED"
        elif util >= Decimal("0.80"):
            breaker_state = "SOFT_ALERT_DOWNGRADE"
        else:
            breaker_state = "NORMAL"

        return {
            "trace_usd": self._q(trace_usd),
            "log_usd": self._q(log_usd),
            "metric_usd": self._q(metric_usd),
            "egress_usd": self._q(egress_usd),
            "total_monthly_usd": self._q(total),
            "tail_sampling_savings_usd": self._q(tail_savings),
            "budget_utilization": float(util.quantize(Decimal("0.0001"), rounding=ROUND_HALF_EVEN)),
            "breaker_state": breaker_state,
        }

    @staticmethod
    def allocate_showback_penny_exact(total_usd: float, team_weights: dict[str, float]) -> dict[str, float]:
        if total_usd < 0:
            raise ValueError("total_usd must be >= 0")
        if not team_weights or sum(team_weights.values()) <= 0:
            raise ValueError("team_weights must have positive sum")
        total_cents = int((Decimal(str(total_usd)) * Decimal("100")).quantize(Decimal("1"), rounding=ROUND_HALF_EVEN))
        w_sum = Decimal(str(sum(team_weights.values())))
        raw_shares: list[tuple[str, int, Decimal]] = []
        allocated = 0
        for team in sorted(team_weights.keys()):
            w = Decimal(str(team_weights[team]))
            if w < 0:
                raise ValueError("Negative team weight")
            exact = (Decimal(total_cents) * w) / w_sum
            floor_c = int(exact)
            rem = exact - Decimal(floor_c)
            raw_shares.append((team, floor_c, rem))
            allocated += floor_c
        leftover = total_cents - allocated
        raw_shares.sort(key=lambda x: (-x[2], x[0]))
        cents_map = {t: c for t, c, _ in raw_shares}
        for i in range(leftover):
            cents_map[raw_shares[i][0]] += 1
        return {t: round(cents_map[t] / 100.0, 2) for t in sorted(cents_map.keys())}


class SLOBurnRateEngine:
    """Multi-window SLO burn-rate alerts with tail-sampling weight reconstruction."""

    def __init__(self, slo_target: float = 0.999) -> None:
        if not (0.9 <= slo_target < 1.0):
            raise ValueError("slo_target must be in [0.9, 1.0)")
        self.slo_target = slo_target
        self.error_budget = 1.0 - slo_target

    def reconstruct_error_rate(self, error_traces: int, sampled_ok_traces: int, baseline_sample_rate: float) -> float:
        if error_traces < 0 or sampled_ok_traces < 0 or not (0.0 < baseline_sample_rate <= 1.0):
            raise ValueError("Invalid trace counts or baseline_sample_rate")
        estimated_ok = sampled_ok_traces / baseline_sample_rate
        total = error_traces + estimated_ok
        return 0.0 if total <= 0 else error_traces / total

    def evaluate_burn(self, short_window_err_rate: float, long_window_err_rate: float) -> dict[str, Any]:
        short_burn = short_window_err_rate / self.error_budget
        long_burn = long_window_err_rate / self.error_budget
        if short_burn >= 14.4 and long_burn >= 14.4:
            severity = "PAGE_CRITICAL_FAST_BURN"
        elif short_burn >= 6.0 and long_burn >= 6.0:
            severity = "PAGE_HIGH_SLOW_BURN"
        elif short_burn >= 3.0 and long_burn >= 3.0:
            severity = "TICKET_WARNING"
        else:
            severity = "OK"
        return {
            "short_burn_rate": round(short_burn, 3),
            "long_burn_rate": round(long_burn, 3),
            "alert": severity,
        }


class TelemetryAuditChain:
    """Tamper-evident HMAC-SHA256 ledger for sampling/cardinality/FinOps governance events."""

    def __init__(self, secret_key: str) -> None:
        if len(secret_key) < 8:
            raise ValueError("secret_key must be >= 8 chars")
        self._key = secret_key.encode("utf-8")
        self.entries: list[dict[str, Any]] = []

    def _sign(self, prev_hash: str, seq: int, event_type: str, actor: str, payload: dict[str, Any], ts: int) -> str:
        canon = json.dumps(
            {"prev": prev_hash, "seq": seq, "event_type": event_type, "actor": actor, "payload": payload, "ts": ts},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._key, canon, hashlib.sha256).hexdigest()

    def append(self, event_type: str, actor: str, payload: dict[str, Any], ts: int) -> dict[str, Any]:
        prev = self.entries[-1]["hmac"] if self.entries else "0" * 64
        seq = len(self.entries) + 1
        sig = self._sign(prev, seq, event_type, actor, payload, ts)
        entry = {"seq": seq, "prev": prev, "event_type": event_type, "actor": actor, "payload": payload, "ts": ts, "hmac": sig}
        self.entries.append(entry)
        return entry

    def verify(self) -> dict[str, Any]:
        prev = "0" * 64
        for idx, e in enumerate(self.entries, 1):
            if e["seq"] != idx or e["prev"] != prev:
                return {"valid": False, "broken_seq": idx, "reason": "SEQUENCE_OR_LINK_MISMATCH"}
            expected = self._sign(e["prev"], e["seq"], e["event_type"], e["actor"], e["payload"], e["ts"])
            if not hmac.compare_digest(expected, e["hmac"]):
                return {"valid": False, "broken_seq": idx, "reason": "HMAC_MISMATCH"}
            prev = e["hmac"]
        return {"valid": True, "length": len(self.entries)}
