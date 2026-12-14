#!/usr/bin/env python3
"""
Book 339 Companion Lab (Lab #122) -- Budget Circuit-Breaker & HMAC-SHA256 FinOps Chargeback Ledger
Zero-dependency Python 3.11+ runtime circuit-breaker (session USD, token caps, runaway tool loops,
identical-error retry loops, subagent budget inheritance) and tamper-evident chargeback audit ledger.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Tuple


SECRET_LEAK_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
]


@dataclass
class CircuitBreakerPolicy:
    max_session_usd: float = 3.50
    max_session_tokens: int = 300000
    max_consecutive_tool_calls: int = 20
    max_identical_error_retries: int = 3
    warning_ratio: float = 0.80
    max_concurrent_subagents: int = 4


@dataclass(frozen=True)
class BreakerDecision:
    state: str          # CLOSED | WARN | OPEN
    allowed: bool
    reason: str
    spend_usd: float
    total_tokens: int
    utilization_ratio: float


class AgentBudgetCircuitBreaker:
    """Fail-closed FinOps budget and runaway tool-loop circuit-breaker for coding agents."""

    def __init__(self, policy: CircuitBreakerPolicy, session_id: str) -> None:
        if policy.max_session_usd <= 0 or policy.max_session_tokens <= 0:
            raise ValueError("Budget limits must be positive")
        self.policy = policy
        self.session_id = session_id
        self.spend_usd: float = 0.0
        self.total_tokens: int = 0
        self.consecutive_tool_calls: int = 0
        self.last_error_sig: Optional[str] = None
        self.identical_error_count: int = 0
        self.active_subagents: int = 0
        self.state: str = "CLOSED"
        self.trip_reason: str = ""

    def remaining_usd(self) -> float:
        return max(0.0, round(self.policy.max_session_usd - self.spend_usd, 6))

    def remaining_tokens(self) -> int:
        return max(0, self.policy.max_session_tokens - self.total_tokens)

    def spawn_subagent(self, share_ratio: float = 0.25) -> "AgentBudgetCircuitBreaker":
        if self.state == "OPEN":
            raise RuntimeError(f"Cannot spawn subagent while parent circuit is OPEN: {self.trip_reason}")
        if self.active_subagents >= self.policy.max_concurrent_subagents:
            self.state = "OPEN"
            self.trip_reason = "subagent_concurrency_exceeded"
            raise RuntimeError("Subagent concurrency cap exceeded")
        if not (0.05 <= share_ratio <= 0.50):
            raise ValueError("share_ratio must be in [0.05, 0.50]")
        child_usd = max(0.01, round(self.remaining_usd() * share_ratio, 6))
        child_tok = max(1000, int(self.remaining_tokens() * share_ratio))
        self.active_subagents += 1
        child_policy = CircuitBreakerPolicy(
            max_session_usd=min(child_usd, self.remaining_usd() or 0.01),
            max_session_tokens=min(child_tok, self.remaining_tokens() or 1000),
            max_consecutive_tool_calls=max(5, self.policy.max_consecutive_tool_calls // 2),
            max_identical_error_retries=self.policy.max_identical_error_retries,
            warning_ratio=self.policy.warning_ratio,
            max_concurrent_subagents=0,
        )
        return AgentBudgetCircuitBreaker(child_policy, session_id=f"{self.session_id}:sub{self.active_subagents}")

    def release_subagent(self, child_spend_usd: float, child_tokens: int) -> BreakerDecision:
        self.active_subagents = max(0, self.active_subagents - 1)
        return self.record_turn(usd_delta=child_spend_usd, tokens_delta=child_tokens, is_tool_call=False)

    def record_turn(
        self,
        usd_delta: float,
        tokens_delta: int,
        is_tool_call: bool = False,
        error_signature: Optional[str] = None,
    ) -> BreakerDecision:
        if usd_delta < 0 or tokens_delta < 0:
            raise ValueError("Usage deltas must be non-negative")
        if self.state == "OPEN":
            return BreakerDecision(
                state="OPEN",
                allowed=False,
                reason=self.trip_reason or "already_open",
                spend_usd=round(self.spend_usd, 6),
                total_tokens=self.total_tokens,
                utilization_ratio=round(self.spend_usd / self.policy.max_session_usd, 4),
            )

        self.spend_usd = round(self.spend_usd + usd_delta, 6)
        self.total_tokens += tokens_delta

        if is_tool_call:
            self.consecutive_tool_calls += 1
        else:
            self.consecutive_tool_calls = 0

        if error_signature:
            if error_signature == self.last_error_sig:
                self.identical_error_count += 1
            else:
                self.last_error_sig = error_signature
                self.identical_error_count = 1
        else:
            self.last_error_sig = None
            self.identical_error_count = 0

        usd_ratio = self.spend_usd / self.policy.max_session_usd
        tok_ratio = self.total_tokens / self.policy.max_session_tokens
        util = round(max(usd_ratio, tok_ratio), 4)

        if self.spend_usd > self.policy.max_session_usd:
            self.state = "OPEN"
            self.trip_reason = "session_usd_cap_exceeded"
        elif self.total_tokens > self.policy.max_session_tokens:
            self.state = "OPEN"
            self.trip_reason = "session_token_cap_exceeded"
        elif self.consecutive_tool_calls > self.policy.max_consecutive_tool_calls:
            self.state = "OPEN"
            self.trip_reason = "runaway_tool_call_loop"
        elif self.identical_error_count > self.policy.max_identical_error_retries:
            self.state = "OPEN"
            self.trip_reason = "identical_error_retry_loop"
        elif util >= self.policy.warning_ratio:
            self.state = "WARN"
            self.trip_reason = "budget_warning_threshold"
        else:
            self.state = "CLOSED"
            self.trip_reason = "ok"

        return BreakerDecision(
            state=self.state,
            allowed=(self.state != "OPEN"),
            reason=self.trip_reason,
            spend_usd=self.spend_usd,
            total_tokens=self.total_tokens,
            utilization_ratio=util,
        )


@dataclass
class ChargebackEntry:
    seq: int
    timestamp_utc: str
    session_id: str
    tenant_id: str
    team_id: str
    repo_slug: str
    cost_center: str
    tier_name: str
    prompt_sha256: str
    spend_usd: float
    tokens_total: int
    cache_hit_ratio: float
    prev_hash: str
    entry_hmac: str


class FinOpsChargebackLedger:
    """Tamper-evident HMAC-SHA256 chargeback audit ledger with zero-secret telemetry enforcement."""

    GENESIS_HASH = "0" * 64

    def __init__(self, hmac_key: bytes) -> None:
        if not hmac_key or len(hmac_key) < 16:
            raise ValueError("hmac_key must be at least 16 bytes")
        self._key = hmac_key
        self._entries: List[ChargebackEntry] = []

    @staticmethod
    def contains_secret_leak(text: str) -> bool:
        return any(p.search(text) for p in SECRET_LEAK_PATTERNS)

    def _compute_hmac(self, payload: Dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._key, canonical, hashlib.sha256).hexdigest()

    def append(
        self,
        timestamp_utc: str,
        session_id: str,
        tenant_id: str,
        team_id: str,
        repo_slug: str,
        cost_center: str,
        tier_name: str,
        prompt_sha256: str,
        spend_usd: float,
        tokens_total: int,
        cache_hit_ratio: float,
    ) -> ChargebackEntry:
        fields = [timestamp_utc, session_id, tenant_id, team_id, repo_slug, cost_center, tier_name, prompt_sha256]
        if any(not str(v).strip() for v in fields):
            raise ValueError("All chargeback attribution fields must be non-empty")
        if any(self.contains_secret_leak(str(v)) for v in fields):
            raise ValueError("Secret/API key pattern detected in chargeback metadata; rejected fail-closed")
        if len(prompt_sha256) != 64 or not re.fullmatch(r"[0-9a-f]{64}", prompt_sha256):
            raise ValueError("prompt_sha256 must be a 64-char lowercase hex SHA-256 digest")

        seq = len(self._entries) + 1
        prev_hash = self._entries[-1].entry_hmac if self._entries else self.GENESIS_HASH
        core = {
            "seq": seq,
            "timestamp_utc": timestamp_utc,
            "session_id": session_id,
            "tenant_id": tenant_id,
            "team_id": team_id,
            "repo_slug": repo_slug,
            "cost_center": cost_center,
            "tier_name": tier_name,
            "prompt_sha256": prompt_sha256,
            "spend_usd": round(spend_usd, 6),
            "tokens_total": int(tokens_total),
            "cache_hit_ratio": round(cache_hit_ratio, 4),
            "prev_hash": prev_hash,
        }
        sig = self._compute_hmac(core)
        entry = ChargebackEntry(**core, entry_hmac=sig)
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> Tuple[bool, str]:
        prev = self.GENESIS_HASH
        for idx, entry in enumerate(self._entries, start=1):
            if entry.seq != idx:
                return False, f"Sequence mismatch at index {idx}: got {entry.seq}"
            if entry.prev_hash != prev:
                return False, f"Broken hash chain at seq={entry.seq}"
            d = asdict(entry)
            actual_hmac = d.pop("entry_hmac")
            expected = self._compute_hmac(d)
            if not hmac.compare_digest(actual_hmac, expected):
                return False, f"HMAC tamper detected at seq={entry.seq}"
            prev = actual_hmac
        return True, f"VERIFIED:{len(self._entries)}"

    def rollup_by_cost_center(self) -> Dict[str, float]:
        totals: Dict[str, float] = {}
        for e in self._entries:
            totals[e.cost_center] = round(totals.get(e.cost_center, 0.0) + e.spend_usd, 6)
        return totals

    def entries(self) -> List[ChargebackEntry]:
        return list(self._entries)
