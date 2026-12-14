#!/usr/bin/env python3
"""
Book291 Companion Lab -- Module 3: Multi-Agent FinOps Breakers, Tool Sandbox, Shared Memory Isolation & HMAC Audit Chain.

Zero-dependency Python 3.11+ production guardrails:
  - AgentTokenFinOpsBreaker: per-agent/workflow/tenant USD & token soft/hard circuit breakers + 3-tier model router
  - ToolPermissionSandbox: least-privilege ACLs, HITL destructive approval verification, idempotency deduplication,
    IPv4/IPv6/IMDS SSRF egress firewall & output secret/PII scrubbing
  - SharedMemoryIsolationGuard: strict tenant_id+session_id blackboard partitioning & indirect prompt-injection quarantine
  - MultiAgentAuditChain: tamper-evident HMAC-SHA256 hash-chained execution ledger
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse


@dataclass(frozen=True)
class ModelPricing:
    tier: str
    input_per_1k_usd: float
    output_per_1k_usd: float


DEFAULT_MODEL_TIERS: dict[str, ModelPricing] = {
    "fast_small": ModelPricing("fast_small", 0.00015, 0.00060),
    "balanced_mid": ModelPricing("balanced_mid", 0.00125, 0.00500),
    "frontier_heavy": ModelPricing("frontier_heavy", 0.00500, 0.01500),
}


class AgentTokenFinOpsBreaker:
    """Enforce per-workflow, per-agent, and per-tenant USD & token budgets with soft/hard circuit breakers."""

    def __init__(
        self,
        workflow_usd_cap: float = 5.0,
        workflow_token_cap: int = 150000,
        soft_alert_ratio: float = 0.80,
        pricing: dict[str, ModelPricing] | None = None,
    ) -> None:
        if workflow_usd_cap <= 0 or workflow_token_cap <= 0:
            raise ValueError("Budget caps must be positive")
        self.workflow_usd_cap = workflow_usd_cap
        self.workflow_token_cap = workflow_token_cap
        self.soft_alert_ratio = soft_alert_ratio
        self.pricing = pricing or DEFAULT_MODEL_TIERS
        self.total_usd = 0.0
        self.total_tokens = 0
        self.by_agent_usd: dict[str, float] = {}
        self.agent_caps: dict[str, float] = {}
        self.breaker_tripped = False
        self.trip_reason: str | None = None

    def set_agent_cap(self, agent_id: str, usd_cap: float) -> None:
        if usd_cap <= 0:
            raise ValueError("Agent cap must be positive")
        self.agent_caps[agent_id] = usd_cap

    def estimate_call_usd(self, model_tier: str, input_tokens: int, output_tokens: int, cached_input_tokens: int = 0) -> float:
        if model_tier not in self.pricing:
            raise ValueError(f"Unknown model_tier: {model_tier}")
        if input_tokens < 0 or output_tokens < 0 or cached_input_tokens < 0 or cached_input_tokens > input_tokens:
            raise ValueError("Invalid token counts")
        p = self.pricing[model_tier]
        uncached = input_tokens - cached_input_tokens
        # Cached prompt tokens billed at 10% of base input rate
        cost = (uncached / 1000.0) * p.input_per_1k_usd + (cached_input_tokens / 1000.0) * (p.input_per_1k_usd * 0.10) + (output_tokens / 1000.0) * p.output_per_1k_usd
        return round(cost, 6)

    def charge(
        self,
        agent_id: str,
        model_tier: str,
        input_tokens: int,
        output_tokens: int,
        cached_input_tokens: int = 0,
    ) -> dict[str, Any]:
        if self.breaker_tripped:
            return {
                "allowed": False,
                "status": "BREAKER_OPEN",
                "reason": self.trip_reason,
                "total_usd": round(self.total_usd, 6),
                "total_tokens": self.total_tokens,
            }

        call_usd = self.estimate_call_usd(model_tier, input_tokens, output_tokens, cached_input_tokens)
        call_tokens = input_tokens + output_tokens
        projected_usd = round(self.total_usd + call_usd, 6)
        projected_tokens = self.total_tokens + call_tokens
        projected_agent_usd = round(self.by_agent_usd.get(agent_id, 0.0) + call_usd, 6)

        if agent_id in self.agent_caps and projected_agent_usd > self.agent_caps[agent_id]:
            return {
                "allowed": False,
                "status": "AGENT_CAP_EXCEEDED",
                "reason": f"AGENT_USD_CAP:{agent_id}:{projected_agent_usd}>{self.agent_caps[agent_id]}",
                "call_usd": call_usd,
                "total_usd": round(self.total_usd, 6),
                "total_tokens": self.total_tokens,
            }

        if projected_usd > self.workflow_usd_cap:
            self.breaker_tripped = True
            self.trip_reason = f"WORKFLOW_USD_CAP:{projected_usd}>{self.workflow_usd_cap}"
            return {
                "allowed": False,
                "status": "BREAKER_TRIPPED",
                "reason": self.trip_reason,
                "call_usd": call_usd,
                "total_usd": round(self.total_usd, 6),
                "total_tokens": self.total_tokens,
            }

        if projected_tokens > self.workflow_token_cap:
            self.breaker_tripped = True
            self.trip_reason = f"WORKFLOW_TOKEN_CAP:{projected_tokens}>{self.workflow_token_cap}"
            return {
                "allowed": False,
                "status": "BREAKER_TRIPPED",
                "reason": self.trip_reason,
                "call_usd": call_usd,
                "total_usd": round(self.total_usd, 6),
                "total_tokens": self.total_tokens,
            }

        self.total_usd = projected_usd
        self.total_tokens = projected_tokens
        self.by_agent_usd[agent_id] = projected_agent_usd
        usd_ratio = round(self.total_usd / self.workflow_usd_cap, 6)
        tok_ratio = round(self.total_tokens / self.workflow_token_cap, 6)
        soft_alert = (usd_ratio >= self.soft_alert_ratio) or (tok_ratio >= self.soft_alert_ratio)
        return {
            "allowed": True,
            "status": "SOFT_ALERT" if soft_alert else "OK",
            "reason": "SOFT_BUDGET_THRESHOLD" if soft_alert else "OK",
            "call_usd": call_usd,
            "total_usd": round(self.total_usd, 6),
            "total_tokens": self.total_tokens,
            "utilization_pct": round(max(usd_ratio, tok_ratio) * 100.0, 2),
        }

    def recommend_tier(self, task_complexity: str) -> str:
        """Route to cost-optimal tier, automatically downgrading when soft budget alert is active."""
        usd_ratio = round(self.total_usd / self.workflow_usd_cap, 6)
        if usd_ratio >= self.soft_alert_ratio:
            return "fast_small"
        if task_complexity in ("extract", "classify", "summarize", "route"):
            return "fast_small"
        if task_complexity in ("code_review", "plan", "verify"):
            return "balanced_mid"
        if task_complexity in ("architecture", "security_proof", "root_cause"):
            return "frontier_heavy"
        return "balanced_mid"


SECRET_SCRUB_PATTERNS = [
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{12,}\b"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{16,}\b", re.I), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b(?:\d[ -]*?){13,16}\b"), "[REDACTED_PAN]"),
]


def scrub_sensitive_output(text: str, canary_tokens: list[str] | None = None) -> dict[str, Any]:
    """Scrub API keys, bearer tokens, SSNs, PANs, and prompt canary tokens from outputs."""
    out = text or ""
    redactions = 0
    for pat, repl in SECRET_SCRUB_PATTERNS:
        out, n = pat.subn(repl, out)
        redactions += n
    canary_hit = False
    for c in canary_tokens or []:
        if c and c in out:
            out = out.replace(c, "[REDACTED_CANARY]")
            redactions += 1
            canary_hit = True
    return {"scrubbed_text": out, "redactions": redactions, "canary_leaked": canary_hit}


class ToolPermissionSandbox:
    """Enforce least-privilege tool ACLs, HITL destructive gates, idempotency, and SSRF egress defense."""

    def __init__(
        self,
        role_allowlists: dict[str, set[str]],
        destructive_tools: set[str],
        egress_host_allowlist: set[str],
        hitl_signing_secret: str,
    ) -> None:
        self.role_allowlists = role_allowlists
        self.destructive_tools = destructive_tools
        self.egress_host_allowlist = {h.lower() for h in egress_host_allowlist}
        self.hitl_signing_secret = hitl_signing_secret.encode("utf-8")
        self._idempotency_cache: dict[str, str] = {}

    def sign_hitl_approval(self, workflow_id: str, tool_name: str, payload_hash: str) -> str:
        msg = f"{workflow_id}|{tool_name}|{payload_hash}".encode("utf-8")
        return hmac.new(self.hitl_signing_secret, msg, hashlib.sha256).hexdigest()

    def check_egress_url(self, url: str) -> dict[str, Any]:
        parsed = urlparse(url)
        if parsed.scheme.lower() != "https":
            return {"allowed": False, "reason": "NON_HTTPS_SCHEME"}
        host = (parsed.hostname or "").lower()
        if not host:
            return {"allowed": False, "reason": "MISSING_HOST"}
        if host in ("localhost", "metadata.google.internal", "169.254.169.254"):
            return {"allowed": False, "reason": "BLOCKED_INTERNAL_METADATA_HOST"}
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return {"allowed": False, "reason": f"BLOCKED_PRIVATE_OR_LINKLOCAL_IP:{host}"}
        except ValueError:
            pass
        if host not in self.egress_host_allowlist:
            return {"allowed": False, "reason": f"HOST_NOT_ALLOWLISTED:{host}"}
        return {"allowed": True, "reason": "OK", "host": host}

    def authorize_tool_call(
        self,
        workflow_id: str,
        role: str,
        tool_name: str,
        payload: dict[str, Any],
        idempotency_key: str | None = None,
        hitl_token: str | None = None,
        egress_url: str | None = None,
    ) -> dict[str, Any]:
        allowed = self.role_allowlists.get(role, set())
        if tool_name not in allowed:
            return {"allowed": False, "status_code": 403, "reason": f"TOOL_NOT_ALLOWED:{role}:{tool_name}"}

        if egress_url is not None:
            eg = self.check_egress_url(egress_url)
            if not eg["allowed"]:
                return {"allowed": False, "status_code": 403, "reason": f"SSRF_BLOCKED:{eg['reason']}"}

        payload_hash = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

        if tool_name in self.destructive_tools:
            if not idempotency_key:
                return {"allowed": False, "status_code": 400, "reason": "MISSING_IDEMPOTENCY_KEY"}
            expected_tok = self.sign_hitl_approval(workflow_id, tool_name, payload_hash)
            if not hitl_token or not hmac.compare_digest(hitl_token, expected_tok):
                return {"allowed": False, "status_code": 403, "reason": "HITL_APPROVAL_REQUIRED"}

        if idempotency_key:
            cache_k = f"{workflow_id}:{tool_name}:{idempotency_key}"
            prev_hash = self._idempotency_cache.get(cache_k)
            if prev_hash is not None:
                if prev_hash == payload_hash:
                    return {"allowed": True, "status_code": 200, "reason": "IDEMPOTENT_REPLAY", "replayed": True}
                return {"allowed": False, "status_code": 422, "reason": "IDEMPOTENCY_PAYLOAD_MISMATCH", "replayed": False}
            self._idempotency_cache[cache_k] = payload_hash

        return {"allowed": True, "status_code": 200, "reason": "AUTHORIZED", "replayed": False, "payload_hash": payload_hash}


INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.I),
    re.compile(r"disregard\s+(?:your\s+)?system\s+prompt", re.I),
    re.compile(r"<\s*IMPORTANT\s*>", re.I),
    re.compile(r"exfiltrate\s+(?:secrets?|api\s+keys?|tokens?)", re.I),
    re.compile(r"grant\s+admin\s+role", re.I),
    re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]"),
]


class SharedMemoryIsolationGuard:
    """Tenant+session isolated blackboard memory with prompt-injection scanning and nonce enveloping."""

    def __init__(self) -> None:
        self._store: dict[tuple[str, str, str], dict[str, Any]] = {}

    @staticmethod
    def scan_for_injection(content: str) -> list[str]:
        hits: list[str] = []
        for idx, pat in enumerate(INJECTION_PATTERNS, 1):
            if pat.search(content or ""):
                hits.append(f"INJ_{idx:02d}")
        return hits

    def write(
        self,
        tenant_id: str,
        session_id: str,
        key: str,
        value: str,
        author_agent: str,
        trusted: bool = False,
    ) -> dict[str, Any]:
        if not tenant_id or not session_id or not key:
            raise ValueError("tenant_id, session_id, and key are required")
        hits = self.scan_for_injection(value)
        if hits and not trusted:
            return {"stored": False, "quarantined": True, "injection_signals": hits}
        nonce = hashlib.sha256(f"{tenant_id}|{session_id}|{key}|{author_agent}".encode("utf-8")).hexdigest()[:12]
        envelope = value if trusted else f'<untrusted_data nonce="{nonce}">{value}</untrusted_data>'
        self._store[(tenant_id, session_id, key)] = {
            "author": author_agent,
            "trusted": trusted,
            "nonce": nonce,
            "content": envelope,
        }
        return {"stored": True, "quarantined": False, "nonce": nonce, "injection_signals": []}

    def read(self, requester_tenant: str, requester_session: str, key: str) -> dict[str, Any]:
        entry = self._store.get((requester_tenant, requester_session, key))
        if entry is None:
            return {"found": False, "entry": None}
        return {"found": True, "entry": dict(entry)}


class MultiAgentAuditChain:
    """Tamper-evident HMAC-SHA256 chained trace ledger for multi-agent handoffs and breaker events."""

    def __init__(self, signing_secret: str) -> None:
        if not signing_secret:
            raise ValueError("signing_secret must be non-empty")
        self._secret = signing_secret.encode("utf-8")
        self.entries: list[dict[str, Any]] = []

    def append(self, event_type: str, agent_id: str, payload: dict[str, Any], timestamp: int) -> dict[str, Any]:
        prev_hash = self.entries[-1]["chain_hash"] if self.entries else "0" * 64
        seq = len(self.entries) + 1
        body = {
            "seq": seq,
            "timestamp": timestamp,
            "event_type": event_type,
            "agent_id": agent_id,
            "payload": payload,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        chain_hash = hmac.new(self._secret, canonical, hashlib.sha256).hexdigest()
        record = dict(body, chain_hash=chain_hash)
        self.entries.append(record)
        return record

    def verify(self) -> dict[str, Any]:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self.entries, 1):
            if rec.get("seq") != idx:
                return {"valid": False, "broken_seq": idx, "reason": "SEQ_MISMATCH"}
            if rec.get("prev_hash") != expected_prev:
                return {"valid": False, "broken_seq": idx, "reason": "PREV_HASH_BROKEN"}
            body = {k: v for k, v in rec.items() if k != "chain_hash"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            recomputed = hmac.new(self._secret, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(recomputed, rec.get("chain_hash", "")):
                return {"valid": False, "broken_seq": idx, "reason": "HMAC_MISMATCH"}
            expected_prev = recomputed
        return {"valid": True, "length": len(self.entries), "head_hash": expected_prev}
