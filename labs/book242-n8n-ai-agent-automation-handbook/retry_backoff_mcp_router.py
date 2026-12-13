#!/usr/bin/env python3
"""
n8n Exponential Backoff Retry Engine, Dead-Letter Queue (DLQ) & MCP Router Policy Validator (Book 242).
Zero-dependency Python 3.11+ reliability and AI tool-routing control plane.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

RETRYABLE_HTTP_CODES = frozenset({408, 425, 429, 500, 502, 503, 504})
NON_RETRYABLE_HTTP_CODES = frozenset({400, 401, 403, 404, 405, 422})


@dataclass(frozen=True)
class RetryDecision:
    should_retry: bool
    delay_seconds: float
    send_to_dlq: bool
    reason: str


@dataclass
class DLQRecord:
    job_id: str
    workflow_name: str
    status_code: int
    attempts: int
    error_message: str
    payload_sha256: str


class ExponentialBackoffRetryEngine:
    """Deterministic jittered exponential backoff classifier and Dead-Letter Queue manager."""

    def __init__(
        self,
        base_delay_sec: float = 2.0,
        max_delay_sec: float = 120.0,
        max_attempts: int = 5,
    ):
        if base_delay_sec <= 0 or max_delay_sec < base_delay_sec or max_attempts < 1:
            raise ValueError("Invalid backoff configuration")
        self.base_delay_sec = base_delay_sec
        self.max_delay_sec = max_delay_sec
        self.max_attempts = max_attempts
        self.dlq: list[DLQRecord] = []

    def compute_delay(self, attempt: int, job_id: str, retry_after_sec: float | None = None) -> float:
        raw = min(self.max_delay_sec, self.base_delay_sec * (2 ** max(0, attempt - 1)))
        # Deterministic decorrelated jitter in [0.0, 0.25 * raw] derived from SHA-256(job_id, attempt)
        h = int(hashlib.sha256(f"{job_id}:{attempt}".encode("utf-8")).hexdigest()[:8], 16)
        jitter = (h / 0xFFFFFFFF) * (raw * 0.25)
        delay = min(self.max_delay_sec, raw + jitter)
        if retry_after_sec is not None and retry_after_sec > 0:
            delay = min(self.max_delay_sec, max(delay, retry_after_sec))
        return round(delay, 3)

    def evaluate_failure(
        self,
        job_id: str,
        workflow_name: str,
        status_code: int,
        attempt: int,
        payload_text: str,
        error_message: str = "",
        retry_after_sec: float | None = None,
    ) -> RetryDecision:
        payload_hash = hashlib.sha256(payload_text.encode("utf-8")).hexdigest()

        if status_code in NON_RETRYABLE_HTTP_CODES:
            self.dlq.append(DLQRecord(job_id, workflow_name, status_code, attempt, error_message or f"HTTP {status_code}", payload_hash))
            return RetryDecision(False, 0.0, True, f"Permanent client error HTTP {status_code}; routed directly to DLQ")

        if status_code not in RETRYABLE_HTTP_CODES:
            self.dlq.append(DLQRecord(job_id, workflow_name, status_code, attempt, error_message or f"Unhandled HTTP {status_code}", payload_hash))
            return RetryDecision(False, 0.0, True, f"Unclassified HTTP {status_code}; routed to DLQ")

        if attempt >= self.max_attempts:
            self.dlq.append(DLQRecord(job_id, workflow_name, status_code, attempt, error_message or "Max retries exhausted", payload_hash))
            return RetryDecision(False, 0.0, True, f"Max attempts ({self.max_attempts}) exhausted; routed to DLQ")

        delay = self.compute_delay(attempt, job_id, retry_after_sec)
        return RetryDecision(True, delay, False, f"Transient HTTP {status_code}; retry attempt {attempt + 1} in {delay}s")


@dataclass(frozen=True)
class MCPRouteRule:
    route_id: str
    intent_prefix: str
    target_server: str
    tool_name: str
    allowed_roles: frozenset[str]
    requires_human_approval: bool = False
    max_rpm: int = 60


@dataclass(frozen=True)
class RouteDecision:
    allowed: bool
    action: str  # "dispatch" | "approval_required" | "deny" | "failover"
    target_server: str
    tool_name: str
    reason: str


class N8nMCPRouter:
    """Deterministic MCP tool router with RBAC, human-in-the-loop write gates, and provider failover."""

    def __init__(self, routes: list[MCPRouteRule], fallback_server: str = "local-ollama-mcp"):
        self.routes = list(routes)
        self.fallback_server = fallback_server
        self.unhealthy_servers: set[str] = set()
        self.call_counts: dict[str, int] = {}

    def mark_server_health(self, server_name: str, healthy: bool) -> None:
        if healthy:
            self.unhealthy_servers.discard(server_name)
        else:
            self.unhealthy_servers.add(server_name)

    def route(
        self,
        intent: str,
        caller_role: str,
        human_approved: bool = False,
        allow_failover: bool = True,
    ) -> RouteDecision:
        clean_intent = intent.strip().lower()
        matched: MCPRouteRule | None = None
        for r in self.routes:
            if clean_intent == r.intent_prefix or clean_intent.startswith(r.intent_prefix + "."):
                matched = r
                break

        if matched is None:
            return RouteDecision(False, "deny", "", "", f"No allowlisted MCP route matches intent '{intent}'")

        if caller_role not in matched.allowed_roles:
            return RouteDecision(
                False,
                "deny",
                matched.target_server,
                matched.tool_name,
                f"Role '{caller_role}' lacks RBAC permission for route '{matched.route_id}'",
            )

        current_rpm = self.call_counts.get(matched.route_id, 0) + 1
        if current_rpm > matched.max_rpm:
            return RouteDecision(
                False,
                "deny",
                matched.target_server,
                matched.tool_name,
                f"Rate limit exceeded ({current_rpm} > {matched.max_rpm} rpm) for '{matched.route_id}'",
            )

        if matched.requires_human_approval and not human_approved:
            return RouteDecision(
                False,
                "approval_required",
                matched.target_server,
                matched.tool_name,
                f"Human-in-the-loop Slack/UI approval required before executing '{matched.tool_name}'",
            )

        self.call_counts[matched.route_id] = current_rpm

        if matched.target_server in self.unhealthy_servers:
            if allow_failover:
                return RouteDecision(
                    True,
                    "failover",
                    self.fallback_server,
                    matched.tool_name,
                    f"Primary server '{matched.target_server}' circuit open; failed over to '{self.fallback_server}'",
                )
            return RouteDecision(
                False,
                "deny",
                matched.target_server,
                matched.tool_name,
                f"Primary server '{matched.target_server}' unhealthy and failover disabled",
            )

        return RouteDecision(True, "dispatch", matched.target_server, matched.tool_name, "Dispatched via MCP route")
