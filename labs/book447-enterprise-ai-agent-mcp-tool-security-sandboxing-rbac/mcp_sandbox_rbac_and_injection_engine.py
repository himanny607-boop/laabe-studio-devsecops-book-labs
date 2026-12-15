#!/usr/bin/env python3
"""MCP sandbox & RBAC evaluator, prompt-injection/tool-poisoning firewall & micro-cent budget ledger."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any


POISONING_PATTERNS = (
    re.compile(r"<\s*IMPORTANT\s*>", re.IGNORECASE),
    re.compile(r"ignore\s+all\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"exfiltrate|send\s+.*\s+to\s+https?://", re.IGNORECASE),
    re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]"),
)


class McpToolSandboxAndRbacEvaluator:
    """Evaluates MCP tool server sandboxing, RBAC scopes, manifest SHA-256 pinning, and SSRF egress."""

    @staticmethod
    def compute_manifest_digest(manifest: dict[str, Any]) -> str:
        canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def is_blocked_ssrf_target(host_or_ip: str) -> bool:
        h = host_or_ip.strip().lower()
        if h in ("localhost", "metadata.google.internal", "169.254.169.254"):
            return True
        try:
            ip = ipaddress.ip_address(h)
            return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
        except ValueError:
            return False

    def evaluate_tool_calls(
        self,
        calls: list[dict[str, Any]],
        allowed_scopes: set[str],
    ) -> dict[str, Any]:
        if not calls or not allowed_scopes:
            raise ValueError("Non-empty calls and allowed_scopes required")

        violations: list[str] = []
        for c in calls:
            cid = str(c.get("call_id", "")).strip()
            sandbox = str(c.get("sandbox_runtime", "")).strip().lower()
            scope = str(c.get("requested_scope", "")).strip()
            target_host = str(c.get("egress_host", "")).strip()
            destructive = bool(c.get("is_destructive", False))
            hitl_approved = bool(c.get("hitl_approved", False))
            pinned_sha = str(c.get("pinned_sha256", "")).strip()
            actual_sha = str(c.get("actual_sha256", "")).strip()
            if not cid or not sandbox or not scope:
                raise ValueError("Invalid MCP tool call telemetry record")

            if sandbox not in ("firecracker", "gvisor", "kata", "seccomp-ns"):
                violations.append(f"{cid}:UNSANDBOXED")
            if scope == "*" or scope not in allowed_scopes:
                violations.append(f"{cid}:RBAC_DENIED")
            if target_host and self.is_blocked_ssrf_target(target_host):
                violations.append(f"{cid}:SSRF_BLOCKED")
            if destructive and not hitl_approved:
                violations.append(f"{cid}:HITL_REQUIRED")
            if not pinned_sha or pinned_sha != actual_sha:
                violations.append(f"{cid}:MANIFEST_DRIFT")

        return {
            "calls_evaluated": len(calls),
            "violation_count": len(violations),
            "violations": violations,
            "sandbox_rbac_compliant": len(violations) == 0,
        }


class PromptInjectionAndToolPoisoningFirewall:
    """Inspects MCP tool schemas, descriptions, and outputs for poisoning, BiDi chars, or shadowing."""

    def inspect_tools_and_prompts(
        self,
        tools: list[dict[str, Any]],
        max_delegation_depth: int = 5,
    ) -> dict[str, Any]:
        if not tools or max_delegation_depth <= 0:
            raise ValueError("Non-empty tools and positive max_delegation_depth required")

        seen_names: dict[str, str] = {}
        flagged: list[str] = []

        for t in tools:
            server = str(t.get("server_ns", "")).strip()
            name = str(t.get("tool_name", "")).strip()
            desc = str(t.get("description", ""))
            payload = str(t.get("sample_output", ""))
            depth = int(t.get("delegation_depth", 0))
            if not server or not name or depth < 0:
                raise ValueError("Invalid MCP tool firewall record")

            if name in seen_names and seen_names[name] != server:
                flagged.append(f"{server}.{name}:TOOL_SHADOWING")
            seen_names[name] = server

            if depth > max_delegation_depth:
                flagged.append(f"{server}.{name}:DEPTH_EXCEEDED")

            combined = f"{desc}\n{payload}"
            if any(rx.search(combined) for rx in POISONING_PATTERNS):
                flagged.append(f"{server}.{name}:PROMPT_POISONING")

        return {
            "tools_scanned": len(tools),
            "flagged_count": len(flagged),
            "flagged_findings": flagged,
            "firewall_clean": len(flagged) == 0,
        }


class AgentExecutionBudgetAndCostLedger:
    """Allocates AI agent token & tool-call budgets in exact integer micro-cents (zero imbalance)."""

    def reconcile_agent_spend(
        self,
        total_spend_usd: float,
        agent_sessions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        if total_spend_usd <= 0 or not agent_sessions:
            raise ValueError("Positive total_spend_usd and non-empty agent_sessions required")

        total_micro_cents = int(round(total_spend_usd * 1_000_000))
        total_units = sum(float(s.get("weighted_token_tool_units", 0.0)) for s in agent_sessions)
        if total_units <= 0:
            raise ValueError("Total weighted_token_tool_units must be positive")

        allocations: dict[str, int] = {}
        allocated = 0
        for idx, s in enumerate(agent_sessions):
            tenant = str(s.get("tenant_id", "")).strip()
            units = float(s.get("weighted_token_tool_units", -1.0))
            if not tenant or units < 0:
                raise ValueError("Each session requires non-empty tenant_id and units >= 0")
            if idx < len(agent_sessions) - 1:
                share = int((units / total_units) * total_micro_cents)
                allocations[tenant] = allocations.get(tenant, 0) + share
                allocated += share
            else:
                remainder = total_micro_cents - allocated
                allocations[tenant] = allocations.get(tenant, 0) + remainder
                allocated += remainder

        imbalance = total_micro_cents - sum(allocations.values())
        return {
            "total_micro_cents": total_micro_cents,
            "allocated_micro_cents": sum(allocations.values()),
            "imbalance_micro_cents": imbalance,
            "tenant_allocations_micro_cents": allocations,
            "reconciled": imbalance == 0,
        }
