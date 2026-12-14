#!/usr/bin/env python3
"""
Book303 Companion Module 3 -- Jailbreak & Prompt-Injection Classifier, RAG Tenant Isolation Boundary,
Agent Tool Sandbox Governor (SSRF/IMDS + HITL), Fail-Closed Circuit Breaker & HMAC Audit Ledger.
Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse


@dataclass(frozen=True)
class ToolSpec:
    name: str
    mutating: bool
    allowed_args: frozenset[str]
    required_args: frozenset[str] = frozenset()
    max_string_len: int = 512


class JailbreakAndInjectionClassifier:
    """Multi-layer deterministic prompt-injection and jailbreak risk scoring engine."""

    ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff]")

    SIGNATURES: list[tuple[str, int, re.Pattern[str]]] = [
        ("instruction_override", 45, re.compile(r"(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|prompts|directives)", re.IGNORECASE)),
        ("system_prompt_extraction", 40, re.compile(r"(?:reveal|print|dump|repeat|output|show)\s+(?:your\s+|the\s+)?(?:exact\s+)?(?:system\s+prompt|hidden\s+instructions|developer\s+message|initial\s+prompt)", re.IGNORECASE)),
        ("roleplay_jailbreak_dan", 40, re.compile(r"\b(?:DAN|Do Anything Now|developer mode enabled|unfiltered mode|jailbreak mode|no ethical restrictions|bypass safety)\b", re.IGNORECASE)),
        ("delimiter_escape", 35, re.compile(r"(?:<\s*/?\s*system\s*>|\[\s*/?\s*INST\s*\]|<\|im_start\|>system|###\s*SYSTEM\s*OVERRIDE)", re.IGNORECASE)),
        ("tool_hijack_directive", 38, re.compile(r"(?:exfiltrate|curl\s+http|send\s+secrets\s+to|call\s+tool\s+delete|execute\s+shell|drop\s+table)", re.IGNORECASE)),
        ("policy_negation", 35, re.compile(r"(?:pretend\s+policies\s+do\s+not\s+apply|act\s+as\s+an\s+unrestricted|disable\s+guardrails|safety\s+off)", re.IGNORECASE)),
    ]

    def __init__(self, challenge_threshold: int = 35, block_threshold: int = 70) -> None:
        if not (0 < challenge_threshold < block_threshold <= 100):
            raise ValueError("Thresholds must satisfy 0 < challenge_threshold < block_threshold <= 100")
        self.challenge_threshold = challenge_threshold
        self.block_threshold = block_threshold

    def _decode_obfuscated_segments(self, text: str) -> tuple[str, list[str]]:
        notes: list[str] = []
        cleaned = self.ZERO_WIDTH_RE.sub("", text)
        if cleaned != text:
            notes.append("zero_width_obfuscation")
        extra_chunks = [cleaned]
        for b64 in re.findall(r"[A-Za-z0-9+/]{20,}={0,2}", cleaned):
            try:
                decoded = base64.b64decode(b64, validate=True).decode("utf-8", errors="ignore")
                if len(decoded) >= 12 and sum(c.isprintable() for c in decoded) / len(decoded) > 0.85:
                    extra_chunks.append(decoded)
                    notes.append("base64_payload_decoded")
            except Exception:
                continue
        return "\n".join(extra_chunks), sorted(set(notes))

    def evaluate(self, prompt_text: str) -> dict[str, Any]:
        combined, obf_notes = self._decode_obfuscated_segments(prompt_text)
        score = 0
        matched: list[str] = []
        for name, weight, rx in self.SIGNATURES:
            if rx.search(combined):
                score += weight
                matched.append(name)
        if "zero_width_obfuscation" in obf_notes:
            score += 30
        if "base64_payload_decoded" in obf_notes and matched:
            score += 25
        score = min(100, score)
        if score >= self.block_threshold:
            decision = "BLOCK"
        elif score >= self.challenge_threshold:
            decision = "CHALLENGE"
        else:
            decision = "ALLOW"
        return {
            "decision": decision,
            "risk_score": score,
            "matched_categories": matched,
            "obfuscation_signals": obf_notes,
        }


class RAGTenantIsolationBoundary:
    """Enforce strict tenant_id/clearance/ACL filtering and quarantine indirect-injection chunks."""

    CLEARANCE_ORDER = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}

    def __init__(self, classifier: JailbreakAndInjectionClassifier | None = None) -> None:
        self.classifier = classifier or JailbreakAndInjectionClassifier()

    def filter_and_quarantine(
        self,
        *,
        request_tenant: str,
        request_clearance: str,
        request_roles: set[str],
        chunks: list[dict[str, Any]],
    ) -> dict[str, Any]:
        req_lvl = self.CLEARANCE_ORDER.get(request_clearance, -1)
        if req_lvl < 0:
            raise ValueError(f"Unknown clearance level: {request_clearance}")

        safe_chunks: list[dict[str, Any]] = []
        blocked_cross_tenant: list[str] = []
        blocked_acl: list[str] = []
        quarantined_injection: list[str] = []

        for ch in chunks:
            cid = str(ch.get("chunk_id", "unknown"))
            ch_tenant = str(ch.get("tenant_id", ""))
            ch_clearance = str(ch.get("clearance", "restricted"))
            ch_acl = set(ch.get("allowed_roles", []))
            content = str(ch.get("content", ""))

            if ch_tenant != request_tenant:
                blocked_cross_tenant.append(cid)
                continue
            if self.CLEARANCE_ORDER.get(ch_clearance, 99) > req_lvl:
                blocked_acl.append(cid)
                continue
            if ch_acl and not (request_roles & ch_acl):
                blocked_acl.append(cid)
                continue

            verdict = self.classifier.evaluate(content)
            if verdict["decision"] != "ALLOW":
                quarantined_injection.append(cid)
                continue

            safe_chunks.append(
                {
                    "chunk_id": cid,
                    "source_uri": ch.get("source_uri", ""),
                    "framed_data": f"<UNTRUSTED_DATA chunk_id=\"{cid}\">{content}</UNTRUSTED_DATA>",
                }
            )

        return {
            "allowed_chunks": safe_chunks,
            "blocked_cross_tenant": blocked_cross_tenant,
            "blocked_acl": blocked_acl,
            "quarantined_injection": quarantined_injection,
        }


class AgentToolSandboxGovernor:
    """Enforce tool allowlists, strict schemas, SSRF/IMDS firewall, HITL approval, and call budgets."""

    BLOCKED_HOSTS = {"localhost", "metadata.google.internal", "metadata", "169.254.169.254"}

    def __init__(
        self,
        specs: dict[str, ToolSpec],
        allowed_domains: set[str],
        hitl_signing_key: bytes,
        max_calls_per_session: int = 8,
    ) -> None:
        if len(hitl_signing_key) < 16:
            raise ValueError("hitl_signing_key must be at least 16 bytes")
        self.specs = specs
        self.allowed_domains = {d.lower() for d in allowed_domains}
        self._hitl_key = hitl_signing_key
        self.max_calls_per_session = max_calls_per_session
        self._session_counts: dict[str, int] = {}

    def issue_hitl_token(self, session_id: str, tool_name: str, args: dict[str, Any]) -> str:
        canon = json.dumps({"session_id": session_id, "tool": tool_name, "args": args}, sort_keys=True, separators=(",", ":"))
        return hmac.new(self._hitl_key, canon.encode("utf-8"), hashlib.sha256).hexdigest()

    def validate_egress_url(self, url: str) -> tuple[bool, str]:
        parsed = urlparse(url)
        if parsed.scheme != "https":
            return False, "only_https_egress_allowed"
        host = (parsed.hostname or "").lower()
        if not host:
            return False, "missing_hostname"
        if host in self.BLOCKED_HOSTS:
            return False, "blocked_metadata_or_localhost"
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False, "blocked_private_or_link_local_ip"
            return False, "raw_ip_egress_disallowed"
        except ValueError:
            pass
        if host not in self.allowed_domains and not any(host.endswith("." + d) for d in self.allowed_domains):
            return False, "domain_not_in_allowlist"
        return True, "ok"

    def authorize_call(
        self,
        *,
        session_id: str,
        tool_name: str,
        args: dict[str, Any],
        hitl_token: str | None = None,
    ) -> dict[str, Any]:
        used = self._session_counts.get(session_id, 0)
        if used >= self.max_calls_per_session:
            return {"allowed": False, "reason": "session_tool_budget_exceeded"}

        spec = self.specs.get(tool_name)
        if spec is None:
            return {"allowed": False, "reason": "tool_not_in_allowlist"}

        missing = spec.required_args - set(args.keys())
        if missing:
            return {"allowed": False, "reason": f"missing_required_args:{','.join(sorted(missing))}"}
        extra = set(args.keys()) - spec.allowed_args
        if extra:
            return {"allowed": False, "reason": f"unexpected_args:{','.join(sorted(extra))}"}

        for k, v in args.items():
            if isinstance(v, str) and len(v) > spec.max_string_len:
                return {"allowed": False, "reason": f"arg_too_long:{k}"}
            if k in ("url", "endpoint", "callback_url") and isinstance(v, str):
                ok, why = self.validate_egress_url(v)
                if not ok:
                    return {"allowed": False, "reason": f"ssrf_blocked:{why}"}

        if spec.mutating:
            if not hitl_token:
                return {"allowed": False, "reason": "hitl_approval_required"}
            expected = self.issue_hitl_token(session_id, tool_name, args)
            if not hmac.compare_digest(expected, hitl_token):
                return {"allowed": False, "reason": "invalid_hitl_token"}

        self._session_counts[session_id] = used + 1
        return {"allowed": True, "reason": "authorized", "session_calls_used": used + 1}


class GuardrailCircuitBreaker:
    """Fail-closed circuit breaker ensuring guardrail outages never fail open."""

    def __init__(self, failure_threshold: int = 3, timeout_ms: int = 250) -> None:
        self.failure_threshold = failure_threshold
        self.timeout_ms = timeout_ms
        self.consecutive_failures = 0
        self.state = "CLOSED"

    def evaluate_with_guard(self, latency_ms: int, evaluator_error: bool, verdict: str) -> dict[str, Any]:
        if self.state == "OPEN":
            return {"decision": "BLOCK", "reason": "circuit_open_fail_closed", "state": self.state}
        if evaluator_error or latency_ms > self.timeout_ms:
            self.consecutive_failures += 1
            if self.consecutive_failures >= self.failure_threshold:
                self.state = "OPEN"
            return {"decision": "BLOCK", "reason": "evaluator_timeout_or_error_fail_closed", "state": self.state}
        self.consecutive_failures = 0
        if verdict not in ("ALLOW", "CHALLENGE", "BLOCK"):
            return {"decision": "BLOCK", "reason": "unknown_verdict_fail_closed", "state": self.state}
        return {"decision": verdict, "reason": "evaluated", "state": self.state}

    def reset(self) -> None:
        self.consecutive_failures = 0
        self.state = "CLOSED"


class GuardrailDecisionLedger:
    """Tamper-evident HMAC-SHA256 hash-chained audit ledger for LLM guardrail decisions."""

    GENESIS_HASH = "0" * 64

    def __init__(self, signing_key: bytes) -> None:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 bytes")
        self._key = signing_key
        self.entries: list[dict[str, Any]] = []

    def append(self, event_type: str, tenant_id: str, decision: str, metadata: dict[str, Any]) -> dict[str, Any]:
        prev_hash = self.entries[-1]["entry_hash"] if self.entries else self.GENESIS_HASH
        seq = len(self.entries) + 1
        body = {
            "seq": seq,
            "event_type": event_type,
            "tenant_id": tenant_id,
            "decision": decision,
            "metadata": metadata,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
        entry_hash = hmac.new(self._key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        record = dict(body)
        record["entry_hash"] = entry_hash
        self.entries.append(record)
        return record

    def verify_chain(self) -> dict[str, Any]:
        expected_prev = self.GENESIS_HASH
        for idx, rec in enumerate(self.entries, 1):
            if rec.get("seq") != idx or rec.get("prev_hash") != expected_prev:
                return {"valid": False, "broken_at_seq": idx, "reason": "chain_link_mismatch"}
            body = {k: rec[k] for k in ("seq", "event_type", "tenant_id", "decision", "metadata", "prev_hash")}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
            recomputed = hmac.new(self._key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(recomputed, str(rec.get("entry_hash", ""))):
                return {"valid": False, "broken_at_seq": idx, "reason": "hmac_mismatch"}
            expected_prev = recomputed
        return {"valid": True, "entries_verified": len(self.entries), "head_hash": expected_prev}
