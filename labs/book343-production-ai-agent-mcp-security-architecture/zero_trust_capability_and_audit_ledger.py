#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 343 Companion Lab (Lab #124) -- Module 3:
Zero-Trust Capability Token Broker, Tool-Call Circuit Breaker &
Tamper-Evident HMAC-SHA256 Audit Ledger (Pure Python 3.11+ stdlib).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

LEAK_PATTERNS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{16,}\b"),
]


@dataclass(frozen=True)
class CapabilityToken:
    token_id: str
    tenant_id: str
    session_id: str
    audience: str
    scopes: Tuple[str, ...]
    issued_at: int
    expires_at: int
    nonce: str
    signature: str


class CapabilityTokenBroker:
    """Issues and verifies short-lived HMAC-SHA256 least-privilege MCP capability tokens."""

    def __init__(self, signing_key: bytes, max_ttl_seconds: int = 900) -> None:
        if len(signing_key) < 16:
            raise ValueError("signing_key must be at least 16 bytes")
        self._key = signing_key
        self.max_ttl_seconds = max_ttl_seconds
        self._consumed_nonces: set[str] = set()
        self._revoked_tokens: set[str] = set()

    def _sign_fields(
        self,
        token_id: str,
        tenant_id: str,
        session_id: str,
        audience: str,
        scopes: Tuple[str, ...],
        issued_at: int,
        expires_at: int,
        nonce: str,
    ) -> str:
        payload = json.dumps(
            {
                "token_id": token_id,
                "tenant_id": tenant_id,
                "session_id": session_id,
                "audience": audience,
                "scopes": list(scopes),
                "issued_at": issued_at,
                "expires_at": expires_at,
                "nonce": nonce,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._key, payload, hashlib.sha256).hexdigest()

    def issue(
        self,
        token_id: str,
        tenant_id: str,
        session_id: str,
        audience: str,
        scopes: Sequence[str],
        now_ts: int,
        ttl_seconds: int = 300,
        nonce: str = "n1",
    ) -> CapabilityToken:
        if ttl_seconds <= 0 or ttl_seconds > self.max_ttl_seconds:
            raise ValueError(f"ttl_seconds must be within 1..{self.max_ttl_seconds}")
        clean_scopes = tuple(sorted(set(s.strip() for s in scopes if s.strip())))
        if not clean_scopes or any("*" in s or s.lower() in {"admin", "root", "all"} for s in clean_scopes):
            raise ValueError("wildcard or privileged catch-all scopes forbidden")
        exp = now_ts + ttl_seconds
        sig = self._sign_fields(token_id, tenant_id, session_id, audience, clean_scopes, now_ts, exp, nonce)
        return CapabilityToken(
            token_id=token_id,
            tenant_id=tenant_id,
            session_id=session_id,
            audience=audience,
            scopes=clean_scopes,
            issued_at=now_ts,
            expires_at=exp,
            nonce=nonce,
            signature=sig,
        )

    def revoke(self, token_id: str) -> None:
        self._revoked_tokens.add(token_id)

    def verify(
        self,
        token: CapabilityToken,
        expected_tenant: str,
        expected_session: str,
        expected_audience: str,
        required_scope: str,
        now_ts: int,
        single_use: bool = False,
    ) -> Tuple[bool, str]:
        if token.token_id in self._revoked_tokens:
            return False, "DENY: token revoked"
        if now_ts < token.issued_at or now_ts > token.expires_at:
            return False, "DENY: token expired or not yet valid"
        if token.tenant_id != expected_tenant:
            return False, "DENY: tenant mismatch"
        if token.session_id != expected_session:
            return False, "DENY: session mismatch"
        if token.audience != expected_audience:
            return False, "DENY: audience mismatch"
        if required_scope not in token.scopes:
            return False, f"DENY: missing required scope '{required_scope}'"
        expected_sig = self._sign_fields(
            token.token_id,
            token.tenant_id,
            token.session_id,
            token.audience,
            token.scopes,
            token.issued_at,
            token.expires_at,
            token.nonce,
        )
        if not hmac.compare_digest(token.signature, expected_sig):
            return False, "DENY: invalid HMAC signature"
        if single_use:
            nonce_key = f"{token.token_id}:{token.nonce}"
            if nonce_key in self._consumed_nonces:
                return False, "DENY: replay nonce already consumed"
            self._consumed_nonces.add(nonce_key)
        return True, "ALLOW"


class AgentToolCircuitBreaker:
    """Enforces per-turn tool-call limits, max delegation depth, and HITL approvals."""

    HIGH_RISK_LEVELS = {"write", "delete", "shell", "payment", "admin"}

    def __init__(self, max_calls_per_turn: int = 12, max_depth: int = 3, hitl_ttl: int = 300) -> None:
        self.max_calls_per_turn = max_calls_per_turn
        self.max_depth = max_depth
        self.hitl_ttl = hitl_ttl
        self.turn_calls: int = 0
        self.state: str = "CLOSED"  # CLOSED | OPEN

    def reset_turn(self) -> None:
        self.turn_calls = 0
        self.state = "CLOSED"

    def authorize_call(
        self,
        qualified_tool: str,
        risk_level: str,
        delegation_depth: int,
        hitl_approved_at: Optional[int],
        now_ts: int,
    ) -> Tuple[bool, str]:
        if self.state == "OPEN":
            return False, f"DENY: circuit breaker OPEN for {qualified_tool}"
        if delegation_depth < 1 or delegation_depth > self.max_depth:
            self.state = "OPEN"
            return False, f"DENY: delegation depth {delegation_depth} exceeds max {self.max_depth}"
        if self.turn_calls >= self.max_calls_per_turn:
            self.state = "OPEN"
            return False, f"DENY: per-turn call ceiling ({self.max_calls_per_turn}) reached"
        if risk_level.lower() in self.HIGH_RISK_LEVELS:
            if hitl_approved_at is None:
                return False, f"DENY: HITL approval required for high-risk tool {qualified_tool}"
            age = now_ts - hitl_approved_at
            if age < 0 or age > self.hitl_ttl:
                return False, f"DENY: HITL approval expired (age={age}s > {self.hitl_ttl}s)"
        self.turn_calls += 1
        return True, "ALLOW"


class ZeroTrustAuditLedger:
    """Append-only HMAC-SHA256 chained audit ledger rejecting raw credential leakage."""

    GENESIS_HASH = "0" * 64

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 16:
            raise ValueError("hmac_key must be at least 16 bytes")
        self._key = hmac_key
        self._entries: List[Dict[str, Any]] = []

    def append(
        self,
        tenant_id: str,
        session_id: str,
        tool_name: str,
        decision: str,
        rule_id: str,
        payload_sha256: str,
        timestamp: int,
        note: str = "",
    ) -> Dict[str, Any]:
        for pat in LEAK_PATTERNS:
            if pat.search(note) or pat.search(tool_name) or pat.search(session_id):
                raise ValueError("DENY: raw secret leakage detected in audit ledger entry")
        prev_hash = self._entries[-1]["chain_hmac"] if self._entries else self.GENESIS_HASH
        body = {
            "seq": len(self._entries) + 1,
            "tenant_id": tenant_id,
            "session_id": session_id,
            "tool_name": tool_name,
            "decision": decision,
            "rule_id": rule_id,
            "payload_sha256": payload_sha256,
            "timestamp": timestamp,
            "note": note,
            "prev_hmac": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        chain_hmac = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        record = dict(body)
        record["chain_hmac"] = chain_hmac
        self._entries.append(record)
        return record

    @property
    def entries(self) -> List[Dict[str, Any]]:
        return list(self._entries)

    def verify_chain(self) -> Tuple[bool, str]:
        expected_prev = self.GENESIS_HASH
        for idx, rec in enumerate(self._entries, 1):
            if rec.get("seq") != idx:
                return False, f"sequence gap at index {idx}"
            if rec.get("prev_hmac") != expected_prev:
                return False, f"prev_hmac mismatch at seq {idx}"
            body = {k: v for k, v in rec.items() if k != "chain_hmac"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calc = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(calc, str(rec.get("chain_hmac", ""))):
                return False, f"chain_hmac tampered at seq {idx}"
            expected_prev = calc
        return True, f"VERIFIED:{len(self._entries)}"

    def summary_by_tenant(self) -> Dict[str, Dict[str, int]]:
        out: Dict[str, Dict[str, int]] = {}
        for rec in self._entries:
            t = rec["tenant_id"]
            d = rec["decision"]
            bucket = out.setdefault(t, {"ALLOW": 0, "DENY": 0, "SANITIZE": 0})
            bucket[d] = bucket.get(d, 0) + 1
        return out
