#!/usr/bin/env python3
"""
GraphQL Field-Level Authorization Engine (Default-Deny RBAC/ABAC/BOLA),
Cost-Based Batch/Subscription Rate Limiter & HMAC-SHA256 Security Audit Ledger
Book 320 (320th Milestone Edition / Lab #113) — Pure Python 3.11+ stdlib.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple


@dataclass(frozen=True)
class GraphQLPrincipal:
    subject: str
    tenant_id: str
    roles: Tuple[str, ...]
    scopes: Tuple[str, ...]
    mfa_verified: bool = False


@dataclass(frozen=True)
class FieldPolicy:
    type_field: str  # e.g. "User.email" or "Mutation.refundInvoice"
    required_roles: Tuple[str, ...] = ()
    required_scopes: Tuple[str, ...] = ()
    require_owner_or_tenant_match: bool = True
    require_mfa: bool = False
    allow_anonymous: bool = False


@dataclass(frozen=True)
class FieldAuthzDecision:
    allowed: bool
    type_field: str
    reason: str
    code: str


class FieldLevelAuthzEngine:
    """
    Default-deny GraphQL field & object-level authorization engine:
    - Any unmapped field is DENIED by default (fail-closed)
    - Verifies role membership, OAuth scopes, MFA requirement, and tenant/object BOLA ownership
    - Masks unauthorized fields or rejects entire operation deterministically
    """

    def __init__(self, policies: Sequence[FieldPolicy], default_deny: bool = True) -> None:
        self._policies: Dict[str, FieldPolicy] = {p.type_field: p for p in policies}
        self.default_deny = default_deny

    def authorize_field(
        self,
        *,
        type_field: str,
        principal: Optional[GraphQLPrincipal],
        resource_tenant_id: Optional[str] = None,
        resource_owner_sub: Optional[str] = None,
    ) -> FieldAuthzDecision:
        pol = self._policies.get(type_field)
        if pol is None:
            if self.default_deny:
                return FieldAuthzDecision(False, type_field, f"Default-deny: no AuthZ directive registered for '{type_field}'", "UNMAPPED_FIELD_DENIED")
            return FieldAuthzDecision(True, type_field, "Allowed by non-strict mode", "ALLOW")

        if pol.allow_anonymous:
            return FieldAuthzDecision(True, type_field, "Public field allowed", "ALLOW_PUBLIC")

        if principal is None:
            return FieldAuthzDecision(False, type_field, f"Authentication required for '{type_field}'", "UNAUTHENTICATED")

        if pol.require_mfa and not principal.mfa_verified:
            return FieldAuthzDecision(False, type_field, f"Step-up MFA required for '{type_field}'", "MFA_REQUIRED")

        if pol.required_roles:
            if not any(r in principal.roles for r in pol.required_roles):
                return FieldAuthzDecision(False, type_field, f"Principal lacks required role in {pol.required_roles}", "ROLE_DENIED")

        if pol.required_scopes:
            missing = [s for s in pol.required_scopes if s not in principal.scopes]
            if missing:
                return FieldAuthzDecision(False, type_field, f"Principal missing required scopes {missing}", "SCOPE_DENIED")

        if pol.require_owner_or_tenant_match:
            if resource_tenant_id is None or resource_tenant_id != principal.tenant_id:
                return FieldAuthzDecision(
                    False,
                    type_field,
                    f"BOLA/Tenant isolation blocked: principal tenant '{principal.tenant_id}' != resource tenant '{resource_tenant_id}'",
                    "TENANT_BOLA_DENIED",
                )
            if resource_owner_sub is not None and resource_owner_sub != principal.subject and "tenant_admin" not in principal.roles:
                return FieldAuthzDecision(
                    False,
                    type_field,
                    f"BOLA object ownership blocked: subject '{principal.subject}' != owner '{resource_owner_sub}'",
                    "OBJECT_BOLA_DENIED",
                )

        return FieldAuthzDecision(True, type_field, "Field-level authorization granted", "ALLOW")

    def authorize_selection_set(
        self,
        *,
        type_fields: Sequence[str],
        principal: Optional[GraphQLPrincipal],
        resource_tenant_id: Optional[str] = None,
        resource_owner_sub: Optional[str] = None,
    ) -> Tuple[bool, List[FieldAuthzDecision]]:
        decisions = [
            self.authorize_field(
                type_field=tf,
                principal=principal,
                resource_tenant_id=resource_tenant_id,
                resource_owner_sub=resource_owner_sub,
            )
            for tf in type_fields
        ]
        all_ok = all(d.allowed for d in decisions)
        return all_ok, decisions


@dataclass
class _BucketState:
    tokens: float
    last_ts: float


class GraphQLRateAndBatchGuard:
    """
    Cost-based token bucket limiter + HTTP batch cap + CSRF header guard + WebSocket subscription cap.
    """

    def __init__(
        self,
        *,
        capacity_cost: float = 1000.0,
        refill_per_sec: float = 100.0,
        max_batch_size: int = 5,
        max_subscriptions_per_client: int = 10,
    ) -> None:
        self.capacity_cost = capacity_cost
        self.refill_per_sec = refill_per_sec
        self.max_batch_size = max_batch_size
        self.max_subscriptions_per_client = max_subscriptions_per_client
        self._buckets: Dict[str, _BucketState] = {}
        self._active_subs: Dict[str, Set[str]] = {}

    def check_http_request(
        self,
        *,
        method: str,
        content_type: str,
        csrf_header_present: bool,
        contains_mutation: bool,
        batch_size: int,
    ) -> Tuple[bool, str]:
        m = method.upper()
        if m == "GET" and contains_mutation:
            return False, "CSRF_BLOCK: Mutations over HTTP GET are forbidden"
        if m == "POST":
            if not content_type.lower().startswith("application/json"):
                return False, f"CSRF_BLOCK: Unsupported Content-Type '{content_type}'"
            if not csrf_header_present:
                return False, "CSRF_BLOCK: Missing required preflight header (X-GraphQL-Preflight)"
        if batch_size <= 0 or batch_size > self.max_batch_size:
            return False, f"BATCH_BLOCK: batch_size={batch_size} exceeds max_batch_size={self.max_batch_size}"
        return True, "HTTP_SECURITY_OK"

    def consume_cost(self, client_id: str, query_cost: float, now_ts: float) -> Tuple[bool, float]:
        if query_cost <= 0:
            return False, 0.0
        st = self._buckets.get(client_id)
        if st is None:
            st = _BucketState(tokens=self.capacity_cost, last_ts=now_ts)
            self._buckets[client_id] = st
        else:
            elapsed = max(0.0, now_ts - st.last_ts)
            st.tokens = min(self.capacity_cost, st.tokens + elapsed * self.refill_per_sec)
            st.last_ts = now_ts

        if st.tokens < query_cost:
            return False, round(st.tokens, 2)
        st.tokens -= query_cost
        return True, round(st.tokens, 2)

    def register_subscription(self, client_id: str, sub_id: str, authenticated: bool) -> Tuple[bool, str]:
        if not authenticated:
            return False, "SUB_AUTH_REQUIRED"
        subs = self._active_subs.setdefault(client_id, set())
        if sub_id in subs:
            return True, "SUB_ALREADY_ACTIVE"
        if len(subs) >= self.max_subscriptions_per_client:
            return False, f"SUB_CAP_EXCEEDED ({self.max_subscriptions_per_client})"
        subs.add(sub_id)
        return True, "SUB_REGISTERED"

    def unregister_subscription(self, client_id: str, sub_id: str) -> None:
        if client_id in self._active_subs:
            self._active_subs[client_id].discard(sub_id)


@dataclass
class GraphQLLedgerEntry:
    seq: int
    timestamp: int
    client_id: str
    operation_hash: str
    complexity: int
    decision: str
    reason: str
    prev_hash: str
    entry_hmac: str


class GraphQLSecurityAuditLedger:
    """Tamper-evident HMAC-SHA256 hash-chained audit ledger for GraphQL gateway enforcement."""

    GENESIS = "0" * 64

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 16:
            raise ValueError("hmac_key must be >= 16 bytes")
        self._key = hmac_key
        self._entries: List[GraphQLLedgerEntry] = []

    def _mac(
        self,
        seq: int,
        timestamp: int,
        client_id: str,
        operation_hash: str,
        complexity: int,
        decision: str,
        reason: str,
        prev_hash: str,
    ) -> str:
        raw = json.dumps(
            {
                "seq": seq,
                "timestamp": timestamp,
                "client_id": client_id,
                "operation_hash": operation_hash,
                "complexity": complexity,
                "decision": decision,
                "reason": reason,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._key, raw, hashlib.sha256).hexdigest()

    def append(
        self,
        *,
        timestamp: int,
        client_id: str,
        operation_hash: str,
        complexity: int,
        decision: str,
        reason: str,
    ) -> GraphQLLedgerEntry:
        seq = len(self._entries) + 1
        prev = self._entries[-1].entry_hmac if self._entries else self.GENESIS
        sig = self._mac(seq, timestamp, client_id, operation_hash, complexity, decision, reason, prev)
        ent = GraphQLLedgerEntry(seq, timestamp, client_id, operation_hash, complexity, decision, reason, prev, sig)
        self._entries.append(ent)
        return ent

    def verify_chain(self) -> bool:
        prev = self.GENESIS
        for idx, e in enumerate(self._entries, 1):
            if e.seq != idx or e.prev_hash != prev:
                return False
            exp = self._mac(e.seq, e.timestamp, e.client_id, e.operation_hash, e.complexity, e.decision, e.reason, e.prev_hash)
            if not hmac.compare_digest(exp, e.entry_hmac):
                return False
            prev = e.entry_hmac
        return True

    @property
    def entries(self) -> List[GraphQLLedgerEntry]:
        return list(self._entries)
