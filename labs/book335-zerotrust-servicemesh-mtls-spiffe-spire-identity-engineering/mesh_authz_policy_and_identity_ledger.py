#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Dependency Service Mesh L4/L7 Authorization Policy Engine & HMAC Identity Audit Ledger (Lab #120)
Pure Python 3.11+ standard library only. Zero external dependencies, zero network calls.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from spiffe_svid_and_trust_bundle_engine import parse_spiffe_id

ALLOWED_TLS_VERSIONS = {"TLSv1.3", "TLSv1.2"}
FORBIDDEN_EGRESS_MODES = {"ALLOW_ANY"}
SENSITIVE_LOG_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"(?i)(private_key|svid_key|root_ca_secret|signing_secret)\s*[:=]\s*['\"]?[A-Za-z0-9+/=_-]{8,}"),
]


@dataclass(frozen=True)
class AuthzRule:
    name: str
    action: str  # "ALLOW" or "DENY"
    dest_spiffe_id: str
    allowed_principals: Tuple[str, ...]
    allowed_methods: Tuple[str, ...] = ("GET", "POST")
    allowed_path_prefixes: Tuple[str, ...] = ("/",)
    require_same_trust_domain: bool = True
    allowed_federated_domains: Tuple[str, ...] = ()


@dataclass(frozen=True)
class AuthzDecision:
    allowed: bool
    reason: str
    matched_rule: Optional[str]
    source_spiffe_id: str
    dest_spiffe_id: str


class MeshAuthzPolicyEngine:
    """Default-deny L4/L7 service-mesh AuthorizationPolicy evaluator with explicit DENY precedence."""

    def __init__(
        self,
        local_trust_domain: str,
        mtls_mode: str = "STRICT",
        egress_mode: str = "REGISTRY_ONLY",
        allowed_egress_hosts: Optional[Set[str]] = None,
    ) -> None:
        self.local_trust_domain = local_trust_domain
        self.mtls_mode = mtls_mode.upper()
        self.egress_mode = egress_mode.upper()
        self.allowed_egress_hosts: Set[str] = set(allowed_egress_hosts or set())
        self.rules: List[AuthzRule] = []

    def add_rule(self, rule: AuthzRule) -> None:
        if rule.action not in ("ALLOW", "DENY"):
            raise ValueError(f"Unsupported action: {rule.action}")
        if "*" in rule.allowed_principals and rule.action == "ALLOW":
            raise ValueError("Wildcard principal ALLOW is prohibited by Zero-Trust policy engine")
        parse_spiffe_id(rule.dest_spiffe_id)
        for p in rule.allowed_principals:
            if p != "*":
                parse_spiffe_id(p)
        self.rules.append(rule)

    def evaluate_request(
        self,
        source_spiffe_id: str,
        dest_spiffe_id: str,
        method: str,
        path: str,
        mtls_verified: bool = True,
        tls_version: str = "TLSv1.3",
    ) -> AuthzDecision:
        if self.mtls_mode != "STRICT":
            return AuthzDecision(False, f"NON_STRICT_MTLS_MODE:{self.mtls_mode}", None, source_spiffe_id, dest_spiffe_id)
        if not mtls_verified:
            return AuthzDecision(False, "MTLS_UNVERIFIED", None, source_spiffe_id, dest_spiffe_id)
        if tls_version not in ALLOWED_TLS_VERSIONS:
            return AuthzDecision(False, f"WEAK_TLS_VERSION:{tls_version}", None, source_spiffe_id, dest_spiffe_id)
        try:
            src = parse_spiffe_id(source_spiffe_id)
            dst = parse_spiffe_id(dest_spiffe_id)
        except ValueError as exc:
            return AuthzDecision(False, f"INVALID_SPIFFE_ID:{exc}", None, source_spiffe_id, dest_spiffe_id)
        if not src.path or not dst.path:
            return AuthzDecision(False, "MISSING_WORKLOAD_PATH", None, source_spiffe_id, dest_spiffe_id)

        method_up = method.upper()
        # Explicit DENY rules always win first
        for rule in self.rules:
            if rule.action != "DENY":
                continue
            if rule.dest_spiffe_id != dst.uri:
                continue
            if ("*" in rule.allowed_principals or src.uri in rule.allowed_principals) and (
                "*" in rule.allowed_methods or method_up in rule.allowed_methods
            ) and any(path.startswith(pfx) for pfx in rule.allowed_path_prefixes):
                return AuthzDecision(False, "EXPLICIT_DENY", rule.name, src.uri, dst.uri)

        # Evaluate explicit ALLOW rules
        for rule in self.rules:
            if rule.action != "ALLOW":
                continue
            if rule.dest_spiffe_id != dst.uri:
                continue
            if src.uri not in rule.allowed_principals:
                continue
            if src.trust_domain != dst.trust_domain:
                if rule.require_same_trust_domain and src.trust_domain not in rule.allowed_federated_domains:
                    return AuthzDecision(False, "CROSS_TRUST_DOMAIN_BLOCKED", rule.name, src.uri, dst.uri)
            if method_up not in rule.allowed_methods:
                continue
            if not any(path.startswith(pfx) for pfx in rule.allowed_path_prefixes):
                continue
            return AuthzDecision(True, "ALLOW_MATCHED", rule.name, src.uri, dst.uri)

        return AuthzDecision(False, "DEFAULT_DENY_NO_MATCH", None, src.uri, dst.uri)

    def evaluate_egress(self, target_host: str, tls_originated: bool = True) -> Tuple[bool, str]:
        if self.egress_mode in FORBIDDEN_EGRESS_MODES:
            return False, "UNSAFE_EGRESS_MODE_ALLOW_ANY"
        host = target_host.strip().lower()
        if not host:
            return False, "EMPTY_EGRESS_HOST"
        if host not in self.allowed_egress_hosts:
            return False, f"EGRESS_NOT_IN_SERVICE_ENTRY:{host}"
        if not tls_originated:
            return False, "CLEARTEXT_EGRESS_BLOCKED"
        return True, "EGRESS_ALLOWED"


def contains_sensitive_material(text: str) -> bool:
    return any(p.search(text) for p in SENSITIVE_LOG_PATTERNS)


def redact_sensitive_material(text: str) -> str:
    redacted = text
    for pat in SENSITIVE_LOG_PATTERNS:
        redacted = pat.sub("[REDACTED_CREDENTIAL]", redacted)
    return redacted


@dataclass
class LedgerEntry:
    index: int
    timestamp: int
    event_type: str
    actor_hash: str
    peer_hash: str
    decision: str
    rule_code: str
    prev_hash: str
    entry_hash: str


class MeshIdentityAuditLedger:
    """Tamper-evident HMAC-SHA256 hash-chained workload identity & mTLS audit ledger."""

    def __init__(self, hmac_secret: str) -> None:
        if len(hmac_secret) < 16:
            raise ValueError("HMAC ledger secret must be at least 16 characters")
        self._secret = hmac_secret.encode("utf-8")
        self.entries: List[LedgerEntry] = []

    @staticmethod
    def fingerprint(identifier: str) -> str:
        return hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:24]

    def _compute_hash(
        self,
        index: int,
        timestamp: int,
        event_type: str,
        actor_hash: str,
        peer_hash: str,
        decision: str,
        rule_code: str,
        prev_hash: str,
    ) -> str:
        payload = json.dumps(
            {
                "actor_hash": actor_hash,
                "decision": decision,
                "event_type": event_type,
                "index": index,
                "peer_hash": peer_hash,
                "prev_hash": prev_hash,
                "rule_code": rule_code,
                "timestamp": timestamp,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._secret, payload, hashlib.sha256).hexdigest()

    def append_event(
        self,
        timestamp: int,
        event_type: str,
        actor_spiffe_id: str,
        peer_spiffe_id: str,
        decision: str,
        rule_code: str,
    ) -> LedgerEntry:
        if contains_sensitive_material(actor_spiffe_id) or contains_sensitive_material(peer_spiffe_id):
            raise ValueError("Raw key or JWT material is forbidden inside audit ledger identifiers")
        idx = len(self.entries)
        prev_hash = self.entries[-1].entry_hash if self.entries else "0" * 64
        a_hash = self.fingerprint(actor_spiffe_id)
        p_hash = self.fingerprint(peer_spiffe_id)
        eh = self._compute_hash(idx, timestamp, event_type, a_hash, p_hash, decision, rule_code, prev_hash)
        entry = LedgerEntry(
            index=idx,
            timestamp=timestamp,
            event_type=event_type,
            actor_hash=a_hash,
            peer_hash=p_hash,
            decision=decision,
            rule_code=rule_code,
            prev_hash=prev_hash,
            entry_hash=eh,
        )
        self.entries.append(entry)
        return entry

    def verify_chain(self) -> Tuple[bool, str]:
        prev = "0" * 64
        for expected_idx, e in enumerate(self.entries):
            if e.index != expected_idx:
                return False, f"INDEX_GAP_AT_{expected_idx}"
            if e.prev_hash != prev:
                return False, f"BROKEN_PREV_HASH_AT_{expected_idx}"
            recomputed = self._compute_hash(
                e.index, e.timestamp, e.event_type, e.actor_hash, e.peer_hash, e.decision, e.rule_code, e.prev_hash
            )
            if not hmac.compare_digest(recomputed, e.entry_hash):
                return False, f"HMAC_MISMATCH_AT_{expected_idx}"
            prev = e.entry_hash
        return True, f"VERIFIED_{len(self.entries)}_ENTRIES"
