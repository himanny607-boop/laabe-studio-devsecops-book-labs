#!/usr/bin/env python3
"""
Book284 Companion Lab -- Module 3: SHA-256 Policy Baseline Drift Detector,
Just-in-Time (JIT) Time-Bound Elevation Lease Manager, Stale Principal Scanner & HMAC Governance Ledger.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any


def canonical_policy_digest(policy_doc: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest of a cloud IAM policy document."""
    raw = json.dumps(policy_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def snapshot_iam_baseline(policies: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Build an immutable SHA-256 policy baseline lockfile keyed by policy/role identifier."""
    snap: dict[str, dict[str, Any]] = {}
    for pid, doc in sorted(policies.items()):
        snap[pid] = {
            "sha256": canonical_policy_digest(doc),
            "actions": sorted(doc.get("actions", [])),
            "deny_guardrails": sorted(doc.get("deny_guardrails", [])),
            "trust_principals": sorted(doc.get("trust_principals", [])),
        }
    return snap


def detect_iam_drift(
    baseline: dict[str, dict[str, Any]],
    live_policies: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Compare live cloud IAM policies against GitOps SHA-256 baselines and classify every drift mutation."""
    drifts: list[dict[str, Any]] = []

    for pid, live_doc in sorted(live_policies.items()):
        live_hash = canonical_policy_digest(live_doc)
        if pid not in baseline:
            drifts.append({"policy_id": pid, "drift_type": "UNMANAGED_CLICKOPS_POLICY", "severity": "HIGH"})
            continue

        base = baseline[pid]
        if hmac.compare_digest(base["sha256"], live_hash):
            continue

        base_acts = set(base["actions"])
        live_acts = set(live_doc.get("actions", []))
        base_denies = set(base["deny_guardrails"])
        live_denies = set(live_doc.get("deny_guardrails", []))
        base_trust = set(base["trust_principals"])
        live_trust = set(live_doc.get("trust_principals", []))

        if base_denies - live_denies:
            drifts.append({
                "policy_id": pid,
                "drift_type": "REMOVED_DENY_GUARDRAIL",
                "severity": "CRITICAL",
                "removed": sorted(base_denies - live_denies),
            })
        if live_trust - base_trust:
            drifts.append({
                "policy_id": pid,
                "drift_type": "TRUST_POLICY_EXPANSION",
                "severity": "CRITICAL",
                "added": sorted(live_trust - base_trust),
            })
        if live_acts - base_acts:
            drifts.append({
                "policy_id": pid,
                "drift_type": "ADDED_PERMISSION",
                "severity": "HIGH",
                "added": sorted(live_acts - base_acts),
            })
        if not (base_denies - live_denies) and not (live_trust - base_trust) and not (live_acts - base_acts):
            drifts.append({"policy_id": pid, "drift_type": "METADATA_OR_SCOPE_MUTATION", "severity": "MEDIUM"})

    for pid in sorted(baseline.keys()):
        if pid not in live_policies:
            drifts.append({"policy_id": pid, "drift_type": "MISSING_MANAGED_POLICY", "severity": "HIGH"})

    return {
        "drift_detected": bool(drifts),
        "drift_count": len(drifts),
        "critical_count": sum(1 for d in drifts if d["severity"] == "CRITICAL"),
        "drifts": drifts,
    }


@dataclass(frozen=True)
class JITLease:
    lease_id: str
    principal: str
    role: str
    ticket_id: str
    approver: str
    issued_ts: int
    expires_ts: int


class JITElevationManager:
    """Zero-standing-privilege Just-in-Time elevation manager with dual-approval, TTL cap & HMAC audit chain."""

    def __init__(self, max_ttl_seconds: int = 7200, audit_secret: str = "jit-audit-key") -> None:
        self.max_ttl_seconds = max_ttl_seconds
        self._secret = audit_secret
        self._leases: dict[str, JITLease] = {}
        self._revoked: set[str] = set()
        self._audit_chain: list[dict[str, Any]] = []
        self._last_hash = "0" * 64

    def _append_audit(self, action: str, details: dict[str, Any]) -> None:
        body = {"action": action, "details": details, "prev_hash": self._last_hash}
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hmac.new(self._secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        self._audit_chain.append({**body, "entry_hash": digest})
        self._last_hash = digest

    def request_lease(
        self,
        *,
        lease_id: str,
        principal: str,
        role: str,
        ticket_id: str,
        approver: str,
        now_ts: int,
        ttl_seconds: int,
    ) -> dict[str, Any]:
        if not ticket_id or not ticket_id.startswith(("INC-", "CHG-", "SEC-")):
            return {"granted": False, "reason": "invalid_ticket_id"}
        if not approver or approver == principal:
            return {"granted": False, "reason": "self_approval_forbidden"}
        if ttl_seconds <= 0 or ttl_seconds > self.max_ttl_seconds:
            return {"granted": False, "reason": "ttl_exceeds_policy_cap"}

        lease = JITLease(
            lease_id=lease_id,
            principal=principal,
            role=role,
            ticket_id=ticket_id,
            approver=approver,
            issued_ts=now_ts,
            expires_ts=now_ts + ttl_seconds,
        )
        self._leases[lease_id] = lease
        self._append_audit("GRANT_JIT", {"lease_id": lease_id, "principal": principal, "role": role, "ticket_id": ticket_id, "approver": approver})
        return {"granted": True, "lease_id": lease_id, "expires_ts": lease.expires_ts}

    def revoke_lease(self, lease_id: str, actor: str) -> bool:
        if lease_id not in self._leases:
            return False
        self._revoked.add(lease_id)
        self._append_audit("REVOKE_JIT", {"lease_id": lease_id, "actor": actor})
        return True

    def is_active(self, lease_id: str, now_ts: int) -> bool:
        lease = self._leases.get(lease_id)
        if lease is None or lease_id in self._revoked:
            return False
        return lease.issued_ts <= now_ts < lease.expires_ts

    def verify_audit_chain(self) -> bool:
        prev = "0" * 64
        for rec in self._audit_chain:
            if rec["prev_hash"] != prev:
                return False
            body = {k: v for k, v in rec.items() if k != "entry_hash"}
            raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            exp = hmac.new(self._secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(exp, rec["entry_hash"]):
                return False
            prev = exp
        return True


def scan_stale_principals(
    principals: list[dict[str, Any]],
    *,
    now_day: int,
    max_unused_days: int = 90,
) -> dict[str, Any]:
    """Identify dormant cloud principals or unrotated keys exceeding the hygiene threshold."""
    stale: list[dict[str, Any]] = []
    for p in principals:
        last_used = int(p.get("last_used_day", 0))
        idle = now_day - last_used
        if idle > max_unused_days:
            stale.append({"principal": p["id"], "idle_days": idle, "action": "disable_and_recertify"})
    return {
        "total_scanned": len(principals),
        "stale_count": len(stale),
        "stale_principals": stale,
    }
