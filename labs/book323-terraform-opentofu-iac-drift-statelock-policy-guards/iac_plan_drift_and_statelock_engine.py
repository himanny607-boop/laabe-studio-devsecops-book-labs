#!/usr/bin/env python3
"""
Book 323 (Lab #114) — Distributed State Lock Coordinator, Plan Blast-Radius Analyzer & Drift Reconciliation Engine.
Zero third-party dependencies (Python 3.11+ stdlib only).
MIT License | Laabe Studio (QuanTong Master Inc.)
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

TIER0_STATEFUL_TYPES: Set[str] = {
    "aws_db_instance",
    "aws_rds_cluster",
    "aws_s3_bucket",
    "aws_kms_key",
    "aws_vpc",
    "aws_eks_cluster",
    "aws_dynamodb_table",
    "google_sql_database_instance",
    "google_storage_bucket",
    "google_kms_crypto_key",
    "azurerm_mssql_database",
    "azurerm_key_vault",
}

SENSITIVE_ATTR_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b"),
)

HIGH_RISK_DRIFT_ATTRS: Set[str] = {
    "ingress",
    "egress",
    "policy",
    "acl",
    "publicly_accessible",
    "kms_key_id",
    "encrypted",
    "iam_instance_profile",
    "assume_role_policy",
    "deletion_protection",
    "versioning",
    "block_public_acls",
}


@dataclass
class LockLease:
    state_key: str
    lock_id: str
    owner: str
    operation: str
    fencing_token: int
    acquired_at: int
    expires_at: int

    def is_expired(self, now_ts: int) -> bool:
        return now_ts >= self.expires_at


class StateLockCoordinator:
    """
    Deterministic distributed state-lock engine with monotonic fencing tokens,
    lease expiration, contention protection, and audited stale-lock break-glass.
    """

    def __init__(self, max_ttl_seconds: int = 1800) -> None:
        if max_ttl_seconds <= 0 or max_ttl_seconds > 7200:
            raise ValueError("max_ttl_seconds must be within 1..7200")
        self.max_ttl_seconds = max_ttl_seconds
        self._leases: Dict[str, LockLease] = {}
        self._fencing_counter: int = 0
        self.history: List[Dict[str, Any]] = []

    def acquire(
        self,
        state_key: str,
        owner: str,
        operation: str,
        now_ts: int,
        ttl_seconds: int = 600,
    ) -> Tuple[bool, str, Optional[LockLease]]:
        if not state_key or not owner:
            return False, "INVALID_PARAMETERS", None
        if ttl_seconds <= 0 or ttl_seconds > self.max_ttl_seconds:
            return False, "INVALID_TTL", None
        if operation not in {"plan", "apply", "refresh", "state_mv", "import"}:
            return False, "INVALID_OPERATION", None

        existing = self._leases.get(state_key)
        if existing is not None:
            if not existing.is_expired(now_ts):
                self.history.append({
                    "event": "LOCK_CONFLICT",
                    "state_key": state_key,
                    "requester": owner,
                    "holder": existing.owner,
                    "ts": now_ts,
                })
                return False, f"LOCK_HELD_BY:{existing.owner}", None
            # Expired lease auto-reaped safely
            self.history.append({
                "event": "STALE_LEASE_REAPED",
                "state_key": state_key,
                "previous_lock_id": existing.lock_id,
                "ts": now_ts,
            })

        self._fencing_counter += 1
        raw_id = f"{state_key}:{owner}:{operation}:{now_ts}:{self._fencing_counter}"
        lock_id = hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:20]
        lease = LockLease(
            state_key=state_key,
            lock_id=lock_id,
            owner=owner,
            operation=operation,
            fencing_token=self._fencing_counter,
            acquired_at=now_ts,
            expires_at=now_ts + ttl_seconds,
        )
        self._leases[state_key] = lease
        self.history.append({
            "event": "LOCK_ACQUIRED",
            "state_key": state_key,
            "lock_id": lock_id,
            "owner": owner,
            "fencing_token": lease.fencing_token,
            "ts": now_ts,
        })
        return True, "ACQUIRED", lease

    def renew(self, state_key: str, lock_id: str, owner: str, now_ts: int, extend_seconds: int = 300) -> Tuple[bool, str]:
        lease = self._leases.get(state_key)
        if lease is None:
            return False, "NO_ACTIVE_LOCK"
        if lease.lock_id != lock_id or lease.owner != owner:
            return False, "LOCK_OWNERSHIP_MISMATCH"
        if lease.is_expired(now_ts):
            del self._leases[state_key]
            return False, "LEASE_ALREADY_EXPIRED"
        if extend_seconds <= 0 or extend_seconds > self.max_ttl_seconds:
            return False, "INVALID_TTL"
        lease.expires_at = now_ts + extend_seconds
        self.history.append({"event": "LOCK_RENEWED", "state_key": state_key, "lock_id": lock_id, "ts": now_ts})
        return True, "RENEWED"

    def release(self, state_key: str, lock_id: str, owner: str, now_ts: int) -> Tuple[bool, str]:
        lease = self._leases.get(state_key)
        if lease is None:
            return False, "NO_ACTIVE_LOCK"
        if lease.lock_id != lock_id or lease.owner != owner:
            return False, "LOCK_OWNERSHIP_MISMATCH"
        del self._leases[state_key]
        self.history.append({"event": "LOCK_RELEASED", "state_key": state_key, "lock_id": lock_id, "ts": now_ts})
        return True, "RELEASED"

    def validate_write_token(self, state_key: str, fencing_token: int, now_ts: int) -> Tuple[bool, str]:
        """Backend storage check preventing zombie writers with stale fencing tokens."""
        lease = self._leases.get(state_key)
        if lease is None:
            return False, "NO_ACTIVE_LOCK"
        if lease.is_expired(now_ts):
            return False, "LOCK_EXPIRED"
        if fencing_token != lease.fencing_token:
            return False, "STALE_FENCING_TOKEN"
        return True, "VALID_WRITE_TOKEN"

    def force_unlock(
        self,
        state_key: str,
        lock_id: str,
        approver_a: str,
        approver_b: str,
        ticket_id: str,
        now_ts: int,
    ) -> Tuple[bool, str]:
        """Dual-approver break-glass unlock for wedged CI runners."""
        lease = self._leases.get(state_key)
        if lease is None:
            return False, "NO_ACTIVE_LOCK"
        if lease.lock_id != lock_id:
            return False, "LOCK_ID_MISMATCH"
        if not approver_a or not approver_b or approver_a == approver_b:
            return False, "DUAL_APPROVAL_REQUIRED"
        if not re.fullmatch(r"[A-Z]{2,8}-\d{3,8}", ticket_id or ""):
            return False, "VALID_TICKET_REQUIRED"
        del self._leases[state_key]
        self.history.append({
            "event": "FORCE_UNLOCK",
            "state_key": state_key,
            "lock_id": lock_id,
            "approvers": [approver_a, approver_b],
            "ticket_id": ticket_id,
            "ts": now_ts,
        })
        return True, "FORCE_UNLOCKED"

    def active_lease(self, state_key: str) -> Optional[LockLease]:
        return self._leases.get(state_key)


@dataclass
class BlastRadiusDecision:
    decision: str  # ALLOW | REQUIRE_DUAL_APPROVAL | DENY
    risk_score: int
    creates: int
    updates: int
    deletes: int
    replaces: int
    tier0_destructive: List[str]
    secret_leaks: List[str]
    monthly_cost_delta_usd: float
    reasons: List[str] = field(default_factory=list)


class PlanBlastRadiusAnalyzer:
    """
    Deterministic Terraform/OpenTofu JSON Plan analyzer.
    Inspects resource_changes, classifies destructive blast radius, catches plaintext secrets
    in plan diffs, and gates FinOps monthly cost spikes.
    """

    def __init__(
        self,
        max_auto_destructive: int = 5,
        max_monthly_cost_delta: float = 2500.0,
    ) -> None:
        self.max_auto_destructive = max_auto_destructive
        self.max_monthly_cost_delta = max_monthly_cost_delta

    def _scan_secrets(self, obj: Any, prefix: str) -> List[str]:
        hits: List[str] = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                hits.extend(self._scan_secrets(v, f"{prefix}.{k}"))
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                hits.extend(self._scan_secrets(v, f"{prefix}[{i}]"))
        elif isinstance(obj, str):
            for pat in SENSITIVE_ATTR_PATTERNS:
                if pat.search(obj):
                    hits.append(prefix)
                    break
        return hits

    def analyze(self, plan_json: Dict[str, Any], dual_approved: bool = False, finops_approved: bool = False) -> BlastRadiusDecision:
        if not isinstance(plan_json, dict) or not isinstance(plan_json.get("resource_changes"), list):
            return BlastRadiusDecision(
                decision="DENY",
                risk_score=100,
                creates=0,
                updates=0,
                deletes=0,
                replaces=0,
                tier0_destructive=[],
                secret_leaks=[],
                monthly_cost_delta_usd=0.0,
                reasons=["MALFORMED_PLAN_JSON_FAIL_CLOSED"],
            )

        creates = updates = deletes = replaces = 0
        tier0_destructive: List[str] = []
        secret_leaks: List[str] = []
        total_cost_delta = 0.0

        for rc in plan_json["resource_changes"]:
            if not isinstance(rc, dict):
                continue
            addr = str(rc.get("address", "unknown"))
            rtype = str(rc.get("type", "unknown"))
            change = rc.get("change") if isinstance(rc.get("change"), dict) else {}
            actions = change.get("actions", [])
            if not isinstance(actions, list):
                actions = []
            act_set = set(actions)

            if act_set == {"create"}:
                creates += 1
            elif act_set == {"update"}:
                updates += 1
            elif act_set == {"delete"}:
                deletes += 1
                if rtype in TIER0_STATEFUL_TYPES:
                    tier0_destructive.append(addr)
            elif "delete" in act_set and "create" in act_set:
                replaces += 1
                if rtype in TIER0_STATEFUL_TYPES:
                    tier0_destructive.append(addr)

            total_cost_delta += float(rc.get("monthly_cost_delta_usd", 0.0) or 0.0)
            after_val = change.get("after")
            if after_val is not None:
                secret_leaks.extend(self._scan_secrets(after_val, addr))

        reasons: List[str] = []
        destructive_total = deletes + replaces
        risk_score = min(
            100,
            creates * 2
            + updates * 3
            + deletes * 12
            + replaces * 14
            + len(tier0_destructive) * 25
            + len(secret_leaks) * 35
            + (20 if total_cost_delta > self.max_monthly_cost_delta else 0),
        )

        if secret_leaks:
            reasons.append(f"SECRET_LEAK_IN_PLAN:{len(secret_leaks)}")
            return BlastRadiusDecision(
                decision="DENY",
                risk_score=max(risk_score, 95),
                creates=creates,
                updates=updates,
                deletes=deletes,
                replaces=replaces,
                tier0_destructive=tier0_destructive,
                secret_leaks=secret_leaks,
                monthly_cost_delta_usd=round(total_cost_delta, 2),
                reasons=reasons,
            )

        needs_approval = False
        if tier0_destructive and not dual_approved:
            needs_approval = True
            reasons.append(f"TIER0_DESTRUCTIVE:{','.join(tier0_destructive)}")
        if destructive_total > self.max_auto_destructive and not dual_approved:
            needs_approval = True
            reasons.append(f"BLAST_RADIUS_EXCEEDED:{destructive_total}>{self.max_auto_destructive}")
        if total_cost_delta > self.max_monthly_cost_delta and not finops_approved:
            needs_approval = True
            reasons.append(f"FINOPS_DELTA_EXCEEDED:{total_cost_delta:.2f}>{self.max_monthly_cost_delta:.2f}")

        decision = "REQUIRE_DUAL_APPROVAL" if needs_approval else "ALLOW"
        return BlastRadiusDecision(
            decision=decision,
            risk_score=risk_score,
            creates=creates,
            updates=updates,
            deletes=deletes,
            replaces=replaces,
            tier0_destructive=tier0_destructive,
            secret_leaks=secret_leaks,
            monthly_cost_delta_usd=round(total_cost_delta, 2),
            reasons=reasons,
        )


@dataclass(frozen=True)
class DriftItem:
    address: str
    resource_type: str
    drift_kind: str  # ATTRIBUTE_DRIFT | DELETED_OUT_OF_BAND | SHADOW_UNMANAGED
    severity: str    # CRITICAL | HIGH | MEDIUM | LOW
    changed_attributes: Tuple[str, ...]
    directive: str   # EMERGENCY_FREEZE | REVERT_VIA_PLAN | IMPORT | ACCEPT_REFRESH


class DriftReconciliationEngine:
    """
    Compares desired IaC state inventory against observed cloud inventory to classify
    out-of-band console mutations, shadow resources, and deterministic remediation directives.
    """

    def reconcile(
        self,
        desired_state: Dict[str, Dict[str, Any]],
        observed_cloud: Dict[str, Dict[str, Any]],
    ) -> List[DriftItem]:
        items: List[DriftItem] = []

        for addr, desired in sorted(desired_state.items()):
            rtype = str(desired.get("type", "unknown"))
            d_attrs = desired.get("attributes", {}) if isinstance(desired.get("attributes"), dict) else {}
            if addr not in observed_cloud:
                sev = "CRITICAL" if rtype in TIER0_STATEFUL_TYPES else "HIGH"
                directive = "EMERGENCY_FREEZE" if sev == "CRITICAL" else "REVERT_VIA_PLAN"
                items.append(
                    DriftItem(
                        address=addr,
                        resource_type=rtype,
                        drift_kind="DELETED_OUT_OF_BAND",
                        severity=sev,
                        changed_attributes=(),
                        directive=directive,
                    )
                )
                continue

            o_attrs = observed_cloud[addr].get("attributes", {}) if isinstance(observed_cloud[addr].get("attributes"), dict) else {}
            diff_keys = sorted(
                k for k in (set(d_attrs.keys()) | set(o_attrs.keys()))
                if d_attrs.get(k) != o_attrs.get(k)
            )
            if not diff_keys:
                continue

            high_risk_hits = [k for k in diff_keys if k in HIGH_RISK_DRIFT_ATTRS]
            if high_risk_hits and rtype in TIER0_STATEFUL_TYPES:
                sev, directive = "CRITICAL", "EMERGENCY_FREEZE"
            elif high_risk_hits:
                sev, directive = "HIGH", "REVERT_VIA_PLAN"
            elif diff_keys == ["tags"] or all(k.startswith("meta_") for k in diff_keys):
                sev, directive = "LOW", "ACCEPT_REFRESH"
            else:
                sev, directive = "MEDIUM", "REVERT_VIA_PLAN"

            items.append(
                DriftItem(
                    address=addr,
                    resource_type=rtype,
                    drift_kind="ATTRIBUTE_DRIFT",
                    severity=sev,
                    changed_attributes=tuple(diff_keys),
                    directive=directive,
                )
            )

        for addr, obs in sorted(observed_cloud.items()):
            if addr not in desired_state:
                rtype = str(obs.get("type", "unknown"))
                sev = "HIGH" if rtype in TIER0_STATEFUL_TYPES else "MEDIUM"
                items.append(
                    DriftItem(
                        address=addr,
                        resource_type=rtype,
                        drift_kind="SHADOW_UNMANAGED",
                        severity=sev,
                        changed_attributes=(),
                        directive="IMPORT",
                    )
                )

        return items

    @staticmethod
    def has_blocking_drift(items: Sequence[DriftItem]) -> bool:
        return any(it.severity == "CRITICAL" for it in items)
