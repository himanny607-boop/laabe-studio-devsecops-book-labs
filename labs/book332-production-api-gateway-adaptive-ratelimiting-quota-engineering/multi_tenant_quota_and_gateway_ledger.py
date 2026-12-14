#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #119 (Book 332) -- Multi-Tenant Quota Manager, Shadow Canary Comparator & Gateway Audit Ledger
Zero-dependency Python 3.11+ stdlib implementation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Dict, List, Optional, Set


class MultiTenantQuotaManager:
    """Hierarchical global + per-tenant quota accounting with noisy-neighbor isolation and idempotency."""

    def __init__(
        self,
        global_pool_quota: int,
        max_single_tenant_share_pct: float = 40.0,
        soft_warn_pct: float = 80.0,
    ) -> None:
        if global_pool_quota <= 0:
            raise ValueError("global_pool_quota must be positive")
        self.global_pool_quota = int(global_pool_quota)
        self.max_single_tenant_share_pct = float(max_single_tenant_share_pct)
        self.soft_warn_pct = float(soft_warn_pct)
        self.global_used = 0
        self._tenant_limits: Dict[str, int] = {}
        self._tenant_used: Dict[str, int] = {}
        self._seen_idempotency_keys: Set[str] = set()
        self._shadow_would_block = 0

    def register_tenant(self, tenant_id: str, contracted_quota: int) -> int:
        if contracted_quota <= 0:
            raise ValueError("contracted_quota must be positive")
        fair_ceiling = max(1, int(self.global_pool_quota * (self.max_single_tenant_share_pct / 100.0)))
        effective_cap = min(int(contracted_quota), fair_ceiling)
        self._tenant_limits[tenant_id] = effective_cap
        self._tenant_used.setdefault(tenant_id, 0)
        return effective_cap

    def consume(
        self,
        tenant_id: str,
        units: int = 1,
        idempotency_key: Optional[str] = None,
        shadow_mode: bool = False,
        store_healthy: bool = True,
        sensitive_route: bool = False,
        outage_mode: str = "local_fallback",
    ) -> Dict[str, Any]:
        if units <= 0:
            raise ValueError("units must be positive")
        if not store_healthy:
            if sensitive_route and outage_mode == "fail_closed":
                return {"allowed": False, "reason": "STORE_OUTAGE_FAIL_CLOSED", "soft_warn": False}
            if outage_mode == "fail_open" and not sensitive_route:
                return {"allowed": True, "reason": "STORE_OUTAGE_FAIL_OPEN", "soft_warn": False}
            if outage_mode == "local_fallback":
                # Conservative 25% local emergency cap per tenant
                cap = max(1, self._tenant_limits.get(tenant_id, 100) // 4)
                used = self._tenant_used.get(tenant_id, 0)
                if used + units > cap:
                    return {"allowed": False, "reason": "LOCAL_FALLBACK_CAP_EXCEEDED", "soft_warn": True}
                self._tenant_used[tenant_id] = used + units
                return {"allowed": True, "reason": "LOCAL_FALLBACK_ALLOWED", "soft_warn": True}
            return {"allowed": False, "reason": "SENSITIVE_ROUTE_FAIL_OPEN_REJECTED", "soft_warn": False}

        if idempotency_key:
            scoped_k = f"{tenant_id}:{idempotency_key}"
            if scoped_k in self._seen_idempotency_keys:
                used = self._tenant_used.get(tenant_id, 0)
                cap = self._tenant_limits.get(tenant_id, 0)
                return {
                    "allowed": True,
                    "reason": "IDEMPOTENT_REPLAY_NO_CHARGE",
                    "tenant_used": used,
                    "tenant_cap": cap,
                    "soft_warn": cap > 0 and (used / cap) * 100.0 >= self.soft_warn_pct,
                }

        if tenant_id not in self._tenant_limits:
            return {"allowed": False, "reason": "UNREGISTERED_TENANT", "soft_warn": False}

        t_cap = self._tenant_limits[tenant_id]
        t_used = self._tenant_used[tenant_id]
        would_exceed_tenant = (t_used + units) > t_cap
        would_exceed_global = (self.global_used + units) > self.global_pool_quota

        if would_exceed_tenant or would_exceed_global:
            reason = "TENANT_QUOTA_EXCEEDED" if would_exceed_tenant else "GLOBAL_POOL_EXHAUSTED"
            if shadow_mode:
                self._shadow_would_block += 1
                return {
                    "allowed": True,
                    "shadow_would_block": True,
                    "reason": f"SHADOW_{reason}",
                    "tenant_used": t_used,
                    "tenant_cap": t_cap,
                    "soft_warn": True,
                }
            return {
                "allowed": False,
                "shadow_would_block": False,
                "reason": reason,
                "tenant_used": t_used,
                "tenant_cap": t_cap,
                "soft_warn": True,
            }

        self._tenant_used[tenant_id] = t_used + units
        self.global_used += units
        if idempotency_key:
            self._seen_idempotency_keys.add(f"{tenant_id}:{idempotency_key}")

        pct = (self._tenant_used[tenant_id] / t_cap) * 100.0
        return {
            "allowed": True,
            "shadow_would_block": False,
            "reason": "OK",
            "tenant_used": self._tenant_used[tenant_id],
            "tenant_cap": t_cap,
            "utilization_pct": round(pct, 2),
            "soft_warn": pct >= self.soft_warn_pct,
        }

    def shadow_summary(self) -> Dict[str, Any]:
        return {
            "global_used": self.global_used,
            "global_pool_quota": self.global_pool_quota,
            "shadow_would_block": self._shadow_would_block,
            "tenants": dict(self._tenant_used),
        }


class GatewayAuditLedger:
    """Tamper-evident HMAC-SHA256 chained audit ledger for API gateway rate-limit & quota events."""

    GENESIS = "0" * 64

    def __init__(self, hmac_key: bytes) -> None:
        if not hmac_key:
            raise ValueError("hmac_key must be non-empty")
        self._key = hmac_key
        self._entries: List[Dict[str, Any]] = []

    def append(self, route: str, tenant_hash: str, action: str, details: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        prev_hash = self._entries[-1]["chain_hash"] if self._entries else self.GENESIS
        body = {
            "seq": len(self._entries) + 1,
            "route": route,
            "tenant_hash": tenant_hash,
            "action": action,
            "details": details or {},
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        chain_hash = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        rec = dict(body)
        rec["chain_hash"] = chain_hash
        self._entries.append(rec)
        return dict(rec)

    def verify_chain(self) -> Dict[str, Any]:
        expected_prev = self.GENESIS
        for idx, rec in enumerate(self._entries):
            if rec.get("prev_hash") != expected_prev:
                return {"valid": False, "failed_index": idx, "reason": "PREV_HASH_MISMATCH", "count": len(self._entries)}
            body = {k: v for k, v in rec.items() if k != "chain_hash"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calc = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(calc, str(rec.get("chain_hash", ""))):
                return {"valid": False, "failed_index": idx, "reason": "HMAC_MISMATCH", "count": len(self._entries)}
            expected_prev = calc
        return {"valid": True, "failed_index": None, "reason": "OK", "count": len(self._entries)}

    def export_entries(self) -> List[Dict[str, Any]]:
        return [dict(e) for e in self._entries]
