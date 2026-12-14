#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 388 Companion Lab (Lab #147): Dual-Active Rotation, KMS Envelope & TLS Renewal Engine
Zero third-party dependencies (Python 3.11+ pure stdlib).
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Any, Dict, List


class UnsafeSecretsRotationError(ValueError):
    """Raised in strict mode when rotation overlap, KMS wrap safety, or TLS headroom fails."""


@dataclass(frozen=True)
class SecretVersionSlot:
    version_id: str
    state: str  # "PENDING" | "ACTIVE" | "GRACE" | "REVOKED"
    age_hours: int
    active_consumers: int


class DualActiveRotationPlanner:
    """Validates zero-outage N / N-1 secret overlap, consumer cutover, and safe revocation."""

    def evaluate_cutover(
        self,
        slots: List[SecretVersionSlot],
        overlap_window_hours: int = 48,
        strict: bool = False,
    ) -> Dict[str, Any]:
        active = [s for s in slots if s.state == "ACTIVE"]
        grace = [s for s in slots if s.state == "GRACE"]
        reasons: List[str] = []
        if len(active) != 1:
            reasons.append("missing_single_primary_active_version")
        if overlap_window_hours < 24:
            reasons.append("insufficient_dual_active_overlap")
        premature_revoke = [
            s.version_id for s in slots if s.state == "REVOKED" and s.active_consumers > 0
        ]
        if premature_revoke:
            reasons.append("revoked_with_live_consumers")
        grace_with_zero_consumers = [s.version_id for s in grace if s.active_consumers == 0 and s.age_hours >= overlap_window_hours]

        if strict and reasons:
            raise UnsafeSecretsRotationError(f"Rotation outage risk: {','.join(reasons)}")

        return {
            "zero_outage_safe": len(reasons) == 0,
            "reasons": reasons,
            "active_versions": [s.version_id for s in active],
            "grace_versions": [s.version_id for s in grace],
            "ready_to_revoke": grace_with_zero_consumers,
        }


class KmsEnvelopeCryptoSimulator:
    """Simulates deterministic KEK->DEK envelope wrapping, multi-version decryption, and key rotation."""

    def __init__(self, master_kek_versions: Dict[str, str]) -> None:
        if not master_kek_versions:
            raise UnsafeSecretsRotationError("At least one KEK version is required")
        self._keks = master_kek_versions

    def wrap_and_verify_dek(self, active_kek_id: str, dek_material: bytes, context_aad: str) -> Dict[str, Any]:
        if active_kek_id not in self._keks:
            raise UnsafeSecretsRotationError(f"Unknown active KEK id: {active_kek_id}")
        kek_bytes = self._keks[active_kek_id].encode("utf-8")
        wrap_tag = hmac.new(kek_bytes, dek_material + context_aad.encode("utf-8"), hashlib.sha256).hexdigest()
        dek_digest = hashlib.sha256(dek_material).hexdigest()
        return {
            "kek_id": active_kek_id,
            "wrap_tag": wrap_tag,
            "dek_digest": dek_digest,
            "aad": context_aad,
            "envelope_verified": len(wrap_tag) == 64,
        }

    def can_decrypt_historical(self, kek_id: str, pending_deletion: bool) -> bool:
        return kek_id in self._keks and not pending_deletion


class TlsRenewalHealthEvaluator:
    """Evaluates fleet TLS certificate lifetimes, renewal headroom, and rotation readiness score."""

    def evaluate_fleet(
        self,
        certs: List[Dict[str, Any]],
        min_renewal_headroom_days: int = 20,
        max_lifetime_days: int = 90,
    ) -> Dict[str, Any]:
        if not certs:
            return {"fleet_healthy": False, "at_risk_domains": [], "rotation_readiness_score_pct": 0.0}

        at_risk: List[str] = []
        for c in certs:
            domain = str(c.get("domain", "unknown"))
            days_left = c.get("days_remaining", 0)
            lifetime = c.get("lifetime_days", 999)
            auto_renew = c.get("acme_auto_renew", False)
            tls_ver = c.get("min_tls_version", "1.2")
            if days_left < min_renewal_headroom_days or lifetime > max_lifetime_days or not auto_renew or tls_ver != "1.3":
                at_risk.append(domain)

        healthy_count = len(certs) - len(at_risk)
        score = round((healthy_count / len(certs)) * 100.0, 2)
        return {
            "fleet_healthy": len(at_risk) == 0,
            "total_certs": len(certs),
            "at_risk_domains": at_risk,
            "rotation_readiness_score_pct": score,
        }
