#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 352 Companion Lab (Lab #129) — Tamper-Evident FinOps Circuit-Breaker Ledger,
Real-Time Bill-Shock Circuit Breaker & CI/CD FinOps Deploy Gate.

Zero third-party dependencies (Python 3.11+ stdlib only). MIT License.
Copyright (c) 2026 QuanTong Master Inc. / Laabe Studio.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from serverless_egress_finops_auditor import audit_serverless_finops_policy

SECRET_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|vercel_tok_[A-Za-z0-9]{12,}|cf_api_[A-Za-z0-9]{12,}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)"
)


class FinOpsLedgerSecurityError(ValueError):
    """Raised on weak HMAC keys, leaked cloud tokens, or non-monotonic ledger tampering."""


@dataclass
class CircuitBreakerLedgerEntry:
    sequence: int
    timestamp_epoch: int
    service: str
    platform: str
    hourly_burn_usd: float
    monthly_budget_usd: float
    action: str
    note: str
    prev_hash: str
    entry_hmac: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sequence": self.sequence,
            "timestamp_epoch": self.timestamp_epoch,
            "service": self.service,
            "platform": self.platform,
            "hourly_burn_usd": self.hourly_burn_usd,
            "monthly_budget_usd": self.monthly_budget_usd,
            "action": self.action,
            "note": self.note,
            "prev_hash": self.prev_hash,
            "entry_hmac": self.entry_hmac,
        }


class FinOpsCircuitBreakerLedger:
    """Append-only HMAC-SHA256 ledger for cloud spend telemetry and circuit-breaker actuations."""

    GENESIS_HASH = "0" * 64

    def __init__(self, hmac_secret: str) -> None:
        if len(hmac_secret) < 16:
            raise FinOpsLedgerSecurityError("HMAC secret must be at least 16 characters.")
        self._secret = hmac_secret.encode("utf-8")
        self._entries: List[CircuitBreakerLedgerEntry] = []

    def _sign(self, payload: Dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._secret, raw, hashlib.sha256).hexdigest()

    def record(
        self,
        *,
        timestamp_epoch: int,
        service: str,
        platform: str,
        hourly_burn_usd: float,
        monthly_budget_usd: float,
        action: str,
        note: str,
    ) -> CircuitBreakerLedgerEntry:
        if SECRET_RE.search(f"{service} {platform} {note}"):
            raise FinOpsLedgerSecurityError("Rejected FinOps ledger entry containing raw cloud/API credential.")
        if self._entries and timestamp_epoch < self._entries[-1].timestamp_epoch:
            raise FinOpsLedgerSecurityError("Non-monotonic timestamp rejected.")
        if monthly_budget_usd <= 0 or hourly_burn_usd < 0:
            raise ValueError("Invalid spend/budget numeric values.")

        seq = len(self._entries) + 1
        prev_hash = self._entries[-1].entry_hmac if self._entries else self.GENESIS_HASH
        body = {
            "sequence": seq,
            "timestamp_epoch": int(timestamp_epoch),
            "service": service,
            "platform": platform,
            "hourly_burn_usd": round(float(hourly_burn_usd), 4),
            "monthly_budget_usd": round(float(monthly_budget_usd), 4),
            "action": action,
            "note": note,
            "prev_hash": prev_hash,
        }
        sig = self._sign(body)
        entry = CircuitBreakerLedgerEntry(
            sequence=seq,
            timestamp_epoch=int(timestamp_epoch),
            service=service,
            platform=platform,
            hourly_burn_usd=body["hourly_burn_usd"],
            monthly_budget_usd=body["monthly_budget_usd"],
            action=action,
            note=note,
            prev_hash=prev_hash,
            entry_hmac=sig,
        )
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> Dict[str, Any]:
        expected_prev = self.GENESIS_HASH
        for idx, e in enumerate(self._entries, start=1):
            if e.sequence != idx:
                return {"valid": False, "broken_at_sequence": idx, "reason": "SEQUENCE_MISMATCH"}
            if e.prev_hash != expected_prev:
                return {"valid": False, "broken_at_sequence": idx, "reason": "PREV_HASH_BROKEN"}
            body = {
                "sequence": e.sequence,
                "timestamp_epoch": e.timestamp_epoch,
                "service": e.service,
                "platform": e.platform,
                "hourly_burn_usd": e.hourly_burn_usd,
                "monthly_budget_usd": e.monthly_budget_usd,
                "action": e.action,
                "note": e.note,
                "prev_hash": e.prev_hash,
            }
            if not hmac.compare_digest(e.entry_hmac, self._sign(body)):
                return {"valid": False, "broken_at_sequence": idx, "reason": "HMAC_MISMATCH"}
            expected_prev = e.entry_hmac
        return {"valid": True, "entry_count": len(self._entries), "head_hmac": expected_prev}


class BillShockCircuitBreaker:
    """Real-time FinOps circuit breaker evaluating burn velocity, egress spikes & invocation anomalies."""

    def evaluate_telemetry(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        triggers: List[Dict[str, str]] = []

        spend_ratio = float(telemetry.get("mtd_spend_ratio", 0.0))
        burn_multiplier = float(telemetry.get("hourly_burn_multiplier", 1.0))
        egress_gb_per_hour = float(telemetry.get("egress_gb_per_hour", 0.0))
        lambda_err_loop_rate = float(telemetry.get("lambda_retry_loop_ratio", 0.0))
        vercel_img_spike_ratio = float(telemetry.get("vercel_image_opt_spike_ratio", 1.0))
        waf_429_rate = float(telemetry.get("waf_rate_limit_ratio", 0.0))
        nat_spike_gb_hr = float(telemetry.get("nat_gateway_gb_per_hour", 0.0))

        if spend_ratio >= 0.95:
            triggers.append({"code": "HARD_BUDGET_CAP_REACHED", "severity": "critical"})
        if burn_multiplier >= 5.0:
            triggers.append({"code": "RUNAWAY_BURN_VELOCITY", "severity": "critical"})
        if egress_gb_per_hour >= 250.0:
            triggers.append({"code": "EGRESS_FLOOD_DETECTED", "severity": "critical"})
        if lambda_err_loop_rate >= 0.25:
            triggers.append({"code": "RECURSIVE_INVOCATION_STORM", "severity": "critical"})
        if vercel_img_spike_ratio >= 4.0:
            triggers.append({"code": "VERCEL_IMAGE_OPT_SPIKE", "severity": "high"})
        if waf_429_rate >= 0.30:
            triggers.append({"code": "EDOS_WAF_PRESSURE", "severity": "high"})
        if nat_spike_gb_hr >= 50.0:
            triggers.append({"code": "NAT_GATEWAY_BLEED_SPIKE", "severity": "high"})

        critical_count = sum(1 for t in triggers if t["severity"] == "critical")
        if critical_count >= 2 or spend_ratio >= 0.95:
            state = "HARD_CIRCUIT_OPEN"
        elif critical_count == 1:
            state = "SHED_NON_CRITICAL"
        elif triggers:
            state = "THROTTLE_EDGE"
        else:
            state = "NOMINAL"

        return {
            "state": state,
            "tripped": len(triggers) > 0,
            "critical_count": critical_count,
            "trigger_count": len(triggers),
            "triggers": triggers,
        }


class FinOpsDeployGate:
    """CI/CD deployment release gate combining 18 FinOps rules, ledger integrity & live circuit state."""

    def evaluate_deploy(
        self,
        policy: Dict[str, Any],
        ledger: FinOpsCircuitBreakerLedger,
        telemetry: Dict[str, Any],
        *,
        waivers: Optional[List[Dict[str, Any]]] = None,
        now_epoch: int = 1800000000,
    ) -> Dict[str, Any]:
        audit = audit_serverless_finops_policy(policy)
        chain = ledger.verify_chain()
        cb = BillShockCircuitBreaker().evaluate_telemetry(telemetry)

        active_waived = set()
        expired = []
        for w in (waivers or []):
            rid = str(w.get("rule_id", ""))
            if int(w.get("expires_at_epoch", 0)) >= now_epoch and w.get("approved_by"):
                active_waived.add(rid)
            else:
                expired.append(rid or "UNKNOWN")

        blocking = []
        for f in audit["findings"]:
            if f["severity"] == "error" or f["rule_id"] not in active_waived:
                blocking.append(f["rule_id"])

        reasons: List[str] = []
        if blocking:
            reasons.append(f"FINOPS_POLICY_VIOLATIONS:{','.join(sorted(blocking))}")
        if not chain["valid"]:
            reasons.append(f"LEDGER_TAMPERED:{chain.get('reason', 'UNKNOWN')}")
        if chain.get("entry_count", 0) == 0:
            reasons.append("EMPTY_FINOPS_LEDGER")
        if cb["state"] in ("HARD_CIRCUIT_OPEN", "SHED_NON_CRITICAL"):
            reasons.append(f"LIVE_CIRCUIT_BREAKER:{cb['state']}")
        if expired:
            reasons.append(f"EXPIRED_WAIVERS:{','.join(sorted(expired))}")

        return {
            "decision": "ALLOW" if not reasons else "BLOCK",
            "finops_score": audit["finops_score"],
            "circuit_state": cb["state"],
            "blocking_reasons": reasons,
            "ledger_valid": chain["valid"],
        }
