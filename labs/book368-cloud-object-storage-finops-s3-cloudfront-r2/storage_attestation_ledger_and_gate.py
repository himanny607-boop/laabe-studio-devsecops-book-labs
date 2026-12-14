#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 368 Companion Lab (Lab #137): Append-Only Storage FinOps Attestation Ledger,
Credential Leak Blocker, 7-Signal Egress/Storage Drift Breaker & CI/CD Gate.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any, Dict, List

from storage_finops_policy_auditor import audit_storage_finops_policy

SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ASIA[0-9A-Z]{16}"),
    re.compile(r"cf_r2_[A-Za-z0-9_]{20,}"),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    re.compile(r"X-Amz-Signature=[0-9a-f]{32,}"),
]


class StorageFinopsSecurityError(ValueError):
    pass


def contains_sensitive_storage_credential(text: str) -> bool:
    return any(p.search(text) for p in SECRET_PATTERNS)


class StorageAttestationLedger:
    def __init__(self, hmac_key: str) -> None:
        if len(hmac_key) < 16:
            raise StorageFinopsSecurityError("HMAC key must be >= 16 chars")
        self._key = hmac_key.encode("utf-8")
        self.records: List[Dict[str, Any]] = []

    def append(self, actor: str, action: str, metadata: Dict[str, Any]) -> Dict[str, Any]:
        serialized = json.dumps(metadata, sort_keys=True, separators=(",", ":"))
        if contains_sensitive_storage_credential(serialized) or contains_sensitive_storage_credential(actor):
            raise StorageFinopsSecurityError("Blocked raw AWS/R2/CloudFront secret or signed URL in metadata")
        prev_hash = self.records[-1]["entry_hash"] if self.records else "0" * 64
        body = f"{len(self.records)+1}|{prev_hash}|{actor}|{action}|{serialized}"
        entry_hash = hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()
        rec = {
            "seq": len(self.records) + 1,
            "prev_hash": prev_hash,
            "actor": actor,
            "action": action,
            "metadata": metadata,
            "entry_hash": entry_hash,
        }
        self.records.append(rec)
        return rec

    def verify_chain(self) -> bool:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self.records, start=1):
            if rec["seq"] != idx or rec["prev_hash"] != expected_prev:
                return False
            serialized = json.dumps(rec["metadata"], sort_keys=True, separators=(",", ":"))
            body = f"{rec['seq']}|{rec['prev_hash']}|{rec['actor']}|{rec['action']}|{serialized}"
            expected_hash = hmac.new(self._key, body.encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_hash, rec["entry_hash"]):
                return False
            expected_prev = rec["entry_hash"]
        return True


class StorageDriftMonitor:
    THRESHOLDS = {
        "egress_tb_daily_spike_pct": ("max", 18.0),
        "cache_hit_ratio_drop_pct": ("max", 5.0),
        "incomplete_mpu_gb": ("max", 250.0),
        "small_object_ratio_pct": ("max", 20.0),
        "list_requests_per_min": ("max", 5000),
        "kms_unbucketed_pct": ("max", 0.0),
        "noncurrent_version_waste_tb": ("max", 2.0),
    }

    def evaluate(self, telemetry: Dict[str, Any]) -> Dict[str, Any]:
        breached: List[str] = []
        for sig, (_, limit) in self.THRESHOLDS.items():
            if telemetry.get(sig, 0) > limit:
                breached.append(sig)
        return {"healthy": len(breached) == 0, "breached_signals": breached}


class StorageFinopsReleaseGate:
    def evaluate(self, policy: Dict[str, Any], telemetry: Dict[str, Any], savings_pct: float) -> Dict[str, Any]:
        audit = audit_storage_finops_policy(policy)
        drift = StorageDriftMonitor().evaluate(telemetry)
        reasons: List[str] = [f["rule_id"] for f in audit["findings"] if f["level"] == "error"]
        reasons.extend(drift["breached_signals"])
        if savings_pct < 30.0:
            reasons.append("savings_below_30_pct")
        return {
            "approved": len(reasons) == 0 and audit["passed"],
            "blocking_reasons": reasons,
            "finops_score": audit["score"],
        }
