#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #116 (Book 327) -- Zero-Downtime Dual-Slot Secrets Rotation Coordinator & Tamper-Evident Audit Ledger
Zero-dependency Python 3.11+ stdlib implementation:
  - 4-stage zero-downtime secret rotation state machine (CREATE -> SET -> TEST -> FINISH)
  - Dual-slot AWSCURRENT / AWSPREVIOUS / AWSPENDING with overlap grace period & safe rollback
  - Multi-cloud KEK/Secret policy drift comparator (AWS / GCP / Azure / Vault)
  - Tamper-evident HMAC-SHA256 hash-chained SecretsAuditLedger (zero raw secret values)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


@dataclass
class SecretVersionSlot:
    version_id: str
    secret_sha256: str
    created_at: int
    stage: str  # AWSCURRENT | AWSPREVIOUS | AWSPENDING | DEPRECATED


@dataclass
class RotationState:
    secret_name: str
    overlap_grace_seconds: int
    current: SecretVersionSlot
    previous: Optional[SecretVersionSlot] = None
    pending: Optional[SecretVersionSlot] = None
    pending_phase: str = "IDLE"  # IDLE | CREATED | SET | TESTED
    last_promoted_at: int = 0
    history: List[str] = field(default_factory=list)


class DualSlotRotationCoordinator:
    """Zero-downtime 4-stage secret rotation engine (CREATE -> SET -> TEST -> FINISH)."""

    def __init__(self, secret_name: str, initial_secret: str, now: int, overlap_grace_seconds: int = 600) -> None:
        if overlap_grace_seconds < 300:
            raise ValueError("overlap_grace_seconds must be >= 300 for zero-downtime rollover")
        ver_id = "v0001-" + secrets.token_hex(4)
        fp = hashlib.sha256(initial_secret.encode("utf-8")).hexdigest()
        self.state = RotationState(
            secret_name=secret_name,
            overlap_grace_seconds=overlap_grace_seconds,
            current=SecretVersionSlot(version_id=ver_id, secret_sha256=fp, created_at=now, stage="AWSCURRENT"),
            last_promoted_at=now,
        )
        self._seq = 1
        self._active_hashes: Dict[str, str] = {ver_id: fp}

    def begin_create_secret(self, candidate_secret: str, now: int) -> SecretVersionSlot:
        if self.state.pending is not None:
            raise RuntimeError("A pending rotation is already in progress; finish or abort first")
        fp = hashlib.sha256(candidate_secret.encode("utf-8")).hexdigest()
        if fp == self.state.current.secret_sha256:
            raise ValueError("Candidate secret must differ from current active secret")
        self._seq += 1
        ver_id = f"v{self._seq:04d}-{secrets.token_hex(4)}"
        slot = SecretVersionSlot(version_id=ver_id, secret_sha256=fp, created_at=now, stage="AWSPENDING")
        self.state.pending = slot
        self.state.pending_phase = "CREATED"
        self.state.history.append(f"CREATE:{ver_id}@{now}")
        return slot

    def set_secret_on_target(self, target_apply_fn: Callable[[str], bool], now: int) -> None:
        if self.state.pending is None or self.state.pending_phase != "CREATED":
            raise RuntimeError("set_secret requires pending phase CREATED")
        ok = bool(target_apply_fn(self.state.pending.version_id))
        if not ok:
            self.abort_pending(now, reason="target_set_failed")
            raise RuntimeError("Target credential provisioning failed; pending rotation aborted safely")
        self._active_hashes[self.state.pending.version_id] = self.state.pending.secret_sha256
        self.state.pending_phase = "SET"
        self.state.history.append(f"SET:{self.state.pending.version_id}@{now}")

    def test_pending_secret(self, health_probe_fn: Callable[[str], bool], now: int) -> None:
        if self.state.pending is None or self.state.pending_phase != "SET":
            raise RuntimeError("test_secret requires pending phase SET")
        ok = bool(health_probe_fn(self.state.pending.version_id))
        if not ok:
            self.abort_pending(now, reason="health_probe_failed")
            raise RuntimeError("Pending secret health probe failed; rolled back with zero impact to AWSCURRENT")
        self.state.pending_phase = "TESTED"
        self.state.history.append(f"TEST_PASS:{self.state.pending.version_id}@{now}")

    def finish_promote(self, now: int) -> SecretVersionSlot:
        if self.state.pending is None or self.state.pending_phase != "TESTED":
            raise RuntimeError("finish_promote requires verified TESTED pending secret")
        old_cur = self.state.current
        old_cur.stage = "AWSPREVIOUS"
        self.state.previous = old_cur
        new_cur = self.state.pending
        new_cur.stage = "AWSCURRENT"
        self.state.current = new_cur
        self.state.pending = None
        self.state.pending_phase = "IDLE"
        self.state.last_promoted_at = now
        self.state.history.append(f"FINISH:{new_cur.version_id}@{now}")
        return new_cur

    def abort_pending(self, now: int, reason: str = "manual_abort") -> bool:
        if self.state.pending is None:
            return False
        pid = self.state.pending.version_id
        self._active_hashes.pop(pid, None)
        self.state.pending = None
        self.state.pending_phase = "IDLE"
        self.state.history.append(f"ABORT:{pid}:{reason}@{now}")
        return True

    def rollback_to_previous(self, now: int) -> SecretVersionSlot:
        if self.state.previous is None:
            raise RuntimeError("No AWSPREVIOUS slot available for rollback")
        prev = self.state.previous
        cur = self.state.current
        prev.stage = "AWSCURRENT"
        cur.stage = "AWSPREVIOUS"
        self.state.current = prev
        self.state.previous = cur
        self.state.last_promoted_at = now
        self.state.history.append(f"ROLLBACK:{prev.version_id}@{now}")
        return prev

    def accepts_secret(self, candidate_secret: str, now: int) -> bool:
        fp = hashlib.sha256(candidate_secret.encode("utf-8")).hexdigest()
        if hmac.compare_digest(fp, self.state.current.secret_sha256):
            return True
        if self.state.previous is not None:
            within_grace = (now - self.state.last_promoted_at) <= self.state.overlap_grace_seconds
            if within_grace and hmac.compare_digest(fp, self.state.previous.secret_sha256):
                return True
        return False


def compare_multicloud_kms_posture(
    clouds: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    """Compare rotation period, deletion window, and key policy hashes across AWS/GCP/Azure/Vault."""
    drifts: List[Dict[str, Any]] = []
    if not clouds:
        return {"in_sync": True, "cloud_count": 0, "drifts": []}
    baseline_cloud = sorted(clouds.keys())[0]
    base = clouds[baseline_cloud]
    for cname in sorted(clouds.keys())[1:]:
        cur = clouds[cname]
        for field_name in ("rotation_period_days", "pending_deletion_window_days", "policy_digest", "cipher"):
            if cur.get(field_name) != base.get(field_name):
                drifts.append({
                    "baseline_cloud": baseline_cloud,
                    "drifted_cloud": cname,
                    "field": field_name,
                    "expected": base.get(field_name),
                    "actual": cur.get(field_name),
                })
    return {
        "in_sync": len(drifts) == 0,
        "cloud_count": len(clouds),
        "baseline_cloud": baseline_cloud,
        "drifts": drifts,
    }


class SecretsAuditLedger:
    """Append-only tamper-evident HMAC-SHA256 hash-chained audit ledger (zero raw secrets)."""

    FORBIDDEN_KEYS = {"raw_secret", "plaintext", "password", "private_key", "access_key_secret", "token"}

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 32:
            raise ValueError("Ledger HMAC key must be at least 32 bytes")
        self._key = hmac_key
        self.entries: List[Dict[str, Any]] = []

    def append(self, event_type: str, actor: str, resource: str, metadata: Dict[str, Any], timestamp: int) -> Dict[str, Any]:
        for k in metadata.keys():
            if k.lower() in self.FORBIDDEN_KEYS:
                raise ValueError(f"Refusing to log sensitive field '{k}' in audit ledger (MSR012)")
        prev_hash = self.entries[-1]["entry_hmac"] if self.entries else "0" * 64
        seq = len(self.entries) + 1
        payload = {
            "seq": seq,
            "timestamp": int(timestamp),
            "event_type": str(event_type),
            "actor": str(actor),
            "resource": str(resource),
            "metadata": metadata,
            "prev_hmac": prev_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        record = dict(payload)
        record["entry_hmac"] = digest
        self.entries.append(record)
        return record

    def verify_chain(self) -> bool:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self.entries, start=1):
            if rec.get("seq") != idx or rec.get("prev_hmac") != expected_prev:
                return False
            payload = {k: v for k, v in rec.items() if k != "entry_hmac"}
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calc = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(calc, str(rec.get("entry_hmac", ""))):
                return False
            expected_prev = calc
        return True
