#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #117 (Book 328) -- Dual-Write Parity Verifier, Shadow-Read Gate & Tamper-Evident Migration Ledger
Zero-dependency Python 3.11+ stdlib implementation:
  - Canonical row-level SHA-256 parity comparison between legacy and expanded target schemas
  - Shadow-read latency & semantic diff gate (p99 delta <= 15%, zero mismatches)
  - Tamper-evident HMAC-SHA256 hash-chained MigrationAuditLedger
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Callable, Dict, List, Optional


def canonical_row_digest(row: Dict[str, Any]) -> str:
    payload = json.dumps(row, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class DualWriteParityVerifier:
    """Compare source and target row batches via deterministic canonical SHA-256 digests."""

    def __init__(self, required_parity_pct: float = 99.999) -> None:
        if required_parity_pct <= 0.0 or required_parity_pct > 100.0:
            raise ValueError("required_parity_pct must be in (0, 100]")
        self.required_parity_pct = required_parity_pct

    def compare_snapshots(
        self,
        source_rows: Dict[str, Dict[str, Any]],
        target_rows: Dict[str, Dict[str, Any]],
        projection: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        proj = projection or (lambda r: r)
        all_keys = sorted(set(source_rows.keys()) | set(target_rows.keys()))
        missing_in_target: List[str] = []
        extra_in_target: List[str] = []
        mismatched_keys: List[str] = []
        matched = 0

        for k in all_keys:
            in_src = k in source_rows
            in_tgt = k in target_rows
            if in_src and not in_tgt:
                missing_in_target.append(k)
            elif in_tgt and not in_src:
                extra_in_target.append(k)
            else:
                d_src = canonical_row_digest(proj(source_rows[k]))
                d_tgt = canonical_row_digest(proj(target_rows[k]))
                if d_src == d_tgt:
                    matched += 1
                else:
                    mismatched_keys.append(k)

        total = len(all_keys)
        parity_pct = 100.0 if total == 0 else round((matched / total) * 100.0, 5)
        diff_count = len(missing_in_target) + len(extra_in_target) + len(mismatched_keys)
        ready = (parity_pct >= self.required_parity_pct) and (diff_count == 0)

        return {
            "total_rows": total,
            "matched_rows": matched,
            "diff_count": diff_count,
            "parity_pct": parity_pct,
            "missing_in_target": missing_in_target,
            "extra_in_target": extra_in_target,
            "mismatched_keys": mismatched_keys,
            "cutover_ready": ready,
        }

    def evaluate_shadow_reads(
        self,
        samples: List[Dict[str, Any]],
        max_p99_delta_pct: float = 15.0,
    ) -> Dict[str, Any]:
        if not samples:
            return {"pass": False, "reason": "no_samples", "sample_count": 0}
        mismatches = 0
        old_lat: List[float] = []
        new_lat: List[float] = []
        for s in samples:
            if canonical_row_digest(s["old_result"]) != canonical_row_digest(s["new_result"]):
                mismatches += 1
            old_lat.append(float(s["old_ms"]))
            new_lat.append(float(s["new_ms"]))
        old_lat.sort()
        new_lat.sort()
        idx = min(len(old_lat) - 1, max(0, int(len(old_lat) * 0.99)))
        old_p99 = max(0.001, old_lat[idx])
        new_p99 = new_lat[idx]
        delta_pct = round(((new_p99 - old_p99) / old_p99) * 100.0, 2)
        passed = (mismatches == 0) and (delta_pct <= max_p99_delta_pct)
        return {
            "pass": passed,
            "sample_count": len(samples),
            "semantic_mismatches": mismatches,
            "old_p99_ms": round(old_p99, 2),
            "new_p99_ms": round(new_p99, 2),
            "p99_delta_pct": delta_pct,
        }


class MigrationAuditLedger:
    """Append-only HMAC-SHA256 hash-chained audit ledger for zero-downtime DB migrations."""

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 32:
            raise ValueError("MigrationAuditLedger HMAC key must be >= 32 bytes")
        self._key = hmac_key
        self.entries: List[Dict[str, Any]] = []

    def append(
        self,
        migration_id: str,
        phase: str,
        actor: str,
        ddl_sha256: str,
        metadata: Dict[str, Any],
        timestamp: int,
    ) -> Dict[str, Any]:
        prev = self.entries[-1]["entry_hmac"] if self.entries else "0" * 64
        payload = {
            "seq": len(self.entries) + 1,
            "timestamp": int(timestamp),
            "migration_id": str(migration_id),
            "phase": str(phase),
            "actor": str(actor),
            "ddl_sha256": str(ddl_sha256),
            "metadata": metadata,
            "prev_hmac": prev,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        rec = dict(payload)
        rec["entry_hmac"] = digest
        self.entries.append(rec)
        return rec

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
