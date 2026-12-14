#!/usr/bin/env python3
"""
Book292 Companion Lab -- Module 3: Chunked Backfill Throttler, Shadow Parity Verifier, Rollback Evaluator & Audit Chain.

Zero-dependency Python 3.11+ zero-downtime migration engines:
  - ChunkedBackfillThrottler: keyset-cursor batch sizing with standby replica-lag & CPU circuit breaker + adaptive backoff
  - ShadowParityChecksumVerifier: deterministic chunk-level SHA-256 checksum comparison with row-level drift repair queue
  - MigrationRollbackPlaybookEngine: evaluates N-1/N schema compatibility, canary error-budget cutover & rollback readiness
  - MigrationAuditChain: tamper-evident HMAC-SHA256 migration governance ledger
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


class ChunkedBackfillThrottler:
    """Adaptive keyset-cursor backfill governor enforcing replica-lag and CPU circuit breakers."""

    def __init__(
        self,
        initial_batch_size: int = 2000,
        min_batch_size: int = 200,
        max_batch_size: int = 10000,
        max_replica_lag_ms: int = 500,
        max_primary_cpu_pct: float = 75.0,
    ) -> None:
        if min_batch_size < 1 or initial_batch_size < min_batch_size or initial_batch_size > max_batch_size:
            raise ValueError("Invalid batch size bounds")
        self.batch_size = initial_batch_size
        self.min_batch_size = min_batch_size
        self.max_batch_size = max_batch_size
        self.max_replica_lag_ms = max_replica_lag_ms
        self.max_primary_cpu_pct = max_primary_cpu_pct
        self.cursor_id = 0
        self.rows_processed = 0
        self.consecutive_pauses = 0
        self.aborted = False

    def evaluate_next_chunk(self, replica_lag_ms: int, primary_cpu_pct: float, max_consecutive_pauses: int = 5) -> dict[str, Any]:
        if self.aborted:
            return {"action": "ABORTED", "batch_size": 0, "sleep_ms": 0, "reason": "CIRCUIT_ABORTED"}

        if replica_lag_ms > self.max_replica_lag_ms or primary_cpu_pct > self.max_primary_cpu_pct:
            self.consecutive_pauses += 1
            self.batch_size = max(self.min_batch_size, self.batch_size // 2)
            if self.consecutive_pauses >= max_consecutive_pauses:
                self.aborted = True
                return {
                    "action": "ABORT",
                    "batch_size": 0,
                    "sleep_ms": 0,
                    "reason": f"SUSTAINED_PRESSURE_PAUSES:{self.consecutive_pauses}",
                }
            sleep_ms = min(30000, 500 * (2 ** (self.consecutive_pauses - 1)))
            reason = "REPLICA_LAG_BREAKER" if replica_lag_ms > self.max_replica_lag_ms else "PRIMARY_CPU_BREAKER"
            return {
                "action": "PAUSE",
                "batch_size": self.batch_size,
                "sleep_ms": sleep_ms,
                "reason": reason,
                "consecutive_pauses": self.consecutive_pauses,
            }

        self.consecutive_pauses = 0
        # Healthy headroom -> gradually ramp batch size up by 25% capped at max_batch_size
        if replica_lag_ms <= self.max_replica_lag_ms * 0.4 and primary_cpu_pct <= self.max_primary_cpu_pct * 0.7:
            self.batch_size = min(self.max_batch_size, int(self.batch_size * 1.25))

        return {
            "action": "RUN",
            "batch_size": self.batch_size,
            "sleep_ms": 50,
            "cursor_id": self.cursor_id,
            "reason": "HEALTHY",
        }

    def commit_chunk(self, new_cursor_id: int, rows_updated: int) -> dict[str, Any]:
        if new_cursor_id < self.cursor_id:
            raise ValueError("Cursor must advance monotonically")
        if rows_updated < 0:
            raise ValueError("rows_updated must be >= 0")
        self.cursor_id = new_cursor_id
        self.rows_processed += rows_updated
        return {"cursor_id": self.cursor_id, "rows_processed": self.rows_processed}


class ShadowParityChecksumVerifier:
    """Chunk-level and row-level SHA-256 parity verifier between legacy and target schemas."""

    @staticmethod
    def _row_hash(row_id: Any, record: dict[str, Any]) -> str:
        raw = json.dumps({"id": row_id, "data": record}, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def compare_chunk(
        self,
        chunk_id: str,
        legacy_rows: dict[Any, dict[str, Any]],
        shadow_rows: dict[Any, dict[str, Any]],
    ) -> dict[str, Any]:
        all_ids = sorted(set(legacy_rows.keys()) | set(shadow_rows.keys()))
        missing_in_shadow: list[Any] = []
        extra_in_shadow: list[Any] = []
        value_mismatches: list[Any] = []

        h_leg = hashlib.sha256()
        h_shd = hashlib.sha256()
        for rid in all_ids:
            in_l = rid in legacy_rows
            in_s = rid in shadow_rows
            if in_l:
                h_leg.update(self._row_hash(rid, legacy_rows[rid]).encode("ascii"))
            if in_s:
                h_shd.update(self._row_hash(rid, shadow_rows[rid]).encode("ascii"))
            if in_l and not in_s:
                missing_in_shadow.append(rid)
            elif in_s and not in_l:
                extra_in_shadow.append(rid)
            elif legacy_rows[rid] != shadow_rows[rid]:
                value_mismatches.append(rid)

        d_leg = h_leg.hexdigest()
        d_shd = h_shd.hexdigest()
        repair_queue = sorted(set(missing_in_shadow) | set(value_mismatches))
        drift_count = len(missing_in_shadow) + len(extra_in_shadow) + len(value_mismatches)
        return {
            "chunk_id": chunk_id,
            "total_keys": len(all_ids),
            "parity_ok": (drift_count == 0 and d_leg == d_shd),
            "drift_count": drift_count,
            "missing_in_shadow": missing_in_shadow,
            "extra_in_shadow": extra_in_shadow,
            "value_mismatches": value_mismatches,
            "repair_queue": repair_queue,
            "legacy_sha256": d_leg,
            "shadow_sha256": d_shd,
        }


class MigrationRollbackPlaybookEngine:
    """Verify N-1/N schema compatibility, canary error-budget cutover, and instant rollback feasibility."""

    def evaluate_n_minus_1_compatibility(
        self,
        added_nullable_cols: list[str],
        added_non_null_without_default: list[str],
        dropped_or_renamed_cols: list[str],
        type_changed_cols: list[str],
    ) -> dict[str, Any]:
        blockers: list[str] = []
        for c in added_non_null_without_default:
            blockers.append(f"NON_NULL_NO_DEFAULT:{c}")
        for c in dropped_or_renamed_cols:
            blockers.append(f"DESTRUCTIVE_DROP_OR_RENAME:{c}")
        for c in type_changed_cols:
            blockers.append(f"BREAKING_TYPE_CHANGE:{c}")
        return {
            "compatible": len(blockers) == 0,
            "safe_additions": len(added_nullable_cols),
            "blockers": blockers,
        }

    def evaluate_canary_cutover(
        self,
        canary_traffic_pct: float,
        error_rate_pct: float,
        p99_latency_ms: float,
        baseline_p99_ms: float,
        max_error_rate_pct: float = 0.25,
        max_latency_multiplier: float = 1.50,
    ) -> dict[str, Any]:
        if not (0.0 <= canary_traffic_pct <= 100.0):
            raise ValueError("canary_traffic_pct must be in [0, 100]")
        if baseline_p99_ms <= 0:
            raise ValueError("baseline_p99_ms must be > 0")

        reasons: list[str] = []
        if error_rate_pct > max_error_rate_pct:
            reasons.append(f"ERROR_RATE_EXCEEDED:{error_rate_pct}>{max_error_rate_pct}")
        latency_ratio = round(p99_latency_ms / baseline_p99_ms, 3)
        if latency_ratio > max_latency_multiplier:
            reasons.append(f"P99_REGRESSION:{latency_ratio}x>{max_latency_multiplier}x")

        if reasons:
            return {
                "decision": "AUTO_ROLLBACK",
                "next_traffic_pct": 0.0,
                "latency_ratio": latency_ratio,
                "reasons": reasons,
            }

        next_step = {0.0: 5.0, 5.0: 25.0, 25.0: 50.0, 50.0: 100.0}.get(canary_traffic_pct, 100.0)
        return {
            "decision": "PROMOTE" if canary_traffic_pct < 100.0 else "COMPLETE",
            "next_traffic_pct": next_step,
            "latency_ratio": latency_ratio,
            "reasons": ["CANARY_HEALTHY"],
        }


class MigrationAuditChain:
    """Tamper-evident HMAC-SHA256 hash-chained ledger for DDL, backfill, checksum, and cutover events."""

    def __init__(self, signing_secret: str) -> None:
        if not signing_secret:
            raise ValueError("signing_secret must be non-empty")
        self._secret = signing_secret.encode("utf-8")
        self.entries: list[dict[str, Any]] = []

    def append(self, phase: str, action: str, details: dict[str, Any], timestamp: int) -> dict[str, Any]:
        prev_hash = self.entries[-1]["chain_hash"] if self.entries else "0" * 64
        seq = len(self.entries) + 1
        body = {
            "seq": seq,
            "timestamp": timestamp,
            "phase": phase,
            "action": action,
            "details": details,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        chain_hash = hmac.new(self._secret, canonical, hashlib.sha256).hexdigest()
        rec = dict(body, chain_hash=chain_hash)
        self.entries.append(rec)
        return rec

    def verify(self) -> dict[str, Any]:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self.entries, 1):
            if rec.get("seq") != idx:
                return {"valid": False, "broken_seq": idx, "reason": "SEQ_MISMATCH"}
            if rec.get("prev_hash") != expected_prev:
                return {"valid": False, "broken_seq": idx, "reason": "PREV_HASH_BROKEN"}
            body = {k: v for k, v in rec.items() if k != "chain_hash"}
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            recomputed = hmac.new(self._secret, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(recomputed, rec.get("chain_hash", "")):
                return {"valid": False, "broken_seq": idx, "reason": "HMAC_MISMATCH"}
            expected_prev = recomputed
        return {"valid": True, "length": len(self.entries), "head_hash": expected_prev}
