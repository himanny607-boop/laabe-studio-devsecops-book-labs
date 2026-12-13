#!/usr/bin/env python3
"""
Book259 — 2027 SQLite WAL, Litestream & Single-Node Production Mastery
Module 3: Litestream Continuous WAL Streaming Simulator, PITR Recovery Engine & Single-Node FinOps Calculator
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SnapshotObject:
    generation: str
    index: int
    timestamp_utc: int
    raw_sha256: str
    compressed_bytes: bytes
    raw_size: int


@dataclass(frozen=True)
class WalSegmentObject:
    generation: str
    seq: int
    timestamp_utc: int
    prev_chain_sha256: str
    payload_sha256: str
    chain_sha256: str
    compressed_sql: bytes
    statement_count: int


class ObjectStoreReplica:
    """In-memory S3/R2 compatible object store replica for Litestream snapshots & WAL segments."""

    def __init__(self, bucket: str, prefix: str = "litestream/app.db") -> None:
        self.bucket = bucket
        self.prefix = prefix
        self.snapshots: dict[str, list[SnapshotObject]] = {}
        self.segments: dict[str, list[WalSegmentObject]] = {}

    def put_snapshot(self, snap: SnapshotObject) -> str:
        self.snapshots.setdefault(snap.generation, []).append(snap)
        return f"s3://{self.bucket}/{self.prefix}/generations/{snap.generation}/snapshots/{snap.index:08x}.snapshot.lz"

    def put_segment(self, seg: WalSegmentObject) -> str:
        self.segments.setdefault(seg.generation, []).append(seg)
        return f"s3://{self.bucket}/{self.prefix}/generations/{seg.generation}/wal/{seg.seq:08x}.wal.lz"

    def list_generations(self) -> list[str]:
        return sorted(set(self.snapshots.keys()) | set(self.segments.keys()))

    def prune_retention(self, current_utc: int, retention_seconds: int) -> dict[str, int]:
        """Retain the latest snapshot <= cutoff plus all newer snapshots/segments."""
        cutoff = current_utc - retention_seconds
        pruned_snaps = 0
        pruned_segs = 0
        for gen in list(self.snapshots.keys()):
            snaps = sorted(self.snapshots[gen], key=lambda s: s.timestamp_utc)
            keep_snaps = [s for s in snaps if s.timestamp_utc >= cutoff]
            older = [s for s in snaps if s.timestamp_utc < cutoff]
            if older:
                # Always keep the newest base snapshot before cutoff so PITR within retention works
                keep_snaps = [older[-1]] + keep_snaps
                pruned_snaps += len(older) - 1
            self.snapshots[gen] = keep_snaps
            min_ts = keep_snaps[0].timestamp_utc if keep_snaps else cutoff
            segs = self.segments.get(gen, [])
            kept_segs = [sg for sg in segs if sg.timestamp_utc >= min_ts]
            pruned_segs += len(segs) - len(kept_segs)
            self.segments[gen] = kept_segs
        return {"pruned_snapshots": pruned_snaps, "pruned_segments": pruned_segs}


class LitestreamReplicator:
    """
    Deterministic continuous replication and Point-in-Time Recovery (PITR) engine:
      - Captures full SQLite binary base snapshots via sqlite3 backup API
      - Captures chained, SHA-256-verified logical WAL segments with timestamps
      - Restores cleanly to any UTC point in time and verifies PRAGMA integrity_check
    """

    def __init__(self, replica: ObjectStoreReplica, *, generation: str = "gen0001", sync_interval_s: int = 1) -> None:
        if sync_interval_s < 1 or sync_interval_s > 60:
            raise ValueError("sync_interval_s must be within 1..60 seconds")
        self.replica = replica
        self.generation = generation
        self.sync_interval_s = sync_interval_s
        self._snap_index = 0
        self._seg_seq = 0
        self._chain_head = "0" * 64
        self._last_sync_utc = 0

    def capture_base_snapshot(self, src_db_path: str | Path, timestamp_utc: int, tmp_backup_path: str | Path) -> SnapshotObject:
        src = sqlite3.connect(str(src_db_path))
        dst = sqlite3.connect(str(tmp_backup_path))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        raw = Path(tmp_backup_path).read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        snap = SnapshotObject(
            generation=self.generation,
            index=self._snap_index,
            timestamp_utc=timestamp_utc,
            raw_sha256=sha,
            compressed_bytes=zlib.compress(raw, level=6),
            raw_size=len(raw),
        )
        self._snap_index += 1
        self._chain_head = sha
        self._last_sync_utc = timestamp_utc
        self.replica.put_snapshot(snap)
        return snap

    def stream_wal_segment(self, sql_statements: list[str], timestamp_utc: int) -> WalSegmentObject:
        if not sql_statements:
            raise ValueError("Cannot stream empty WAL segment")
        if timestamp_utc < self._last_sync_utc:
            raise ValueError("Monotonic timestamp violation in WAL stream")
        payload_bytes = json.dumps(sql_statements, separators=(",", ":")).encode("utf-8")
        payload_sha = hashlib.sha256(payload_bytes).hexdigest()
        chain_sha = hashlib.sha256(f"{self._chain_head}:{payload_sha}:{timestamp_utc}".encode("utf-8")).hexdigest()
        seg = WalSegmentObject(
            generation=self.generation,
            seq=self._seg_seq,
            timestamp_utc=timestamp_utc,
            prev_chain_sha256=self._chain_head,
            payload_sha256=payload_sha,
            chain_sha256=chain_sha,
            compressed_sql=zlib.compress(payload_bytes, level=6),
            statement_count=len(sql_statements),
        )
        self._seg_seq += 1
        self._chain_head = chain_sha
        self._last_sync_utc = timestamp_utc
        self.replica.put_segment(seg)
        return seg

    def verify_chain_integrity(self, generation: str | None = None) -> tuple[bool, str]:
        gen = generation or self.generation
        snaps = sorted(self.replica.snapshots.get(gen, []), key=lambda s: s.timestamp_utc)
        if not snaps:
            return False, "No base snapshot found for generation"
        base = snaps[0]
        raw = zlib.decompress(base.compressed_bytes)
        if hashlib.sha256(raw).hexdigest() != base.raw_sha256:
            return False, "Base snapshot SHA-256 mismatch (corrupted object)"
        expected_prev = base.raw_sha256
        for seg in sorted(self.replica.segments.get(gen, []), key=lambda s: s.seq):
            if seg.prev_chain_sha256 != expected_prev:
                return False, f"Broken WAL hash chain at seq={seg.seq}"
            payload = zlib.decompress(seg.compressed_sql)
            p_sha = hashlib.sha256(payload).hexdigest()
            if p_sha != seg.payload_sha256:
                return False, f"Payload SHA-256 tamper detected at seq={seg.seq}"
            recomputed = hashlib.sha256(f"{seg.prev_chain_sha256}:{p_sha}:{seg.timestamp_utc}".encode("utf-8")).hexdigest()
            if recomputed != seg.chain_sha256:
                return False, f"Chain SHA-256 mismatch at seq={seg.seq}"
            expected_prev = seg.chain_sha256
        return True, f"Verified 1 base snapshot + {len(self.replica.segments.get(gen, []))} WAL segments cleanly"

    def restore_to_timestamp(
        self,
        target_db_path: str | Path,
        target_utc: int,
        *,
        generation: str | None = None,
    ) -> dict[str, Any]:
        """Point-in-Time Recovery (PITR) to exact target_utc with cryptographic & PRAGMA verification."""
        gen = generation or self.generation
        ok, msg = self.verify_chain_integrity(gen)
        if not ok:
            raise ValueError(f"Refusing restore due to integrity failure: {msg}")
        snaps = sorted(self.replica.snapshots.get(gen, []), key=lambda s: s.timestamp_utc)
        eligible_snaps = [s for s in snaps if s.timestamp_utc <= target_utc]
        if not eligible_snaps:
            raise ValueError(f"No snapshot exists at or before target_utc={target_utc}")
        base = eligible_snaps[-1]
        raw = zlib.decompress(base.compressed_bytes)
        out_path = Path(target_db_path)
        out_path.write_bytes(raw)

        replayed_segments = 0
        replayed_statements = 0
        conn = sqlite3.connect(str(out_path))
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA foreign_keys = ON")
            segs = sorted(self.replica.segments.get(gen, []), key=lambda s: s.seq)
            for seg in segs:
                if base.timestamp_utc <= seg.timestamp_utc <= target_utc:
                    stmts = json.loads(zlib.decompress(seg.compressed_sql).decode("utf-8"))
                    with conn:
                        for st in stmts:
                            conn.execute(st)
                            replayed_statements += 1
                    replayed_segments += 1
            ic = [r[0] for r in conn.execute("PRAGMA integrity_check").fetchall()]
            if ic != ["ok"]:
                raise RuntimeError(f"Restored DB failed PRAGMA integrity_check: {ic}")
        finally:
            conn.close()

        return {
            "generation": gen,
            "base_snapshot_utc": base.timestamp_utc,
            "target_utc": target_utc,
            "replayed_segments": replayed_segments,
            "replayed_statements": replayed_statements,
            "integrity_check": "ok",
            "rpo_seconds": self.sync_interval_s,
        }


@dataclass(frozen=True)
class WorkloadProfile:
    db_size_gb: float
    daily_wal_gb: float
    peak_reads_per_sec: int
    peak_writes_per_sec: int
    retention_days: int = 30
    managed_db_monthly_usd: float = 480.0
    vps_monthly_usd: float = 48.0


def evaluate_single_node_finops(w: WorkloadProfile) -> dict[str, Any]:
    """Evaluate single-node SQLite+Litestream fit, monthly S3/R2 backup cost, and annual savings."""
    # R2 / S3 blended storage ($0.015/GB-month) + base snapshots + WAL segments
    stored_gb = w.db_size_gb * 2.0 + (w.daily_wal_gb * 0.35 * w.retention_days)
    backup_storage_usd = round(stored_gb * 0.015, 2)
    single_node_total = round(w.vps_monthly_usd + backup_storage_usd, 2)
    monthly_savings = round(w.managed_db_monthly_usd - single_node_total, 2)
    annual_savings = round(monthly_savings * 12.0, 2)

    # Single-node SQLite WAL capacity envelope (local NVMe)
    fit = "STRONG_FIT"
    warnings: list[str] = []
    if w.peak_writes_per_sec > 5000:
        fit = "SHARD_OR_POSTGRES_REQUIRED"
        warnings.append("Sustained >5,000 individual write txns/sec exceeds single-node unbatched writer ceiling")
    elif w.peak_writes_per_sec > 1500:
        fit = "FIT_WITH_WRITE_BATCHING"
        warnings.append("Use 10-50ms write batching queue to sustain 1,500-5,000 writes/sec cleanly")
    if w.db_size_gb > 500:
        warnings.append("DB > 500 GB increases base restore RTO; consider per-tenant SQLite sharding")

    return {
        "fit_verdict": fit,
        "stored_backup_gb": round(stored_gb, 2),
        "backup_storage_monthly_usd": backup_storage_usd,
        "single_node_total_monthly_usd": single_node_total,
        "managed_db_monthly_usd": w.managed_db_monthly_usd,
        "monthly_savings_usd": monthly_savings,
        "annual_savings_usd": annual_savings,
        "savings_pct": round((monthly_savings / max(1.0, w.managed_db_monthly_usd)) * 100.0, 1),
        "warnings": warnings,
    }
