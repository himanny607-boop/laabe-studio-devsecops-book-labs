#!/usr/bin/env python3
"""
Book 315 (Lab #110) -- WAL Segment Timeline Ledger, Sync Replication Quorum Engine,
Replication Slot Bloat Guard & PITR Storage/RTO Planner.
Zero third-party dependencies (Python 3.11+ stdlib only). Companion to LS-201 ($29).
"""
from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from typing import Any

WAL_SEGMENT_RE = re.compile(r"^([0-9A-F]{8})([0-9A-F]{8})([0-9A-F]{8})$")
LSN_RE = re.compile(r"^([0-9A-Fa-f]+)/([0-9A-Fa-f]{1,8})$")
WAL_SEGMENT_SIZE_BYTES = 16 * 1024 * 1024  # 16 MiB default PostgreSQL WAL segment


def parse_lsn(lsn: str) -> int:
    m = LSN_RE.match(lsn.strip())
    if not m:
        raise ValueError(f"Invalid PostgreSQL LSN format: {lsn!r}")
    hi = int(m.group(1), 16)
    lo = int(m.group(2), 16)
    return (hi << 32) | lo


def format_lsn(offset: int) -> str:
    if offset < 0:
        raise ValueError("LSN offset must be non-negative")
    return f"{offset >> 32:X}/{offset & 0xFFFFFFFF:08X}"


def parse_wal_segment_name(name: str) -> tuple[int, int, int]:
    m = WAL_SEGMENT_RE.match(name.strip().upper())
    if not m:
        raise ValueError(f"Invalid 24-hex PostgreSQL WAL segment name: {name!r}")
    return int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)


def make_wal_segment_name(timeline: int, log_id: int, seg_id: int) -> str:
    if timeline < 1 or log_id < 0 or seg_id < 0 or seg_id > 0xFF:
        raise ValueError("Invalid WAL timeline/log_id/seg_id bounds")
    return f"{timeline:08X}{log_id:08X}{seg_id:08X}"


def wal_linear_index(log_id: int, seg_id: int) -> int:
    return (log_id << 8) | seg_id


@dataclass(frozen=True)
class ArchivedWalSegment:
    segment_name: str
    timeline: int
    log_id: int
    seg_id: int
    sha256: str
    size_bytes: int
    start_ts_epoch: int
    end_ts_epoch: int
    start_lsn: int
    end_lsn: int
    encrypted: bool = True
    worm_locked: bool = True


@dataclass(frozen=True)
class TimelineHistoryEntry:
    parent_timeline: int
    switch_lsn: int
    child_timeline: int
    reason: str = "failover promotion"


class WalSegmentTimelineLedger:
    """Validates WAL continuity, SHA-256 integrity, timeline history, and builds deterministic PITR plans."""

    def __init__(self) -> None:
        self._segments: dict[str, ArchivedWalSegment] = {}
        self._history: list[TimelineHistoryEntry] = []

    def archive_segment(
        self,
        segment_name: str,
        payload_bytes: bytes,
        start_ts_epoch: int,
        end_ts_epoch: int,
        encrypted: bool = True,
        worm_locked: bool = True,
    ) -> ArchivedWalSegment:
        tli, log_id, seg_id = parse_wal_segment_name(segment_name)
        if end_ts_epoch < start_ts_epoch:
            raise ValueError("end_ts_epoch cannot precede start_ts_epoch")
        digest = hashlib.sha256(payload_bytes).hexdigest()
        lin = wal_linear_index(log_id, seg_id)
        start_lsn = lin * WAL_SEGMENT_SIZE_BYTES
        end_lsn = start_lsn + WAL_SEGMENT_SIZE_BYTES - 1
        rec = ArchivedWalSegment(
            segment_name=segment_name.upper(),
            timeline=tli,
            log_id=log_id,
            seg_id=seg_id,
            sha256=digest,
            size_bytes=len(payload_bytes),
            start_ts_epoch=start_ts_epoch,
            end_ts_epoch=end_ts_epoch,
            start_lsn=start_lsn,
            end_lsn=end_lsn,
            encrypted=encrypted,
            worm_locked=worm_locked,
        )
        if rec.segment_name in self._segments and self._segments[rec.segment_name].sha256 != digest:
            raise ValueError(f"WAL archive conflict/overwrite attempt for {rec.segment_name}")
        self._segments[rec.segment_name] = rec
        return rec

    def verify_segment(self, segment_name: str, payload_bytes: bytes) -> bool:
        rec = self._segments.get(segment_name.upper())
        if not rec:
            return False
        return hashlib.sha256(payload_bytes).hexdigest() == rec.sha256

    def register_timeline_switch(self, parent_timeline: int, switch_lsn: str, child_timeline: int, reason: str = "promotion") -> TimelineHistoryEntry:
        if child_timeline <= parent_timeline:
            raise ValueError("child_timeline must exceed parent_timeline")
        entry = TimelineHistoryEntry(parent_timeline, parse_lsn(switch_lsn), child_timeline, reason)
        self._history.append(entry)
        return entry

    def detect_gaps(self, timeline: int) -> list[str]:
        segs = sorted(
            (s for s in self._segments.values() if s.timeline == timeline),
            key=lambda s: wal_linear_index(s.log_id, s.seg_id),
        )
        if len(segs) < 2:
            return []
        missing: list[str] = []
        for prev, curr in zip(segs, segs[1:]):
            p_idx = wal_linear_index(prev.log_id, prev.seg_id)
            c_idx = wal_linear_index(curr.log_id, curr.seg_id)
            for idx in range(p_idx + 1, c_idx):
                missing.append(make_wal_segment_name(timeline, idx >> 8, idx & 0xFF))
        return missing

    def build_pitr_plan(
        self,
        basebackup_start_lsn: str,
        target_timeline: int,
        target_time_epoch: int | None = None,
        target_lsn: str | None = None,
        require_encrypted_worm: bool = True,
    ) -> dict[str, Any]:
        if target_time_epoch is None and target_lsn is None:
            raise ValueError("Must specify target_time_epoch or target_lsn")
        base_lsn_int = parse_lsn(basebackup_start_lsn)
        target_lsn_int = parse_lsn(target_lsn) if target_lsn is not None else None

        # Build timeline chain from target_timeline backwards via history
        chain_limits: dict[int, int | None] = {target_timeline: None}
        cur_tli = target_timeline
        while True:
            parent_entry = next((h for h in self._history if h.child_timeline == cur_tli), None)
            if not parent_entry:
                break
            chain_limits[parent_entry.parent_timeline] = parent_entry.switch_lsn
            cur_tli = parent_entry.parent_timeline

        # Gather segments across ancestor chain in ascending linear order
        candidates: list[ArchivedWalSegment] = []
        for s in self._segments.values():
            if s.timeline not in chain_limits:
                continue
            upper_lsn = chain_limits[s.timeline]
            if s.end_lsn < base_lsn_int:
                continue
            if upper_lsn is not None and s.start_lsn > upper_lsn:
                continue
            if target_lsn_int is not None and s.start_lsn > target_lsn_int:
                continue
            if target_time_epoch is not None and s.start_ts_epoch > target_time_epoch:
                continue
            candidates.append(s)

        candidates.sort(key=lambda s: (wal_linear_index(s.log_id, s.seg_id), s.timeline))

        # Deduplicate linear slots preferring newer timeline at switchover boundary
        selected_by_lin: dict[int, ArchivedWalSegment] = {}
        for s in candidates:
            lin = wal_linear_index(s.log_id, s.seg_id)
            if lin not in selected_by_lin or s.timeline > selected_by_lin[lin].timeline:
                selected_by_lin[lin] = s
        ordered = [selected_by_lin[k] for k in sorted(selected_by_lin)]

        gaps: list[str] = []
        if ordered:
            base_lin = base_lsn_int // WAL_SEGMENT_SIZE_BYTES
            first_lin = wal_linear_index(ordered[0].log_id, ordered[0].seg_id)
            if first_lin > base_lin:
                for idx in range(base_lin, first_lin):
                    gaps.append(make_wal_segment_name(ordered[0].timeline, idx >> 8, idx & 0xFF))
            for a, b in zip(ordered, ordered[1:]):
                la = wal_linear_index(a.log_id, a.seg_id)
                lb = wal_linear_index(b.log_id, b.seg_id)
                for idx in range(la + 1, lb):
                    gaps.append(make_wal_segment_name(a.timeline, idx >> 8, idx & 0xFF))

        security_violations = [
            s.segment_name for s in ordered if require_encrypted_worm and (not s.encrypted or not s.worm_locked)
        ]
        target_covered = False
        if ordered:
            if target_lsn_int is not None:
                target_covered = ordered[-1].end_lsn >= target_lsn_int >= base_lsn_int
            elif target_time_epoch is not None:
                target_covered = ordered[0].start_ts_epoch <= target_time_epoch <= ordered[-1].end_ts_epoch

        feasible = bool(ordered) and not gaps and not security_violations and target_covered
        return {
            "feasible": feasible,
            "segments_to_replay": [s.segment_name for s in ordered],
            "segment_count": len(ordered),
            "missing_gaps": gaps,
            "security_violations": security_violations,
            "target_covered": target_covered,
            "timeline_chain": sorted(chain_limits.keys()),
            "recovery_target_action": "promote",
        }


@dataclass(frozen=True)
class StandbyReplicaState:
    name: str
    region: str
    az: str
    connected: bool
    write_lsn: int
    flush_lsn: int
    replay_lsn: int
    rtt_ms: float
    in_recovery: bool = True


class SyncReplicationQuorumEngine:
    """Evaluates PostgreSQL FIRST k / ANY k synchronous_standby_names commit durability and Zero-RPO guarantees."""

    MODES = ("off", "local", "remote_write", "on", "remote_apply")

    def __init__(self, mode: str, quorum_spec: str) -> None:
        m = mode.strip().lower()
        if m not in self.MODES:
            raise ValueError(f"Unsupported synchronous_commit mode: {mode}")
        self.mode = m
        self.quorum_type, self.required_k, self.named_standbys = self.parse_quorum_spec(quorum_spec)

    @staticmethod
    def parse_quorum_spec(spec: str) -> tuple[str, int, list[str]]:
        s = spec.strip()
        m = re.match(r"^(ANY|FIRST)\s+([1-9]\d*)\s*\(([^)]+)\)$", s, re.IGNORECASE)
        if not m:
            raise ValueError(f"Invalid synchronous_standby_names spec: {spec!r}")
        qtype = m.group(1).upper()
        k = int(m.group(2))
        names = [n.strip() for n in m.group(3).split(",") if n.strip()]
        if not names or k > len(names):
            raise ValueError(f"Quorum k={k} exceeds named standbys count={len(names)}")
        return qtype, k, names

    def evaluate_commit(self, primary_commit_lsn: int, replicas: list[StandbyReplicaState]) -> dict[str, Any]:
        by_name = {r.name: r for r in replicas}
        if self.mode in ("off", "local"):
            return {
                "commit_acked": True,
                "zero_rpo_guaranteed": False,
                "ack_standbys": [],
                "effective_rtt_ms": 0.0,
                "reason": f"synchronous_commit={self.mode} does not wait for standby durability",
            }

        eligible: list[StandbyReplicaState] = []
        for nm in self.named_standbys:
            rep = by_name.get(nm)
            if rep and rep.connected and rep.in_recovery:
                eligible.append(rep)

        if self.quorum_type == "FIRST":
            considered = eligible[: self.required_k]
        else:
            considered = sorted(eligible, key=lambda r: r.rtt_ms)

        acked: list[StandbyReplicaState] = []
        for rep in considered:
            if self.mode == "remote_write" and rep.write_lsn >= primary_commit_lsn:
                acked.append(rep)
            elif self.mode == "on" and rep.flush_lsn >= primary_commit_lsn:
                acked.append(rep)
            elif self.mode == "remote_apply" and rep.replay_lsn >= primary_commit_lsn:
                acked.append(rep)

        commit_acked = len(acked) >= self.required_k
        quorum_subset = acked[: self.required_k]
        max_rtt = max((r.rtt_ms for r in quorum_subset), default=0.0)
        zero_rpo = commit_acked and self.mode in ("on", "remote_apply")
        return {
            "commit_acked": commit_acked,
            "zero_rpo_guaranteed": zero_rpo,
            "required_k": self.required_k,
            "quorum_type": self.quorum_type,
            "ack_standbys": [r.name for r in quorum_subset],
            "effective_rtt_ms": round(max_rtt, 2),
            "read_after_write_consistent": commit_acked and self.mode == "remote_apply",
        }

    @staticmethod
    def select_zero_rpo_promotion_candidate(
        primary_last_lsn: int,
        replicas: list[StandbyReplicaState],
        max_acceptable_lag_bytes: int = 0,
    ) -> dict[str, Any]:
        candidates = [r for r in replicas if r.connected and r.in_recovery]
        if not candidates:
            return {"promote_allowed": False, "candidate": None, "reason": "No connected standby replicas"}
        best = max(candidates, key=lambda r: (r.flush_lsn, r.replay_lsn, -r.rtt_ms))
        lag = max(0, primary_last_lsn - best.flush_lsn)
        if lag > max_acceptable_lag_bytes:
            return {
                "promote_allowed": False,
                "candidate": best.name,
                "lag_bytes": lag,
                "reason": f"Fail-closed: lag {lag} bytes exceeds max_acceptable_lag_bytes={max_acceptable_lag_bytes}",
            }
        return {
            "promote_allowed": True,
            "candidate": best.name,
            "region": best.region,
            "az": best.az,
            "lag_bytes": lag,
            "flush_lsn": format_lsn(best.flush_lsn),
            "zero_rpo": lag == 0,
        }


@dataclass(frozen=True)
class ReplicationSlotStatus:
    slot_name: str
    slot_type: str  # physical or logical
    active: bool
    restart_lsn: int


class ReplicationSlotBloatGuard:
    """Monitors pg_replication_slots WAL retention and predicts pg_wal disk exhaustion runway."""

    def __init__(self, max_slot_wal_keep_bytes: int, wal_disk_free_bytes: int) -> None:
        if max_slot_wal_keep_bytes <= 0 or wal_disk_free_bytes <= 0:
            raise ValueError("Limits must be positive")
        self.max_slot_wal_keep_bytes = max_slot_wal_keep_bytes
        self.wal_disk_free_bytes = wal_disk_free_bytes

    def evaluate(
        self,
        current_lsn: int,
        slots: list[ReplicationSlotStatus],
        wal_rate_bytes_per_sec: float,
    ) -> dict[str, Any]:
        alerts: list[dict[str, Any]] = []
        max_retained = 0
        for s in slots:
            retained = max(0, current_lsn - s.restart_lsn)
            max_retained = max(max_retained, retained)
            util = retained / self.max_slot_wal_keep_bytes
            severity = "OK"
            action = "KEEP"
            if retained >= self.max_slot_wal_keep_bytes:
                severity = "CRITICAL"
                action = "INVALIDATE_OR_DROP_SLOT" if not s.active else "EMERGENCY_RESYNC"
            elif util >= 0.75 or (not s.active and util >= 0.40):
                severity = "WARNING"
                action = "ALERT_AND_INVESTIGATE"
            alerts.append(
                {
                    "slot_name": s.slot_name,
                    "slot_type": s.slot_type,
                    "active": s.active,
                    "retained_bytes": retained,
                    "utilization_pct": round(util * 100.0, 2),
                    "severity": severity,
                    "recommended_action": action,
                }
            )
        remaining_disk = max(0, self.wal_disk_free_bytes - max_retained)
        runway_min = float("inf") if wal_rate_bytes_per_sec <= 0 else round(remaining_disk / (wal_rate_bytes_per_sec * 60.0), 2)
        return {
            "max_retained_bytes": max_retained,
            "wal_disk_runway_minutes": runway_min,
            "critical_slots": [a["slot_name"] for a in alerts if a["severity"] == "CRITICAL"],
            "slots": alerts,
        }


class PitrStorageAndRtoPlanner:
    """Calculates PITR backup/WAL storage footprint and end-to-end RTO restoration time vs SLO."""

    def estimate_storage_gb(
        self,
        db_size_gb: float,
        daily_wal_gb: float,
        retention_days: int,
        full_interval_days: int = 7,
        compression_ratio: float = 0.45,
        cross_region_copies: int = 2,
    ) -> dict[str, Any]:
        if db_size_gb <= 0 or daily_wal_gb < 0 or retention_days < 1 or full_interval_days < 1:
            raise ValueError("Invalid capacity inputs")
        if not (0.1 <= compression_ratio <= 1.0) or cross_region_copies < 1:
            raise ValueError("Invalid compression_ratio or cross_region_copies")
        full_count = math.ceil(retention_days / full_interval_days) + 1
        full_gb = full_count * db_size_gb * compression_ratio
        wal_gb = retention_days * daily_wal_gb * compression_ratio
        single_region_gb = full_gb + wal_gb
        total_gb = single_region_gb * cross_region_copies
        return {
            "full_backup_count": full_count,
            "full_backups_gb": round(full_gb, 2),
            "wal_archive_gb": round(wal_gb, 2),
            "single_region_gb": round(single_region_gb, 2),
            "total_multiregion_gb": round(total_gb, 2),
        }

    def estimate_pitr_rto(
        self,
        compressed_basebackup_gb: float,
        restore_throughput_mb_s: float,
        wal_to_replay_gb: float,
        wal_replay_mb_s: float,
        cutover_overhead_sec: float = 30.0,
        rto_slo_sec: float = 1800.0,
    ) -> dict[str, Any]:
        if restore_throughput_mb_s <= 0 or wal_replay_mb_s <= 0 or compressed_basebackup_gb < 0 or wal_to_replay_gb < 0:
            raise ValueError("Invalid RTO inputs")
        base_sec = (compressed_basebackup_gb * 1024.0) / restore_throughput_mb_s
        wal_sec = (wal_to_replay_gb * 1024.0) / wal_replay_mb_s
        total_sec = base_sec + wal_sec + cutover_overhead_sec
        return {
            "basebackup_download_sec": round(base_sec, 2),
            "wal_replay_sec": round(wal_sec, 2),
            "cutover_overhead_sec": round(cutover_overhead_sec, 2),
            "total_rto_sec": round(total_sec, 2),
            "meets_rto_slo": total_sec <= rto_slo_sec,
            "margin_sec": round(rto_slo_sec - total_sec, 2),
        }
