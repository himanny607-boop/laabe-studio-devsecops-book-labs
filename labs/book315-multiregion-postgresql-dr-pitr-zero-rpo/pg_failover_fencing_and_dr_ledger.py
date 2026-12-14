#!/usr/bin/env python3
"""
Book 315 (Lab #110) -- Split-Brain Fencing Coordinator, Automated Failover State Machine,
Live SQLite PITR Restore Drill Harness & Tamper-Evident HMAC-SHA256 DR Audit Ledger.
Zero third-party dependencies (Python 3.11+ stdlib only). Companion to LS-201 ($29).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ClusterNode:
    node_id: str
    region: str
    az: str
    healthy: bool
    wal_log_hints: bool = True
    data_checksums: bool = True
    fenced: bool = False


class SplitBrainFencingCoordinator:
    """Enforces Raft DCS quorum, monotonic epoch fencing tokens, STONITH verification, and pg_rewind safety."""

    def __init__(self, dcs_nodes: int, lease_ttl_sec: int = 20) -> None:
        if dcs_nodes < 3 or dcs_nodes % 2 == 0:
            raise ValueError("DCS cluster must have an odd number of nodes >= 3")
        if not (5 <= lease_ttl_sec <= 60):
            raise ValueError("lease_ttl_sec must be between 5 and 60")
        self.dcs_nodes = dcs_nodes
        self.quorum_size = (dcs_nodes // 2) + 1
        self.lease_ttl_sec = lease_ttl_sec
        self.epoch = 1
        self.leader_id: str | None = None
        self.lease_expires_at: int = 0
        self._fenced_epochs: dict[str, int] = {}

    def has_quorum(self, healthy_dcs_members: int) -> bool:
        return healthy_dcs_members >= self.quorum_size

    def acquire_or_renew_lease(self, node_id: str, now_epoch: int, healthy_dcs_members: int) -> dict[str, Any]:
        if not self.has_quorum(healthy_dcs_members):
            return {"granted": False, "epoch": self.epoch, "reason": "DCS quorum lost; primary must demote read-only"}
        if self.leader_id is None or self.leader_id == node_id:
            self.leader_id = node_id
            self.lease_expires_at = now_epoch + self.lease_ttl_sec
            return {"granted": True, "leader_id": node_id, "epoch": self.epoch, "expires_at": self.lease_expires_at}
        if now_epoch >= self.lease_expires_at:
            self._fenced_epochs[self.leader_id] = self.epoch
            self.epoch += 1
            self.leader_id = node_id
            self.lease_expires_at = now_epoch + self.lease_ttl_sec
            return {"granted": True, "leader_id": node_id, "epoch": self.epoch, "expires_at": self.lease_expires_at}
        return {"granted": False, "leader_id": self.leader_id, "epoch": self.epoch, "reason": "Active leader lease unexpired"}

    def verify_write_token(self, node_id: str, presented_epoch: int, now_epoch: int) -> bool:
        if presented_epoch != self.epoch:
            return False
        if node_id != self.leader_id:
            return False
        return now_epoch < self.lease_expires_at

    @staticmethod
    def verify_pg_rewind_eligibility(old_primary: ClusterNode, old_primary_fenced: bool) -> dict[str, Any]:
        if not old_primary_fenced:
            return {"eligible": False, "action": "FENCE_FIRST", "reason": "Old primary must be fenced/stopped before pg_rewind"}
        if old_primary.wal_log_hints or old_primary.data_checksums:
            return {"eligible": True, "action": "RUN_PG_REWIND", "reason": "Safe fast rejoin via pg_rewind"}
        return {"eligible": False, "action": "FULL_BASEBACKUP_REBUILD", "reason": "Neither wal_log_hints nor data_checksums enabled"}


class AutomatedFailoverStateMachine:
    """Deterministic zero-RPO failover orchestrator preventing double-promotion and unsafe cutover."""

    VALID_STATES = (
        "HEALTHY",
        "SUSPECT",
        "FENCING_OLD_PRIMARY",
        "VERIFYING_SYNC_LSN",
        "PROMOTING_STANDBY",
        "DRAINING_POOLER",
        "REPOINTED",
        "REBUILDING_OLD_PRIMARY",
    )

    def __init__(self, primary_id: str, timeline: int = 1, max_acceptable_lag_bytes: int = 0) -> None:
        self.state = "HEALTHY"
        self.primary_id = primary_id
        self.timeline = timeline
        self.max_acceptable_lag_bytes = max_acceptable_lag_bytes
        self.old_primary_fenced = False
        self.candidate_id: str | None = None
        self.transitions: list[str] = ["HEALTHY"]

    def _move(self, target: str) -> None:
        self.state = target
        self.transitions.append(target)

    def declare_primary_suspect(self) -> str:
        if self.state != "HEALTHY":
            raise RuntimeError(f"Cannot declare suspect from state {self.state}")
        self._move("SUSPECT")
        return self.state

    def fence_old_primary(self, stonith_confirmed: bool) -> dict[str, Any]:
        if self.state != "SUSPECT":
            raise RuntimeError(f"Cannot fence from state {self.state}")
        if not stonith_confirmed:
            return {"fenced": False, "state": self.state, "reason": "Fail-closed: STONITH confirmation required before promotion"}
        self.old_primary_fenced = True
        self._move("FENCING_OLD_PRIMARY")
        return {"fenced": True, "state": self.state}

    def verify_candidate_lsn(self, candidate_id: str, lag_bytes: int, dcs_quorum_ok: bool) -> dict[str, Any]:
        if self.state != "FENCING_OLD_PRIMARY" or not self.old_primary_fenced:
            raise RuntimeError("Old primary must be fenced before verifying candidate LSN")
        if not dcs_quorum_ok:
            return {"approved": False, "reason": "Fail-closed: DCS quorum unavailable"}
        if lag_bytes > self.max_acceptable_lag_bytes:
            return {"approved": False, "lag_bytes": lag_bytes, "reason": f"Fail-closed: lag {lag_bytes} > {self.max_acceptable_lag_bytes}"}
        self.candidate_id = candidate_id
        self._move("VERIFYING_SYNC_LSN")
        return {"approved": True, "candidate_id": candidate_id, "lag_bytes": lag_bytes}

    def promote_standby(self) -> dict[str, Any]:
        if self.state != "VERIFYING_SYNC_LSN" or not self.candidate_id:
            raise RuntimeError("Candidate must pass LSN verification before promotion")
        self._move("PROMOTING_STANDBY")
        old = self.primary_id
        self.primary_id = self.candidate_id
        self.timeline += 1
        return {"old_primary": old, "new_primary": self.primary_id, "new_timeline": self.timeline}

    def drain_and_repoint_pooler(self, pgbouncer_paused: bool, dns_updated: bool) -> dict[str, Any]:
        if self.state != "PROMOTING_STANDBY":
            raise RuntimeError("Standby must be promoted before pooler cutover")
        if not pgbouncer_paused:
            return {"repointed": False, "reason": "Pause PgBouncer before repointing traffic"}
        self._move("DRAINING_POOLER")
        if not dns_updated:
            return {"repointed": False, "reason": "DNS/VIP update incomplete"}
        self._move("REPOINTED")
        return {"repointed": True, "active_primary": self.primary_id, "timeline": self.timeline}

    def complete_old_primary_rejoin(self, rewind_ok: bool) -> dict[str, Any]:
        if self.state != "REPOINTED":
            raise RuntimeError("Cluster must be REPOINTED before rejoining old primary")
        if not rewind_ok:
            return {"completed": False, "reason": "pg_rewind or full rebuild required"}
        self._move("REBUILDING_OLD_PRIMARY")
        self.old_primary_fenced = False
        self.candidate_id = None
        self._move("HEALTHY")
        return {"completed": True, "state": self.state, "primary_id": self.primary_id, "timeline": self.timeline}


class PitrRestoreDrillHarness:
    """
    Live offline SQLite transactional PITR simulator (zero external deps).
    Takes a base snapshot + WAL change log, then replays up to an exact target LSN or timestamp
    to recover from accidental DROP/DELETE and verify row-level SHA-256 checksums.
    """

    def __init__(self) -> None:
        self.base_snapshot: list[tuple[int, str, int]] = []
        self.wal_log: list[dict[str, Any]] = []
        self._lsn = 0

    def take_base_snapshot(self, rows: list[tuple[int, str, int]]) -> str:
        self.base_snapshot = list(rows)
        return self._rows_checksum(self.base_snapshot)

    def append_wal(self, op: str, ts_epoch: int, account_id: int, owner: str = "", balance_cents: int = 0) -> int:
        if op not in ("INSERT", "UPDATE", "DELETE"):
            raise ValueError(f"Unsupported WAL op: {op}")
        self._lsn += 1
        self.wal_log.append(
            {
                "lsn": self._lsn,
                "ts_epoch": ts_epoch,
                "op": op,
                "account_id": account_id,
                "owner": owner,
                "balance_cents": balance_cents,
            }
        )
        return self._lsn

    @staticmethod
    def _rows_checksum(rows: list[tuple[int, str, int]]) -> str:
        ordered = sorted(rows, key=lambda r: r[0])
        payload = json.dumps(ordered, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def execute_pitr_drill(
        self,
        target_lsn: int | None = None,
        target_ts_epoch: int | None = None,
    ) -> dict[str, Any]:
        conn = sqlite3.connect(":memory:")
        try:
            cur = conn.cursor()
            cur.execute("CREATE TABLE ledger_accounts (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, balance_cents INTEGER NOT NULL)")
            cur.executemany("INSERT INTO ledger_accounts(id, owner, balance_cents) VALUES (?, ?, ?)", self.base_snapshot)
            replayed = 0
            last_lsn = 0
            for entry in self.wal_log:
                if target_lsn is not None and entry["lsn"] > target_lsn:
                    break
                if target_ts_epoch is not None and entry["ts_epoch"] > target_ts_epoch:
                    break
                if entry["op"] == "INSERT":
                    cur.execute(
                        "INSERT OR REPLACE INTO ledger_accounts(id, owner, balance_cents) VALUES (?, ?, ?)",
                        (entry["account_id"], entry["owner"], entry["balance_cents"]),
                    )
                elif entry["op"] == "UPDATE":
                    cur.execute(
                        "UPDATE ledger_accounts SET balance_cents = ? WHERE id = ?",
                        (entry["balance_cents"], entry["account_id"]),
                    )
                elif entry["op"] == "DELETE":
                    cur.execute("DELETE FROM ledger_accounts WHERE id = ?", (entry["account_id"],))
                replayed += 1
                last_lsn = entry["lsn"]
            conn.commit()
            rows = cur.execute("SELECT id, owner, balance_cents FROM ledger_accounts ORDER BY id").fetchall()
            checksum = self._rows_checksum(rows)
            return {
                "replayed_wal_entries": replayed,
                "recovered_lsn": last_lsn,
                "row_count": len(rows),
                "total_balance_cents": sum(r[2] for r in rows),
                "rows_sha256": checksum,
                "rows": rows,
            }
        finally:
            conn.close()


class DrAuditLedger:
    """Tamper-evident HMAC-SHA256 hash-chained audit ledger for failover promotions and PITR restore drills."""

    def __init__(self, hmac_key: bytes) -> None:
        if len(hmac_key) < 16:
            raise ValueError("HMAC key must be at least 16 bytes")
        self._key = hmac_key
        self._entries: list[dict[str, Any]] = []

    def append(self, event_type: str, actor: str, details: dict[str, Any], ts_iso: str) -> dict[str, Any]:
        prev_hash = self._entries[-1]["entry_hash"] if self._entries else "0" * 64
        seq = len(self._entries) + 1
        body = {
            "seq": seq,
            "ts_iso": ts_iso,
            "event_type": event_type,
            "actor": actor,
            "details": details,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry_hash = hashlib.sha256(canonical).hexdigest()
        sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        record = {**body, "entry_hash": entry_hash, "hmac_sig": sig}
        self._entries.append(record)
        return record

    def entries(self) -> list[dict[str, Any]]:
        return [dict(e) for e in self._entries]

    def verify_chain(self, records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        items = self._entries if records is None else records
        expected_prev = "0" * 64
        for idx, rec in enumerate(items, 1):
            if rec.get("seq") != idx or rec.get("prev_hash") != expected_prev:
                return {"valid": False, "failed_seq": idx, "reason": "Broken sequence or prev_hash link"}
            body = {
                "seq": rec["seq"],
                "ts_iso": rec["ts_iso"],
                "event_type": rec["event_type"],
                "actor": rec["actor"],
                "details": rec["details"],
                "prev_hash": rec["prev_hash"],
            }
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calc_hash = hashlib.sha256(canonical).hexdigest()
            calc_sig = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(calc_hash, str(rec.get("entry_hash", ""))):
                return {"valid": False, "failed_seq": idx, "reason": "SHA-256 entry_hash mismatch"}
            if not hmac.compare_digest(calc_sig, str(rec.get("hmac_sig", ""))):
                return {"valid": False, "failed_seq": idx, "reason": "HMAC-SHA256 signature mismatch"}
            expected_prev = calc_hash
        return {"valid": True, "entries_verified": len(items)}
