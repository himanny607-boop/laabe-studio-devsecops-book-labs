#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Book 379 Companion Lab (Lab #142): Zero-Downtime DB Migrations & Multi-Region DR Policy Auditor
18 deterministic rules (ZDM001..ZDM018) with OASIS SARIF 2.1.0 export. Zero third-party deps.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Tuple

RuleSpec = Tuple[str, str, str, Callable[[Dict[str, Any]], bool], str]


def build_hardened_db_dr_policy() -> Dict[str, Any]:
    return {
        "schema_migrations": {
            "expand_contract_required": True,
            "lock_timeout_ms": 1500,
            "ddl_statement_timeout_ms": 4000,
            "online_index_build_required": True,
            "block_destructive_drop_in_deploy": True,
            "dual_write_parity_check_required": True,
        },
        "replication_and_dr": {
            "multi_region_replication_enabled": True,
            "rpo_target_seconds": 2,
            "rto_target_seconds": 30,
            "split_brain_fencing_enabled": True,
            "connection_drain_retry_enabled": True,
        },
        "backfill_and_locks": {
            "lag_aware_backfill_throttle": True,
            "max_backfill_batch_rows": 2500,
            "min_checksum_parity_pct": 100.0,
            "rollback_retention_hours": 168,
        },
        "backup_and_observability": {
            "pitr_cross_region_immutable": True,
            "weekly_dr_restore_drill_enabled": True,
            "replication_lag_alert_ms": 1000,
        },
    }


def _get(d: Dict[str, Any], section: str, key: str, default: Any = None) -> Any:
    sec = d.get(section)
    if not isinstance(sec, dict):
        return default
    return sec.get(key, default)


RULE_CATALOG: List[RuleSpec] = [
    ("ZDM001", "error", "Enforce 4-phase expand-and-contract workflow for all breaking schema changes", lambda p: _get(p, "schema_migrations", "expand_contract_required") is True, "Decompose column/table changes into expand, dual-write, backfill, and contract phases."),
    ("ZDM002", "error", "Bound DDL lock_timeout <= 2000 ms to prevent production query pileups", lambda p: isinstance(_get(p, "schema_migrations", "lock_timeout_ms"), (int, float)) and 100 <= _get(p, "schema_migrations", "lock_timeout_ms") <= 2000, "Set lock_timeout <= 2000 ms with exponential retry jitter."),
    ("ZDM003", "error", "Enforce ddl_statement_timeout <= 5000 ms on migration transactions", lambda p: isinstance(_get(p, "schema_migrations", "ddl_statement_timeout_ms"), (int, float)) and 500 <= _get(p, "schema_migrations", "ddl_statement_timeout_ms") <= 5000, "Cap DDL statement_timeout at <= 5000 ms."),
    ("ZDM004", "error", "Require CONCURRENTLY / online non-blocking index creation", lambda p: _get(p, "schema_migrations", "online_index_build_required") is True, "Always build and drop indexes with CONCURRENTLY / INPLACE LOCK=NONE."),
    ("ZDM005", "warning", "Block destructive DROP COLUMN or DROP TABLE inside live release deploy windows", lambda p: _get(p, "schema_migrations", "block_destructive_drop_in_deploy") is True, "Defer contract DROP steps until N+1 release verification completes."),
    ("ZDM006", "error", "Require dual-write parity checks before cutover and contract cleanup", lambda p: _get(p, "schema_migrations", "dual_write_parity_check_required") is True, "Verify dual-write/CDC row parity across old and new schemas prior to cutover."),
    ("ZDM007", "error", "Enable cross-region replication for Tier-0 transactional databases", lambda p: _get(p, "replication_and_dr", "multi_region_replication_enabled") is True, "Maintain continuously replicated warm standby across >= 2 regions."),
    ("ZDM008", "error", "Enforce multi-region RPO <= 5 seconds for Tier-0 clusters", lambda p: isinstance(_get(p, "replication_and_dr", "rpo_target_seconds"), (int, float)) and 0 <= _get(p, "replication_and_dr", "rpo_target_seconds") <= 5, "Configure synchronous/semi-sync WAL shipping with RPO <= 5s."),
    ("ZDM009", "error", "Enforce automated regional failover RTO <= 60 seconds", lambda p: isinstance(_get(p, "replication_and_dr", "rto_target_seconds"), (int, float)) and 5 <= _get(p, "replication_and_dr", "rto_target_seconds") <= 60, "Automate consensus health checks, VIP/DNS promotion, and pool reset <= 60s."),
    ("ZDM010", "error", "Require monotonic epoch fencing tokens to defeat split-brain writes", lambda p: _get(p, "replication_and_dr", "split_brain_fencing_enabled") is True, "Fence demoted primaries via lease/STONITH and monotonic epoch tokens."),
    ("ZDM011", "warning", "Enable replica-lag-aware dynamic throttling during background backfills", lambda p: _get(p, "backfill_and_locks", "lag_aware_backfill_throttle") is True, "Pause or shrink backfill batches automatically when replica lag spikes."),
    ("ZDM012", "warning", "Cap background backfill chunk size <= 5000 rows per transaction", lambda p: isinstance(_get(p, "backfill_and_locks", "max_backfill_batch_rows"), (int, float)) and 100 <= _get(p, "backfill_and_locks", "max_backfill_batch_rows") <= 5000, "Keep backfill batches <= 5000 rows to bound WAL spike and autovacuum pressure."),
    ("ZDM013", "error", "Require >= 99.99% row checksum parity prior to cutover switch", lambda p: isinstance(_get(p, "backfill_and_locks", "min_checksum_parity_pct"), (int, float)) and 99.99 <= _get(p, "backfill_and_locks", "min_checksum_parity_pct") <= 100.0, "Verify streaming row digest parity >= 99.99% before swapping read/write pointers."),
    ("ZDM014", "warning", "Retain reversible rollback path and shadow columns >= 72 hours post-cutover", lambda p: isinstance(_get(p, "backfill_and_locks", "rollback_retention_hours"), (int, float)) and _get(p, "backfill_and_locks", "rollback_retention_hours") >= 72, "Keep reverse-sync or shadow column retention >= 72 hours after cutover."),
    ("ZDM015", "error", "Archive PITR WAL logs to cross-region WORM/Object-Lock storage", lambda p: _get(p, "backup_and_observability", "pitr_cross_region_immutable") is True, "Replicate encrypted PITR backups cross-region with Object Lock enabled."),
    ("ZDM016", "warning", "Run automated weekly DR failover and PITR restore verification drills", lambda p: _get(p, "backup_and_observability", "weekly_dr_restore_drill_enabled") is True, "Verify backup recoverability and failover timing via automated weekly drills."),
    ("ZDM017", "error", "Require connection pooler graceful drain and idempotent retry on failover", lambda p: _get(p, "replication_and_dr", "connection_drain_retry_enabled") is True, "Configure PgBouncer/Proxy pause-drain and client jittered retries."),
    ("ZDM018", "warning", "Alert when cross-region replication lag exceeds 500..1500 ms", lambda p: isinstance(_get(p, "backup_and_observability", "replication_lag_alert_ms"), (int, float)) and 500 <= _get(p, "backup_and_observability", "replication_lag_alert_ms") <= 1500, "Trigger SRE alerts when replication lag crosses 500-1500 ms."),
]


def audit_db_dr_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(policy, dict):
        policy = {}
    findings: List[Dict[str, Any]] = []
    sarif_results: List[Dict[str, Any]] = []
    blocking_failed = False

    for rule_id, level, title, predicate, remediation in RULE_CATALOG:
        ok = False
        try:
            ok = bool(predicate(policy))
        except Exception:
            ok = False
        if not ok:
            if level == "error":
                blocking_failed = True
            findings.append({
                "rule_id": rule_id,
                "level": level,
                "title": title,
                "remediation": remediation,
            })
            sarif_results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{title} — {remediation}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "db-migration-dr-policy.json"}}}],
            })

    total = len(RULE_CATALOG)
    failed = len(findings)
    score = round(((total - failed) / total) * 100)
    return {
        "passed": failed == 0,
        "blocking_failed": blocking_failed,
        "score": score,
        "total_rules": total,
        "failed_rules": failed,
        "findings": findings,
        "sarif": {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Laabe Zero-Downtime DB Migration & DR Auditor",
                            "version": "2.40.0",
                            "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        }
                    },
                    "results": sarif_results,
                }
            ],
        },
    }
