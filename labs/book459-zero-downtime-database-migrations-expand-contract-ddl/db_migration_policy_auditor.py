#!/usr/bin/env python3
"""Zero-Downtime Database Migrations 18-rule static auditor + OASIS SARIF 2.1.0."""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

RULE_CATALOG: list[tuple[str, str, str, str]] = [
    ("ZDMG001", "error", "ExpandContractPhaseEnforced", "Breaking schema changes must execute across expand, dual-write/backfill, and contract phases."),
    ("ZDMG002", "error", "LockTimeoutAndStatementTimeoutBounded", "All DDL sessions must enforce lock_timeout <= 2000ms and statement_timeout <= 30000ms."),
    ("ZDMG003", "error", "ConcurrentIndexCreationRequired", "Production index builds must use CONCURRENTLY or ALGORITHM=INPLACE, LOCK=NONE."),
    ("ZDMG004", "error", "NotValidConstraintTwoStepValidation", "New CHECK and FOREIGN KEY constraints must use NOT VALID followed by separate VALIDATE CONSTRAINT."),
    ("ZDMG005", "error", "ChunkedBackfillThrottleEnforced", "Historical row backfills must process <= 10,000 rows per batch with adaptive lag throttling."),
    ("ZDMG006", "error", "DualWriteParityAndShadowVerify", "Expand-phase dual writes must maintain continuous shadow-diff verification before read cutover."),
    ("ZDMG007", "error", "ZeroDestructiveDdlWithoutHoldWindow", "DROP COLUMN/TABLE and TRUNCATE require >= 7d deprecation hold window and verified backup."),
    ("ZDMG008", "error", "MigrationLedgerZeroDriftInvariant", "Shard backfill totals and shadow-row reconciliation must balance in integer units with 0 drift."),
    ("ZDMG009", "error", "ZeroPlaintextDbCredentialsInLogs", "Migration logs and schema diff reports must redact postgres://, mysql://, AKIA, and token secrets."),
    ("ZDMG010", "error", "ReversibleDownMigrationOrShadowBackup", "Every schema cutover must carry a tested rollback path or pre-migration PITR snapshot."),
    ("ZDMG011", "error", "HmacZdmgAuditLedgerEnabled", "All DDL approvals, lock overrides, and cutovers must anchor in an HMAC-SHA256 audit chain."),
    ("ZDMG012", "error", "FailClosedReplicaLagCircuitBreaker", "Backfill workers must pause immediately when replica lag exceeds <= 1500ms."),
    ("ZDMG013", "warning", "MaxBlockedQueryQueueDepthCapped", "Waiting queries queued behind DDL lock attempts must remain <= 5."),
    ("ZDMG014", "warning", "ReplicaLagDuringBackfillCapped", "Read-replica replication lag during online backfill must stay <= 1000ms."),
    ("ZDMG015", "warning", "TableBloatDeadTupleRatioCapped", "Post-backfill dead-tuple table bloat must remain <= 15% via paced autovacuum."),
    ("ZDMG016", "warning", "DualWriteParityMismatchRateCapped", "Expand-phase shadow-diff parity mismatch rate must stay <= 0.01%."),
    ("ZDMG017", "warning", "MandatoryZdmgAttributionTags", "Every migration manifest must carry service, owner, cost_center, and env tags."),
    ("ZDMG018", "warning", "WeeklyMigrationDryRunAndPitrDrill", "Production-clone DDL dry-runs and PITR restore drills must execute <= every 7 days."),
]


def build_hardened_zdmg_policy() -> dict[str, Any]:
    """Return a compliant 2027 Zero-Downtime Database Migrations policy manifest."""
    return {
        "cluster_name": "laabe-prod-pg17-core",
        "expand_contract_enforced": True,
        "lock_timeout_ms": 1200,
        "statement_timeout_ms": 15000,
        "concurrent_index_required": True,
        "not_valid_two_step_enabled": True,
        "backfill_batch_size": 2500,
        "dual_write_shadow_verify": True,
        "deprecation_hold_days": 14,
        "migration_ledger_reconciled": True,
        "log_credential_redaction": True,
        "pitr_rollback_verified": True,
        "hmac_zdmg_ledger_enabled": True,
        "replica_lag_breaker_ms": 1000,
        "max_blocked_queries": 1,
        "observed_replica_lag_ms": 320.0,
        "dead_tuple_bloat_pct": 6.5,
        "dual_write_mismatch_pct": 0.0,
        "tags": {
            "service": "core-ledger-db",
            "owner": "database-reliability-eng",
            "cost_center": "cc-7400-zdmg",
            "env": "production",
        },
        "dry_run_interval_days": 3,
    }


def _check_rules(policy: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    checks: dict[str, Callable[[dict[str, Any]], bool]] = {
        "ZDMG001": lambda p: bool(p.get("expand_contract_enforced")),
        "ZDMG002": lambda p: 100 <= int(p.get("lock_timeout_ms", 99999)) <= 2000 and 1000 <= int(p.get("statement_timeout_ms", 999999)) <= 30000,
        "ZDMG003": lambda p: bool(p.get("concurrent_index_required")),
        "ZDMG004": lambda p: bool(p.get("not_valid_two_step_enabled")),
        "ZDMG005": lambda p: 100 <= int(p.get("backfill_batch_size", 999999)) <= 10000,
        "ZDMG006": lambda p: bool(p.get("dual_write_shadow_verify")),
        "ZDMG007": lambda p: int(p.get("deprecation_hold_days", 0)) >= 7,
        "ZDMG008": lambda p: bool(p.get("migration_ledger_reconciled")),
        "ZDMG009": lambda p: bool(p.get("log_credential_redaction")),
        "ZDMG010": lambda p: bool(p.get("pitr_rollback_verified")),
        "ZDMG011": lambda p: bool(p.get("hmac_zdmg_ledger_enabled")),
        "ZDMG012": lambda p: 100 <= int(p.get("replica_lag_breaker_ms", 99999)) <= 1500,
        "ZDMG013": lambda p: int(p.get("max_blocked_queries", 999)) <= 5,
        "ZDMG014": lambda p: float(p.get("observed_replica_lag_ms", 99999.0)) <= 1000.0,
        "ZDMG015": lambda p: float(p.get("dead_tuple_bloat_pct", 99.0)) <= 15.0,
        "ZDMG016": lambda p: float(p.get("dual_write_mismatch_pct", 99.0)) <= 0.01,
        "ZDMG017": lambda p: all(
            bool(p.get("tags", {}).get(k)) for k in ("service", "owner", "cost_center", "env")
        ),
        "ZDMG018": lambda p: 1 <= int(p.get("dry_run_interval_days", 99)) <= 7,
    }
    return [(rid, sev, name, msg) for rid, sev, name, msg in RULE_CATALOG if not checks[rid](policy)]


def audit_zdmg_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Audit Zero-Downtime Database Migration manifest against 18 ZDMG rules."""
    findings = _check_rules(policy)
    errors = [f for f in findings if f[1] == "error"]
    warnings = [f for f in findings if f[1] == "warning"]
    score = max(0, 100 - len(errors) * 8 - len(warnings) * 3)
    return {
        "passed": len(errors) == 0,
        "score": score,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "failed_rule_ids": [f[0] for f in findings],
        "error_rule_ids": [f[0] for f in errors],
        "findings": [
            {"rule_id": r, "severity": s, "name": n, "message": m}
            for r, s, n, m in findings
        ],
    }


def export_zdmg_sarif(policy: dict[str, Any], uri: str = "zdmg-policy.json") -> dict[str, Any]:
    """Export findings as an OASIS SARIF 2.1.0 compliant JSON payload."""
    audit = audit_zdmg_policy(policy)
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "laabe-zero-downtime-db-migration-auditor",
                        "version": "2.60.0",
                        "rules": [
                            {"id": r, "name": n, "shortDescription": {"text": m}}
                            for r, _, n, m in RULE_CATALOG
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": "error" if f["severity"] == "error" else "warning",
                        "message": {"text": f["message"]},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                    }
                    for f in audit["findings"]
                ],
            }
        ],
    }


RULE_MUTATIONS: dict[str, Callable[[dict[str, Any]], None]] = {
    "ZDMG001": lambda p: p.__setitem__("expand_contract_enforced", False),
    "ZDMG002": lambda p: p.__setitem__("lock_timeout_ms", 60000),
    "ZDMG003": lambda p: p.__setitem__("concurrent_index_required", False),
    "ZDMG004": lambda p: p.__setitem__("not_valid_two_step_enabled", False),
    "ZDMG005": lambda p: p.__setitem__("backfill_batch_size", 500000),
    "ZDMG006": lambda p: p.__setitem__("dual_write_shadow_verify", False),
    "ZDMG007": lambda p: p.__setitem__("deprecation_hold_days", 0),
    "ZDMG008": lambda p: p.__setitem__("migration_ledger_reconciled", False),
    "ZDMG009": lambda p: p.__setitem__("log_credential_redaction", False),
    "ZDMG010": lambda p: p.__setitem__("pitr_rollback_verified", False),
    "ZDMG011": lambda p: p.__setitem__("hmac_zdmg_ledger_enabled", False),
    "ZDMG012": lambda p: p.__setitem__("replica_lag_breaker_ms", 25000),
    "ZDMG013": lambda p: p.__setitem__("max_blocked_queries", 48),
    "ZDMG014": lambda p: p.__setitem__("observed_replica_lag_ms", 7400.0),
    "ZDMG015": lambda p: p.__setitem__("dead_tuple_bloat_pct", 41.0),
    "ZDMG016": lambda p: p.__setitem__("dual_write_mismatch_pct", 1.8),
    "ZDMG017": lambda p: p["tags"].pop("cost_center", None),
    "ZDMG018": lambda p: p.__setitem__("dry_run_interval_days", 30),
}


def clone_and_mutate(rule_id: str) -> dict[str, Any]:
    """Clone hardened ZDMG policy and inject a single violation."""
    p = deepcopy(build_hardened_zdmg_policy())
    RULE_MUTATIONS[rule_id](p)
    return p
