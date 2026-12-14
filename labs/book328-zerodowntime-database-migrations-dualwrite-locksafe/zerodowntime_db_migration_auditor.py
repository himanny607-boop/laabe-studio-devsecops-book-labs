#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lab #117 (Book 328) -- Zero-Downtime Database Migrations, Dual-Write & Lock-Safe Deployments Auditor
Zero-dependency Python 3.11+ stdlib implementation with 18 deterministic rules (ZDM001-ZDM018)
and native OASIS SARIF 2.1.0 export.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional

TOOL_NAME = "LaabeZeroDowntimeMigrationAuditor"
TOOL_VERSION = "2027.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULES: Dict[str, Dict[str, str]] = {
    "ZDM001": {
        "name": "MissingLockTimeoutGuardOnDdl",
        "severity": "error",
        "cwe": "CWE-667",
        "summary": "DDL migration executes without bounded lock_timeout (<= 5000 ms), risking lock-queue pileups and production outages.",
        "remediation": "Set SET LOCAL lock_timeout = '2000ms' (<= 5000ms) with bounded retry loop before every DDL statement.",
    },
    "ZDM002": {
        "name": "MissingStatementTimeoutGuard",
        "severity": "error",
        "cwe": "CWE-400",
        "summary": "Migration session omits statement_timeout ceiling (<= 30000 ms for DDL, <= 60000 ms for batched backfill).",
        "remediation": "Configure explicit statement_timeout <= 30000ms on DDL sessions to prevent runaway table scans or lock holds.",
    },
    "ZDM003": {
        "name": "BlockingIndexBuildWithoutConcurrentlyOrInplace",
        "severity": "error",
        "cwe": "CWE-833",
        "summary": "CREATE INDEX or DROP INDEX omits CONCURRENTLY (PostgreSQL) or ALGORITHM=INPLACE, LOCK=NONE (MySQL).",
        "remediation": "Use CREATE INDEX CONCURRENTLY / DROP INDEX CONCURRENTLY outside explicit transactions or MySQL online DDL.",
    },
    "ZDM004": {
        "name": "DirectDestructiveDropOrRenameViolatesExpandContract",
        "severity": "error",
        "cwe": "CWE-662",
        "summary": "Single-step DROP COLUMN, RENAME COLUMN, or RENAME TABLE breaks N-1 running application instances.",
        "remediation": "Follow Expand-Contract: add new column/table, dual-write, backfill, switch reads, and contract only after N-1 drain.",
    },
    "ZDM005": {
        "name": "FullTableRewriteAlterColumnTypeDetected",
        "severity": "error",
        "cwe": "CWE-400",
        "summary": "ALTER COLUMN TYPE triggers an ACCESS EXCLUSIVE full-table rewrite.",
        "remediation": "Expand with a parallel typed column, dual-write, chunk-backfill, verify parity, then swap reads safely.",
    },
    "ZDM006": {
        "name": "BlockingNotNullOrCheckConstraintWithoutNotValid",
        "severity": "error",
        "cwe": "CWE-667",
        "summary": "ADD CONSTRAINT or SET NOT NULL scans the entire table under ACCESS EXCLUSIVE instead of two-phase NOT VALID + VALIDATE.",
        "remediation": "Add CHECK/NOT NULL constraint with NOT VALID first, then run ALTER TABLE ... VALIDATE CONSTRAINT under SHARE UPDATE EXCLUSIVE.",
    },
    "ZDM007": {
        "name": "BlockingForeignKeyWithoutNotValidTwoPhase",
        "severity": "error",
        "cwe": "CWE-667",
        "summary": "ADD CONSTRAINT FOREIGN KEY omits NOT VALID two-step validation, locking both parent and child tables.",
        "remediation": "Attach foreign key with NOT VALID, then run VALIDATE CONSTRAINT separately after verifying supporting indexes exist.",
    },
    "ZDM008": {
        "name": "VolatileColumnDefaultTriggersTableRewrite",
        "severity": "error",
        "cwe": "CWE-400",
        "summary": "ADD COLUMN with volatile DEFAULT expression (e.g., random(), gen_random_uuid(), clock_timestamp()) forces full table rewrite.",
        "remediation": "Add nullable column first, set default for future writes, and backfill existing rows in throttled chunks.",
    },
    "ZDM009": {
        "name": "UnboundedBackfillBatchOrMissingReplicaLagThrottle",
        "severity": "error",
        "cwe": "CWE-400",
        "summary": "Data backfill runs without chunk batch limit (<= 10000 rows) or replica-lag backpressure threshold (<= 2000 ms).",
        "remediation": "Chunk backfills to <= 5000 rows per transaction, sleep between batches, and pause automatically when replica lag > 2000ms.",
    },
    "ZDM010": {
        "name": "DualWriteParityVerificationMissingOrBelowThreshold",
        "severity": "error",
        "cwe": "CWE-345",
        "summary": "Cutover attempted without dual-write parity checksum audit or parity ratio below 99.999% / zero-mismatch invariant.",
        "remediation": "Run continuous source-vs-target canonical row-hash reconciliation achieving >= 99.999% parity with zero unexplained diffs.",
    },
    "ZDM011": {
        "name": "BackwardCompatibilityNMinus1ContractBroken",
        "severity": "error",
        "cwe": "CWE-684",
        "summary": "Schema release lacks N-1 application compatibility guarantee during rolling canary deployment.",
        "remediation": "Ensure both old (N-1) and new (N) application binaries operate cleanly against the intermediate expanded schema.",
    },
    "ZDM012": {
        "name": "ShadowReadVerificationOmittedBeforeCutover",
        "severity": "warning",
        "cwe": "CWE-754",
        "summary": "Read cutover omits shadow-read comparison and p99 latency regression ceiling checks.",
        "remediation": "Mirror sampled production reads to the new schema and verify 0 semantic mismatches and p99 latency delta <= 15%.",
    },
    "ZDM013": {
        "name": "PgBouncerOrTransactionPoolerIncompatibility",
        "severity": "warning",
        "cwe": "CWE-662",
        "summary": "Migration uses session-level SET/advisory locks incompatible with transaction-mode connection poolers.",
        "remediation": "Use SET LOCAL inside transaction scopes or route DDL migrations through a dedicated direct/session-mode admin pool.",
    },
    "ZDM014": {
        "name": "LongRunningTransactionLockQueueHazardUnchecked",
        "severity": "error",
        "cwe": "CWE-667",
        "summary": "Pre-flight deployment omits active long-running transaction gate (> 30s), risking ACCESS EXCLUSIVE queue cascade.",
        "remediation": "Query pg_stat_activity before DDL and defer/abort if any active query on target table exceeds 30 seconds.",
    },
    "ZDM015": {
        "name": "MigrationChecksumOrIdempotencyGuardMissing",
        "severity": "error",
        "cwe": "CWE-354",
        "summary": "Migration artifact lacks immutable SHA-256 checksum pinning or idempotent re-entry safety.",
        "remediation": "Pin every migration file by SHA-256 digest in schema_migrations ledger and forbid in-place edits of applied files.",
    },
    "ZDM016": {
        "name": "RollbackPlanOrReversibleCutoverToggleMissing",
        "severity": "error",
        "cwe": "CWE-755",
        "summary": "Cutover lacks feature-flag instant read rollback or verified revert procedure within RTO <= 300s.",
        "remediation": "Gate read cutover behind a dynamic feature flag retaining live reverse-sync / dual-write for rollback RTO <= 300s.",
    },
    "ZDM017": {
        "name": "AutovacuumBloatAndWalDiskHeadroomUnchecked",
        "severity": "warning",
        "cwe": "CWE-770",
        "summary": "Backfill plan omits dead-tuple bloat ceiling (<= 20%) or WAL/storage free headroom floor (>= 25%).",
        "remediation": "Enforce dead-tuple ratio <= 20%, trigger manual VACUUM between large backfill waves, and maintain >= 25% free disk headroom.",
    },
    "ZDM018": {
        "name": "TamperEvidentMigrationAuditLedgerMissing",
        "severity": "warning",
        "cwe": "CWE-778",
        "summary": "Migration pipeline lacks HMAC-SHA256 hash-chained audit ledger and production-scale staging dry-run proof.",
        "remediation": "Record every DDL phase, parity checksum, and cutover approval in an HMAC-SHA256 chained ledger after staging dry-run.",
    },
}

RE_CREATE_INDEX = re.compile(r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\b", re.IGNORECASE)
RE_DROP_INDEX = re.compile(r"\bDROP\s+INDEX\b", re.IGNORECASE)
RE_CONCURRENTLY = re.compile(r"\bCONCURRENTLY\b", re.IGNORECASE)
RE_MYSQL_ONLINE = re.compile(r"ALGORITHM\s*=\s*INPLACE.*LOCK\s*=\s*NONE", re.IGNORECASE)
RE_DROP_COL = re.compile(r"\bDROP\s+COLUMN\b", re.IGNORECASE)
RE_RENAME = re.compile(r"\bRENAME\s+(?:COLUMN|TO)\b", re.IGNORECASE)
RE_ALTER_TYPE = re.compile(r"\bALTER\s+COLUMN\b.*\bTYPE\b", re.IGNORECASE)
RE_SET_NOT_NULL = re.compile(r"\bALTER\s+COLUMN\b.*\bSET\s+NOT\s+NULL\b", re.IGNORECASE)
RE_ADD_CHECK = re.compile(r"\bADD\s+CONSTRAINT\b.*\bCHECK\b", re.IGNORECASE)
RE_ADD_FK = re.compile(r"\bADD\s+CONSTRAINT\b.*\bFOREIGN\s+KEY\b", re.IGNORECASE)
RE_NOT_VALID = re.compile(r"\bNOT\s+VALID\b", re.IGNORECASE)
RE_VOLATILE_DEFAULT = re.compile(
    r"\bADD\s+COLUMN\b.*\bDEFAULT\b.*(?:random\(|gen_random_uuid\(|uuid_generate_v4\(|clock_timestamp\()",
    re.IGNORECASE,
)


@dataclass
class MigrationFinding:
    rule_id: str
    severity: str
    cwe: str
    resource: str
    message: str
    remediation: str
    evidence: Dict[str, Any]


def _add_finding(
    findings: List[MigrationFinding],
    rule_id: str,
    resource: str,
    message: str,
    evidence: Optional[Dict[str, Any]] = None,
) -> None:
    meta = RULES[rule_id]
    findings.append(
        MigrationFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            cwe=meta["cwe"],
            resource=resource,
            message=message,
            remediation=meta["remediation"],
            evidence=evidence or {},
        )
    )


def audit_migration_plan(plan: Dict[str, Any]) -> Dict[str, Any]:
    """Run all 18 deterministic zero-downtime migration rules (ZDM001-ZDM018)."""
    findings: List[MigrationFinding] = []
    engine = str(plan.get("engine", "postgresql")).lower()
    phase = str(plan.get("expand_contract_phase", "expand")).lower()

    # ZDM001 & ZDM002: Session lock_timeout & statement_timeout
    session = plan.get("session", {})
    lock_ms = int(session.get("lock_timeout_ms", 0))
    stmt_ms = int(session.get("statement_timeout_ms", 0))
    if lock_ms <= 0 or lock_ms > 5000:
        _add_finding(
            findings,
            "ZDM001",
            "session/lock_timeout_ms",
            f"lock_timeout_ms={lock_ms} is missing or exceeds 5000ms safe ceiling.",
            {"lock_timeout_ms": lock_ms},
        )
    if stmt_ms <= 0 or stmt_ms > 30000:
        _add_finding(
            findings,
            "ZDM002",
            "session/statement_timeout_ms",
            f"statement_timeout_ms={stmt_ms} is missing or exceeds 30000ms DDL safe ceiling.",
            {"statement_timeout_ms": stmt_ms},
        )

    # ZDM003-ZDM008: DDL statements inspection
    for idx, stmt_obj in enumerate(plan.get("ddl_statements", [])):
        sid = str(stmt_obj.get("id", f"ddl-{idx}"))
        sql = str(stmt_obj.get("sql", "")).strip()
        in_tx = bool(stmt_obj.get("inside_transaction", False))
        n_minus_1_drained = bool(stmt_obj.get("n_minus_1_drained", False))

        if RE_CREATE_INDEX.search(sql) or RE_DROP_INDEX.search(sql):
            if engine == "postgresql":
                if not RE_CONCURRENTLY.search(sql) or in_tx:
                    _add_finding(
                        findings,
                        "ZDM003",
                        f"ddl_statements/{sid}",
                        f"PostgreSQL index DDL '{sid}' lacks CONCURRENTLY or runs inside an explicit transaction block.",
                        {"sql": sql[:120], "inside_transaction": in_tx},
                    )
            elif engine == "mysql":
                if not RE_MYSQL_ONLINE.search(sql):
                    _add_finding(
                        findings,
                        "ZDM003",
                        f"ddl_statements/{sid}",
                        f"MySQL index DDL '{sid}' omits ALGORITHM=INPLACE, LOCK=NONE.",
                        {"sql": sql[:120]},
                    )

        if RE_DROP_COL.search(sql) or RE_RENAME.search(sql):
            if phase != "contract" or not n_minus_1_drained:
                _add_finding(
                    findings,
                    "ZDM004",
                    f"ddl_statements/{sid}",
                    f"Destructive DROP/RENAME in '{sid}' executed in phase='{phase}' with n_minus_1_drained={n_minus_1_drained}.",
                    {"phase": phase, "n_minus_1_drained": n_minus_1_drained},
                )

        if RE_ALTER_TYPE.search(sql):
            if not bool(stmt_obj.get("metadata_only_widening_verified", False)):
                _add_finding(
                    findings,
                    "ZDM005",
                    f"ddl_statements/{sid}",
                    f"ALTER COLUMN TYPE in '{sid}' risks ACCESS EXCLUSIVE full-table rewrite.",
                    {"sql": sql[:120]},
                )

        if RE_SET_NOT_NULL.search(sql) or (RE_ADD_CHECK.search(sql) and not RE_NOT_VALID.search(sql)):
            if not bool(stmt_obj.get("backed_by_validated_check_constraint", False)):
                _add_finding(
                    findings,
                    "ZDM006",
                    f"ddl_statements/{sid}",
                    f"Constraint/NOT NULL in '{sid}' lacks two-phase NOT VALID + VALIDATE CONSTRAINT safety.",
                    {"sql": sql[:120]},
                )

        if RE_ADD_FK.search(sql) and not RE_NOT_VALID.search(sql):
            _add_finding(
                findings,
                "ZDM007",
                f"ddl_statements/{sid}",
                f"Foreign key in '{sid}' omits NOT VALID two-phase attachment.",
                {"sql": sql[:120]},
            )

        if RE_VOLATILE_DEFAULT.search(sql):
            _add_finding(
                findings,
                "ZDM008",
                f"ddl_statements/{sid}",
                f"ADD COLUMN in '{sid}' uses a volatile DEFAULT expression causing full-table rewrite.",
                {"sql": sql[:120]},
            )

    # ZDM009: Backfill batch & replica lag backpressure
    bf = plan.get("backfill", {})
    if bf:
        batch_size = int(bf.get("batch_size", 0))
        lag_max = int(bf.get("max_replica_lag_ms", 999999))
        sleep_ms = int(bf.get("inter_batch_sleep_ms", 0))
        if batch_size <= 0 or batch_size > 10000 or lag_max <= 0 or lag_max > 2000 or sleep_ms < 10:
            _add_finding(
                findings,
                "ZDM009",
                "backfill/policy",
                f"Backfill throttling unsafe: batch_size={batch_size} (<=10000), max_replica_lag_ms={lag_max} (<=2000), sleep={sleep_ms}ms (>=10).",
                {"batch_size": batch_size, "max_replica_lag_ms": lag_max, "inter_batch_sleep_ms": sleep_ms},
            )

    # ZDM010: Dual-write parity verification
    dw = plan.get("dual_write", {})
    if dw:
        enabled = bool(dw.get("parity_verifier_enabled", False))
        parity = float(dw.get("verified_parity_pct", 0.0))
        mismatches = int(dw.get("unexplained_mismatches", 999))
        if not enabled or parity < 99.999 or mismatches > 0:
            _add_finding(
                findings,
                "ZDM010",
                "dual_write/parity",
                f"Dual-write parity check insufficient: enabled={enabled}, parity={parity}%, mismatches={mismatches}.",
                {"parity_verifier_enabled": enabled, "verified_parity_pct": parity, "unexplained_mismatches": mismatches},
            )

    # ZDM011: N-1 backward compatibility
    compat = plan.get("compatibility", {})
    if compat:
        if not bool(compat.get("n_minus_1_compatible", False)) or not bool(compat.get("orm_unknown_column_tolerant", False)):
            _add_finding(
                findings,
                "ZDM011",
                "compatibility/n_minus_1",
                "N-1 rolling deployment backward compatibility or ORM unknown-column tolerance not verified.",
                compat,
            )

    # ZDM012: Shadow read verification
    sr = plan.get("shadow_read", {})
    if sr:
        sr_en = bool(sr.get("enabled", False))
        sr_diff = int(sr.get("semantic_mismatches", 999))
        p99_delta = float(sr.get("p99_latency_delta_pct", 999.0))
        if not sr_en or sr_diff > 0 or p99_delta > 15.0:
            _add_finding(
                findings,
                "ZDM012",
                "shadow_read/verification",
                f"Shadow read gate failed: enabled={sr_en}, mismatches={sr_diff}, p99_delta={p99_delta}% (<=15%).",
                {"enabled": sr_en, "semantic_mismatches": sr_diff, "p99_latency_delta_pct": p99_delta},
            )

    # ZDM013: Connection pooler safety
    pool = plan.get("pooler", {})
    if pool:
        mode = str(pool.get("mode", "transaction")).lower()
        uses_session_set = bool(pool.get("uses_session_level_set_or_advisory_lock", False))
        direct_admin = bool(pool.get("direct_admin_bypass_endpoint", False))
        if mode == "transaction" and uses_session_set and not direct_admin:
            _add_finding(
                findings,
                "ZDM013",
                "pooler/pgbouncer",
                "Session-level SET/advisory lock routed through transaction-mode pooler without direct admin bypass.",
                pool,
            )

    # ZDM014: Long-running transaction pre-flight gate
    pf = plan.get("preflight", {})
    if pf:
        gate = bool(pf.get("check_long_running_tx_enabled", False))
        max_tx = int(pf.get("max_active_tx_seconds", 9999))
        if not gate or max_tx <= 0 or max_tx > 30:
            _add_finding(
                findings,
                "ZDM014",
                "preflight/long_tx_gate",
                f"Long-running transaction pre-flight gate weak: enabled={gate}, max_active_tx_seconds={max_tx} (<=30).",
                pf,
            )

    # ZDM015: Checksum & idempotency
    art = plan.get("artifact", {})
    if art:
        sha = str(art.get("sha256", ""))
        idem = bool(art.get("idempotent_reentry_verified", False))
        immutable = bool(art.get("forbid_applied_edit", False))
        if not re.fullmatch(r"[0-9a-fA-F]{64}", sha) or not idem or not immutable:
            _add_finding(
                findings,
                "ZDM015",
                "artifact/checksum",
                f"Migration artifact missing 64-hex SHA-256, idempotency verification, or immutability lock.",
                {"sha256_valid": bool(re.fullmatch(r"[0-9a-fA-F]{64}", sha)), "idempotent": idem, "immutable": immutable},
            )

    # ZDM016: Rollback plan & feature-flag toggle
    rb = plan.get("rollback", {})
    if rb:
        ff = bool(rb.get("feature_flag_read_rollback", False))
        rev_sync = bool(rb.get("reverse_sync_active_during_bake", False))
        rto = int(rb.get("verified_rollback_rto_seconds", 9999))
        if not ff or not rev_sync or rto <= 0 or rto > 300:
            _add_finding(
                findings,
                "ZDM016",
                "rollback/cutover_safety",
                f"Rollback safety insufficient: feature_flag={ff}, reverse_sync={rev_sync}, rto={rto}s (<=300).",
                rb,
            )

    # ZDM017: Autovacuum bloat & WAL disk headroom
    st = plan.get("storage", {})
    if st:
        bloat = float(st.get("dead_tuple_bloat_pct", 100.0))
        free_pct = float(st.get("wal_disk_free_pct", 0.0))
        if bloat > 20.0 or free_pct < 25.0:
            _add_finding(
                findings,
                "ZDM017",
                "storage/bloat_and_wal",
                f"Storage headroom unsafe: dead_tuple_bloat={bloat}% (<=20%), wal_disk_free={free_pct}% (>=25%).",
                st,
            )

    # ZDM018: Audit ledger & staging dry-run
    gov = plan.get("governance", {})
    if gov:
        hmac_led = bool(gov.get("hmac_chained_audit_ledger", False))
        dry_run = bool(gov.get("staging_production_scale_dry_run_passed", False))
        if not hmac_led or not dry_run:
            _add_finding(
                findings,
                "ZDM018",
                "governance/audit_and_dry_run",
                f"Migration governance incomplete: hmac_ledger={hmac_led}, staging_dry_run={dry_run}.",
                gov,
            )

    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    score = max(0, 100 - errors * 10 - warnings * 4)
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "engine": engine,
        "phase": phase,
        "score": score,
        "decision": "PASS" if errors == 0 else "FAIL",
        "summary": {
            "total_rules": len(RULES),
            "total_findings": len(findings),
            "errors": errors,
            "warnings": warnings,
        },
        "findings": [asdict(f) for f in findings],
    }


def export_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    sarif_rules = []
    for rid in sorted(RULES.keys()):
        meta = RULES[rid]
        sarif_rules.append({
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["summary"]},
            "help": {"text": meta["remediation"]},
            "defaultConfiguration": {"level": meta["severity"]},
            "properties": {"cwe": meta["cwe"], "tags": ["database", "migration", "reliability", "zero-downtime"]},
        })

    results = []
    for f in report["findings"]:
        results.append({
            "ruleId": f["rule_id"],
            "level": f["severity"],
            "message": {"text": f"{f['message']} Remediation: {f['remediation']}"},
            "locations": [
                {
                    "physicalLocation": {"artifactLocation": {"uri": f["resource"]}},
                    "logicalLocations": [{"fullyQualifiedName": f["resource"], "kind": "migration-control"}],
                }
            ],
            "properties": {"cwe": f["cwe"], "evidence": f["evidence"]},
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-Downtime DB Migration & Dual-Write Auditor (ZDM001-ZDM018)")
    parser.add_argument("--list-rules", action="store_true")
    parser.add_argument("--audit", type=str)
    parser.add_argument("--format", choices=("json", "sarif"), default="json")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2, sort_keys=True))
        return 0
    if not args.audit:
        parser.error("Provide --audit <plan.json> or --list-rules")
    with open(args.audit, "r", encoding="utf-8") as fh:
        plan = json.load(fh)
    report = audit_migration_plan(plan)
    out = export_sarif(report) if args.format == "sarif" else report
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if report["decision"] == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())
