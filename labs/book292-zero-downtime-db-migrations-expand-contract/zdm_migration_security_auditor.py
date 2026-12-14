#!/usr/bin/env python3
"""
Book292 Companion Lab -- Module 1: Zero-Downtime Database Migration Static Auditor (ZDM001-ZDM018) & OASIS SARIF 2.1.0.

Zero-dependency Python 3.11+ static policy & SQL DDL auditor for Expand-Contract database migrations.
Detects 18 high-impact production migration hazards: missing lock_timeout/statement_timeout, blocking
CREATE INDEX without CONCURRENTLY, blocking NOT NULL / FOREIGN KEY / CHECK without NOT VALID,
table-rewriting ALTER COLUMN TYPE, premature DROP COLUMN/TABLE/RENAME in expand phase, hardcoded
database credentials, missing backfill batch caps, missing replica-lag circuit breakers, missing
shadow parity checksums, and missing rollback/PITR snapshot controls.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any

TOOL_NAME = "Laabe-ZeroDowntime-Migration-Auditor"
TOOL_VERSION = "2027.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_PENALTY = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 5, "LOW": 2}
SEVERITY_TO_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

RULE_CATALOG: dict[str, dict[str, str]] = {
    "ZDM001": {
        "name": "HardcodedDatabaseCredentials",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "short": "Plaintext database password or DSN connection string literal found in migration script.",
        "remediation": "Inject DB credentials via KMS/IAM ephemeral auth or runtime env references; never commit secrets.",
    },
    "ZDM002": {
        "name": "MissingLockTimeoutGuard",
        "severity": "CRITICAL",
        "cwe": "CWE-667",
        "short": "DDL script lacks SET lock_timeout (100ms..5000ms), risking AccessExclusiveLock queue pileup.",
        "remediation": "Prepend SET lock_timeout = '2000ms'; (<=5000ms) with retry backoff before every DDL statement.",
    },
    "ZDM003": {
        "name": "MissingStatementTimeoutGuard",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "short": "Migration lacks SET statement_timeout (1000ms..60000ms) to abort runaway DDL or backfill scans.",
        "remediation": "Set statement_timeout between 1000ms and 60000ms (or explicit 0 only on CONCURRENTLY index phase).",
    },
    "ZDM004": {
        "name": "BlockingIndexBuildWithoutConcurrently",
        "severity": "CRITICAL",
        "cwe": "CWE-667",
        "short": "CREATE INDEX or DROP INDEX lacks CONCURRENTLY, blocking concurrent writes on live tables.",
        "remediation": "Always use CREATE INDEX CONCURRENTLY / DROP INDEX CONCURRENTLY outside an explicit transaction block.",
    },
    "ZDM005": {
        "name": "BlockingNotNullWithoutNotValidCheck",
        "severity": "CRITICAL",
        "cwe": "CWE-667",
        "short": "Direct ALTER TABLE ... SET NOT NULL triggers full-table AccessExclusiveLock scan.",
        "remediation": "Add CHECK (col IS NOT NULL) NOT VALID, run VALIDATE CONSTRAINT, then attach NOT NULL cleanly.",
    },
    "ZDM006": {
        "name": "BlockingForeignKeyOrCheckConstraint",
        "severity": "HIGH",
        "cwe": "CWE-667",
        "short": "ADD CONSTRAINT FOREIGN KEY/CHECK omits NOT VALID, holding heavy locks during validation.",
        "remediation": "Add constraints with NOT VALID first, then execute ALTER TABLE ... VALIDATE CONSTRAINT separately.",
    },
    "ZDM007": {
        "name": "TableRewritingAlterColumnType",
        "severity": "CRITICAL",
        "cwe": "CWE-667",
        "short": "ALTER COLUMN ... TYPE triggers a full table rewrite and prolonged AccessExclusiveLock outage.",
        "remediation": "Use Expand-Contract: add a new typed shadow column, dual-write, backfill in chunks, then cut over.",
    },
    "ZDM008": {
        "name": "DestructiveDropOrRenameInExpandPhase",
        "severity": "CRITICAL",
        "cwe": "CWE-284",
        "short": "DROP COLUMN, DROP TABLE, TRUNCATE, or RENAME COLUMN breaks running N-1 application pods.",
        "remediation": "Never drop or rename live schema objects during Expand; defer cleanup to post-cutover Contract phase.",
    },
    "ZDM009": {
        "name": "VolatileDefaultColumnRewrite",
        "severity": "HIGH",
        "cwe": "CWE-667",
        "short": "ADD COLUMN with volatile DEFAULT (e.g., random()/uuid_generate_v4()) forces table rewrite.",
        "remediation": "Add nullable column without volatile default, set default for new writes, and backfill existing rows.",
    },
    "ZDM010": {
        "name": "MissingExpandContractPhaseTag",
        "severity": "MEDIUM",
        "cwe": "CWE-710",
        "short": "Migration manifest lacks explicit migration_phase declaration (expand|dual_write|backfill|verify|cutover|contract).",
        "remediation": "Tag every migration with an explicit Expand-Contract phase enforced by the CI/CD release gate.",
    },
    "ZDM011": {
        "name": "UnboundedBackfillBatchSize",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "short": "Backfill lacks bounded backfill_batch_size (100..10000), risking WAL bloat and lock contention.",
        "remediation": "Throttle keyset-cursor backfills to 100..10000 rows per transaction with pause intervals.",
    },
    "ZDM012": {
        "name": "MissingReplicaLagCircuitBreaker",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "short": "Backfill pipeline lacks max_replica_lag_ms (50..5000) throttling guard.",
        "remediation": "Poll standby replication lag before every batch and pause whenever lag exceeds max_replica_lag_ms.",
    },
    "ZDM013": {
        "name": "MissingDualWriteFeatureFlag",
        "severity": "HIGH",
        "cwe": "CWE-755",
        "short": "Dual-write migration lacks dual_write_feature_flag = true reversible runtime toggle.",
        "remediation": "Gate dual-write and read-switch paths behind dynamic feature flags for sub-second rollback.",
    },
    "ZDM014": {
        "name": "MissingShadowParityChecksumGate",
        "severity": "HIGH",
        "cwe": "CWE-354",
        "short": "Cutover lacks shadow_parity_checksum_gate = true verification before read switch.",
        "remediation": "Verify 100% SHA-256 chunk/row checksum parity between legacy and shadow targets prior to cutover.",
    },
    "ZDM015": {
        "name": "MissingNMinusOneCompatibilityCheck",
        "severity": "HIGH",
        "cwe": "CWE-755",
        "short": "Schema change lacks n_minus_1_compatible = true rolling-deploy compatibility attestation.",
        "remediation": "Guarantee both old (N-1) and new (N) application versions run cleanly against every transitional schema.",
    },
    "ZDM016": {
        "name": "MissingPreMigrationPitrSnapshot",
        "severity": "HIGH",
        "cwe": "CWE-754",
        "short": "Migration pipeline lacks pre_migration_pitr_snapshot = true verified recovery point.",
        "remediation": "Capture and verify a WAL/PITR recovery bookmark or logical snapshot before executing production DDL.",
    },
    "ZDM017": {
        "name": "MissingIdempotentDdlGuards",
        "severity": "MEDIUM",
        "cwe": "CWE-841",
        "short": "DDL lacks IF NOT EXISTS / IF EXISTS or idempotent_ddl_guards = true retry safety.",
        "remediation": "Make every DDL migration idempotent so partial retries after lock_timeout recover cleanly.",
    },
    "ZDM018": {
        "name": "MissingHmacMigrationAuditChain",
        "severity": "MEDIUM",
        "cwe": "CWE-778",
        "short": "Migration orchestrator lacks hmac_migration_audit_chain = true tamper-evident change log.",
        "remediation": "Record every DDL execution, backfill chunk, parity checksum, and cutover in an HMAC-SHA256 audit chain.",
    },
}

CRED_PATTERNS = [
    re.compile(r"postgres(?:ql)?://[^/\s:]+:[^@\s]+@", re.I),
    re.compile(r"mysql://[^/\s:]+:[^@\s]+@", re.I),
    re.compile(r"\bdb_password\s*[:=]\s*['\"](?!\$\{)[^'\"]{6,}['\"]", re.I),
]


@dataclass(frozen=True)
class MigrationAuditFinding:
    rule_id: str
    rule_name: str
    severity: str
    cwe: str
    source: str
    line: int
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _line_of(text: str, pattern: str) -> int:
    for idx, ln in enumerate(text.splitlines(), 1):
        if re.search(pattern, ln, re.I):
            return idx
    return 1


def _has_true(text: str, key: str) -> bool:
    return bool(re.search(rf"^\s*(?:--\s*)?{re.escape(key)}\s*[:=]\s*true\b", text, re.I | re.M))


def _extract_int(text: str, key: str) -> int | None:
    m = re.search(rf"^\s*(?:--\s*)?{re.escape(key)}\s*[:=]\s*(-?\d+)\b", text, re.I | re.M)
    return int(m.group(1)) if m else None


def _make_finding(rule_id: str, source: str, line: int) -> MigrationAuditFinding:
    meta = RULE_CATALOG[rule_id]
    return MigrationAuditFinding(
        rule_id=rule_id,
        rule_name=meta["name"],
        severity=meta["severity"],
        cwe=meta["cwe"],
        source=source,
        line=max(1, line),
        message=meta["short"],
        remediation=meta["remediation"],
    )


def hardened_reference_migration() -> str:
    """Return a clean baseline Expand-Contract SQL + metadata migration passing ZDM001-ZDM018."""
    return "\n".join(
        [
            "-- migration_phase = expand",
            "-- db_password = \"${KMS_PG_MIGRATOR_SECRET}\"",
            "-- backfill_batch_size = 2000",
            "-- max_replica_lag_ms = 500",
            "-- dual_write_feature_flag = true",
            "-- shadow_parity_checksum_gate = true",
            "-- n_minus_1_compatible = true",
            "-- pre_migration_pitr_snapshot = true",
            "-- idempotent_ddl_guards = true",
            "-- hmac_migration_audit_chain = true",
            "SET lock_timeout = '2000ms';",
            "SET statement_timeout = '15000ms';",
            "ALTER TABLE orders ADD COLUMN IF NOT EXISTS amount_minor_v2 BIGINT;",
            "ALTER TABLE orders ADD CONSTRAINT chk_orders_amount_v2_not_null CHECK (amount_minor_v2 IS NOT NULL) NOT VALID;",
            "CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_amount_v2 ON orders (amount_minor_v2);",
            "",
        ]
    )


def audit_migration_script(sql_text: str, source_name: str = "migrations/202701_expand_orders.sql") -> list[MigrationAuditFinding]:
    """Audit SQL migration & metadata manifest across ZDM001-ZDM018."""
    findings: list[MigrationAuditFinding] = []
    text = sql_text or ""

    # ZDM001: Hardcoded DB credentials
    for pat in CRED_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append(_make_finding("ZDM001", source_name, text[: m.start()].count("\n") + 1))
            break

    # ZDM002: SET lock_timeout in [100ms, 5000ms]
    m_lt = re.search(r"SET\s+lock_timeout\s*=\s*['\"](\d+)\s*(ms|s)['\"]", text, re.I)
    if not m_lt:
        findings.append(_make_finding("ZDM002", source_name, _line_of(text, r"lock_timeout")))
    else:
        val_ms = int(m_lt.group(1)) * (1000 if m_lt.group(2).lower() == "s" else 1)
        if val_ms < 100 or val_ms > 5000:
            findings.append(_make_finding("ZDM002", source_name, text[: m_lt.start()].count("\n") + 1))

    # ZDM003: SET statement_timeout in [1000ms, 60000ms]
    m_st = re.search(r"SET\s+statement_timeout\s*=\s*['\"](\d+)\s*(ms|s)['\"]", text, re.I)
    if not m_st:
        findings.append(_make_finding("ZDM003", source_name, _line_of(text, r"statement_timeout")))
    else:
        val_ms = int(m_st.group(1)) * (1000 if m_st.group(2).lower() == "s" else 1)
        if val_ms < 1000 or val_ms > 60000:
            findings.append(_make_finding("ZDM003", source_name, text[: m_st.start()].count("\n") + 1))

    # ZDM004: CREATE/DROP INDEX without CONCURRENTLY
    for m in re.finditer(r"\b(CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX)\b([^\n;]*)", text, re.I):
        if "CONCURRENTLY" not in m.group(2).upper():
            findings.append(_make_finding("ZDM004", source_name, text[: m.start()].count("\n") + 1))
            break

    # ZDM005: Direct ALTER TABLE ... SET NOT NULL
    m_nn = re.search(r"\bALTER\s+TABLE\b[^;\n]*\bSET\s+NOT\s+NULL\b", text, re.I)
    if m_nn:
        findings.append(_make_finding("ZDM005", source_name, text[: m_nn.start()].count("\n") + 1))

    # ZDM006: ADD CONSTRAINT FOREIGN KEY / CHECK without NOT VALID
    for m in re.finditer(r"\bADD\s+CONSTRAINT\b[^;\n]*\b(FOREIGN\s+KEY|CHECK)\b([^;\n]*)", text, re.I):
        if "NOT VALID" not in m.group(2).upper():
            findings.append(_make_finding("ZDM006", source_name, text[: m.start()].count("\n") + 1))
            break

    # ZDM007: ALTER COLUMN ... TYPE
    m_tp = re.search(r"\bALTER\s+COLUMN\b[^;\n]*\bTYPE\b", text, re.I)
    if m_tp:
        findings.append(_make_finding("ZDM007", source_name, text[: m_tp.start()].count("\n") + 1))

    # ZDM008: Destructive DROP COLUMN/TABLE, TRUNCATE, RENAME COLUMN in expand/dual_write/backfill/verify
    m_phase = re.search(r"^\s*(?:--\s*)?migration_phase\s*[:=]\s*([a-z_]+)\b", text, re.I | re.M)
    phase = m_phase.group(1).lower() if m_phase else ""
    m_destr = re.search(r"\b(DROP\s+COLUMN|DROP\s+TABLE|TRUNCATE\s+TABLE|RENAME\s+COLUMN)\b", text, re.I)
    if m_destr and phase != "contract":
        findings.append(_make_finding("ZDM008", source_name, text[: m_destr.start()].count("\n") + 1))

    # ZDM009: ADD COLUMN with volatile DEFAULT
    m_vol = re.search(r"\bADD\s+COLUMN\b[^;\n]*\bDEFAULT\s+(?:random|uuid_generate_v4|gen_random_uuid|clock_timestamp)\s*\(", text, re.I)
    if m_vol:
        findings.append(_make_finding("ZDM009", source_name, text[: m_vol.start()].count("\n") + 1))

    # ZDM010: Valid migration_phase tag
    valid_phases = {"expand", "dual_write", "backfill", "verify", "cutover", "contract"}
    if phase not in valid_phases:
        findings.append(_make_finding("ZDM010", source_name, _line_of(text, r"migration_phase")))

    # ZDM011: backfill_batch_size in [100, 10000]
    bs = _extract_int(text, "backfill_batch_size")
    if bs is None or bs < 100 or bs > 10000:
        findings.append(_make_finding("ZDM011", source_name, _line_of(text, r"backfill_batch_size")))

    # ZDM012: max_replica_lag_ms in [50, 5000]
    rl = _extract_int(text, "max_replica_lag_ms")
    if rl is None or rl < 50 or rl > 5000:
        findings.append(_make_finding("ZDM012", source_name, _line_of(text, r"max_replica_lag_ms")))

    # ZDM013: dual_write_feature_flag
    if not _has_true(text, "dual_write_feature_flag"):
        findings.append(_make_finding("ZDM013", source_name, _line_of(text, r"dual_write_feature_flag")))

    # ZDM014: shadow_parity_checksum_gate
    if not _has_true(text, "shadow_parity_checksum_gate"):
        findings.append(_make_finding("ZDM014", source_name, _line_of(text, r"shadow_parity_checksum_gate")))

    # ZDM015: n_minus_1_compatible
    if not _has_true(text, "n_minus_1_compatible"):
        findings.append(_make_finding("ZDM015", source_name, _line_of(text, r"n_minus_1_compatible")))

    # ZDM016: pre_migration_pitr_snapshot
    if not _has_true(text, "pre_migration_pitr_snapshot"):
        findings.append(_make_finding("ZDM016", source_name, _line_of(text, r"pre_migration_pitr_snapshot")))

    # ZDM017: idempotent_ddl_guards
    if not _has_true(text, "idempotent_ddl_guards"):
        findings.append(_make_finding("ZDM017", source_name, _line_of(text, r"idempotent_ddl_guards")))

    # ZDM018: hmac_migration_audit_chain
    if not _has_true(text, "hmac_migration_audit_chain"):
        findings.append(_make_finding("ZDM018", source_name, _line_of(text, r"hmac_migration_audit_chain")))

    findings.sort(key=lambda f: (f.rule_id, f.line))
    return findings


def compute_migration_readiness(findings: list[MigrationAuditFinding]) -> dict[str, Any]:
    """Compute 0-100 migration readiness scorecard, A-F grade, and CI release gate status."""
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 5)
    score = max(0, 100 - penalty)
    if score >= 95 and by_sev["CRITICAL"] == 0 and by_sev["HIGH"] == 0:
        grade = "A"
    elif score >= 85 and by_sev["CRITICAL"] == 0:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    release_blocked = (by_sev["CRITICAL"] > 0) or (by_sev["HIGH"] > 0)
    return {
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "by_severity": by_sev,
        "release_blocked": release_blocked,
    }


def export_sarif_210(findings: list[MigrationAuditFinding], source_name: str = "migrations/202701_expand_orders.sql") -> dict[str, Any]:
    """Export findings to OASIS SARIF 2.1.0 JSON format."""
    rules_arr = []
    for rid in sorted(RULE_CATALOG.keys()):
        meta = RULE_CATALOG[rid]
        rules_arr.append(
            {
                "id": rid,
                "name": meta["name"],
                "shortDescription": {"text": meta["short"]},
                "help": {"text": meta["remediation"]},
                "properties": {"severity": meta["severity"], "cwe": meta["cwe"]},
            }
        )
    results_arr = []
    for f in findings:
        results_arr.append(
            {
                "ruleId": f.rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.source or source_name},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "properties": {"severity": f.severity, "cwe": f.cwe, "remediation": f.remediation},
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": rules_arr,
                    }
                },
                "results": results_arr,
            }
        ],
    }
