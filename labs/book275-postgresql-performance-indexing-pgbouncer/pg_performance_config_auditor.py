#!/usr/bin/env python3
"""
Book275 Companion Lab -- PostgreSQL Performance & PgBouncer Static Config Auditor (PGP001-PGP018).
Zero third-party dependencies (Python 3.11+ stdlib only), deterministic JSON scorecard & OASIS SARIF 2.1.0 export.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 22,
    "HIGH": 12,
    "MEDIUM": 6,
    "LOW": 2,
}

SARIF_LEVELS: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

RULE_CATALOG: dict[str, dict[str, str]] = {
    "PGP001": {
        "title": "shared_buffers outside production RAM sweet spot (15%-40%)",
        "severity": "HIGH",
        "remediation": "Set shared_buffers to 25% of host RAM (bounded between 15% and 40%, >= 1GB in production).",
    },
    "PGP002": {
        "title": "work_mem dangerously high (>=256MB) or too small (<4MB)",
        "severity": "HIGH",
        "remediation": "Set global work_mem between 8MB and 64MB and override per-session for heavy analytical sorts.",
    },
    "PGP003": {
        "title": "Direct PostgreSQL max_connections exceeds 300 without pool isolation",
        "severity": "CRITICAL",
        "remediation": "Cap PostgreSQL max_connections <= 200-300 and multiplex app connections through PgBouncer.",
    },
    "PGP004": {
        "title": "random_page_cost left at HDD default (>=3.0) on SSD/NVMe storage",
        "severity": "HIGH",
        "remediation": "Set random_page_cost = 1.1 (NVMe/SSD) so the planner selects efficient index scans.",
    },
    "PGP005": {
        "title": "effective_cache_size missing or undersized (<50% host RAM)",
        "severity": "HIGH",
        "remediation": "Set effective_cache_size to 70%-75% of total host RAM to reflect OS page cache + shared_buffers.",
    },
    "PGP006": {
        "title": "Autovacuum disabled or aggressive XID/bloat thresholds missing",
        "severity": "CRITICAL",
        "remediation": "Keep autovacuum = on, autovacuum_vacuum_scale_factor <= 0.05 on hot tables, and monitor freeze age.",
    },
    "PGP007": {
        "title": "Missing or zero statement_timeout / idle_in_transaction_session_timeout",
        "severity": "HIGH",
        "remediation": "Enforce statement_timeout (e.g. 15s-30s) and idle_in_transaction_session_timeout (e.g. 10s-60s).",
    },
    "PGP008": {
        "title": "Checkpoint tuning causes I/O spikes (checkpoint_completion_target < 0.8 or max_wal_size < 2GB)",
        "severity": "MEDIUM",
        "remediation": "Set checkpoint_completion_target = 0.9 and max_wal_size >= 4GB to smooth dirty-page flushes.",
    },
    "PGP009": {
        "title": "Missing pg_stat_statements preload or slow-query logging disabled",
        "severity": "HIGH",
        "remediation": "Include pg_stat_statements in shared_preload_libraries and set log_min_duration_statement <= 500ms.",
    },
    "PGP010": {
        "title": "Blocking CREATE/DROP INDEX without CONCURRENTLY in migration SQL",
        "severity": "CRITICAL",
        "remediation": "Always use CREATE INDEX CONCURRENTLY / DROP INDEX CONCURRENTLY with lock_timeout set.",
    },
    "PGP011": {
        "title": "SELECT * or deep OFFSET pagination anti-pattern in SQL",
        "severity": "HIGH",
        "remediation": "Project explicit columns and replace deep OFFSET with indexed keyset (cursor) pagination.",
    },
    "PGP012": {
        "title": "Non-sargable WHERE predicate prevents B-Tree index usage",
        "severity": "HIGH",
        "remediation": "Rewrite wrapped columns (LOWER/DATE_TRUNC/EXTRACT/arithmetic) to half-open ranges or functional indexes.",
    },
    "PGP013": {
        "title": "Foreign key defined without a matching supporting index",
        "severity": "MEDIUM",
        "remediation": "Create a B-Tree index on every referencing foreign-key column to avoid parent delete seq scans.",
    },
    "PGP014": {
        "title": "PgBouncer pool_mode set to session instead of transaction for OLTP fleet",
        "severity": "CRITICAL",
        "remediation": "Use pool_mode = transaction for stateless web/API services to multiply connection density 10x-50x.",
    },
    "PGP015": {
        "title": "PgBouncer default_pool_size oversized (>4x vCPU) or reserve_pool_size disabled",
        "severity": "HIGH",
        "remediation": "Size default_pool_size near 2x-3x vCPU cores and configure reserve_pool_size > 0 with reserve_pool_timeout.",
    },
    "PGP016": {
        "title": "PgBouncer transaction pooling lacks max_prepared_statements or server_reset_query safety",
        "severity": "HIGH",
        "remediation": "Configure max_prepared_statements >= 100 (PgBouncer 1.21+) or disable client prepared statements explicitly.",
    },
    "PGP017": {
        "title": "Insecure PgBouncer auth_type (trust/md5) or disabled TLS (client_tls_sslmode=disable)",
        "severity": "CRITICAL",
        "remediation": "Enforce auth_type = scram-sha-256 and client_tls_sslmode = require (or verify-full).",
    },
    "PGP018": {
        "title": "Durability hazard: fsync=off, full_page_writes=off, or synchronous_commit=off in transactional DB",
        "severity": "MEDIUM",
        "remediation": "Keep fsync = on, full_page_writes = on, and synchronous_commit = on for financial/OLTP durability.",
    },
}


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    source: str
    line: int
    remediation: str


def _parse_size_to_mb(raw: str) -> float | None:
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\s*(kB|KB|MB|GB|TB|B)?\s*$", raw.strip().strip("'\""))
    if not m:
        return None
    val = float(m.group(1))
    unit = (m.group(2) or "MB").upper()
    scale = {
        "B": 1.0 / (1024 * 1024),
        "KB": 1.0 / 1024.0,
        "MB": 1.0,
        "GB": 1024.0,
        "TB": 1024.0 * 1024.0,
    }
    return val * scale[unit]


def _parse_duration_to_ms(raw: str) -> float | None:
    s = raw.strip().strip("'\"")
    if s in ("0", "-1"):
        return float(s)
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\s*(ms|s|min|h)?\s*$", s, re.IGNORECASE)
    if not m:
        return None
    val = float(m.group(1))
    unit = (m.group(2) or "ms").lower()
    scale = {"ms": 1.0, "s": 1000.0, "min": 60_000.0, "h": 3_600_000.0}
    return val * scale[unit]


def _find_kv(lines: list[str], key: str) -> tuple[int, str] | None:
    pat = re.compile(rf"^\s*{re.escape(key)}\s*=\s*([^#\n;]+)", re.IGNORECASE)
    for idx, ln in enumerate(lines, 1):
        stripped = ln.strip()
        if stripped.startswith("#") or stripped.startswith(";") or stripped.startswith("--"):
            continue
        m = pat.match(ln)
        if m:
            return idx, m.group(1).strip().strip("'\"")
    return None


def _add(findings: list[AuditFinding], rule_id: str, msg: str, source: str, line: int) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            message=msg,
            source=source,
            line=max(1, line),
            remediation=meta["remediation"],
        )
    )


def audit_postgres_and_pgbouncer(
    config_text: str,
    *,
    source_name: str = "prod_pg_stack.conf",
    host_ram_gb: float = 32.0,
    host_vcpus: int = 8,
    storage_tier: str = "nvme",
    check_pgbouncer: bool = True,
) -> list[AuditFinding]:
    """Deterministically audit PostgreSQL conf, PgBouncer INI, and SQL migration/query patterns."""
    findings: list[AuditFinding] = []
    lines = config_text.splitlines()
    ram_mb = host_ram_gb * 1024.0

    # PGP001: shared_buffers
    sb = _find_kv(lines, "shared_buffers")
    if sb is not None:
        sb_mb = _parse_size_to_mb(sb[1])
        if sb_mb is not None:
            ratio = sb_mb / ram_mb
            if ratio < 0.15 or ratio > 0.40 or (host_ram_gb >= 8 and sb_mb < 1024.0):
                _add(
                    findings,
                    "PGP001",
                    f"shared_buffers={sb[1]} ({ratio * 100:.1f}% of {host_ram_gb:.0f}GB RAM) is outside 15%-40% safe window.",
                    source_name,
                    sb[0],
                )

    # PGP002: work_mem
    wm = _find_kv(lines, "work_mem")
    if wm is not None:
        wm_mb = _parse_size_to_mb(wm[1])
        if wm_mb is not None and (wm_mb >= 256.0 or wm_mb < 4.0):
            _add(
                findings,
                "PGP002",
                f"Global work_mem={wm[1]} ({wm_mb:.1f}MB) risks either OOM multiplication (>=256MB) or excessive temp spills (<4MB).",
                source_name,
                wm[0],
            )

    # PGP003: max_connections
    mc = _find_kv(lines, "max_connections")
    if mc is not None:
        try:
            mc_val = int(mc[1])
            if mc_val > 300:
                _add(
                    findings,
                    "PGP003",
                    f"max_connections={mc_val} exceeds safe direct backend ceiling (300); causes ProcArray/LWLock contention.",
                    source_name,
                    mc[0],
                )
        except ValueError:
            pass

    # PGP004: random_page_cost on NVMe/SSD
    rpc = _find_kv(lines, "random_page_cost")
    if rpc is not None and storage_tier.lower() in ("nvme", "ssd"):
        try:
            rpc_val = float(rpc[1])
            if rpc_val >= 3.0:
                _add(
                    findings,
                    "PGP004",
                    f"random_page_cost={rpc_val} on {storage_tier.upper()} storage biases planner toward sequential scans.",
                    source_name,
                    rpc[0],
                )
        except ValueError:
            pass

    # PGP005: effective_cache_size
    ecs = _find_kv(lines, "effective_cache_size")
    if ecs is not None:
        ecs_mb = _parse_size_to_mb(ecs[1])
        if ecs_mb is not None and (ecs_mb / ram_mb) < 0.50:
            _add(
                findings,
                "PGP005",
                f"effective_cache_size={ecs[1]} is below 50% of {host_ram_gb:.0f}GB RAM ({ecs_mb / ram_mb * 100:.1f}%).",
                source_name,
                ecs[0],
            )

    # PGP006: autovacuum hygiene
    av = _find_kv(lines, "autovacuum")
    av_sf = _find_kv(lines, "autovacuum_vacuum_scale_factor")
    if av is not None and av[1].lower() in ("off", "false", "0"):
        _add(findings, "PGP006", "autovacuum is disabled; dead tuples and XID wraparound will halt the database.", source_name, av[0])
    elif av_sf is not None:
        try:
            if float(av_sf[1]) >= 0.20:
                _add(
                    findings,
                    "PGP006",
                    f"autovacuum_vacuum_scale_factor={av_sf[1]} (>=0.20) delays vacuuming on large OLTP tables.",
                    source_name,
                    av_sf[0],
                )
        except ValueError:
            pass

    # PGP007: timeouts
    st = _find_kv(lines, "statement_timeout")
    iit = _find_kv(lines, "idle_in_transaction_session_timeout")
    if st is not None:
        st_ms = _parse_duration_to_ms(st[1])
        if st_ms is not None and st_ms <= 0:
            _add(findings, "PGP007", "statement_timeout is 0 (unbounded runaway queries allowed).", source_name, st[0])
    if iit is not None:
        iit_ms = _parse_duration_to_ms(iit[1])
        if iit_ms is not None and iit_ms <= 0:
            _add(findings, "PGP007", "idle_in_transaction_session_timeout is 0 (zombie locks and XID pinning allowed).", source_name, iit[0])

    # PGP008: checkpoints & WAL
    cct = _find_kv(lines, "checkpoint_completion_target")
    mws = _find_kv(lines, "max_wal_size")
    if cct is not None:
        try:
            if float(cct[1]) < 0.8:
                _add(findings, "PGP008", f"checkpoint_completion_target={cct[1]} (<0.8) concentrates flush I/O bursts.", source_name, cct[0])
        except ValueError:
            pass
    if mws is not None:
        mws_mb = _parse_size_to_mb(mws[1])
        if mws_mb is not None and mws_mb < 2048.0:
            _add(findings, "PGP008", f"max_wal_size={mws[1]} (<2GB) triggers overly frequent checkpoints.", source_name, mws[0])

    # PGP009: telemetry
    spl = _find_kv(lines, "shared_preload_libraries")
    lmd = _find_kv(lines, "log_min_duration_statement")
    if spl is not None and "pg_stat_statements" not in spl[1]:
        _add(findings, "PGP009", "shared_preload_libraries does not load pg_stat_statements.", source_name, spl[0])
    if lmd is not None:
        lmd_ms = _parse_duration_to_ms(lmd[1])
        if lmd_ms is not None and lmd_ms < 0:
            _add(findings, "PGP009", "log_min_duration_statement=-1 disables slow-query capture.", source_name, lmd[0])

    # SQL checks (PGP010-PGP013)
    fk_columns: list[tuple[int, str]] = []
    indexed_cols: set[str] = set()
    for idx, ln in enumerate(lines, 1):
        clean = ln.strip()
        if not clean or clean.startswith("--") or clean.startswith("#"):
            continue
        # PGP010: CREATE / DROP INDEX without CONCURRENTLY
        if re.search(r"\b(?:CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+INDEX)\b", clean, re.IGNORECASE):
            if not re.search(r"\bCONCURRENTLY\b", clean, re.IGNORECASE):
                _add(findings, "PGP010", f"Blocking index DDL without CONCURRENTLY: {clean[:72]}", source_name, idx)
            m_idx_cols = re.search(r"\(([^)]+)\)", clean)
            if m_idx_cols:
                first_col = m_idx_cols.group(1).split(",")[0].strip().split()[0].lower().strip('"')
                indexed_cols.add(first_col)

        # PGP011: SELECT * or deep OFFSET
        if re.search(r"\bSELECT\s+\*\s+FROM\b", clean, re.IGNORECASE):
            _add(findings, "PGP011", "Wildcard SELECT * defeats Index-Only Scans and inflates heap/TOAST I/O.", source_name, idx)
        m_off = re.search(r"\bOFFSET\s+(\d+)\b", clean, re.IGNORECASE)
        if m_off and int(m_off.group(1)) >= 1000:
            _add(
                findings,
                "PGP011",
                f"Deep OFFSET {m_off.group(1)} forces O(N) discarded row scans; use keyset cursor pagination.",
                source_name,
                idx,
            )

        # PGP012: Non-sargable WHERE predicate
        if re.search(
            r"\b(?:WHERE|AND)\b.*\b(?:LOWER|UPPER|DATE_TRUNC|EXTRACT|COALESCE|TO_CHAR)\s*\([^)]+\)\s*(?:=|LIKE\b|IN\b)",
            clean,
            re.IGNORECASE,
        ):
            _add(findings, "PGP012", f"Non-sargable function wrapper in predicate: {clean[:72]}", source_name, idx)

        # Track FK declarations for PGP013
        m_fk = re.search(r"\bFOREIGN\s+KEY\s*\(\s*\"?([a-zA-Z_][a-zA-Z0-9_]*)\"?\s*\)\s+REFERENCES\b", clean, re.IGNORECASE)
        if m_fk:
            fk_columns.append((idx, m_fk.group(1).lower()))
        else:
            for m_inline_fk in re.finditer(
                r"(?:^|[,(]\s*)\"?([a-zA-Z_][a-zA-Z0-9_]*)\"?\s+[a-zA-Z0-9_()]+\s+(?:NOT\s+NULL\s+)?REFERENCES\b",
                clean,
                re.IGNORECASE,
            ):
                col = m_inline_fk.group(1).lower()
                if col not in ("constraint", "foreign"):
                    fk_columns.append((idx, col))

    for fk_line, fk_col in fk_columns:
        if fk_col not in indexed_cols:
            _add(findings, "PGP013", f"Foreign key column '{fk_col}' lacks a supporting B-Tree index.", source_name, fk_line)

    # PgBouncer checks (PGP014-PGP017)
    if check_pgbouncer:
        pm = _find_kv(lines, "pool_mode")
        if pm is not None and pm[1].lower() == "session":
            _add(findings, "PGP014", "PgBouncer pool_mode=session pins one server backend per client, wasting RAM.", source_name, pm[0])

        dps = _find_kv(lines, "default_pool_size")
        rps = _find_kv(lines, "reserve_pool_size")
        if dps is not None:
            try:
                dps_val = int(dps[1])
                if dps_val > host_vcpus * 4:
                    _add(
                        findings,
                        "PGP015",
                        f"PgBouncer default_pool_size={dps_val} exceeds 4x host_vcpus ({host_vcpus * 4}), causing CPU context-switch thrash.",
                        source_name,
                        dps[0],
                    )
            except ValueError:
                pass
        if rps is not None:
            try:
                if int(rps[1]) <= 0:
                    _add(findings, "PGP015", "PgBouncer reserve_pool_size=0 leaves zero burst headroom during traffic spikes.", source_name, rps[0])
            except ValueError:
                pass

        mps = _find_kv(lines, "max_prepared_statements")
        if pm is not None and pm[1].lower() == "transaction" and mps is not None:
            try:
                if int(mps[1]) == 0:
                    _add(
                        findings,
                        "PGP016",
                        "PgBouncer transaction mode has max_prepared_statements=0 (breaks driver-side protocol prepared statements).",
                        source_name,
                        mps[0],
                    )
            except ValueError:
                pass

        at = _find_kv(lines, "auth_type")
        tls = _find_kv(lines, "client_tls_sslmode")
        if at is not None and at[1].lower() in ("trust", "md5", "plain"):
            _add(findings, "PGP017", f"Insecure PgBouncer auth_type={at[1]}; migrate to scram-sha-256.", source_name, at[0])
        if tls is not None and tls[1].lower() in ("disable", "allow"):
            _add(findings, "PGP017", f"Weak PgBouncer client_tls_sslmode={tls[1]}; require TLS encryption.", source_name, tls[0])

    # PGP018: durability flags
    for dur_key in ("fsync", "full_page_writes", "synchronous_commit"):
        dk = _find_kv(lines, dur_key)
        if dk is not None and dk[1].lower() in ("off", "false", "0"):
            _add(findings, "PGP018", f"{dur_key}={dk[1]} compromises crash durability and risks silent transaction loss.", source_name, dk[0])

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHTS.get(f.severity, 2)
    score = max(0, 100 - penalty)
    if counts["CRITICAL"] > 0 or score < 60:
        grade = "F"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    else:
        grade = "D"
    return {
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "severity_counts": counts,
        "release_blocked": counts["CRITICAL"] > 0 or counts["HIGH"] > 0,
    }


def export_sarif_210(findings: list[AuditFinding], tool_name: str = "LaabePGPerfAuditor") -> dict[str, Any]:
    rules = []
    for rid in sorted(RULE_CATALOG.keys()):
        meta = RULE_CATALOG[rid]
        rules.append(
            {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "properties": {"severity": meta["severity"]},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVELS.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.source},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": "2027.1.0",
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PostgreSQL & PgBouncer Performance Config Auditor (PGP001-PGP018)")
    parser.add_argument("target", help="Path to postgresql.conf / pgbouncer.ini / migration.sql")
    parser.add_argument("--ram-gb", type=float, default=32.0)
    parser.add_argument("--vcpus", type=int, default=8)
    parser.add_argument("--format", choices=("json", "sarif"), default="json")
    args = parser.parse_args(argv)
    text = Path(args.target).read_text(encoding="utf-8")
    findings = audit_postgres_and_pgbouncer(text, source_name=Path(args.target).name, host_ram_gb=args.ram_gb, host_vcpus=args.vcpus)
    if args.format == "sarif":
        print(json.dumps(export_sarif_210(findings), indent=2))
    else:
        print(json.dumps({"scorecard": compute_readiness_score(findings), "findings": [asdict(f) for f in findings]}, indent=2))
    return 1 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
