#!/usr/bin/env python3
"""
Book271 Companion Lab -- DuckDB & Parquet Local-First Configuration Auditor (DKP001-DKP018).
Zero-dependency Python 3.11+ static auditor for DuckDB SQL/session configs & Parquet pipeline specs.
Exports JSON readiness scorecards and OASIS SARIF 2.1.0 security/performance reports.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any

TOOL_NAME = "laabe-duckdb-parquet-auditor"
TOOL_VERSION = "2.13.0"

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 22,
    "HIGH": 12,
    "MEDIUM": 6,
    "LOW": 2,
}

SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

RULE_CATALOG: dict[str, dict[str, str]] = {
    "DKP001": {
        "severity": "CRITICAL",
        "title": "Missing Explicit DuckDB memory_limit",
        "remediation": "Set explicit SET memory_limit = 'XGB' (65-80% of physical/cgroup RAM) to prevent Linux OOM kills.",
    },
    "DKP002": {
        "severity": "HIGH",
        "title": "Missing Out-of-Core temp_directory Spill Path",
        "remediation": "Configure SET temp_directory = '/fast-nvme/duckdb_tmp' so large hash joins/aggregations spill cleanly.",
    },
    "DKP003": {
        "severity": "CRITICAL",
        "title": "Unrestricted External Access in Multi-Tenant/Untrusted Mode",
        "remediation": "Set enable_external_access = false or restrict allowed_paths/allowed_directories in multi-tenant contexts.",
    },
    "DKP004": {
        "severity": "HIGH",
        "title": "Unsigned DuckDB Extensions Allowed",
        "remediation": "Keep allow_unsigned_extensions = false and pin official signed extensions only.",
    },
    "DKP005": {
        "severity": "HIGH",
        "title": "Undersized Parquet Row Groups Causing Metadata Bloat",
        "remediation": "Target row_group_size between 100,000 and 2,000,000 rows (or 128-512 MB) for optimal vectorized I/O.",
    },
    "DKP006": {
        "severity": "MEDIUM",
        "title": "Oversized Parquet Row Groups Degrading Pruning & Spill Memory",
        "remediation": "Keep row_group_size <= 5,000,000 rows (and <= 1,024 MB) to preserve fine-grained zone-map pruning.",
    },
    "DKP007": {
        "severity": "MEDIUM",
        "title": "Suboptimal Parquet Compression Codec (UNCOMPRESSED or GZIP)",
        "remediation": "Use ZSTD (level 1-6) for lakehouse cold/warm storage or SNAPPY for ultra-low-latency scratch pipelines.",
    },
    "DKP008": {
        "severity": "HIGH",
        "title": "Hive Partition Over-Fragmentation / Small-File Explosion",
        "remediation": "Never partition by high-cardinality keys (user_id/uuid/timestamp); keep average Parquet files >= 32 MB.",
    },
    "DKP009": {
        "severity": "MEDIUM",
        "title": "Wildcard SELECT * Breaking Columnar Projection Pushdown",
        "remediation": "Explicitly project only required columns so DuckDB skips untouched Parquet column chunks.",
    },
    "DKP010": {
        "severity": "HIGH",
        "title": "Non-Sargable Predicate Defeating Parquet Zone-Map Pruning",
        "remediation": "Rewrite YEAR(ts)=2027 or CAST(dt AS VARCHAR) LIKE into half-open range predicates (ts >= ... AND ts < ...).",
    },
    "DKP011": {
        "severity": "MEDIUM",
        "title": "preserve_insertion_order Enabled on Large Batch ETL",
        "remediation": "Set SET preserve_insertion_order = false during bulk unsorted ETL/COPY TO workloads to cut RAM 30-50%.",
    },
    "DKP012": {
        "severity": "MEDIUM",
        "title": "Unpinned Thread Count Risking Container cgroup Throttling",
        "remediation": "Explicitly configure SET threads = <vcpu_quota> matching container/workstation CPU limits.",
    },
    "DKP013": {
        "severity": "HIGH",
        "title": "Missing Remote httpfs Resilience & Metadata Caching",
        "remediation": "Enable enable_http_metadata_cache = true with bounded http_retries (>=3) and http_timeout for S3/R2 reads.",
    },
    "DKP014": {
        "severity": "CRITICAL",
        "title": "Hardcoded Cloud Storage Credentials in SQL/Config",
        "remediation": "Remove plaintext s3_access_key_id/s3_secret_access_key; use DuckDB CREATE SECRET with credential_chain/OIDC.",
    },
    "DKP015": {
        "severity": "MEDIUM",
        "title": "Missing Schema Evolution / Hive Partition Flags on Multi-File Glob",
        "remediation": "Enable hive_partitioning = true and union_by_name = true when reading partitioned evolving Parquet datasets.",
    },
    "DKP016": {
        "severity": "MEDIUM",
        "title": "Missing ZSTD Level Bound or Dictionary Bloat Control",
        "remediation": "Pin ZSTD compression_level between 1 and 9 (avoid level >15) and disable dictionary on pure-random UUIDs.",
    },
    "DKP017": {
        "severity": "HIGH",
        "title": "Non-Atomic Direct Overwrite of Production Parquet Partitions",
        "remediation": "Write to a staged temp prefix and atomically swap/rename partitions to prevent half-written readers.",
    },
    "DKP018": {
        "severity": "MEDIUM",
        "title": "Unsorted Parquet Write Wasting Min/Max Zone-Map Skipping",
        "remediation": "Apply ORDER BY primary filter/join key (e.g. event_date, tenant_id) before COPY ... TO PARQUET.",
    },
}

HIGH_CARD_PARTITION_KEYS = {
    "user_id",
    "uuid",
    "request_id",
    "trace_id",
    "session_id",
    "timestamp",
    "event_ts",
    "created_at",
    "order_id",
    "transaction_id",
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

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_kv_and_sql(config_text: str) -> dict[str, Any]:
    """Extract normalized DuckDB SET directives, COPY options, and SQL patterns."""
    settings: dict[str, tuple[str, int]] = {}
    lines = config_text.splitlines()
    for idx, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("--") or stripped.startswith("#"):
            continue
        # SET [GLOBAL|SESSION] key = value;
        m_set = re.match(
            r"^(?:SET\s+(?:GLOBAL\s+|SESSION\s+|LOCAL\s+)?)?([a-zA-Z0-9_]+)\s*=\s*['\"]?([^;'\"\n]+)['\"]?\s*;?$",
            stripped,
            flags=re.IGNORECASE,
        )
        if m_set:
            key = m_set.group(1).strip().lower()
            val = m_set.group(2).strip()
            settings[key] = (val, idx)
    return {"settings": settings, "lines": lines, "raw": config_text}


def _find_line(lines: list[str], pattern: str) -> int:
    rx = re.compile(pattern, flags=re.IGNORECASE)
    for idx, ln in enumerate(lines, 1):
        if rx.search(ln):
            return idx
    return 1


def _add(
    findings: list[AuditFinding],
    rule_id: str,
    message: str,
    source: str,
    line: int = 1,
) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            message=message,
            source=source,
            line=max(1, int(line)),
            remediation=meta["remediation"],
        )
    )


def audit_duckdb_parquet_config(
    config_text: str,
    *,
    source_name: str = "duckdb_pipeline.sql",
    deployment_mode: str = "production_batch",
    metadata: dict[str, Any] | None = None,
) -> list[AuditFinding]:
    """
    Audit DuckDB SQL/session configuration + optional Parquet dataset metadata across DKP001-DKP018.
    deployment_mode: 'production_batch' | 'multi_tenant' | 'remote_httpfs' | 'local_dev'
    """
    parsed = _parse_kv_and_sql(config_text)
    settings: dict[str, tuple[str, int]] = parsed["settings"]
    lines: list[str] = parsed["lines"]
    raw: str = parsed["raw"]
    meta = metadata or {}
    findings: list[AuditFinding] = []

    # DKP001: memory_limit
    if "memory_limit" not in settings and "max_memory" not in settings:
        _add(findings, "DKP001", "No explicit memory_limit configured; DuckDB may exhaust container/host RAM.", source_name, 1)
    else:
        val, ln = settings.get("memory_limit", settings.get("max_memory", ("", 1)))
        if val.lower() in ("unlimited", "0", "0b", "none", ""):
            _add(findings, "DKP001", f"memory_limit='{val}' leaves host unprotected against OOM kills.", source_name, ln)

    # DKP002: temp_directory
    if "temp_directory" not in settings:
        _add(findings, "DKP002", "No temp_directory configured for out-of-core spill of large joins/sorts.", source_name, 1)
    else:
        val, ln = settings["temp_directory"]
        if not val or val.lower() in ("none", "null", "''"):
            _add(findings, "DKP002", "temp_directory is empty; out-of-core spill cannot safely relocate large temp buffers.", source_name, ln)

    # DKP003: external access in multi-tenant / untrusted mode
    ext_val, ext_ln = settings.get("enable_external_access", ("true", 1))
    has_allowed_paths = "allowed_paths" in settings or "allowed_directories" in settings
    if deployment_mode == "multi_tenant" and ext_val.lower() in ("true", "1", "on") and not has_allowed_paths:
        _add(
            findings,
            "DKP003",
            "multi_tenant workload has enable_external_access=true without allowed_paths sandboxing.",
            source_name,
            ext_ln,
        )

    # DKP004: unsigned extensions
    if "allow_unsigned_extensions" in settings:
        val, ln = settings["allow_unsigned_extensions"]
        if val.lower() in ("true", "1", "on"):
            _add(findings, "DKP004", "allow_unsigned_extensions=true allows unverified binary extension loading.", source_name, ln)
    elif re.search(r"\bINSTALL\s+['\"]?http://", raw, flags=re.IGNORECASE):
        ln = _find_line(lines, r"\bINSTALL\s+['\"]?http://")
        _add(findings, "DKP004", "Extension installed over plaintext HTTP endpoint.", source_name, ln)

    # DKP005 & DKP006: Parquet row_group_size
    rg_rows = meta.get("row_group_rows")
    rg_mb = meta.get("row_group_mb")
    m_rg = re.search(r"ROW_GROUP_SIZE\s+(\d+)", raw, flags=re.IGNORECASE)
    rg_line = _find_line(lines, r"ROW_GROUP_SIZE") if m_rg else 1
    if rg_rows is None and m_rg:
        rg_rows = int(m_rg.group(1))
    if rg_rows is not None:
        if rg_rows < 100_000:
            _add(
                findings,
                "DKP005",
                f"Parquet ROW_GROUP_SIZE={rg_rows:,} rows is below 100,000 minimum, inflating footer metadata and seek overhead.",
                source_name,
                rg_line,
            )
        elif rg_rows > 5_000_000:
            _add(
                findings,
                "DKP006",
                f"Parquet ROW_GROUP_SIZE={rg_rows:,} rows exceeds 5,000,000, hurting zone-map selectivity and writer memory.",
                source_name,
                rg_line,
            )
    if rg_mb is not None:
        if rg_mb < 32:
            _add(findings, "DKP005", f"Parquet row group size {rg_mb} MB is < 32 MB threshold.", source_name, rg_line)
        elif rg_mb > 1024:
            _add(findings, "DKP006", f"Parquet row group size {rg_mb} MB exceeds 1,024 MB threshold.", source_name, rg_line)

    # DKP007: Parquet compression codec
    m_comp = re.search(r"COMPRESSION\s+['\"]?([a-zA-Z0-9_]+)['\"]?", raw, flags=re.IGNORECASE)
    codec = (meta.get("compression") or (m_comp.group(1) if m_comp else "")).upper()
    if codec in ("UNCOMPRESSED", "NONE", "GZIP"):
        ln = _find_line(lines, r"COMPRESSION") if m_comp else 1
        _add(
            findings,
            "DKP007",
            f"Parquet codec '{codec}' hurts storage/CPU efficiency; prefer ZSTD (lakehouse) or SNAPPY (hot scratch).",
            source_name,
            ln,
        )

    # DKP008: Hive partition over-fragmentation / small files
    part_cols: list[str] = [str(c).lower() for c in meta.get("partition_columns", [])]
    m_part = re.search(r"PARTITION_BY\s*\(([^)]+)\)", raw, flags=re.IGNORECASE)
    if m_part:
        part_cols.extend([c.strip().strip("\"'").lower() for c in m_part.group(1).split(",") if c.strip()])
    bad_parts = [c for c in part_cols if c in HIGH_CARD_PARTITION_KEYS]
    avg_file_mb = meta.get("avg_file_mb")
    file_count = meta.get("file_count", 0)
    if bad_parts:
        ln = _find_line(lines, r"PARTITION_BY") if m_part else 1
        _add(
            findings,
            "DKP008",
            f"High-cardinality partition key(s) {sorted(set(bad_parts))} trigger small-file explosion.",
            source_name,
            ln,
        )
    elif avg_file_mb is not None and avg_file_mb < 8 and file_count >= 500:
        _add(
            findings,
            "DKP008",
            f"Detected {file_count:,} small Parquet files averaging {avg_file_mb} MB (< 8 MB); run compaction.",
            source_name,
            1,
        )

    # DKP009: SELECT * in production queries/views/CTAS
    if re.search(r"\bSELECT\s+\*\s+FROM\b", raw, flags=re.IGNORECASE):
        ln = _find_line(lines, r"\bSELECT\s+\*\s+FROM\b")
        _add(
            findings,
            "DKP009",
            "Wildcard SELECT * defeats Parquet columnar projection pushdown and risks silent schema drift.",
            source_name,
            ln,
        )

    # DKP010: Non-sargable filter predicates
    nonsarg_pat = r"\bWHERE\b[^\n;]*\b(?:YEAR|MONTH|DATE_TRUNC|CAST|SUBSTR|LOWER|UPPER)\s*\([^)]+\)\s*(?:=|LIKE|IN)"
    if re.search(nonsarg_pat, raw, flags=re.IGNORECASE):
        ln = _find_line(lines, nonsarg_pat)
        _add(
            findings,
            "DKP010",
            "Function-wrapped filter predicate in WHERE clause prevents Parquet min/max zone-map pruning.",
            source_name,
            ln,
        )

    # DKP011: preserve_insertion_order on batch ETL
    if deployment_mode in ("production_batch", "remote_httpfs"):
        if "preserve_insertion_order" not in settings:
            _add(
                findings,
                "DKP011",
                "preserve_insertion_order not explicitly set to false for batch analytical pipeline.",
                source_name,
                1,
            )
        else:
            val, ln = settings["preserve_insertion_order"]
            if val.lower() in ("true", "1", "on"):
                _add(
                    findings,
                    "DKP011",
                    "preserve_insertion_order=true increases peak RAM usage during large unsorted batch ETL.",
                    source_name,
                    ln,
                )

    # DKP012: thread pinning
    if "threads" not in settings:
        _add(findings, "DKP012", "DuckDB threads not pinned; container cgroup CPU limits may cause oversubscription.", source_name, 1)
    else:
        val, ln = settings["threads"]
        if not val.isdigit() or int(val) <= 0:
            _add(findings, "DKP012", f"Invalid threads value '{val}'; pin to positive integer matching CPU quota.", source_name, ln)

    # DKP013: remote httpfs resilience & metadata caching
    uses_remote = deployment_mode == "remote_httpfs" or bool(
        re.search(r"(?:s3|r2|gcs|gs|https)://", raw, flags=re.IGNORECASE)
    )
    if uses_remote:
        mc_val, mc_ln = settings.get("enable_http_metadata_cache", ("false", 1))
        ret_val, ret_ln = settings.get("http_retries", ("0", 1))
        retries_int = int(ret_val) if ret_val.isdigit() else 0
        if mc_val.lower() not in ("true", "1", "on") or retries_int < 3:
            _add(
                findings,
                "DKP013",
                "Remote S3/R2/HTTP Parquet access missing enable_http_metadata_cache=true or http_retries>=3.",
                source_name,
                mc_ln if mc_ln > 1 else ret_ln,
            )

    # DKP014: Hardcoded cloud credentials
    secret_pat = r"\b(?:s3_access_key_id|s3_secret_access_key|s3_session_token|KEY_ID|SECRET)\s*=?\s*['\"][A-Za-z0-9/+=_-]{8,}['\"]"
    if re.search(secret_pat, raw, flags=re.IGNORECASE) and not re.search(r"PROVIDER\s+credential_chain", raw, flags=re.IGNORECASE):
        ln = _find_line(lines, secret_pat)
        _add(
            findings,
            "DKP014",
            "Plaintext cloud credentials embedded in SQL/config; use CREATE SECRET (... PROVIDER credential_chain).",
            source_name,
            ln,
        )

    # DKP015: Multi-file glob missing hive_partitioning / union_by_name
    glob_pat = r"read_parquet\s*\([^)]*\*[^)]*\)"
    m_glob = re.search(glob_pat, raw, flags=re.IGNORECASE)
    if m_glob:
        call_text = m_glob.group(0).lower()
        if "hive_partitioning" not in call_text or "union_by_name" not in call_text:
            ln = _find_line(lines, glob_pat)
            _add(
                findings,
                "DKP015",
                "Multi-file read_parquet() glob should explicitly specify hive_partitioning=true and union_by_name=true.",
                source_name,
                ln,
            )

    # DKP016: ZSTD compression level sanity
    m_lvl = re.search(r"COMPRESSION_LEVEL\s+(\d+)", raw, flags=re.IGNORECASE)
    lvl = meta.get("compression_level", int(m_lvl.group(1)) if m_lvl else None)
    if lvl is not None and (lvl < 1 or lvl > 15):
        ln = _find_line(lines, r"COMPRESSION_LEVEL") if m_lvl else 1
        _add(
            findings,
            "DKP016",
            f"Parquet ZSTD compression_level={lvl} outside practical range 1-15 (extreme CPU penalty or invalid).",
            source_name,
            ln,
        )

    # DKP017: Non-atomic direct overwrite
    if re.search(r"OVERWRITE_OR_IGNORE\s+(?:true|1)", raw, flags=re.IGNORECASE) and not meta.get("atomic_staging_swap", False):
        ln = _find_line(lines, r"OVERWRITE_OR_IGNORE")
        _add(
            findings,
            "DKP017",
            "Direct OVERWRITE_OR_IGNORE without atomic staged temp-prefix swap risks torn Parquet reads.",
            source_name,
            ln,
        )

    # DKP018: Unsorted Parquet COPY output
    if re.search(r"\bCOPY\s*\(", raw, flags=re.IGNORECASE) and re.search(r"FORMAT\s+PARQUET", raw, flags=re.IGNORECASE):
        if not re.search(r"\bORDER\s+BY\b", raw, flags=re.IGNORECASE):
            ln = _find_line(lines, r"\bCOPY\s*\(")
            _add(
                findings,
                "DKP018",
                "COPY (...) TO PARQUET lacks ORDER BY on primary filter key, sacrificing min/max zone-map skipping.",
                source_name,
                ln,
            )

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
    elif counts["HIGH"] > 0 or score < 75:
        grade = "C" if score >= 70 else "D"
    elif score < 90:
        grade = "B"
    else:
        grade = "A"
    release_blocked = counts["CRITICAL"] > 0 or counts["HIGH"] > 0 or score < 80
    return {
        "score": score,
        "grade": grade,
        "release_blocked": release_blocked,
        "total_findings": len(findings),
        "severity_counts": counts,
    }


def export_sarif_2_1_0(findings: list[AuditFinding]) -> dict[str, Any]:
    rules = []
    for rid, meta in sorted(RULE_CATALOG.items()):
        rules.append(
            {
                "id": rid,
                "name": meta["title"],
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP[meta["severity"]]},
                "properties": {"severity": meta["severity"], "tags": ["duckdb", "parquet", "local-first"]},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP[f.severity],
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.source},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "properties": {"severity": f.severity},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def format_json_report(findings: list[AuditFinding]) -> str:
    payload = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "scorecard": compute_readiness_score(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2, sort_keys=True)
