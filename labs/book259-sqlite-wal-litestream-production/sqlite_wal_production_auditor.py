#!/usr/bin/env python3
"""
Book259 — 2027 SQLite WAL, Litestream & Single-Node Production Mastery
Module 1: 18-Rule SQLite PRAGMA, Schema, Concurrency & Litestream Config Auditor (SQL001-SQL018)
Zero third-party dependencies (Python 3.11+ stdlib only). Supports JSON & OASIS SARIF 2.1.0 output.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

RULES: dict[str, dict[str, str]] = {
    "SQL001": {
        "title": "WAL journal mode not enabled",
        "severity": "CRITICAL",
        "cwe": "CWE-662",
        "remediation": "Set PRAGMA journal_mode = WAL; on database initialization for concurrent reader/writer isolation.",
    },
    "SQL002": {
        "title": "Unsafe synchronous=OFF disables crash durability",
        "severity": "CRITICAL",
        "cwe": "CWE-459",
        "remediation": "Use PRAGMA synchronous = NORMAL (with WAL) or FULL; never use OFF in production.",
    },
    "SQL003": {
        "title": "Missing or zero busy_timeout risks SQLITE_BUSY storms",
        "severity": "HIGH",
        "cwe": "CWE-833",
        "remediation": "Configure PRAGMA busy_timeout = 5000 (5000ms) on every database connection.",
    },
    "SQL004": {
        "title": "Foreign key enforcement not enabled",
        "severity": "HIGH",
        "cwe": "CWE-20",
        "remediation": "Execute PRAGMA foreign_keys = ON; on every connection open.",
    },
    "SQL005": {
        "title": "Deferred BEGIN used for write transaction instead of BEGIN IMMEDIATE",
        "severity": "HIGH",
        "cwe": "CWE-362",
        "remediation": "Start write transactions with BEGIN IMMEDIATE to fail fast or honor busy_timeout cleanly.",
    },
    "SQL006": {
        "title": "SQLite database stored on network filesystem (NFS/SMB/EFS/CIFS)",
        "severity": "CRITICAL",
        "cwe": "CWE-367",
        "remediation": "Host SQLite database and -wal/-shm files strictly on local NVMe/SSD ext4 or XFS volumes.",
    },
    "SQL007": {
        "title": "Hardcoded object-storage credentials in Litestream configuration",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "remediation": "Inject S3/R2 keys via environment variables or cloud IAM instance roles, never plaintext YAML.",
    },
    "SQL008": {
        "title": "Litestream sync-interval missing or exceeds 60s RPO threshold",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "remediation": "Set Litestream sync-interval between 1s and 10s for tight production RPO.",
    },
    "SQL009": {
        "title": "Litestream snapshot-interval or retention policy missing",
        "severity": "MEDIUM",
        "cwe": "CWE-404",
        "remediation": "Configure explicit retention (e.g., 168h) and snapshot-interval (e.g., 24h) for bounded PITR.",
    },
    "SQL010": {
        "title": "WAL autocheckpoint disabled without checkpoint governance",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "remediation": "Keep wal_autocheckpoint=1000 or pair wal_autocheckpoint=0 strictly with Litestream/scheduled TRUNCATE checkpoints.",
    },
    "SQL011": {
        "title": "CREATE TABLE missing STRICT type enforcement",
        "severity": "MEDIUM",
        "cwe": "CWE-704",
        "remediation": "Append STRICT to CREATE TABLE definitions to prevent silent type affinity drift.",
    },
    "SQL012": {
        "title": "Foreign key column lacks supporting index",
        "severity": "MEDIUM",
        "cwe": "CWE-407",
        "remediation": "Create a B-tree index on every FOREIGN KEY child column to avoid full scans on DELETE/UPDATE.",
    },
    "SQL013": {
        "title": "Potential SQL injection via string formatting in execute()",
        "severity": "CRITICAL",
        "cwe": "CWE-89",
        "remediation": "Always use parameterized queries (?, :name) instead of f-strings or % formatting in SQL execute calls.",
    },
    "SQL014": {
        "title": "Excessive mmap_size (>8GB) or unsafe temp_store configuration",
        "severity": "LOW",
        "cwe": "CWE-770",
        "remediation": "Cap PRAGMA mmap_size <= 8589934592 (8 GiB) and prefer PRAGMA temp_store = MEMORY.",
    },
    "SQL015": {
        "title": "Missing scheduled PRAGMA optimize or integrity check",
        "severity": "LOW",
        "cwe": "CWE-1059",
        "remediation": "Run PRAGMA optimize periodically (and before connection close) plus scheduled PRAGMA quick_check.",
    },
    "SQL016": {
        "title": "Unencrypted HTTP backup endpoint in Litestream replica",
        "severity": "HIGH",
        "cwe": "CWE-319",
        "remediation": "Use https:// or s3:// TLS-encrypted endpoints for all Litestream remote replicas.",
    },
    "SQL017": {
        "title": "Missing WAL size circuit-breaker or disk headroom guard",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "remediation": "Configure WAL size alerts (e.g. >512MB) and disk headroom thresholds to catch stalled readers.",
    },
    "SQL018": {
        "title": "Multi-writer pool configured (max_writers > 1) causing lock contention",
        "severity": "HIGH",
        "cwe": "CWE-662",
        "remediation": "Restrict SQLite write pools to exactly 1 serialized writer connection alongside N read-only connections.",
    },
}

SEVERITY_PENALTY = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 6, "LOW": 3}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


@dataclass
class AuditFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    cwe: str
    remediation: str


@dataclass
class AuditReport:
    target: str
    findings: list[AuditFinding] = field(default_factory=list)
    score: int = 100
    grade: str = "A"
    production_ready: bool = True

    def finalize(self) -> "AuditReport":
        deduct = sum(SEVERITY_PENALTY.get(f.severity, 5) for f in self.findings)
        self.score = max(0, 100 - deduct)
        if self.score >= 90 and not any(f.severity == "CRITICAL" for f in self.findings):
            self.grade = "A"
        elif self.score >= 75:
            self.grade = "B"
        elif self.score >= 60:
            self.grade = "C"
        elif self.score >= 40:
            self.grade = "D"
        else:
            self.grade = "F"
        self.production_ready = not any(f.severity in ("CRITICAL", "HIGH") for f in self.findings)
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "score": self.score,
            "grade": self.grade,
            "production_ready": self.production_ready,
            "finding_count": len(self.findings),
            "findings": [asdict(f) for f in self.findings],
        }

    def to_sarif(self) -> dict[str, Any]:
        rule_objs = []
        for rid, meta in sorted(RULES.items()):
            rule_objs.append(
                {
                    "id": rid,
                    "shortDescription": {"text": meta["title"]},
                    "help": {"text": meta["remediation"]},
                    "properties": {"security-severity": meta["severity"], "cwe": meta["cwe"]},
                }
            )
        results = []
        for f in self.findings:
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVEL.get(f.severity, "warning"),
                    "message": {"text": f.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": max(1, f.line)},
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
                            "name": "LaabeSQLiteWALProductionAuditor",
                            "version": "2027.1.0",
                            "rules": rule_objs,
                        }
                    },
                    "results": results,
                }
            ],
        }


def _add(findings: list[AuditFinding], rule_id: str, msg: str, fpath: str, line: int) -> None:
    meta = RULES[rule_id]
    findings.append(
        AuditFinding(
            rule_id=rule_id,
            severity=meta["severity"],
            title=meta["title"],
            message=msg,
            file_path=fpath,
            line=line,
            cwe=meta["cwe"],
            remediation=meta["remediation"],
        )
    )


def _parse_duration_seconds(raw: str) -> float | None:
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)\s*$", raw.strip().strip("\"'"), re.IGNORECASE)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2).lower()
    mult = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}[unit]
    return val * mult


def audit_sqlite_bundle(
    *,
    sql_text: str = "",
    litestream_yaml: str = "",
    app_code: str = "",
    runtime_config: dict[str, Any] | None = None,
    target_name: str = "sqlite-production-bundle",
) -> AuditReport:
    """Audit SQLite PRAGMAs, DDL schema, Litestream YAML, app Python code, and runtime config dict."""
    findings: list[AuditFinding] = []
    cfg = runtime_config or {}
    combined_sql = f"{sql_text}\n{app_code}"

    # SQL001: journal_mode = WAL
    if sql_text or app_code or "journal_mode" in cfg:
        jm_cfg = str(cfg.get("journal_mode", "")).upper()
        has_wal = bool(re.search(r"PRAGMA\s+journal_mode\s*=\s*['\"]?WAL['\"]?", combined_sql, re.IGNORECASE)) or jm_cfg == "WAL"
        bad_jm = re.search(r"PRAGMA\s+journal_mode\s*=\s*['\"]?(DELETE|TRUNCATE|PERSIST|MEMORY|OFF)['\"]?", combined_sql, re.IGNORECASE)
        if bad_jm:
            ln = combined_sql[: bad_jm.start()].count("\n") + 1
            _add(findings, "SQL001", f"Non-WAL journal_mode '{bad_jm.group(1)}' blocks concurrent readers.", "schema_and_pragmas.sql", ln)
        elif not has_wal:
            _add(findings, "SQL001", "No PRAGMA journal_mode = WAL directive detected.", "schema_and_pragmas.sql", 1)

    # SQL002: synchronous = OFF
    m_sync = re.search(r"PRAGMA\s+synchronous\s*=\s*['\"]?(OFF|0)['\"]?", combined_sql, re.IGNORECASE)
    if m_sync or str(cfg.get("synchronous", "")).upper() in ("OFF", "0"):
        ln = combined_sql[: m_sync.start()].count("\n") + 1 if m_sync else 1
        _add(findings, "SQL002", "PRAGMA synchronous = OFF disables fsync crash durability.", "schema_and_pragmas.sql", ln)

    # SQL003: busy_timeout
    m_bt = re.search(r"PRAGMA\s+busy_timeout\s*=\s*(\d+)", combined_sql, re.IGNORECASE)
    bt_val = int(m_bt.group(1)) if m_bt else int(cfg.get("busy_timeout", 0))
    if (sql_text or app_code or cfg) and bt_val < 1000:
        ln = combined_sql[: m_bt.start()].count("\n") + 1 if m_bt else 1
        _add(findings, "SQL003", f"busy_timeout is {bt_val}ms (<1000ms); high risk of SQLITE_BUSY under write spikes.", "schema_and_pragmas.sql", ln)

    # SQL004: foreign_keys = ON
    if sql_text or app_code or "foreign_keys" in cfg:
        fk_on = bool(re.search(r"PRAGMA\s+foreign_keys\s*=\s*(ON|1|TRUE)", combined_sql, re.IGNORECASE)) or cfg.get("foreign_keys") is True
        fk_off = re.search(r"PRAGMA\s+foreign_keys\s*=\s*(OFF|0|FALSE)", combined_sql, re.IGNORECASE)
        if fk_off or not fk_on:
            ln = combined_sql[: fk_off.start()].count("\n") + 1 if fk_off else 1
            _add(findings, "SQL004", "PRAGMA foreign_keys = ON is not enforced on connection open.", "schema_and_pragmas.sql", ln)

    # SQL005: BEGIN deferred before write instead of BEGIN IMMEDIATE
    if app_code or sql_text:
        for m_beg in re.finditer(r"\bBEGIN(?:\s+DEFERRED)?\s*;\s*[^;]{0,180}\b(INSERT|UPDATE|DELETE)\b", combined_sql, re.IGNORECASE | re.DOTALL):
            if not re.match(r"BEGIN\s+(IMMEDIATE|EXCLUSIVE)", m_beg.group(0), re.IGNORECASE):
                ln = combined_sql[: m_beg.start()].count("\n") + 1
                _add(findings, "SQL005", "Write transaction uses deferred BEGIN instead of BEGIN IMMEDIATE.", "app.py", ln)
                break

    # SQL006: Network filesystem path
    mount_sources = f"{litestream_yaml}\n{app_code}\n{cfg.get('db_path', '')}\n{cfg.get('filesystem', '')}"
    m_net = re.search(r"(/mnt/nfs|/mnt/efs|/mnt/smb|\bnfs4?\b|\bcifs\b|\bsmb3?\b|\bglusterfs\b|\befs\b)", mount_sources, re.IGNORECASE)
    if m_net:
        ln = mount_sources[: m_net.start()].count("\n") + 1
        _add(findings, "SQL006", f"Network filesystem indicator '{m_net.group(1)}' detected for SQLite path.", "litestream.yml", ln)

    # SQL007, SQL008, SQL009, SQL016: Litestream YAML checks
    if litestream_yaml.strip():
        ls_lines = litestream_yaml.splitlines()
        for idx, raw in enumerate(ls_lines, 1):
            low = raw.lower()
            if any(k in low for k in ("access-key-id:", "secret-access-key:", "aws_secret_access_key:")):
                val = raw.split(":", 1)[1].strip().strip("\"'")
                if val and not (val.startswith("${") or val.startswith("$")):
                    _add(findings, "SQL007", "Plaintext object-storage credential found in Litestream config.", "litestream.yml", idx)
            if "endpoint:" in low or "url:" in low:
                if "http://" in low and "localhost" not in low and "127.0.0.1" not in low:
                    _add(findings, "SQL016", "Unencrypted http:// remote replica endpoint in Litestream config.", "litestream.yml", idx)

        m_sync_int = re.search(r"sync-interval\s*:\s*([^\s#]+)", litestream_yaml, re.IGNORECASE)
        if not m_sync_int:
            _add(findings, "SQL008", "Litestream sync-interval not explicitly configured.", "litestream.yml", 1)
        else:
            secs = _parse_duration_seconds(m_sync_int.group(1))
            if secs is None or secs > 60.0:
                ln = litestream_yaml[: m_sync_int.start()].count("\n") + 1
                _add(findings, "SQL008", f"Litestream sync-interval '{m_sync_int.group(1)}' exceeds 60s RPO budget.", "litestream.yml", ln)

        has_ret = bool(re.search(r"\bretention\s*:", litestream_yaml, re.IGNORECASE))
        has_snap = bool(re.search(r"\bsnapshot-interval\s*:", litestream_yaml, re.IGNORECASE))
        if not (has_ret and has_snap):
            _add(findings, "SQL009", "Litestream config missing explicit retention and/or snapshot-interval.", "litestream.yml", 1)

    # SQL010: wal_autocheckpoint = 0 without litestream or checkpoint governor
    m_acp = re.search(r"PRAGMA\s+wal_autocheckpoint\s*=\s*0\b", combined_sql, re.IGNORECASE)
    if m_acp and not litestream_yaml.strip() and not cfg.get("managed_checkpoint_governor"):
        ln = combined_sql[: m_acp.start()].count("\n") + 1
        _add(findings, "SQL010", "wal_autocheckpoint=0 set without Litestream or managed checkpoint governor.", "schema_and_pragmas.sql", ln)

    # SQL011 & SQL012: DDL schema checks
    if sql_text.strip():
        idx_cols: set[tuple[str, str]] = set()
        for m_idx in re.finditer(
            r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?\w+\s+ON\s+(\w+)\s*\(\s*(\w+)",
            sql_text,
            re.IGNORECASE,
        ):
            idx_cols.add((m_idx.group(1).lower(), m_idx.group(2).lower()))

        for m_tbl in re.finditer(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)\s*\(([^;]+)\)\s*([^;()]*);", sql_text, re.IGNORECASE | re.DOTALL):
            tbl_name = m_tbl.group(1)
            tbl_body = m_tbl.group(2)
            tbl_tail = m_tbl.group(3)
            ln = sql_text[: m_tbl.start()].count("\n") + 1
            if "STRICT" not in tbl_tail.upper() and not tbl_name.lower().startswith("fts_"):
                _add(findings, "SQL011", f"Table '{tbl_name}' omits STRICT type enforcement.", "schema.sql", ln)

            # Inline or table-level FOREIGN KEY detection
            fk_cols: set[str] = set()
            for m_fk1 in re.finditer(r"(\w+)\s+[A-Z]+\s+[^,]*\bREFERENCES\s+\w+", tbl_body, re.IGNORECASE):
                fk_cols.add(m_fk1.group(1).lower())
            for m_fk2 in re.finditer(r"FOREIGN\s+KEY\s*\(\s*(\w+)\s*\)\s*REFERENCES", tbl_body, re.IGNORECASE):
                fk_cols.add(m_fk2.group(1).lower())
            for fk_col in sorted(fk_cols):
                if (tbl_name.lower(), fk_col) not in idx_cols:
                    _add(findings, "SQL012", f"Foreign key column '{tbl_name}.{fk_col}' has no supporting B-tree index.", "schema.sql", ln)

    # SQL013: SQL injection in app_code
    if app_code.strip():
        sqli_pat = re.compile(
            r"\.execute\s*\(\s*(?:f['\"]|['\"][^'\"]*%\s*s[^'\"]*['\"]\s*%|['\"][^'\"]*['\"]\s*\+\s*\w|['\"][^'\"]*\{\}[^'\"]*['\"]\.format\()",
            re.IGNORECASE,
        )
        for m_sqli in sqli_pat.finditer(app_code):
            ln = app_code[: m_sqli.start()].count("\n") + 1
            _add(findings, "SQL013", "Dynamic string formatting inside cursor.execute() risks SQL injection.", "app.py", ln)

    # SQL014: mmap_size > 8 GiB
    m_mmap = re.search(r"PRAGMA\s+mmap_size\s*=\s*(\d+)", combined_sql, re.IGNORECASE)
    mmap_bytes = int(m_mmap.group(1)) if m_mmap else int(cfg.get("mmap_size", 0))
    if mmap_bytes > 8 * 1024 * 1024 * 1024:
        ln = combined_sql[: m_mmap.start()].count("\n") + 1 if m_mmap else 1
        _add(findings, "SQL014", f"mmap_size={mmap_bytes} exceeds 8 GiB single-node safe cap.", "schema_and_pragmas.sql", ln)

    # SQL015: PRAGMA optimize / quick_check
    if (sql_text or app_code or cfg) and not (
        re.search(r"PRAGMA\s+optimize", combined_sql, re.IGNORECASE)
        or re.search(r"PRAGMA\s+(?:quick_check|integrity_check)", combined_sql, re.IGNORECASE)
        or cfg.get("scheduled_optimize") is True
    ):
        _add(findings, "SQL015", "No PRAGMA optimize or quick_check maintenance routine configured.", "ops_maintenance.sql", 1)

    # SQL017: WAL size circuit breaker / disk headroom
    if cfg and (not cfg.get("wal_max_mb_alert") or int(cfg.get("wal_max_mb_alert", 0)) <= 0):
        _add(findings, "SQL017", "No WAL size circuit-breaker threshold (wal_max_mb_alert) defined.", "runtime_config.json", 1)

    # SQL018: max_writers > 1
    if int(cfg.get("max_writers", 1)) > 1:
        _add(findings, "SQL018", f"max_writers={cfg['max_writers']} (>1) causes write-lock contention on SQLite.", "runtime_config.json", 1)

    return AuditReport(target=target_name, findings=findings).finalize()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Book259 18-Rule SQLite WAL & Litestream Production Auditor")
    parser.add_argument("--list-rules", action="store_true", help="List all 18 rules (SQL001-SQL018)")
    parser.add_argument("--sql", type=Path, help="Path to SQL schema/PRAGMA file")
    parser.add_argument("--litestream", type=Path, help="Path to litestream.yml")
    parser.add_argument("--app", type=Path, help="Path to application Python file")
    parser.add_argument("--config", type=Path, help="Path to runtime JSON config")
    parser.add_argument("--format", choices=("json", "sarif"), default="json")
    args = parser.parse_args(argv)

    if args.list_rules:
        print(json.dumps(RULES, indent=2))
        return 0

    sql_text = args.sql.read_text(encoding="utf-8") if args.sql and args.sql.exists() else ""
    ls_text = args.litestream.read_text(encoding="utf-8") if args.litestream and args.litestream.exists() else ""
    app_text = args.app.read_text(encoding="utf-8") if args.app and args.app.exists() else ""
    cfg = json.loads(args.config.read_text(encoding="utf-8")) if args.config and args.config.exists() else {}

    report = audit_sqlite_bundle(
        sql_text=sql_text,
        litestream_yaml=ls_text,
        app_code=app_text,
        runtime_config=cfg,
        target_name=str(args.sql or args.litestream or "bundle"),
    )
    out = report.to_sarif() if args.format == "sarif" else report.to_dict()
    print(json.dumps(out, indent=2))
    return 0 if report.production_ready else 2


if __name__ == "__main__":
    sys.exit(main())
