#!/usr/bin/env python3
"""
Book 315 (Lab #110) -- Multi-Region PostgreSQL Disaster Recovery, PITR & Zero-RPO Static Auditor.
18 deterministic rules (PDR001-PDR018) with native OASIS SARIF 2.1.0 output and readiness scoring.
Zero third-party dependencies (Python 3.11+ stdlib only). Companion to LS-201 ($29).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

TOOL_NAME = "laabe-pg-dr-pitr-zero-rpo-auditor"
TOOL_VERSION = "2027.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_PENALTY = {"CRITICAL": 18, "HIGH": 11, "MEDIUM": 6, "LOW": 2}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


@dataclass(frozen=True)
class AuditRule:
    rule_id: str
    title: str
    severity: str
    cwe: str
    standard_ref: str
    remediation: str


RULES: dict[str, AuditRule] = {
    "PDR001": AuditRule(
        "PDR001",
        "WAL level must be replica or logical for PITR and streaming replication",
        "CRITICAL",
        "CWE-693",
        "PostgreSQL WAL / SOC2 A1.2",
        "Set wal_level = logical (or replica); never run production with wal_level = minimal.",
    ),
    "PDR002": AuditRule(
        "PDR002",
        "Continuous WAL archiving must be enabled with a verified archive_command",
        "CRITICAL",
        "CWE-693",
        "ISO 27001 A.8.13 / PITR",
        "Set archive_mode = on or always and configure a verified archive_command (e.g., pgbackrest archive-push).",
    ),
    "PDR003": AuditRule(
        "PDR003",
        "Zero-RPO tier requires synchronous_commit = remote_apply or on",
        "CRITICAL",
        "CWE-362",
        "Zero-RPO Durability / DORA Art.11",
        "Set synchronous_commit = remote_apply (or on) to guarantee durable quorum commits before ACK.",
    ),
    "PDR004": AuditRule(
        "PDR004",
        "synchronous_standby_names must define an explicit quorum (ANY N or FIRST N)",
        "CRITICAL",
        "CWE-693",
        "PostgreSQL Sync Replication Quorum",
        "Configure synchronous_standby_names = 'ANY 1 (standby_az2, standby_az3)' or FIRST N (...).",
    ),
    "PDR005": AuditRule(
        "PDR005",
        "WAL and basebackup archives must use AES-256 encryption with KMS/Vault key indirection",
        "HIGH",
        "CWE-311",
        "NIST SP 800-53 SC-28 / PCI-DSS 3.5",
        "Enable archive_cipher = aes-256-gcm (or aes-256-cbc) with archive_cipher_key_ref = kms://... or vault://....",
    ),
    "PDR006": AuditRule(
        "PDR006",
        "Backup object storage must enforce WORM Object Lock (>= 30 days) against ransomware",
        "CRITICAL",
        "CWE-693",
        "NIST CSF PR.DS-10 / DORA ICT Resilience",
        "Enable object_lock_mode = COMPLIANCE (or GOVERNANCE) with object_lock_retention_days >= 30.",
    ),
    "PDR007": AuditRule(
        "PDR007",
        "Multi-region disaster recovery requires cross-region standby and cross-region WAL archive",
        "HIGH",
        "CWE-693",
        "Multi-Region Continuity / ISO 22301",
        "Set cross_region_standby = true and cross_region_archive = true across distinct fault regions.",
    ),
    "PDR008": AuditRule(
        "PDR008",
        "Data page checksums, full_page_writes, and wal_log_hints must be enabled",
        "HIGH",
        "CWE-354",
        "PostgreSQL Torn-Page & Corruption Defense",
        "Enable data_checksums = on, full_page_writes = on, and wal_log_hints = on (required for pg_rewind).",
    ),
    "PDR009": AuditRule(
        "PDR009",
        "Split-brain fencing (STONITH, bounded Patroni TTL/loop_wait, pg_rewind) must be enforced",
        "CRITICAL",
        "CWE-362",
        "Patroni / Fencing Safety",
        "Enable stonith_fencing = true, use_pg_rewind = true, patroni_ttl <= 30, loop_wait <= 10, retry_timeout <= 10.",
    ),
    "PDR010": AuditRule(
        "PDR010",
        "Consensus DCS (etcd/Consul) must have an odd cluster size >= 3 across >= 3 fault zones",
        "HIGH",
        "CWE-693",
        "Raft Quorum Safety",
        "Deploy dcs_nodes >= 3 (odd count: 3 or 5) spread across dcs_zones >= 3 distinct availability zones.",
    ),
    "PDR011": AuditRule(
        "PDR011",
        "Replication slots must enforce a bounded max_slot_wal_keep_size to prevent pg_wal exhaustion",
        "HIGH",
        "CWE-400",
        "PostgreSQL Disk Exhaustion Prevention",
        "Set max_slot_wal_keep_size_mb > 0 and <= 131072 (128 GB) so stalled replicas cannot fill primary pg_wal.",
    ),
    "PDR012": AuditRule(
        "PDR012",
        "Replication links require TLS 1.3 (verify-full) and scram-sha-256 authentication",
        "CRITICAL",
        "CWE-319",
        "TLS 1.3 / CIS PostgreSQL Benchmark",
        "Enforce ssl = on, ssl_min_protocol_version = TLSv1.3, replication_sslmode = verify-full, auth_method = scram-sha-256.",
    ),
    "PDR013": AuditRule(
        "PDR013",
        "Automated PITR restore drills must run at least every 30 days with row-checksum verification",
        "HIGH",
        "CWE-693",
        "SOC2 A1.3 / DORA Art.24 Testing",
        "Configure restore_drill_interval_days <= 30 and verify_row_checksums = true.",
    ),
    "PDR014": AuditRule(
        "PDR014",
        "Explicit RPO (<= 0s Zero-RPO or <= 5s) and RTO (<= 300s) SLO budgets must be configured",
        "MEDIUM",
        "CWE-1059",
        "SRE DR SLO Governance",
        "Set rpo_target_seconds <= 5 (0 for strict Zero-RPO) and rto_target_seconds <= 300.",
    ),
    "PDR015": AuditRule(
        "PDR015",
        "Pooler pause/resume, low DNS TTL (<= 30s), and read-only split-brain guard are required",
        "MEDIUM",
        "CWE-693",
        "Failover Traffic Cutover Safety",
        "Enable pgbouncer_pause_resume = true, dns_ttl_seconds <= 30, and read_only_guard = true.",
    ),
    "PDR016": AuditRule(
        "PDR016",
        "No hardcoded superuser, replication, or S3 backup credentials in configuration files",
        "CRITICAL",
        "CWE-798",
        "OWASP Secrets Management / CIS",
        "Replace literal passwords/AWS keys with vault://, kms://, or env:// references.",
    ),
    "PDR017": AuditRule(
        "PDR017",
        "Backup manifest SHA-256 checksum verification and bounded archive_timeout (<= 60s) required",
        "MEDIUM",
        "CWE-354",
        "PostgreSQL pg_verifybackup Integrity",
        "Set manifest_checksum_verify = true and archive_timeout_seconds between 10 and 60.",
    ),
    "PDR018": AuditRule(
        "PDR018",
        "Fail-closed promotion gate and HMAC-SHA256 tamper-evident DR audit ledger must be enabled",
        "HIGH",
        "CWE-778",
        "Zero-RPO Promotion & Audit Trail",
        "Set fail_closed_promotion = true, require_hmac_dr_ledger = true, and max_promote_lag_bytes = 0 for Zero-RPO.",
    ),
}


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    cwe: str
    standard_ref: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def parse_pg_dr_config(text: str) -> tuple[dict[str, str], dict[str, int]]:
    values: dict[str, str] = {}
    line_map: dict[str, int] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        clean = _strip_comment(raw).strip()
        if not clean or clean.startswith("["):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*[:=]\s*(.+)$", clean)
        if not m:
            continue
        key = m.group(1).strip().lower()
        val = m.group(2).strip()
        if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
            val = val[1:-1]
        values[key] = val.strip()
        line_map[key] = lineno
    return values, line_map


def _is_true(val: str | None) -> bool:
    return (val or "").strip().lower() in ("true", "on", "yes", "1")


def _parse_int(val: str | None, default: int = -1) -> int:
    if val is None:
        return default
    m = re.search(r"-?\d+", val)
    return int(m.group(0)) if m else default


def _add(findings: list[AuditFinding], rule_id: str, message: str, file_path: str, line: int) -> None:
    r = RULES[rule_id]
    findings.append(
        AuditFinding(
            rule_id=r.rule_id,
            severity=r.severity,
            title=r.title,
            message=message,
            file_path=file_path,
            line=max(1, line),
            cwe=r.cwe,
            standard_ref=r.standard_ref,
            remediation=r.remediation,
        )
    )


SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)(password|secret|access_key|passphrase)\s*[:=]\s*['\"]?(?!vault://|kms://|env://|aws-sm://)([A-Za-z0-9!@#$%^&*_+=-]{8,})"),
    re.compile(r"postgres(?:ql)?://[^/\s:@]+:[^@\s]+@"),
]


def audit_pg_dr_config(config_text: str, file_path: str = "postgres_dr.conf") -> list[AuditFinding]:
    cfg, lines = parse_pg_dr_config(config_text)
    findings: list[AuditFinding] = []

    def ln(key: str) -> int:
        return lines.get(key, 1)

    # PDR001: wal_level
    wal_level = cfg.get("wal_level", "").lower()
    if wal_level not in ("replica", "logical"):
        _add(findings, "PDR001", f"Unsafe wal_level='{wal_level or 'missing'}'; expected replica or logical.", file_path, ln("wal_level"))

    # PDR002: archive_mode & archive_command
    arch_mode = cfg.get("archive_mode", "").lower()
    arch_cmd = cfg.get("archive_command", "").strip()
    if arch_mode not in ("on", "always") or not arch_cmd or arch_cmd in ("/bin/true", "true", "disabled"):
        _add(findings, "PDR002", f"Invalid WAL archiving: archive_mode='{arch_mode}', archive_command='{arch_cmd}'.", file_path, ln("archive_mode"))

    # PDR003: synchronous_commit
    sync_commit = cfg.get("synchronous_commit", "").lower()
    if sync_commit not in ("on", "remote_apply"):
        _add(findings, "PDR003", f"synchronous_commit='{sync_commit or 'missing'}' risks committed transaction loss on primary failure.", file_path, ln("synchronous_commit"))

    # PDR004: synchronous_standby_names quorum
    sync_names = cfg.get("synchronous_standby_names", "")
    if not re.match(r"^(ANY|FIRST)\s+[1-9]\d*\s*\([^)]+\)$", sync_names.strip(), re.IGNORECASE):
        _add(findings, "PDR004", f"synchronous_standby_names='{sync_names}' lacks explicit ANY/FIRST quorum syntax.", file_path, ln("synchronous_standby_names"))

    # PDR005: Archive encryption + KMS/Vault indirection
    cipher = cfg.get("archive_cipher", "").lower()
    cipher_ref = cfg.get("archive_cipher_key_ref", "")
    if cipher not in ("aes-256-gcm", "aes-256-cbc") or not cipher_ref.startswith(("kms://", "vault://", "env://")):
        _add(findings, "PDR005", f"Archive encryption weak or unreferenced: cipher='{cipher}', key_ref='{cipher_ref}'.", file_path, ln("archive_cipher"))

    # PDR006: WORM Object Lock >= 30 days
    lock_mode = cfg.get("object_lock_mode", "").upper()
    lock_days = _parse_int(cfg.get("object_lock_retention_days"), 0)
    if lock_mode not in ("COMPLIANCE", "GOVERNANCE") or lock_days < 30:
        _add(findings, "PDR006", f"Backup immutability insufficient: object_lock_mode='{lock_mode}', retention_days={lock_days}.", file_path, ln("object_lock_mode"))

    # PDR007: Cross-region standby & archive
    if not (_is_true(cfg.get("cross_region_standby")) and _is_true(cfg.get("cross_region_archive"))):
        _add(findings, "PDR007", "Both cross_region_standby and cross_region_archive must be true for regional disaster resilience.", file_path, ln("cross_region_standby"))

    # PDR008: data_checksums, full_page_writes, wal_log_hints
    if not (_is_true(cfg.get("data_checksums")) and _is_true(cfg.get("full_page_writes")) and _is_true(cfg.get("wal_log_hints"))):
        _add(findings, "PDR008", "data_checksums, full_page_writes, and wal_log_hints must all be enabled.", file_path, ln("data_checksums"))

    # PDR009: Split-brain fencing & Patroni timers
    ttl = _parse_int(cfg.get("patroni_ttl"), 999)
    loop_wait = _parse_int(cfg.get("loop_wait"), 999)
    retry_to = _parse_int(cfg.get("retry_timeout"), 999)
    if not (_is_true(cfg.get("stonith_fencing")) and _is_true(cfg.get("use_pg_rewind")) and 5 <= ttl <= 30 and 1 <= loop_wait <= 10 and 1 <= retry_to <= 10 and loop_wait < ttl):
        _add(findings, "PDR009", f"Fencing/Patroni policy unsafe: stonith={cfg.get('stonith_fencing')}, pg_rewind={cfg.get('use_pg_rewind')}, ttl={ttl}, loop_wait={loop_wait}, retry_timeout={retry_to}.", file_path, ln("stonith_fencing"))

    # PDR010: Odd DCS quorum >= 3 across >= 3 zones
    dcs_nodes = _parse_int(cfg.get("dcs_nodes"), 0)
    dcs_zones = _parse_int(cfg.get("dcs_zones"), 0)
    if dcs_nodes < 3 or dcs_nodes % 2 == 0 or dcs_zones < 3:
        _add(findings, "PDR010", f"DCS quorum risk: dcs_nodes={dcs_nodes} (must be odd >= 3), dcs_zones={dcs_zones} (must be >= 3).", file_path, ln("dcs_nodes"))

    # PDR011: max_slot_wal_keep_size_mb bounded
    slot_mb = _parse_int(cfg.get("max_slot_wal_keep_size_mb"), -1)
    if slot_mb <= 0 or slot_mb > 131072:
        _add(findings, "PDR011", f"Unbounded or excessive max_slot_wal_keep_size_mb={slot_mb}; expected 1..131072.", file_path, ln("max_slot_wal_keep_size_mb"))

    # PDR012: TLS 1.3 + verify-full + scram-sha-256
    ssl_ok = _is_true(cfg.get("ssl"))
    tls_ver = cfg.get("ssl_min_protocol_version", "")
    rep_ssl = cfg.get("replication_sslmode", "").lower()
    auth_m = cfg.get("auth_method", "").lower()
    if not (ssl_ok and tls_ver == "TLSv1.3" and rep_ssl == "verify-full" and auth_m == "scram-sha-256"):
        _add(findings, "PDR012", f"Weak transport/auth: ssl={ssl_ok}, tls={tls_ver}, replication_sslmode={rep_ssl}, auth={auth_m}.", file_path, ln("ssl"))

    # PDR013: Automated PITR restore drill cadence <= 30 days + row checksums
    drill_days = _parse_int(cfg.get("restore_drill_interval_days"), 999)
    if drill_days <= 0 or drill_days > 30 or not _is_true(cfg.get("verify_row_checksums")):
        _add(findings, "PDR013", f"Restore drill gap: interval_days={drill_days}, verify_row_checksums={cfg.get('verify_row_checksums')}.", file_path, ln("restore_drill_interval_days"))

    # PDR014: Explicit RPO & RTO budgets
    rpo_s = _parse_int(cfg.get("rpo_target_seconds"), -1)
    rto_s = _parse_int(cfg.get("rto_target_seconds"), -1)
    if rpo_s < 0 or rpo_s > 5 or rto_s <= 0 or rto_s > 300:
        _add(findings, "PDR014", f"DR SLO targets out of bounds: rpo_target_seconds={rpo_s} (0..5), rto_target_seconds={rto_s} (1..300).", file_path, ln("rpo_target_seconds"))

    # PDR015: Pooler pause/resume, DNS TTL <= 30, read_only_guard
    dns_ttl = _parse_int(cfg.get("dns_ttl_seconds"), 999)
    if not (_is_true(cfg.get("pgbouncer_pause_resume")) and 1 <= dns_ttl <= 30 and _is_true(cfg.get("read_only_guard"))):
        _add(findings, "PDR015", f"Cutover safety incomplete: pgbouncer_pause_resume={cfg.get('pgbouncer_pause_resume')}, dns_ttl_seconds={dns_ttl}, read_only_guard={cfg.get('read_only_guard')}.", file_path, ln("pgbouncer_pause_resume"))

    # PDR016: Zero hardcoded credentials
    for lineno, raw in enumerate(config_text.splitlines(), 1):
        clean = _strip_comment(raw)
        if any(p.search(clean) for p in SECRET_PATTERNS):
            _add(findings, "PDR016", "Hardcoded credential or DSN password detected in DR configuration.", file_path, lineno)
            break

    # PDR017: Backup manifest verification & archive_timeout
    arch_to = _parse_int(cfg.get("archive_timeout_seconds"), 999)
    if not (_is_true(cfg.get("manifest_checksum_verify")) and 10 <= arch_to <= 60):
        _add(findings, "PDR017", f"Backup verification gap: manifest_checksum_verify={cfg.get('manifest_checksum_verify')}, archive_timeout_seconds={arch_to}.", file_path, ln("manifest_checksum_verify"))

    # PDR018: Fail-closed promotion & HMAC DR ledger
    max_lag = _parse_int(cfg.get("max_promote_lag_bytes"), -1)
    if not (_is_true(cfg.get("fail_closed_promotion")) and _is_true(cfg.get("require_hmac_dr_ledger")) and max_lag == 0):
        _add(findings, "PDR018", f"Zero-RPO promotion governance weak: fail_closed={cfg.get('fail_closed_promotion')}, hmac_ledger={cfg.get('require_hmac_dr_ledger')}, max_promote_lag_bytes={max_lag}.", file_path, ln("fail_closed_promotion"))

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    score = 100
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        score -= SEVERITY_PENALTY.get(f.severity, 2)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "score": score,
        "grade": grade,
        "release_blocked": counts["CRITICAL"] > 0 or score < 80,
        "total_findings": len(findings),
        "severity_counts": counts,
        "rule_ids": sorted({f.rule_id for f in findings}),
    }


def to_sarif_210(findings: list[AuditFinding], source_uri: str = "postgres_dr.conf") -> dict[str, Any]:
    rules_sarif = [
        {
            "id": r.rule_id,
            "name": r.rule_id,
            "shortDescription": {"text": r.title},
            "help": {"text": f"{r.remediation} ({r.cwe} | {r.standard_ref})"},
            "properties": {"severity": r.severity, "cwe": r.cwe, "standard_ref": r.standard_ref},
        }
        for r in RULES.values()
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path or source_uri},
                        "region": {"startLine": f.line},
                    }
                }
            ],
            "properties": {"severity": f.severity, "cwe": f.cwe, "remediation": f.remediation},
        }
        for f in findings
    ]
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
                        "rules": rules_sarif,
                    }
                },
                "results": results,
            }
        ],
    }


def hardened_reference_config() -> str:
    return """# Laabe Studio 2027 Multi-Region PostgreSQL Zero-RPO DR Reference Configuration (LS-201)
wal_level = logical
archive_mode = always
archive_command = "pgbackrest --stanza=prod_core archive-push %p"
archive_timeout_seconds = 30
synchronous_commit = remote_apply
synchronous_standby_names = "ANY 1 (pg_standby_az2, pg_standby_az3)"
archive_cipher = aes-256-gcm
archive_cipher_key_ref = kms://prod-dr-wal-archive-key
object_lock_mode = COMPLIANCE
object_lock_retention_days = 90
cross_region_standby = true
cross_region_archive = true
data_checksums = on
full_page_writes = on
wal_log_hints = on
stonith_fencing = true
use_pg_rewind = true
patroni_ttl = 20
loop_wait = 5
retry_timeout = 8
dcs_nodes = 5
dcs_zones = 3
max_slot_wal_keep_size_mb = 32768
ssl = on
ssl_min_protocol_version = TLSv1.3
replication_sslmode = verify-full
auth_method = scram-sha-256
replication_password = vault://secret/data/pg/replication_pass
s3_backup_secret = kms://prod-dr-s3-creds
restore_drill_interval_days = 14
verify_row_checksums = true
rpo_target_seconds = 0
rto_target_seconds = 120
pgbouncer_pause_resume = true
dns_ttl_seconds = 15
read_only_guard = true
manifest_checksum_verify = true
fail_closed_promotion = true
require_hmac_dr_ledger = true
max_promote_lag_bytes = 0
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-Region PostgreSQL DR, PITR & Zero-RPO Static Auditor (PDR001-PDR018)")
    parser.add_argument("config", nargs="?", help="Path to PostgreSQL DR config file (omit for --demo)")
    parser.add_argument("--sarif", help="Write OASIS SARIF 2.1.0 report to file")
    parser.add_argument("--demo", action="store_true", help="Audit built-in hardened reference config")
    args = parser.parse_args(argv)

    if args.demo or not args.config:
        text = hardened_reference_config()
        src = "hardened_reference_postgres_dr.conf"
    else:
        p = Path(args.config)
        text = p.read_text(encoding="utf-8")
        src = str(p)

    findings = audit_pg_dr_config(text, src)
    scorecard = compute_readiness_score(findings)
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(to_sarif_210(findings, src), indent=2), encoding="utf-8")
    print(json.dumps({"scorecard": scorecard, "findings": [f.to_dict() for f in findings]}, indent=2))
    return 1 if scorecard["release_blocked"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
