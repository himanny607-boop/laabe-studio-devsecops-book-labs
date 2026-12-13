#!/usr/bin/env python3
"""
Book267 Companion Lab -- Module 1: Redis & Valkey Production Config, ACL & Memory Auditor.
18 deterministic static audit rules (RDV001-RDV018) with OASIS SARIF 2.1.0 & JSON scorecards.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

SEVERITY_WEIGHTS = {
    "CRITICAL": 18,
    "HIGH": 11,
    "MEDIUM": 5,
    "LOW": 2,
}

SARIF_LEVELS = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

RULE_CATALOG: dict[str, dict[str, str]] = {
    "RDV001": {
        "title": "Public wildcard bind without protected-mode",
        "severity": "CRITICAL",
        "remediation": "Bind explicitly to private VPC/loopback interfaces and keep protected-mode yes.",
    },
    "RDV002": {
        "title": "Missing authentication or weak default ACL user",
        "severity": "CRITICAL",
        "remediation": "Disable default user nopass and enforce least-privilege ACL users with strong passwords.",
    },
    "RDV003": {
        "title": "TLS transport disabled on production Redis/Valkey port",
        "severity": "HIGH",
        "remediation": "Enable tls-port, disable plaintext port (port 0), and require TLS 1.2+ with valid certificates.",
    },
    "RDV004": {
        "title": "Unbounded maxmemory risks Linux OOM killer crash",
        "severity": "CRITICAL",
        "remediation": "Set explicit maxmemory to 60-75% of node RAM leaving headroom for fork CoW and OS buffers.",
    },
    "RDV005": {
        "title": "Risky maxmemory-policy for cache tier (noeviction)",
        "severity": "HIGH",
        "remediation": "Use allkeys-lfu or allkeys-lru for pure caches; reserve noeviction strictly for durable state stores.",
    },
    "RDV006": {
        "title": "Dangerous admin commands unrenamed and exposed",
        "severity": "HIGH",
        "remediation": "Restrict FLUSHALL, FLUSHDB, KEYS, DEBUG, CONFIG, and SHUTDOWN via ACL categories or rename-command.",
    },
    "RDV007": {
        "title": "Synchronous eviction or lazyfree disabled causing P99 latency spikes",
        "severity": "MEDIUM",
        "remediation": "Enable lazyfree-lazy-eviction, lazyfree-lazy-expire, lazyfree-lazy-server-del, and replica-lazy-flush.",
    },
    "RDV008": {
        "title": "Memory fragmentation guard (activedefrag) disabled on high-churn tier",
        "severity": "MEDIUM",
        "remediation": "Enable activedefrag yes with bounded CPU thresholds (active-defrag-cycle-min/max).",
    },
    "RDV009": {
        "title": "AOF fsync policy misconfigured for durability vs latency SLA",
        "severity": "MEDIUM",
        "remediation": "Use appendfsync everysec (not always on high-throughput cache, not no on durable queues).",
    },
    "RDV010": {
        "title": "Client output buffer limits unbounded for pubsub or replicas",
        "severity": "HIGH",
        "remediation": "Configure hard and soft client-output-buffer-limit ceilings for normal, replica, and pubsub classes.",
    },
    "RDV011": {
        "title": "Idle client timeout or TCP keepalive misconfigured",
        "severity": "LOW",
        "remediation": "Set tcp-keepalive 60-300 and explicit idle timeout to reclaim leaked connections.",
    },
    "RDV012": {
        "title": "Slowlog instrumentation disabled or threshold too coarse",
        "severity": "LOW",
        "remediation": "Set slowlog-log-slower-than <= 10000 (10ms) and slowlog-max-len >= 256 for P99 triage.",
    },
    "RDV013": {
        "title": "Maxclients too low or exceeds OS file-descriptor budget",
        "severity": "MEDIUM",
        "remediation": "Size maxclients between 1000 and 50000 aligned with ulimit -n and connection pool caps.",
    },
    "RDV014": {
        "title": "Cluster quorum or min-replicas-to-write unguarded against split-brain",
        "severity": "HIGH",
        "remediation": "Configure min-replicas-to-write >= 1 and min-replicas-max-lag <= 10 on primary replication tiers.",
    },
    "RDV015": {
        "title": "Unbounded Lua script timeout risks blocking single-threaded event loop",
        "severity": "MEDIUM",
        "remediation": "Keep lua-time-limit between 500ms and 5000ms to surface runaway scripts early.",
    },
    "RDV016": {
        "title": "Unbounded or excessive hash/zset listpack thresholds inflate RAM",
        "severity": "LOW",
        "remediation": "Tune hash-max-listpack-entries (128-512) and hash-max-listpack-value (64-128) for compact encoding.",
    },
    "RDV017": {
        "title": "Transparent Huge Pages or overcommit_memory kernel risk flagged",
        "severity": "HIGH",
        "remediation": "Disable Linux Transparent Huge Pages (never) and set vm.overcommit_memory=1 for safe background forks.",
    },
    "RDV018": {
        "title": "Replication diskless sync or RDB compression misconfigured",
        "severity": "LOW",
        "remediation": "Enable rdbcompression yes, rdbchecksum yes, and repl-diskless-sync yes on fast-network cloud nodes.",
    },
}

DANGEROUS_COMMANDS = {"FLUSHALL", "FLUSHDB", "KEYS", "DEBUG", "SHUTDOWN", "CONFIG"}


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    message: str
    source: str
    field: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "source": self.source,
            "field": self.field,
            "remediation": self.remediation,
        }


def _parse_bytes(val: Any) -> int:
    if isinstance(val, (int, float)):
        return int(val)
    if not isinstance(val, str):
        return 0
    s = val.strip().lower()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(b|kb|k|mb|m|gb|g|tb|t)?", s)
    if not m:
        return 0
    num = float(m.group(1))
    unit = m.group(2) or "b"
    mult = {
        "b": 1,
        "k": 1024,
        "kb": 1000,
        "m": 1024**2,
        "mb": 1000**2,
        "g": 1024**3,
        "gb": 1000**3,
        "t": 1024**4,
        "tb": 1000**4,
    }[unit]
    return int(num * mult)


def _as_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("yes", "true", "1", "on"):
            return True
        if low in ("no", "false", "0", "off"):
            return False
    if isinstance(val, (int, float)):
        return bool(val)
    return default


def parse_redis_conf_text(conf_text: str) -> dict[str, Any]:
    """Parse standard redis.conf / valkey.conf text into a normalized config dictionary."""
    cfg: dict[str, Any] = {
        "acl_users": [],
        "renamed_commands": {},
        "client_output_buffer_limits": {},
    }
    for raw_line in conf_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        key = parts[0].lower()
        args = parts[1:]
        if not args:
            continue
        if key == "user":
            cfg["acl_users"].append(" ".join(args))
        elif key == "rename-command" and len(args) >= 2:
            cfg["renamed_commands"][args[0].upper()] = args[1].strip('"').strip("'")
        elif key == "client-output-buffer-limit" and len(args) >= 4:
            cfg["client_output_buffer_limits"][args[0].lower()] = {
                "hard": _parse_bytes(args[1]),
                "soft": _parse_bytes(args[2]),
                "seconds": int(args[3]) if args[3].isdigit() else 0,
            }
        elif key == "bind":
            cfg["bind"] = " ".join(args)
        else:
            raw_val = " ".join(args).strip('"').strip("'")
            if re.fullmatch(r"-?\d+", raw_val):
                cfg[key] = int(raw_val)
            else:
                cfg[key] = raw_val
    return cfg


def audit_redis_valkey_config(
    cfg: dict[str, Any],
    source_name: str = "valkey.conf",
    workload_role: str = "cache",
) -> list[AuditFinding]:
    """Run all 18 deterministic audit rules (RDV001-RDV018) against a normalized config dict."""
    findings: list[AuditFinding] = []

    def add(rule_id: str, field: str, msg: str) -> None:
        meta = RULE_CATALOG[rule_id]
        findings.append(
            AuditFinding(
                rule_id=rule_id,
                severity=meta["severity"],
                message=msg,
                source=source_name,
                field=field,
                remediation=meta["remediation"],
            )
        )

    # RDV001: Public bind & protected-mode
    bind = str(cfg.get("bind", "0.0.0.0"))
    protected = _as_bool(cfg.get("protected-mode", True), True)
    if ("0.0.0.0" in bind or "::" in bind or "*" in bind) and not protected:
        add("RDV001", "bind", f"Wildcard bind '{bind}' combined with protected-mode=no exposes instance.")
    elif ("0.0.0.0" in bind or "::" in bind) and not _as_bool(cfg.get("tls-port", 0), False):
        add("RDV001", "bind", f"Wildcard bind '{bind}' without TLS listener increases lateral exposure.")

    # RDV002: Auth / ACL
    acl_users = [str(u) for u in cfg.get("acl_users", [])]
    requirepass = str(cfg.get("requirepass", "") or "")
    default_nopass = any(u.startswith("default") and "nopass" in u and "off" not in u.split() for u in acl_users)
    weak_pass = len(requirepass) > 0 and len(requirepass) < 16
    if default_nopass or (not requirepass and not acl_users):
        add("RDV002", "acl_users", "Missing strong authentication or active default nopass ACL user.")
    elif weak_pass:
        add("RDV002", "requirepass", f"Legacy requirepass length ({len(requirepass)}) is below 16-char minimum.")

    # RDV003: TLS enforcement
    tls_port = int(cfg.get("tls-port", 0) or 0)
    plain_port = int(cfg.get("port", 6379) if cfg.get("port") is not None else 6379)
    if tls_port <= 0 or plain_port != 0:
        add("RDV003", "tls-port", f"Expected tls-port > 0 and plaintext port=0 (got tls-port={tls_port}, port={plain_port}).")

    # RDV004: maxmemory bounded & fork CoW headroom
    maxmem = _parse_bytes(cfg.get("maxmemory", 0))
    host_ram = _parse_bytes(cfg.get("host_ram_bytes", 0))
    if maxmem <= 0:
        add("RDV004", "maxmemory", "maxmemory is unset or 0; unbounded growth triggers Linux OOM killer.")
    elif host_ram > 0 and (maxmem / host_ram) > 0.80:
        ratio = round((maxmem / host_ram) * 100, 1)
        add("RDV004", "maxmemory", f"maxmemory consumes {ratio}% of host RAM (>80% leaves unsafe CoW fork margin).")

    # RDV005: Eviction policy vs workload role
    policy = str(cfg.get("maxmemory-policy", "noeviction")).lower()
    if workload_role == "cache" and policy == "noeviction":
        add("RDV005", "maxmemory-policy", "Cache tier uses 'noeviction', causing write outages once RAM fills.")
    elif workload_role == "durable_state" and policy.startswith("allkeys-"):
        add("RDV005", "maxmemory-policy", f"Durable state tier uses '{policy}', risking silent eviction of non-TTL state.")

    # RDV006: Dangerous commands
    renamed = {k.upper(): v for k, v in cfg.get("renamed_commands", {}).items()}
    acl_blocks_dangerous = any("-@dangerous" in u or "-flushall" in u.lower() for u in acl_users)
    unprotected = [cmd for cmd in sorted(DANGEROUS_COMMANDS) if cmd not in renamed]
    if unprotected and not acl_blocks_dangerous:
        add("RDV006", "rename-command", f"Dangerous commands unprotected: {', '.join(unprotected)}.")

    # RDV007: Lazyfree settings
    lazy_keys = [
        "lazyfree-lazy-eviction",
        "lazyfree-lazy-expire",
        "lazyfree-lazy-server-del",
        "replica-lazy-flush",
    ]
    missing_lazy = [k for k in lazy_keys if not _as_bool(cfg.get(k, False), False)]
    if missing_lazy:
        add("RDV007", "lazyfree", f"Lazyfree flags disabled ({', '.join(missing_lazy)}), risking main-thread stalls.")

    # RDV008: Active defragmentation
    if not _as_bool(cfg.get("activedefrag", False), False):
        add("RDV008", "activedefrag", "activedefrag is disabled; high-churn workloads accumulate jemalloc fragmentation.")

    # RDV009: AOF fsync balance
    appendonly = _as_bool(cfg.get("appendonly", False), False)
    appendfsync = str(cfg.get("appendfsync", "everysec")).lower()
    if appendonly and workload_role == "cache" and appendfsync == "always":
        add("RDV009", "appendfsync", "appendfsync=always on high-throughput cache bottlenecks every write on disk fsync.")
    elif appendonly and workload_role == "durable_state" and appendfsync == "no":
        add("RDV009", "appendfsync", "appendfsync=no on durable state tier exposes up to 30s of acknowledged writes to loss.")

    # RDV010: Client output buffer limits
    buf_limits = cfg.get("client_output_buffer_limits", {})
    pubsub_lim = buf_limits.get("pubsub", {})
    replica_lim = buf_limits.get("replica", {})
    if not pubsub_lim or int(pubsub_lim.get("hard", 0)) == 0 or not replica_lim or int(replica_lim.get("hard", 0)) == 0:
        add("RDV010", "client-output-buffer-limit", "Replica or pubsub client-output-buffer-limit hard cap is unbounded.")

    # RDV011: Keepalive & idle timeout
    keepalive = int(cfg.get("tcp-keepalive", 0) or 0)
    idle_timeout = int(cfg.get("timeout", 0) or 0)
    if keepalive <= 0 or keepalive > 300 or idle_timeout <= 0:
        add("RDV011", "tcp-keepalive", f"Configure tcp-keepalive in 1..300s and idle timeout > 0 (got {keepalive}, {idle_timeout}).")

    # RDV012: Slowlog
    slow_us = int(cfg.get("slowlog-log-slower-than", -1) if cfg.get("slowlog-log-slower-than") is not None else -1)
    slow_len = int(cfg.get("slowlog-max-len", 0) or 0)
    if slow_us < 0 or slow_us > 10000 or slow_len < 256:
        add("RDV012", "slowlog-log-slower-than", f"Slowlog blind spot: threshold={slow_us}us, max_len={slow_len}.")

    # RDV013: Maxclients
    maxclients = int(cfg.get("maxclients", 10000) or 0)
    if maxclients < 1000 or maxclients > 50000:
        add("RDV013", "maxclients", f"maxclients={maxclients} outside recommended 1000..50000 operational envelope.")

    # RDV014: Replication split-brain guard
    min_rep = int(cfg.get("min-replicas-to-write", 0) or 0)
    max_lag = int(cfg.get("min-replicas-max-lag", 0) or 0)
    if cfg.get("replication_enabled", True) and (min_rep < 1 or max_lag <= 0 or max_lag > 10):
        add("RDV014", "min-replicas-to-write", f"Split-brain guard weak: min-replicas-to-write={min_rep}, max-lag={max_lag}s.")

    # RDV015: Lua time limit
    lua_ms = int(cfg.get("lua-time-limit", 0) or 0)
    if lua_ms <= 0 or lua_ms > 5000:
        add("RDV015", "lua-time-limit", f"lua-time-limit={lua_ms}ms allows unbounded event-loop blocking.")

    # RDV016: Listpack compactness
    hash_entries = int(cfg.get("hash-max-listpack-entries", 512) or 0)
    hash_val = int(cfg.get("hash-max-listpack-value", 64) or 0)
    if hash_entries > 1024 or hash_val > 256 or hash_entries < 64:
        add("RDV016", "hash-max-listpack-entries", f"Listpack bounds ({hash_entries}, {hash_val}) risk CPU stall or RAM bloat.")

    # RDV017: Kernel THP & overcommit
    thp = str(cfg.get("kernel_thp", "never")).lower()
    overcommit = int(cfg.get("vm_overcommit_memory", 1) if cfg.get("vm_overcommit_memory") is not None else 1)
    if thp != "never" or overcommit != 1:
        add("RDV017", "kernel_thp", f"Unsafe Linux host settings: kernel_thp={thp}, vm.overcommit_memory={overcommit}.")

    # RDV018: RDB checksum / compression / diskless sync
    if not (
        _as_bool(cfg.get("rdbcompression", True), True)
        and _as_bool(cfg.get("rdbchecksum", True), True)
        and _as_bool(cfg.get("repl-diskless-sync", False), False)
    ):
        add("RDV018", "repl-diskless-sync", "Enable rdbcompression, rdbchecksum, and repl-diskless-sync for resilient cloud sync.")

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    """Compute 0-100 readiness score, letter grade, severity breakdown, and release gate decision."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHTS.get(f.severity, 0)
    score = max(0, 100 - penalty)
    if score >= 92 and counts["CRITICAL"] == 0 and counts["HIGH"] == 0:
        grade = "A"
    elif score >= 80 and counts["CRITICAL"] == 0:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"
    release_blocked = counts["CRITICAL"] > 0 or counts["HIGH"] > 0
    return {
        "score": score,
        "grade": grade,
        "release_blocked": release_blocked,
        "total_findings": len(findings),
        "severity_counts": counts,
    }


def export_sarif_210(findings: list[AuditFinding], tool_version: str = "2027.1.0") -> dict[str, Any]:
    """Export findings in OASIS SARIF 2.1.0 format for GitHub Code Scanning & CI gates."""
    rules_payload = []
    for rid, meta in sorted(RULE_CATALOG.items()):
        rules_payload.append(
            {
                "id": rid,
                "name": meta["title"],
                "shortDescription": {"text": meta["title"]},
                "defaultConfiguration": {"level": SARIF_LEVELS[meta["severity"]]},
                "properties": {"severity": meta["severity"], "remediation": meta["remediation"]},
            }
        )
    results_payload = []
    for f in findings:
        results_payload.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVELS.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.source},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {"field": f.field, "severity": f.severity},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeStudioRedisValkeyAuditor",
                        "version": tool_version,
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }


def audit_conf_text_report(conf_text: str, source_name: str = "valkey.conf", workload_role: str = "cache") -> dict[str, Any]:
    """Convenience helper returning parsed config summary, findings, scorecard, and SARIF JSON string."""
    cfg = parse_redis_conf_text(conf_text)
    findings = audit_redis_valkey_config(cfg, source_name=source_name, workload_role=workload_role)
    scorecard = compute_readiness_score(findings)
    sarif = export_sarif_210(findings)
    return {
        "scorecard": scorecard,
        "findings": [f.to_dict() for f in findings],
        "sarif_json": json.dumps(sarif, indent=2),
    }
