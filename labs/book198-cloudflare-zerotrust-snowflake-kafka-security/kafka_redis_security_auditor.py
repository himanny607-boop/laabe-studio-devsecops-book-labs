#!/usr/bin/env python3
"""
Kafka KRaft & Redis/Valkey Security Auditor
(LS-114 / KafkaKRaftAndRedisACLGuard Pro / tool_239).

Deterministic, zero-dependency Python 3.11+ static & configuration security auditor
covering 15 Distributed Messaging & Cache Middleware rules (MSGK-001 through MSGK-015):

Redis / Valkey (MSGK-001..MSGK-007):
  - MSGK-001: Default user disabled & least-privilege named ACL users (users.acl)
  - MSGK-002: Dangerous RCE / destructive commands blocked (FLUSHALL, CONFIG, EVAL, DEBUG, MODULE, SLAVEOF, etc.)
  - MSGK-003: Network exposure (protected-mode yes, no wildcard bind 0.0.0.0 / ::)
  - MSGK-004: TLS 1.3 & mTLS enforcement (tls-port active, plaintext port 0, tls-auth-clients yes)
  - MSGK-005: Strong SHA-256 ACL credential hashing & key/channel namespace scoping (no ~* / &*)
  - MSGK-006: Memory/DoS caps (maxmemory, maxclients) & encrypted RDB/AOF persistence hygiene
  - MSGK-007: ACL audit log (acllog-max-len), slowlog & centralized syslog/SIEM telemetry

Apache Kafka KRaft (MSGK-008..MSGK-015):
  - MSGK-008: KRaft consensus mode enforced (eliminating legacy ZooKeeper metadata attack surface)
  - MSGK-009: SASL_SSL transport with SCRAM-SHA-512 / OAUTHBEARER (no PLAINTEXT / SASL_PLAINTEXT)
  - MSGK-010: Fail-closed StandardAuthorizer (allow.everyone.if.no.acl.found=false, no User:* wildcards)
  - MSGK-011: Minimal super.users & prefixed Topic/Group ACL least privilege
  - MSGK-012: KRaft Controller Quorum TLS/mTLS (ssl.client.auth=required, hostname verification, TLS 1.2/1.3)
  - MSGK-013: Schema Registry HTTPS mTLS, RBAC auth & non-NONE compatibility guardrails
  - MSGK-014: Encryption-at-rest, bounded PII log retention, auto.create.topics.enable=false, unclean.leader.election=false
  - MSGK-015: Kafka Authorizer audit logger & consumer exfiltration/lag anomaly telemetry

Supports structured JSON snapshots as well as native redis.conf, users.acl, and Kafka server.properties files.
Zero external dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "KafkaKRaftAndRedisACLGuard Pro"
TOOL_SKU = "LS-114"
TOOL_ID = "tool_239"
TOOL_VERSION = "1.0.0"

SEVERITY_ORDER = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEVERITY_WEIGHTS = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}

DANGEROUS_REDIS_COMMANDS = {
    "FLUSHALL",
    "FLUSHDB",
    "CONFIG",
    "EVAL",
    "EVALSHA",
    "EVAL_RO",
    "FUNCTION",
    "SCRIPT",
    "DEBUG",
    "MODULE",
    "SLAVEOF",
    "REPLICAOF",
    "SAVE",
    "BGSAVE",
    "SHUTDOWN",
    "MIGRATE",
    "ACL",
}

DANGEROUS_REDIS_CATEGORIES = {"@ALL", "@DANGEROUS", "@ADMIN", "@SCRIPTING"}

SHA256_HASH_RE = re.compile(r"^#[0-9a-fA-F]{64}$")

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "MSGK-001": {
        "id": "MSGK-001",
        "severity": "CRITICAL",
        "title": "Redis/Valkey Default User Enabled or Over-Privileged in ACL",
        "cwe": "CWE-287",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.5",
            "PCI-DSS-4.0-8.3.1",
            "NIST-SP-800-207-T4",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Disable the Redis/Valkey default user ('user default off nopass -@all') and provision "
            "dedicated least-privilege named ACL users per microservice."
        ),
    },
    "MSGK-002": {
        "id": "MSGK-002",
        "severity": "CRITICAL",
        "title": "Redis/Valkey Dangerous RCE or Destructive Commands Permitted",
        "cwe": "CWE-78",
        "compliance": [
            "SOC2-CC6.3",
            "ISO27001-A.8.3",
            "PCI-DSS-4.0-7.2.2",
            "NIST-SP-800-207-T4",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Explicitly strip -@dangerous, -@admin, -@scripting, FLUSHALL, CONFIG, EVAL, DEBUG, and MODULE "
            "from all application Redis/Valkey ACL profiles."
        ),
    },
    "MSGK-003": {
        "id": "MSGK-003",
        "severity": "CRITICAL",
        "title": "Redis/Valkey Network Exposure (protected-mode Disabled or Wildcard Bind)",
        "cwe": "CWE-284",
        "compliance": [
            "SOC2-CC6.6",
            "ISO27001-A.8.20",
            "PCI-DSS-4.0-1.3.1",
            "NIST-SP-800-207-T2",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Set 'protected-mode yes', bind strictly to private loopback or internal VPC interface IPs "
            "(never 0.0.0.0 or ::), and restrict security groups to authorized client workloads."
        ),
    },
    "MSGK-004": {
        "id": "MSGK-004",
        "severity": "CRITICAL",
        "title": "Redis/Valkey Missing TLS 1.3 or Mutual TLS (mTLS) Enforcement",
        "cwe": "CWE-319",
        "compliance": [
            "SOC2-CC6.7",
            "ISO27001-A.8.24",
            "PCI-DSS-4.0-4.2.1",
            "NIST-SP-800-207-T3",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Disable plaintext 'port 0', enable 'tls-port 6379', restrict 'tls-protocols' to 'TLSv1.3' "
            "(or 'TLSv1.2 TLSv1.3'), and enforce 'tls-auth-clients yes' for mTLS."
        ),
    },
    "MSGK-005": {
        "id": "MSGK-005",
        "severity": "HIGH",
        "title": "Redis/Valkey Weak ACL Credential Hygiene or Global Keyspace Wildcard (~*)",
        "cwe": "CWE-522",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.5",
            "PCI-DSS-4.0-8.6.3",
            "NIST-SP-800-207-T4",
        ],
        "remediation": (
            "Store ACL passwords as SHA-256 hashes (#<64-hex>) generated from >= 24-char secrets and "
            "scope every service user to explicit key (~app:tenant:*) and Pub/Sub (&events:app:*) prefixes."
        ),
    },
    "MSGK-006": {
        "id": "MSGK-006",
        "severity": "HIGH",
        "title": "Redis/Valkey Missing Memory/Connection Caps or Unencrypted Persistence",
        "cwe": "CWE-311",
        "compliance": [
            "SOC2-A1.2",
            "ISO27001-A.8.24",
            "PCI-DSS-4.0-3.5.1",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Configure bounded 'maxmemory' and 'maxclients', enable KMS disk encryption for RDB/AOF "
            "storage volumes, and set 'aof-use-rdb-preamble yes' when persistence is active."
        ),
    },
    "MSGK-007": {
        "id": "MSGK-007",
        "severity": "MEDIUM",
        "title": "Redis/Valkey ACL Audit Log, Slowlog, or Centralized Telemetry Disabled",
        "cwe": "CWE-778",
        "compliance": [
            "SOC2-CC7.2",
            "ISO27001-A.8.15",
            "PCI-DSS-4.0-10.2.1",
            "NIST-SP-800-207-T5",
        ],
        "remediation": (
            "Configure 'acllog-max-len >= 128', 'slowlog-max-len >= 128', and forward Redis/Valkey "
            "authentication and ACL denial events to a centralized SIEM."
        ),
    },
    "MSGK-008": {
        "id": "MSGK-008",
        "severity": "CRITICAL",
        "title": "Apache Kafka Running Legacy ZooKeeper Mode Instead of KRaft Consensus",
        "cwe": "CWE-693",
        "compliance": [
            "SOC2-CC6.6",
            "ISO27001-A.8.20",
            "PCI-DSS-4.0-2.2.1",
            "NIST-SP-800-207-T2",
        ],
        "remediation": (
            "Migrate Apache Kafka clusters to KRaft mode ('process.roles', 'controller.quorum.voters', "
            "'node.id') and remove 'zookeeper.connect' completely to eliminate ZooKeeper attack surface."
        ),
    },
    "MSGK-009": {
        "id": "MSGK-009",
        "severity": "CRITICAL",
        "title": "Kafka Plaintext Listeners or Weak SASL Authentication Mechanism",
        "cwe": "CWE-319",
        "compliance": [
            "SOC2-CC6.7",
            "ISO27001-A.8.24",
            "PCI-DSS-4.0-4.2.1",
            "NIST-SP-800-207-T3",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Eliminate PLAINTEXT and SASL_PLAINTEXT listeners, set 'security.inter.broker.protocol=SASL_SSL', "
            "and enforce SCRAM-SHA-512 or OAUTHBEARER SASL mechanisms."
        ),
    },
    "MSGK-010": {
        "id": "MSGK-010",
        "severity": "CRITICAL",
        "title": "Kafka Authorizer Missing, Fail-Open (allow.everyone.if.no.acl.found=true), or Wildcard User:* ACL",
        "cwe": "CWE-285",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.3",
            "PCI-DSS-4.0-7.2.2",
            "NIST-SP-800-207-T4",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Enable KRaft 'authorizer.class.name=org.apache.kafka.metadata.authorizer.StandardAuthorizer', "
            "set 'allow.everyone.if.no.acl.found=false', and remove all 'User:*' ACL grants."
        ),
    },
    "MSGK-011": {
        "id": "MSGK-011",
        "severity": "HIGH",
        "title": "Kafka Over-Privileged super.users or Broad Cluster/Topic Wildcard ACLs",
        "cwe": "CWE-269",
        "compliance": [
            "SOC2-CC6.3",
            "ISO27001-A.8.2",
            "PCI-DSS-4.0-7.2.2",
            "NIST-SP-800-207-T4",
        ],
        "remediation": (
            "Restrict 'super.users' strictly to broker/controller identities (<= 2 principals) and "
            "grant application principals prefixed Topic and Consumer Group ACLs instead of Topic:* / Operation:ALL."
        ),
    },
    "MSGK-012": {
        "id": "MSGK-012",
        "severity": "CRITICAL",
        "title": "Kafka KRaft Controller Quorum Missing TLS/mTLS or Hostname Verification",
        "cwe": "CWE-295",
        "compliance": [
            "SOC2-CC6.7",
            "ISO27001-A.8.24",
            "PCI-DSS-4.0-4.2.1",
            "NIST-SP-800-207-T3",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Bind KRaft 'controller.listener.names' to SSL/SASL_SSL, set 'ssl.client.auth=required', "
            "set 'ssl.endpoint.identification.algorithm=https', and allow only TLSv1.2/TLSv1.3."
        ),
    },
    "MSGK-013": {
        "id": "MSGK-013",
        "severity": "HIGH",
        "title": "Kafka Schema Registry Missing HTTPS mTLS, RBAC Auth, or Schema Compatibility Mode",
        "cwe": "CWE-345",
        "compliance": [
            "SOC2-CC6.6",
            "ISO27001-A.8.24",
            "PCI-DSS-4.0-6.4.2",
            "NIST-SP-800-207-T3",
        ],
        "remediation": (
            "Run Schema Registry strictly over HTTPS with mTLS client authentication, enforce RBAC/Basic/OAuth "
            "authorization, and set compatibility to BACKWARD_TRANSITIVE or FULL_TRANSITIVE (never NONE)."
        ),
    },
    "MSGK-014": {
        "id": "MSGK-014",
        "severity": "HIGH",
        "title": "Kafka Encryption-at-Rest, Topic Auto-Creation, Unclean Election, or Retention Drift",
        "cwe": "CWE-311",
        "compliance": [
            "SOC2-A1.2",
            "ISO27001-A.8.24",
            "PCI-DSS-4.0-3.5.1",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Set 'auto.create.topics.enable=false', 'unclean.leader.election.enable=false', enable "
            "KMS storage encryption-at-rest, and enforce bounded log retention on PII topics."
        ),
    },
    "MSGK-015": {
        "id": "MSGK-015",
        "severity": "MEDIUM",
        "title": "Kafka Authorizer Audit Logging or Consumer Exfiltration Telemetry Disabled",
        "cwe": "CWE-778",
        "compliance": [
            "SOC2-CC7.2",
            "ISO27001-A.8.15",
            "PCI-DSS-4.0-10.2.1",
            "NIST-SP-800-207-T5",
        ],
        "remediation": (
            "Enable 'kafka.authorizer.logger' forwarding to SIEM and monitor consumer group lag, "
            "offset resets, and high-volume read bursts on regulated topics."
        ),
    },
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    resource: str
    detail: str
    remediation: str
    cwe: str
    compliance: list[str] = field(default_factory=list)
    tool: str = TOOL_NAME
    sku: str = TOOL_SKU
    line: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_redis_acl_text(acl_text: str) -> list[dict[str, Any]]:
    """Parse native Redis/Valkey users.acl lines into structured ACL user dictionaries."""
    users: list[dict[str, Any]] = []
    for raw_line in acl_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        if len(tokens) < 2 or tokens[0].lower() != "user":
            continue
        uname = tokens[1]
        rules = tokens[2:]
        enabled = "on" in rules and "off" not in rules
        nopass = "nopass" in rules
        passwords: list[str] = []
        commands: list[str] = []
        keys: list[str] = []
        channels: list[str] = []
        for tok in rules:
            if tok.startswith(">") or tok.startswith("#"):
                passwords.append(tok)
            elif tok.startswith("+") or tok.startswith("-"):
                commands.append(tok)
            elif tok.startswith("~") or tok in ("allkeys", "resetkeys"):
                keys.append(tok)
            elif tok.startswith("&") or tok in ("allchannels", "resetchannels"):
                channels.append(tok)
        users.append({
            "name": uname,
            "enabled": enabled,
            "nopass": nopass,
            "passwords": passwords,
            "commands": commands,
            "keys": keys,
            "channels": channels,
            "is_break_glass": False,
        })
    return users


def parse_redis_conf_text(conf_text: str) -> dict[str, Any]:
    """Parse native redis.conf text into the normalized redis config block."""
    cfg: dict[str, Any] = {
        "cluster_name": "redis-conf",
        "protected_mode": True,
        "bind": ["127.0.0.1"],
        "port": 6379,
        "tls_port": 0,
        "tls_protocols": "",
        "tls_auth_clients": "no",
        "maxmemory": "0",
        "maxclients": 0,
        "persistence_enabled": False,
        "disk_encryption_enabled": True,
        "aof_use_rdb_preamble": True,
        "acllog_max_len": 128,
        "slowlog_max_len": 128,
        "siem_forwarding": True,
        "acl_users": [],
    }
    inline_acl: list[str] = []
    for raw_line in conf_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        key = parts[0].lower()
        vals = parts[1:]
        if not vals:
            continue
        if key == "protected-mode":
            cfg["protected_mode"] = vals[0].lower() == "yes"
        elif key == "bind":
            cfg["bind"] = vals
        elif key == "port":
            cfg["port"] = int(vals[0])
        elif key == "tls-port":
            cfg["tls_port"] = int(vals[0])
        elif key == "tls-protocols":
            cfg["tls_protocols"] = " ".join(vals).strip('"').strip("'")
        elif key == "tls-auth-clients":
            cfg["tls_auth_clients"] = vals[0].lower()
        elif key == "maxmemory":
            cfg["maxmemory"] = vals[0]
        elif key == "maxclients":
            cfg["maxclients"] = int(vals[0])
        elif key == "appendonly":
            if vals[0].lower() == "yes":
                cfg["persistence_enabled"] = True
        elif key == "save":
            if vals[0] != '""' and vals[0] != "''":
                cfg["persistence_enabled"] = True
        elif key == "aof-use-rdb-preamble":
            cfg["aof_use_rdb_preamble"] = vals[0].lower() == "yes"
        elif key == "acllog-max-len":
            cfg["acllog_max_len"] = int(vals[0])
        elif key == "slowlog-max-len":
            cfg["slowlog_max_len"] = int(vals[0])
        elif key == "syslog-enabled":
            cfg["siem_forwarding"] = vals[0].lower() == "yes"
        elif key == "user":
            inline_acl.append(line)

    if inline_acl:
        cfg["acl_users"] = parse_redis_acl_text("\n".join(inline_acl))
    return cfg


def parse_kafka_properties_text(props_text: str) -> dict[str, Any]:
    """Parse native Kafka server.properties into the normalized kafka config block."""
    raw: dict[str, str] = {}
    for line in props_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        raw[k.strip()] = v.strip()

    def _bool(k: str, default: bool) -> bool:
        if k not in raw:
            return default
        return raw[k].lower() in ("true", "1", "yes")

    return {
        "cluster_name": raw.get("cluster.id", "kafka-kraft"),
        "zookeeper_connect": raw.get("zookeeper.connect", ""),
        "process_roles": [x.strip() for x in raw.get("process.roles", "").split(",") if x.strip()],
        "controller_quorum_voters": raw.get("controller.quorum.voters", ""),
        "listeners": raw.get("listeners", ""),
        "advertised_listeners": raw.get("advertised.listeners", ""),
        "listener_security_protocol_map": raw.get("listener.security.protocol.map", ""),
        "inter_broker_protocol": raw.get("security.inter.broker.protocol", ""),
        "controller_listener_names": [x.strip() for x in raw.get("controller.listener.names", "").split(",") if x.strip()],
        "sasl_enabled_mechanisms": [x.strip().upper() for x in raw.get("sasl.enabled.mechanisms", "").split(",") if x.strip()],
        "authorizer_class_name": raw.get("authorizer.class.name", ""),
        "allow_everyone_if_no_acl_found": _bool("allow.everyone.if.no.acl.found", True),
        "super_users": [x.strip() for x in raw.get("super.users", "").split(";") if x.strip()],
        "ssl_client_auth": raw.get("ssl.client.auth", "none").lower(),
        "ssl_enabled_protocols": [x.strip() for x in raw.get("ssl.enabled.protocols", "").split(",") if x.strip()],
        "ssl_endpoint_identification_algorithm": raw.get("ssl.endpoint.identification.algorithm", ""),
        "auto_create_topics_enable": _bool("auto.create.topics.enable", True),
        "unclean_leader_election_enable": _bool("unclean.leader.election.enable", False),
        "log_retention_ms": int(raw.get("log.retention.ms", "604800000")),
        "encryption_at_rest": True,
        "authorizer_audit_logging": True,
        "consumer_anomaly_monitoring": True,
        "acls": [],
        "schema_registry": {
            "url": "https://schema-registry.internal:8081",
            "mtls_enabled": True,
            "auth_enabled": True,
            "compatibility": "BACKWARD_TRANSITIVE",
        },
    }


class KafkaRedisSecurityAuditor:
    """Deterministic auditor for Redis/Valkey and Apache Kafka KRaft (MSGK-001..MSGK-015)."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.findings: list[Finding] = []

    def _add(self, rule_id: str, resource: str, detail: str, line: int = 1) -> None:
        meta = RULE_CATALOG[rule_id]
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity=meta["severity"],
                title=meta["title"],
                resource=resource,
                detail=detail,
                remediation=meta["remediation"],
                cwe=meta["cwe"],
                compliance=list(meta["compliance"]),
                line=line,
            )
        )

    def audit(self) -> list[Finding]:
        self.findings = []
        if "redis" in self.config and self.config["redis"] is not None:
            self._check_msgk_001_redis_default_user()
            self._check_msgk_002_redis_dangerous_commands()
            self._check_msgk_003_redis_network_exposure()
            self._check_msgk_004_redis_tls_mtls()
            self._check_msgk_005_redis_password_and_keyspace()
            self._check_msgk_006_redis_limits_and_persistence()
            self._check_msgk_007_redis_audit_logging()
        if "kafka" in self.config and self.config["kafka"] is not None:
            self._check_msgk_008_kafka_kraft_mode()
            self._check_msgk_009_kafka_sasl_ssl()
            self._check_msgk_010_kafka_authorizer_fail_closed()
            self._check_msgk_011_kafka_super_users_and_wildcards()
            self._check_msgk_012_kafka_controller_quorum_tls()
            self._check_msgk_013_kafka_schema_registry()
            self._check_msgk_014_kafka_storage_and_topic_hygiene()
            self._check_msgk_015_kafka_audit_telemetry()
        return self.findings

    # --- Redis / Valkey (MSGK-001..007) ---

    def _redis(self) -> dict[str, Any]:
        return self.config.get("redis", {}) or {}

    def _check_msgk_001_redis_default_user(self) -> None:
        r = self._redis()
        cname = str(r.get("cluster_name", "redis"))
        users = r.get("acl_users", []) or []
        default_users = [u for u in users if str(u.get("name", "")).lower() == "default"]
        if not default_users:
            self._add(
                "MSGK-001",
                f"redis:{cname}:default",
                "ACL definition omits explicit 'user default off nopass -@all' lockout rule.",
            )
            return

        for du in default_users:
            cmds = [str(c).upper() for c in (du.get("commands", []) or [])]
            keys = [str(k) for k in (du.get("keys", []) or [])]
            issues: list[str] = []
            if du.get("enabled", True):
                issues.append("default user is enabled ('on')")
            if "+@ALL" in cmds or "ALLCOMMANDS" in cmds:
                issues.append("default user retains +@all commands")
            if "~*" in keys or "allkeys" in [k.lower() for k in keys]:
                issues.append("default user retains global ~* key access")
            if issues:
                self._add(
                    "MSGK-001",
                    f"redis:{cname}:user:default",
                    "Redis/Valkey default user insecure: " + "; ".join(issues) + ".",
                )

    def _check_msgk_002_redis_dangerous_commands(self) -> None:
        r = self._redis()
        cname = str(r.get("cluster_name", "redis"))
        for u in r.get("acl_users", []) or []:
            uname = str(u.get("name", "unnamed"))
            if not u.get("enabled", True) or u.get("is_break_glass", False):
                continue
            cmds = [str(c).upper() for c in (u.get("commands", []) or [])]
            allowed_danger: list[str] = []
            explicitly_stripped = {c[1:] for c in cmds if c.startswith("-")}

            for tok in cmds:
                if tok == "ALLCOMMANDS" or (tok.startswith("+") and tok[1:] in DANGEROUS_REDIS_CATEGORIES):
                    cat = "@ALL" if tok == "ALLCOMMANDS" else tok[1:]
                    if "@DANGEROUS" not in explicitly_stripped and cat != "@SCRIPTING":
                        allowed_danger.append(tok)
                    elif cat == "@SCRIPTING" and "@SCRIPTING" not in explicitly_stripped:
                        allowed_danger.append(tok)
                elif tok.startswith("+") and tok[1:] in DANGEROUS_REDIS_COMMANDS:
                    if tok[1:] not in explicitly_stripped:
                        allowed_danger.append(tok)

            if allowed_danger:
                self._add(
                    "MSGK-002",
                    f"redis:{cname}:user:{uname}",
                    f"ACL user '{uname}' permits dangerous/RCE Redis commands or categories: {', '.join(sorted(set(allowed_danger)))}.",
                )

    def _check_msgk_003_redis_network_exposure(self) -> None:
        r = self._redis()
        cname = str(r.get("cluster_name", "redis"))
        issues: list[str] = []
        if not r.get("protected_mode", False):
            issues.append("protected-mode is disabled ('no')")
        binds = [str(b).strip() for b in (r.get("bind", []) or [])]
        for addr in binds:
            if addr in ("0.0.0.0", "::", "*", "-::*"):
                issues.append(f"wildcard bind address '{addr}' exposes Redis on all network interfaces")
        if not binds:
            issues.append("no explicit 'bind' interface specified")
        if issues:
            self._add(
                "MSGK-003",
                f"redis:{cname}",
                "Redis/Valkey network exposure: " + "; ".join(issues) + ".",
            )

    def _check_msgk_004_redis_tls_mtls(self) -> None:
        r = self._redis()
        cname = str(r.get("cluster_name", "redis"))
        port = int(r.get("port", 6379))
        tls_port = int(r.get("tls_port", 0))
        tls_protos = str(r.get("tls_protocols", "")).upper()
        tls_auth = str(r.get("tls_auth_clients", "no")).lower()
        issues: list[str] = []

        if tls_port <= 0:
            issues.append("tls-port is disabled (0)")
        if port != 0:
            issues.append(f"plaintext port={port} remains open (must be 'port 0')")
        if "TLSV1.0" in tls_protos or "TLSV1.1" in tls_protos or ("TLSV1.3" not in tls_protos and "TLSV1.2" not in tls_protos):
            issues.append(f"tls-protocols='{r.get('tls_protocols', '')}' must require TLSv1.3/TLSv1.2")
        if tls_auth != "yes":
            issues.append(f"tls-auth-clients='{tls_auth}' (mTLS requires 'yes')")

        if issues:
            self._add(
                "MSGK-004",
                f"redis:{cname}",
                "Redis/Valkey TLS/mTLS hardening gaps: " + "; ".join(issues) + ".",
            )

    def _check_msgk_005_redis_password_and_keyspace(self) -> None:
        r = self._redis()
        cname = str(r.get("cluster_name", "redis"))
        for u in r.get("acl_users", []) or []:
            uname = str(u.get("name", "unnamed"))
            if not u.get("enabled", True) or uname.lower() == "default":
                continue
            issues: list[str] = []
            if u.get("nopass", False):
                issues.append("user has 'nopass' authentication bypass")
            pws = [str(p) for p in (u.get("passwords", []) or [])]
            if not pws and not u.get("nopass", False):
                issues.append("no password hash configured")
            for pw in pws:
                if pw.startswith(">"):
                    raw_secret = pw[1:]
                    if len(raw_secret) < 16:
                        issues.append(f"weak plaintext password (< 16 chars) instead of SHA-256 hash")
                    else:
                        issues.append("cleartext '>' password stored in users.acl instead of SHA-256 '#<64-hex>' hash")
                elif pw.startswith("#") and not SHA256_HASH_RE.match(pw):
                    issues.append("malformed SHA-256 ACL password hash")

            keys = [str(k) for k in (u.get("keys", []) or [])]
            chans = [str(c) for c in (u.get("channels", []) or [])]
            if "~*" in keys or "allkeys" in [k.lower() for k in keys]:
                issues.append("unrestricted global keyspace '~*' instead of prefixed namespace")
            if "&*" in chans or "allchannels" in [c.lower() for c in chans]:
                issues.append("unrestricted Pub/Sub wildcard '&*' instead of scoped channel prefix")

            if issues:
                self._add(
                    "MSGK-005",
                    f"redis:{cname}:user:{uname}",
                    f"ACL user '{uname}' credential/namespace hygiene failure: " + "; ".join(issues) + ".",
                )

    def _check_msgk_006_redis_limits_and_persistence(self) -> None:
        r = self._redis()
        cname = str(r.get("cluster_name", "redis"))
        maxmem = str(r.get("maxmemory", "0")).strip().lower()
        maxcli = int(r.get("maxclients", 0))
        persist = bool(r.get("persistence_enabled", False))
        disk_enc = bool(r.get("disk_encryption_enabled", False))
        preamble = bool(r.get("aof_use_rdb_preamble", False))
        issues: list[str] = []

        if maxmem in ("0", "", "0b", "0mb", "0gb"):
            issues.append("maxmemory is unbounded (0)")
        if maxcli <= 0 or maxcli > 20000:
            issues.append(f"maxclients={maxcli} unbounded or excessive (recommend 1..20000)")
        if persist and not disk_enc:
            issues.append("RDB/AOF persistence enabled without KMS disk encryption-at-rest")
        if persist and not preamble:
            issues.append("aof-use-rdb-preamble disabled on persistent instance")

        if issues:
            self._add(
                "MSGK-006",
                f"redis:{cname}",
                "Redis/Valkey resource/persistence hygiene gaps: " + "; ".join(issues) + ".",
            )

    def _check_msgk_007_redis_audit_logging(self) -> None:
        r = self._redis()
        cname = str(r.get("cluster_name", "redis"))
        acllog = int(r.get("acllog_max_len", 0))
        slowlog = int(r.get("slowlog_max_len", 0))
        siem = bool(r.get("siem_forwarding", False))
        issues: list[str] = []

        if acllog < 128:
            issues.append(f"acllog-max-len={acllog} (< 128)")
        if slowlog < 128:
            issues.append(f"slowlog-max-len={slowlog} (< 128)")
        if not siem:
            issues.append("centralized SIEM/syslog forwarding disabled")

        if issues:
            self._add(
                "MSGK-007",
                f"redis:{cname}",
                "Redis/Valkey telemetry gaps: " + "; ".join(issues) + ".",
            )

    # --- Apache Kafka KRaft (MSGK-008..015) ---

    def _kafka(self) -> dict[str, Any]:
        return self.config.get("kafka", {}) or {}

    def _check_msgk_008_kafka_kraft_mode(self) -> None:
        k = self._kafka()
        cname = str(k.get("cluster_name", "kafka"))
        zk = str(k.get("zookeeper_connect", "")).strip()
        roles = [str(x).lower() for x in (k.get("process_roles", []) or [])]
        voters = str(k.get("controller_quorum_voters", "")).strip()
        issues: list[str] = []

        if zk:
            issues.append(f"legacy zookeeper.connect='{zk}' is active")
        if not roles or not ({"broker", "controller"} & set(roles)):
            issues.append("KRaft process.roles not configured")
        if not voters:
            issues.append("KRaft controller.quorum.voters missing")

        if issues:
            self._add(
                "MSGK-008",
                f"kafka:{cname}",
                "Kafka KRaft migration/consensus requirement failed: " + "; ".join(issues) + ".",
            )

    def _check_msgk_009_kafka_sasl_ssl(self) -> None:
        k = self._kafka()
        cname = str(k.get("cluster_name", "kafka"))
        listeners = str(k.get("listeners", "")).upper()
        adv = str(k.get("advertised_listeners", "")).upper()
        proto_map = str(k.get("listener_security_protocol_map", "")).upper()
        inter = str(k.get("inter_broker_protocol", "")).upper()
        mechs = {str(m).upper() for m in (k.get("sasl_enabled_mechanisms", []) or [])}
        issues: list[str] = []

        for field_name, val in (("listeners", listeners), ("advertised.listeners", adv), ("listener.security.protocol.map", proto_map)):
            if re.search(r"\b(PLAINTEXT|SASL_PLAINTEXT)\b", val):
                issues.append(f"{field_name} exposes plaintext protocol ({val})")
        if inter != "SASL_SSL":
            issues.append(f"security.inter.broker.protocol='{inter}' (expected 'SASL_SSL')")
        if not mechs or not (mechs & {"SCRAM-SHA-512", "OAUTHBEARER"}):
            issues.append(f"sasl.enabled.mechanisms={sorted(mechs)} lacks SCRAM-SHA-512 or OAUTHBEARER")
        if "PLAIN" in mechs:
            issues.append("weak SASL 'PLAIN' mechanism enabled alongside stronger schemes")

        if issues:
            self._add(
                "MSGK-009",
                f"kafka:{cname}",
                "Kafka transport/SASL hardening failure: " + "; ".join(issues) + ".",
            )

    def _check_msgk_010_kafka_authorizer_fail_closed(self) -> None:
        k = self._kafka()
        cname = str(k.get("cluster_name", "kafka"))
        auth_cls = str(k.get("authorizer_class_name", "")).strip()
        allow_all = bool(k.get("allow_everyone_if_no_acl_found", True))
        issues: list[str] = []

        if "StandardAuthorizer" not in auth_cls and "AclAuthorizer" not in auth_cls:
            issues.append(f"authorizer.class.name='{auth_cls}' missing StandardAuthorizer")
        if allow_all:
            issues.append("allow.everyone.if.no.acl.found=true (fail-open authorization!)")

        for acl in k.get("acls", []) or []:
            principal = str(acl.get("principal", ""))
            perm = str(acl.get("permission", "ALLOW")).upper()
            if principal.strip() == "User:*" and perm == "ALLOW":
                issues.append(f"wildcard principal 'User:*' granted ALLOW on {acl.get('resource_type')}:{acl.get('resource_name')}")

        if issues:
            self._add(
                "MSGK-010",
                f"kafka:{cname}",
                "Kafka fail-closed authorization failure: " + "; ".join(issues) + ".",
            )

    def _check_msgk_011_kafka_super_users_and_wildcards(self) -> None:
        k = self._kafka()
        cname = str(k.get("cluster_name", "kafka"))
        supers = [str(s).strip() for s in (k.get("super_users", []) or []) if str(s).strip()]
        issues: list[str] = []

        if len(supers) > 2:
            issues.append(f"super.users sprawl ({len(supers)} principals: {', '.join(supers)}; keep <= 2 broker/controller identities)")
        for s in supers:
            low = s.lower()
            if any(tok in low for tok in ("app", "svc", "service", "producer", "consumer", "worker", "dev")):
                issues.append(f"application/service principal '{s}' placed in super.users")

        for acl in k.get("acls", []) or []:
            principal = str(acl.get("principal", ""))
            rtype = str(acl.get("resource_type", "")).upper()
            rname = str(acl.get("resource_name", ""))
            op = str(acl.get("operation", "")).upper()
            if principal not in supers:
                if rtype == "CLUSTER" and op == "ALL":
                    issues.append(f"principal '{principal}' holds Cluster:ALL")
                if rtype == "TOPIC" and rname == "*" and op in ("ALL", "WRITE", "DELETE", "ALTER"):
                    issues.append(f"principal '{principal}' holds wildcard Topic:* {op}")

        if issues:
            self._add(
                "MSGK-011",
                f"kafka:{cname}",
                "Kafka least-privilege ACL violation: " + "; ".join(issues) + ".",
            )

    def _check_msgk_012_kafka_controller_quorum_tls(self) -> None:
        k = self._kafka()
        cname = str(k.get("cluster_name", "kafka"))
        ctrl_names = [str(c).upper() for c in (k.get("controller_listener_names", []) or [])]
        proto_map = str(k.get("listener_security_protocol_map", "")).upper()
        client_auth = str(k.get("ssl_client_auth", "none")).lower()
        protos = [str(p).upper() for p in (k.get("ssl_enabled_protocols", []) or [])]
        endpoint_id = str(k.get("ssl_endpoint_identification_algorithm", "")).strip().lower()
        issues: list[str] = []

        if not ctrl_names:
            issues.append("controller.listener.names not configured")
        else:
            for cn in ctrl_names:
                m = re.search(rf"\b{re.escape(cn)}\s*:\s*([A-Z_]+)", proto_map)
                mapped = m.group(1) if m else ""
                if mapped not in ("SSL", "SASL_SSL"):
                    issues.append(f"controller listener '{cn}' mapped to '{mapped or 'UNMAPPED'}' instead of SSL/SASL_SSL")

        if client_auth != "required":
            issues.append(f"ssl.client.auth='{client_auth}' (mTLS requires 'required')")
        if not protos or any(p in ("TLSV1", "TLSV1.0", "TLSV1.1", "SSLV3") for p in protos):
            issues.append(f"ssl.enabled.protocols={protos} permits deprecated TLS versions")
        if endpoint_id != "https":
            issues.append(f"ssl.endpoint.identification.algorithm='{endpoint_id}' (hostname verification disabled; set 'https')")

        if issues:
            self._add(
                "MSGK-012",
                f"kafka:{cname}:controller_quorum",
                "Kafka KRaft Controller Quorum TLS/mTLS failure: " + "; ".join(issues) + ".",
            )

    def _check_msgk_013_kafka_schema_registry(self) -> None:
        k = self._kafka()
        cname = str(k.get("cluster_name", "kafka"))
        sr = k.get("schema_registry", {}) or {}
        url = str(sr.get("url", "")).lower()
        mtls = bool(sr.get("mtls_enabled", False))
        auth = bool(sr.get("auth_enabled", False))
        compat = str(sr.get("compatibility", "NONE")).upper()
        issues: list[str] = []

        if not url.startswith("https://"):
            issues.append(f"Schema Registry URL '{sr.get('url', '')}' does not use HTTPS")
        if not mtls:
            issues.append("Schema Registry mTLS disabled")
        if not auth:
            issues.append("Schema Registry RBAC/authentication disabled")
        if compat == "NONE":
            issues.append("Schema Registry global compatibility='NONE' (permits breaking/poisoned schema evolution)")

        if issues:
            self._add(
                "MSGK-013",
                f"kafka:{cname}:schema_registry",
                "Schema Registry governance gaps: " + "; ".join(issues) + ".",
            )

    def _check_msgk_014_kafka_storage_and_topic_hygiene(self) -> None:
        k = self._kafka()
        cname = str(k.get("cluster_name", "kafka"))
        auto_create = bool(k.get("auto_create_topics_enable", True))
        unclean = bool(k.get("unclean_leader_election_enable", False))
        enc_rest = bool(k.get("encryption_at_rest", False))
        retention_ms = int(k.get("log_retention_ms", -1))
        issues: list[str] = []

        if auto_create:
            issues.append("auto.create.topics.enable=true permits ungoverned shadow topics")
        if unclean:
            issues.append("unclean.leader.election.enable=true risks silent message loss")
        if not enc_rest:
            issues.append("broker storage encryption-at-rest disabled")
        if retention_ms < 0 or retention_ms > 90 * 24 * 3600 * 1000:
            issues.append(f"log.retention.ms={retention_ms} unbounded or > 90 days (PII retention risk)")

        if issues:
            self._add(
                "MSGK-014",
                f"kafka:{cname}:storage",
                "Kafka broker storage/topic hygiene gaps: " + "; ".join(issues) + ".",
            )

    def _check_msgk_015_kafka_audit_telemetry(self) -> None:
        k = self._kafka()
        cname = str(k.get("cluster_name", "kafka"))
        audit_log = bool(k.get("authorizer_audit_logging", False))
        cons_mon = bool(k.get("consumer_anomaly_monitoring", False))
        issues: list[str] = []

        if not audit_log:
            issues.append("kafka.authorizer.logger audit logging disabled")
        if not cons_mon:
            issues.append("consumer group lag/offset-reset anomaly monitoring disabled")

        if issues:
            self._add(
                "MSGK-015",
                f"kafka:{cname}:telemetry",
                "Kafka security telemetry gaps: " + "; ".join(issues) + ".",
            )


def calculate_risk_score(findings: list[Finding]) -> int:
    return min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings))


def audit_config(config: dict[str, Any]) -> dict[str, Any]:
    auditor = KafkaRedisSecurityAuditor(config)
    findings = auditor.audit()
    score = calculate_risk_score(findings)
    counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    return {
        "tool": TOOL_NAME,
        "sku": TOOL_SKU,
        "tool_id": TOOL_ID,
        "version": TOOL_VERSION,
        "risk_score": score,
        "finding_count": len(findings),
        "severity_counts": counts,
        "findings": [f.to_dict() for f in findings],
    }


def audit_file(path: str | Path, acl_path: str | Path | None = None) -> dict[str, Any]:
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    suf = p.suffix.lower()
    if suf == ".conf":
        redis_cfg = parse_redis_conf_text(raw)
        if acl_path:
            redis_cfg["acl_users"] = parse_redis_acl_text(Path(acl_path).read_text(encoding="utf-8"))
        return audit_config({"redis": redis_cfg})
    if suf == ".acl":
        redis_cfg = parse_redis_conf_text("protected-mode yes\nbind 127.0.0.1\nport 0\ntls-port 6379\ntls-protocols TLSv1.3\ntls-auth-clients yes\nmaxmemory 2gb\nmaxclients 5000\nacllog-max-len 128\nslowlog-max-len 128\nsyslog-enabled yes\n")
        redis_cfg["acl_users"] = parse_redis_acl_text(raw)
        return audit_config({"redis": redis_cfg})
    if suf == ".properties":
        kafka_cfg = parse_kafka_properties_text(raw)
        return audit_config({"kafka": kafka_cfg})
    return audit_config(json.loads(raw))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{TOOL_NAME} ({TOOL_SKU} / {TOOL_ID})")
    parser.add_argument("--input", required=True, help="Path to JSON snapshot, redis.conf, users.acl, or Kafka server.properties")
    parser.add_argument("--acl-file", help="Optional companion Redis users.acl file when --input is redis.conf")
    parser.add_argument("--json-out", help="Optional path to write JSON audit report")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Minimum severity that causes exit code 2 (default: HIGH)",
    )
    args = parser.parse_args(argv)

    report = audit_file(args.input, acl_path=args.acl_file)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    threshold = SEVERITY_ORDER[args.fail_on]
    if threshold > 0:
        for finding in report["findings"]:
            if SEVERITY_ORDER.get(finding["severity"], 0) >= threshold:
                return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
