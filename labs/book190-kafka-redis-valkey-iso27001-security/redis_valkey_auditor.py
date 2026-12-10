#!/usr/bin/env python3
"""Book190 Pillar 2: Zero-Dependency Redis 7.4 & Valkey 8 Cache Security Auditor (RDV-001..RDV-025).

Aligned with LS-107 (RedisValkeyCacheSecurityGuard Pro) and tool_222.
Pure Python 3.11+ standard library only; zero third-party dependencies.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 12,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 2,
}

DANGEROUS_COMMANDS = {
    "FLUSHALL",
    "FLUSHDB",
    "CONFIG",
    "DEBUG",
    "SHUTDOWN",
    "SAVE",
    "BGSAVE",
    "MODULE",
    "SLAVEOF",
    "REPLICAOF",
}

REDIS_VALKEY_RULES: dict[str, dict[str, str]] = {
    "RDV-001": {"severity": "CRITICAL", "title": "Default user active or unauthenticated (user default on/nopass)", "iso": "A.8.5"},
    "RDV-002": {"severity": "HIGH", "title": "Weak or short legacy requirepass secret", "iso": "A.5.17/A.8.5"},
    "RDV-003": {"severity": "CRITICAL", "title": "Overprivileged ACL rule granting ~* and +@all", "iso": "A.5.15/A.8.2"},
    "RDV-004": {"severity": "CRITICAL", "title": "Protected mode disabled (protected-mode no)", "iso": "A.8.20"},
    "RDV-005": {"severity": "CRITICAL", "title": "Wildcard network binding (0.0.0.0 or *)", "iso": "A.8.20/A.8.22"},
    "RDV-006": {"severity": "CRITICAL", "title": "Plaintext client port active (port != 0)", "iso": "A.8.24"},
    "RDV-007": {"severity": "HIGH", "title": "TLS 1.3 not strictly enforced (tls-protocols)", "iso": "A.8.24"},
    "RDV-008": {"severity": "HIGH", "title": "Client mTLS disabled (tls-auth-clients != yes)", "iso": "A.8.5/A.8.24"},
    "RDV-009": {"severity": "HIGH", "title": "Cluster bus unencrypted (tls-cluster != yes)", "iso": "A.8.20/A.8.24"},
    "RDV-010": {"severity": "CRITICAL", "title": "Replication stream unencrypted (tls-replication != yes)", "iso": "A.8.24"},
    "RDV-011": {"severity": "CRITICAL", "title": "Dangerous administrative commands not blocked in ACLs", "iso": "A.8.2/A.8.9"},
    "RDV-012": {"severity": "CRITICAL", "title": "Dynamic native module loading enabled (MODULE LOAD)", "iso": "A.8.9/A.8.19"},
    "RDV-013": {"severity": "HIGH", "title": "Unsandboxed Lua scripting or unbounded lua-time-limit", "iso": "A.8.26/A.8.28"},
    "RDV-014": {"severity": "CRITICAL", "title": "Replication hijacking risk (SLAVEOF/REPLICAOF or missing masteruser/masterauth)", "iso": "A.8.5/A.8.20"},
    "RDV-015": {"severity": "MEDIUM", "title": "Missing maxmemory limit or unsafe eviction policy", "iso": "A.8.6"},
    "RDV-016": {"severity": "HIGH", "title": "Persistence directory/RDB/AOF permissions or disk encryption insecure", "iso": "A.8.12/A.8.24"},
    "RDV-017": {"severity": "CRITICAL", "title": "CONFIG SET dir / SAVE file-write RCE vector unblocked", "iso": "A.8.9"},
    "RDV-018": {"severity": "HIGH", "title": "Sentinel HA unauthenticated or plaintext", "iso": "A.8.5/A.8.24"},
    "RDV-019": {"severity": "MEDIUM", "title": "ACL log or slowlog forensic retention insufficient", "iso": "A.8.15"},
    "RDV-020": {"severity": "MEDIUM", "title": "Excessive maxclients or unbounded idle connection timeout=0", "iso": "A.8.6"},
    "RDV-021": {"severity": "MEDIUM", "title": "Weak TLS ciphersuites or insecure TLS session caching", "iso": "A.8.24"},
    "RDV-022": {"severity": "HIGH", "title": "Plaintext credential literal embedded in valkey.conf/redis.conf", "iso": "A.5.17"},
    "RDV-023": {"severity": "HIGH", "title": "Cross-tenant Pub/Sub wildcard channel subscription (&*)", "iso": "A.8.3/A.8.22"},
    "RDV-024": {"severity": "HIGH", "title": "Unsupported legacy engine version (< Redis 7.2 / Valkey 8.0)", "iso": "A.8.8"},
    "RDV-025": {"severity": "HIGH", "title": "Container pod missing non-root UID, read-only rootfs, or seccomp", "iso": "A.8.9/A.8.20"},
}


@dataclass(frozen=True)
class RedisValkeyFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    remediation: str
    iso_control: str
    artifact: str = "cache/valkey.conf"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_redis_conf(text: str) -> dict[str, str]:
    """Parse valkey.conf / redis.conf directives into a normalized dict."""
    cfg: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            cfg[parts[0].lower()] = parts[1].strip().strip('"').strip("'")
    return cfg


def _as_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    return str(val).strip().lower() in ("yes", "true", "1", "on")


def _as_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def audit_redis_valkey_posture(posture: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a Redis 7.4 / Valkey 8 deployment posture against RDV-001..RDV-025."""
    findings: list[RedisValkeyFinding] = []
    conf = posture.get("config", {})
    acls = posture.get("acl_users", [])
    persistence = posture.get("persistence", {})
    sentinel = posture.get("sentinel", {})
    pod = posture.get("pod_security", {})
    engine = posture.get("engine", {})

    def add(rule_id: str, message: str, remediation: str, artifact: str = "cache/valkey.conf") -> None:
        meta = REDIS_VALKEY_RULES[rule_id]
        findings.append(
            RedisValkeyFinding(
                rule_id=rule_id,
                severity=meta["severity"],
                title=meta["title"],
                message=message,
                remediation=remediation,
                iso_control=meta["iso"],
                artifact=artifact,
            )
        )

    # RDV-001: Default user disabled
    default_users = [u for u in acls if str(u.get("name", "")).lower() == "default"]
    if not default_users or any(_as_bool(u.get("enabled", True), True) or _as_bool(u.get("nopass", False), False) for u in default_users):
        add(
            "RDV-001",
            "Default user is active or lacks explicit 'user default off' lockdown.",
            "Set 'user default off nopass nocommands' in users.acl and provision named service ACL accounts.",
            artifact="cache/users.acl",
        )

    # RDV-002: Legacy requirepass strength
    req_pass = str(conf.get("requirepass", ""))
    if req_pass and not req_pass.startswith("${") and len(req_pass) < 24:
        add(
            "RDV-002",
            f"Legacy requirepass has weak length ({len(req_pass)} chars < 24).",
            "Remove requirepass in favor of SHA-256 hashed ACL users (aclfile) with >= 32-byte entropy.",
        )

    # RDV-003: Overprivileged ACL rules (~* +@all)
    overpriv = []
    for u in acls:
        if str(u.get("name", "")).lower() == "default" and not _as_bool(u.get("enabled", False), False):
            continue
        keys = u.get("keys", [])
        cmds = u.get("commands", [])
        if ("~*" in keys or "*" in keys) and ("+@all" in cmds or "allcommands" in cmds):
            overpriv.append(str(u.get("name")))
    if overpriv:
        add(
            "RDV-003",
            f"Overprivileged ACL accounts with ~* and +@all: {', '.join(overpriv)}.",
            "Scope keys to service prefixes (~svc:billing:*) and allow only +@read/+@write -@dangerous.",
            artifact="cache/users.acl",
        )

    # RDV-004: Protected mode
    if not _as_bool(conf.get("protected-mode", "no"), False):
        add(
            "RDV-004",
            "protected-mode is disabled.",
            "Set 'protected-mode yes' in valkey.conf/redis.conf.",
        )

    # RDV-005: Wildcard bind
    bind_val = str(conf.get("bind", "")).strip()
    bind_tokens = bind_val.split()
    if not bind_tokens or any(tok in ("0.0.0.0", "*", "::", "-::*") for tok in bind_tokens):
        add(
            "RDV-005",
            f"Wildcard or missing bind address: '{bind_val or 'unset'}'.",
            "Bind strictly to loopback or dedicated private VPC interface IP (e.g., bind 10.24.8.12).",
        )

    # RDV-006: Plaintext port disabled & TLS port active
    port_val = _as_int(conf.get("port", 6379), 6379)
    tls_port = _as_int(conf.get("tls-port", 0), 0)
    if port_val != 0 or tls_port <= 0:
        add(
            "RDV-006",
            f"Plaintext port={port_val}, tls-port={tls_port}.",
            "Disable plaintext traffic with 'port 0' and enable 'tls-port 6380'.",
        )

    # RDV-007: TLS 1.3 enforced
    tls_protos = str(conf.get("tls-protocols", "")).strip()
    if tls_protos != "TLSv1.3":
        add(
            "RDV-007",
            f"tls-protocols is '{tls_protos or 'unset'}', not strictly 'TLSv1.3'.",
            "Set 'tls-protocols \"TLSv1.3\"' to prevent downgrade to TLS 1.0/1.1/1.2.",
        )

    # RDV-008: Client certificate auth
    if str(conf.get("tls-auth-clients", "no")).strip().lower() != "yes":
        add(
            "RDV-008",
            f"tls-auth-clients is '{conf.get('tls-auth-clients', 'no')}', disabling mTLS.",
            "Set 'tls-auth-clients yes' with dedicated internal CA verification.",
        )

    # RDV-009: Cluster bus TLS
    if _as_bool(conf.get("cluster-enabled", "yes"), True) and not _as_bool(conf.get("tls-cluster", "no"), False):
        add(
            "RDV-009",
            "Cluster bus runs unencrypted (tls-cluster != yes).",
            "Set 'tls-cluster yes' to encrypt gossip and slot migration channels.",
        )

    # RDV-010: Replication TLS
    if not _as_bool(conf.get("tls-replication", "no"), False):
        add(
            "RDV-010",
            "Replication link is unencrypted (tls-replication != yes).",
            "Set 'tls-replication yes' to protect RDB/AOF sync streams in transit.",
        )

    # RDV-011: Dangerous admin commands blocked
    non_admin_danger = []
    for u in acls:
        if str(u.get("name", "")).lower() == "default" and not _as_bool(u.get("enabled", False), False):
            continue
        if u.get("role", "app") == "app":
            cmds = [str(c).upper() for c in u.get("commands", [])]
            has_deny = "-@DANGEROUS" in cmds or "-@ADMIN" in cmds
            explicit_bad = any(f"+{d}" in cmds or "+@ALL" in cmds for d in DANGEROUS_COMMANDS)
            if not has_deny or explicit_bad:
                non_admin_danger.append(str(u.get("name")))
    if non_admin_danger:
        add(
            "RDV-011",
            f"Application ACL users can invoke dangerous admin commands: {', '.join(non_admin_danger)}.",
            "Explicitly append '-@dangerous -@admin -CONFIG -FLUSHALL -FLUSHDB -DEBUG' to every application ACL.",
            artifact="cache/users.acl",
        )

    # RDV-012: Module loading disabled
    mod_cmd = str(conf.get("enable-module-command", "no")).strip().lower()
    if mod_cmd != "no":
        add(
            "RDV-012",
            f"enable-module-command is '{mod_cmd}', allowing arbitrary native shared-object execution.",
            "Set 'enable-module-command no' and load only signed modules at boot.",
        )

    # RDV-013: Lua scripting lockdown & timeout
    lua_limit = _as_int(conf.get("lua-time-limit", 0), 0)
    app_eval_unrestricted = any(
        u.get("role", "app") == "app" and ("+@SCRIPTING" in [str(c).upper() for c in u.get("commands", [])] or "+EVAL" in [str(c).upper() for c in u.get("commands", [])])
        for u in acls
    )
    if lua_limit <= 0 or lua_limit > 2000 or app_eval_unrestricted:
        add(
            "RDV-013",
            f"Unsafe Lua scripting posture: lua-time-limit={lua_limit}, app_eval_unrestricted={app_eval_unrestricted}.",
            "Set lua-time-limit <= 2000 ms, strip -@scripting from untrusted app ACLs, and prefer pre-registered Valkey Functions.",
        )

    # RDV-014: Replication hijack prevention
    master_user = str(conf.get("masteruser", "")).strip()
    master_auth_ref = str(conf.get("masterauth", "")).strip()
    repl_exposed = any(
        u.get("role", "app") == "app" and any(c.upper() in ("+SLAVEOF", "+REPLICAOF", "+@ALL") for c in u.get("commands", []))
        for u in acls
    )
    if not master_user or not master_auth_ref or repl_exposed:
        add(
            "RDV-014",
            f"Replication authentication or ACL isolation weak: masteruser='{master_user}', repl_exposed={repl_exposed}.",
            "Configure dedicated masteruser/masterauth via secret provider and deny SLAVEOF/REPLICAOF for non-admin ACLs.",
        )

    # RDV-015: Memory cap & eviction
    maxmem = _as_int(conf.get("maxmemory_bytes", 0), 0)
    evict = str(conf.get("maxmemory-policy", "")).strip().lower()
    safe_policies = {"allkeys-lru", "volatile-lru", "allkeys-lfu", "volatile-lfu", "volatile-ttl"}
    if maxmem <= 0 or evict not in safe_policies:
        add(
            "RDV-015",
            f"Missing memory ceiling or unsafe eviction policy: maxmemory_bytes={maxmem}, maxmemory-policy='{evict}'.",
            "Set explicit maxmemory ceiling and a bounded LRU/LFU eviction policy.",
        )

    # RDV-016: Persistence permissions & encryption
    p_mode = str(persistence.get("dir_mode", "0755"))
    p_enc = _as_bool(persistence.get("volume_encrypted", False), False)
    if p_mode != "0700" or not p_enc:
        add(
            "RDV-016",
            f"Insecure RDB/AOF storage posture: dir_mode={p_mode}, volume_encrypted={p_enc}.",
            "Restrict persistence directory permissions to 0700 (files 0600) on a KMS-encrypted volume.",
            artifact="cache/persistence.json",
        )

    # RDV-017: CONFIG SET dir / SAVE RCE vector
    cfg_set_disabled = str(conf.get("enable-protected-configs", "no")).strip().lower() == "no"
    save_blocked = _as_bool(persistence.get("config_dir_immutable", False), False)
    if not cfg_set_disabled or not save_blocked:
        add(
            "RDV-017",
            f"Runtime CONFIG/SAVE write-to-disk vector exposed: enable-protected-configs='{conf.get('enable-protected-configs')}', immutable={save_blocked}.",
            "Set 'enable-protected-configs no' and block runtime CONFIG SET dir/dbfilename mutations.",
        )

    # RDV-018: Sentinel authentication & TLS
    if _as_bool(sentinel.get("enabled", True), True):
        if not _as_bool(sentinel.get("tls_enabled", False), False) or not _as_bool(sentinel.get("acl_auth_enabled", False), False):
            add(
                "RDV-018",
                f"Sentinel HA lacks TLS or ACL auth: tls={sentinel.get('tls_enabled')}, acl_auth={sentinel.get('acl_auth_enabled')}.",
                "Enable TLS 1.3 and ACL authentication on all Sentinel nodes and monitor links.",
                artifact="cache/sentinel.conf",
            )

    # RDV-019: ACL log & slowlog retention
    acl_len = _as_int(conf.get("acllog-max-len", 0), 0)
    slow_len = _as_int(conf.get("slowlog-max-len", 0), 0)
    if acl_len < 512 or slow_len < 512:
        add(
            "RDV-019",
            f"Insufficient forensic ring buffers: acllog-max-len={acl_len}, slowlog-max-len={slow_len}.",
            "Set acllog-max-len >= 1024 and slowlog-max-len >= 1024 with SIEM shipping.",
        )

    # RDV-020: Connection limits & idle timeout
    max_cli = _as_int(conf.get("maxclients", 0), 0)
    idle_to = _as_int(conf.get("timeout", 0), 0)
    if max_cli <= 0 or max_cli > 10000 or idle_to <= 0 or idle_to > 600:
        add(
            "RDV-020",
            f"Unsafe client limits: maxclients={max_cli}, timeout={idle_to}s.",
            "Cap maxclients <= 10000 and enforce idle client timeout between 60 and 300 seconds.",
        )

    # RDV-021: TLS ciphersuites & session caching
    ciphers = str(conf.get("tls-ciphersuites", ""))
    prefer = _as_bool(conf.get("tls-prefer-server-ciphers", "no"), False)
    sess_cache = _as_bool(conf.get("tls-session-caching", "yes"), True)
    if "TLS_AES_256_GCM_SHA384" not in ciphers or not prefer or sess_cache:
        add(
            "RDV-021",
            f"Suboptimal TLS cipher/session config: ciphers='{ciphers}', prefer_server={prefer}, session_caching={sess_cache}.",
            "Pin TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256, set tls-prefer-server-ciphers yes and tls-session-caching no.",
        )

    # RDV-022: Plaintext credential literal in config file
    leaked_literals = []
    for k in ("requirepass", "masterauth", "tls-key-file-pass"):
        v = str(conf.get(k, "")).strip()
        if v and not (v.startswith("${vault:") or v.startswith("${file:") or v.startswith("${kms:")):
            leaked_literals.append(k)
    if leaked_literals:
        add(
            "RDV-022",
            f"Plaintext secret literal(s) in configuration file: {', '.join(leaked_literals)}.",
            "Externalize secrets to aclfile (SHA-256 hashes) or secret manager references (${vault:...}).",
        )

    # RDV-023: Pub/Sub wildcard channel subscription
    wild_pubsub = [
        str(u.get("name"))
        for u in acls
        if str(u.get("name", "")).lower() != "default" and ("&*" in u.get("channels", []) or "allchannels" in u.get("channels", []))
    ]
    if wild_pubsub:
        add(
            "RDV-023",
            f"Wildcard Pub/Sub channel access (&*) granted to: {', '.join(wild_pubsub)}.",
            "Restrict channels to explicit tenant prefixes (e.g., &tenantA:events:*) or resetchannels.",
            artifact="cache/users.acl",
        )

    # RDV-024: Engine version currency (Valkey >= 8.0 or Redis >= 7.2)
    eng_name = str(engine.get("name", "")).strip().lower()
    major = _as_int(engine.get("major", 0), 0)
    minor = _as_int(engine.get("minor", 0), 0)
    supported = (eng_name == "valkey" and major >= 8) or (eng_name == "redis" and (major > 7 or (major == 7 and minor >= 2)))
    if not supported:
        add(
            "RDV-024",
            f"Outdated or unsupported cache engine version: {eng_name} {major}.{minor}.",
            "Upgrade to Valkey 8.0+ or Redis 7.4+ with active security patching.",
            artifact="cache/engine.json",
        )

    # RDV-025: Container pod security
    if not _as_bool(pod.get("run_as_non_root", False), False) or not _as_bool(pod.get("read_only_root_filesystem", False), False) or str(pod.get("seccomp_profile", "")) != "RuntimeDefault":
        add(
            "RDV-025",
            f"Weak container hardening: non_root={pod.get('run_as_non_root')}, ro_rootfs={pod.get('read_only_root_filesystem')}, seccomp='{pod.get('seccomp_profile')}'.",
            "Enforce runAsNonRoot: true, readOnlyRootFilesystem: true, drop ALL capabilities, and seccomp RuntimeDefault.",
            artifact="cache/k8s-statefulset.yaml",
        )

    deduction = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    score = max(0, 100 - deduction)
    return {
        "pillar": "redis_valkey",
        "sku_alignment": "LS-107 RedisValkeyCacheSecurityGuard Pro / tool_222",
        "rules_evaluated": len(REDIS_VALKEY_RULES),
        "finding_count": len(findings),
        "score": score,
        "findings": [f.to_dict() for f in findings],
    }


def build_hardened_redis_valkey_baseline() -> dict[str, Any]:
    """Return a 100/100 hardened Valkey 8 / Redis 7.4 cache posture."""
    return {
        "engine": {"name": "valkey", "major": 8, "minor": 1},
        "config": {
            "protected-mode": "yes",
            "bind": "10.24.8.12",
            "port": "0",
            "tls-port": "6380",
            "tls-protocols": "TLSv1.3",
            "tls-auth-clients": "yes",
            "cluster-enabled": "yes",
            "tls-cluster": "yes",
            "tls-replication": "yes",
            "enable-module-command": "no",
            "enable-protected-configs": "no",
            "lua-time-limit": "1000",
            "masteruser": "valkey-repl-svc",
            "masterauth": "${vault:secret/data/valkey#repl_pass}",
            "maxmemory_bytes": "8589934592",
            "maxmemory-policy": "allkeys-lfu",
            "acllog-max-len": "2048",
            "slowlog-max-len": "2048",
            "maxclients": "4096",
            "timeout": "180",
            "tls-ciphersuites": "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
            "tls-prefer-server-ciphers": "yes",
            "tls-session-caching": "no",
        },
        "acl_users": [
            {"name": "default", "enabled": False, "nopass": False, "role": "default", "keys": [], "commands": [], "channels": []},
            {
                "name": "session-svc",
                "enabled": True,
                "nopass": False,
                "role": "app",
                "keys": ["~sess:prod:*"],
                "commands": ["+@read", "+@write", "-@dangerous", "-@admin", "-@scripting"],
                "channels": ["&sess:events:*"],
            },
        ],
        "persistence": {
            "dir_mode": "0700",
            "volume_encrypted": True,
            "config_dir_immutable": True,
        },
        "sentinel": {
            "enabled": True,
            "tls_enabled": True,
            "acl_auth_enabled": True,
        },
        "pod_security": {
            "run_as_non_root": True,
            "read_only_root_filesystem": True,
            "seccomp_profile": "RuntimeDefault",
        },
    }


def build_vulnerable_redis_valkey_sample() -> dict[str, Any]:
    """Return a vulnerable Redis/Valkey posture triggering all 25 RDV rules."""
    return {
        "engine": {"name": "redis", "major": 6, "minor": 0},
        "config": {
            "protected-mode": "no",
            "bind": "0.0.0.0",
            "port": "6379",
            "tls-port": "0",
            "tls-protocols": "TLSv1.1 TLSv1.2",
            "tls-auth-clients": "no",
            "cluster-enabled": "yes",
            "tls-cluster": "no",
            "tls-replication": "no",
            "requirepass": "shortpass123",
            "enable-module-command": "yes",
            "enable-protected-configs": "yes",
            "lua-time-limit": "10000",
            "masteruser": "",
            "masterauth": "plaintextReplSecret",
            "maxmemory_bytes": "0",
            "maxmemory-policy": "noeviction",
            "acllog-max-len": "64",
            "slowlog-max-len": "64",
            "maxclients": "50000",
            "timeout": "0",
            "tls-ciphersuites": "TLS_AES_128_GCM_SHA256",
            "tls-prefer-server-ciphers": "no",
            "tls-session-caching": "yes",
        },
        "acl_users": [
            {"name": "default", "enabled": True, "nopass": True, "role": "default", "keys": ["~*"], "commands": ["+@all"], "channels": ["&*"]},
            {"name": "legacy-app", "enabled": True, "nopass": False, "role": "app", "keys": ["~*"], "commands": ["+@all", "+EVAL", "+SLAVEOF"], "channels": ["&*"]},
        ],
        "persistence": {
            "dir_mode": "0755",
            "volume_encrypted": False,
            "config_dir_immutable": False,
        },
        "sentinel": {
            "enabled": True,
            "tls_enabled": False,
            "acl_auth_enabled": False,
        },
        "pod_security": {
            "run_as_non_root": False,
            "read_only_root_filesystem": False,
            "seccomp_profile": "Unconfined",
        },
    }
