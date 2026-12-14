#!/usr/bin/env python3
"""
Book311 Companion Lab (Lab #108) -- Module 2:
Enterprise AI Agent Sandbox Isolation Validator, SHA-256 Tool-Manifest Locker,
Short-Lived HMAC Capability-Token Authorizer, Dual-Key HITL Gate,
SSRF/IMDS Egress Firewall & Loop/Budget Circuit Breaker.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse


@dataclass(frozen=True)
class SandboxProfile:
    sandbox_id: str
    runtime: str  # "microvm" | "firecracker" | "gvisor" | "kata"
    read_only_rootfs: bool
    drop_all_caps: bool
    run_as_uid: int
    allow_privilege_escalation: bool
    host_network: bool
    host_pid: bool
    mount_docker_sock: bool
    host_path_mounts: tuple[str, ...] = ()
    cpu_cores: float = 1.0
    memory_mb: int = 512
    tmpfs_mb: int = 64
    max_open_fds: int = 256
    wall_timeout_s: int = 15


class AgentSandboxValidator:
    ALLOWED_RUNTIMES = frozenset({"microvm", "firecracker", "gvisor", "kata"})

    def validate(self, profile: SandboxProfile) -> dict[str, Any]:
        violations: list[str] = []
        if profile.runtime.lower() not in self.ALLOWED_RUNTIMES:
            violations.append(f"UNSAFE_RUNTIME:{profile.runtime}")
        if not profile.read_only_rootfs:
            violations.append("WRITABLE_ROOTFS")
        if not profile.drop_all_caps:
            violations.append("CAPABILITIES_NOT_DROPPED")
        if profile.run_as_uid < 10000:
            violations.append(f"LOW_OR_ROOT_UID:{profile.run_as_uid}")
        if profile.allow_privilege_escalation:
            violations.append("PRIVILEGE_ESCALATION_ALLOWED")
        if profile.host_network:
            violations.append("HOST_NETWORK_ENABLED")
        if profile.host_pid:
            violations.append("HOST_PID_ENABLED")
        if profile.mount_docker_sock:
            violations.append("DOCKER_SOCK_MOUNTED")
        if profile.host_path_mounts:
            violations.append(f"HOST_PATH_MOUNTS:{len(profile.host_path_mounts)}")
        if profile.cpu_cores <= 0 or profile.cpu_cores > 4.0:
            violations.append(f"CPU_OUT_OF_BOUNDS:{profile.cpu_cores}")
        if profile.memory_mb < 64 or profile.memory_mb > 4096:
            violations.append(f"MEMORY_OUT_OF_BOUNDS:{profile.memory_mb}")
        if profile.tmpfs_mb <= 0 or profile.tmpfs_mb > 256:
            violations.append(f"TMPFS_OUT_OF_BOUNDS:{profile.tmpfs_mb}")
        if profile.max_open_fds <= 0 or profile.max_open_fds > 1024:
            violations.append(f"FD_LIMIT_OUT_OF_BOUNDS:{profile.max_open_fds}")
        if profile.wall_timeout_s <= 0 or profile.wall_timeout_s > 60:
            violations.append(f"WALL_TIMEOUT_OUT_OF_BOUNDS:{profile.wall_timeout_s}")
        return {
            "sandbox_id": profile.sandbox_id,
            "compliant": len(violations) == 0,
            "violations": violations,
        }


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    version: str
    description: str
    required_scope: str
    mutating: bool
    required_params: tuple[str, ...]
    param_types: dict[str, str] = field(default_factory=dict)
    max_arg_bytes: int = 4096

    def canonical_digest(self) -> str:
        payload = json.dumps(
            {
                "name": self.name,
                "version": self.version,
                "description": self.description,
                "required_scope": self.required_scope,
                "mutating": self.mutating,
                "required_params": list(self.required_params),
                "param_types": dict(sorted(self.param_types.items())),
                "max_arg_bytes": self.max_arg_bytes,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


class AgentEgressSSRFGuard:
    CLOUD_METADATA_HOSTS = frozenset(
        {
            "169.254.169.254",
            "169.254.170.2",
            "metadata.google.internal",
            "metadata.goog",
            "100.100.100.200",
            "fd00:ec2::254",
        }
    )

    def __init__(self, allowed_domains: set[str], allowed_schemes: set[str] | None = None) -> None:
        self.allowed_domains = {d.lower().strip(".") for d in allowed_domains}
        self.allowed_schemes = {s.lower() for s in (allowed_schemes or {"https"})}

    def check_url(self, url: str) -> dict[str, Any]:
        try:
            parsed = urlparse(url.strip())
        except Exception:
            return {"allowed": False, "reason": "MALFORMED_URL"}
        scheme = (parsed.scheme or "").lower()
        if scheme not in self.allowed_schemes:
            return {"allowed": False, "reason": f"DISALLOWED_SCHEME:{scheme}"}
        host = (parsed.hostname or "").lower().strip(".")
        if not host:
            return {"allowed": False, "reason": "MISSING_HOST"}
        if host in self.CLOUD_METADATA_HOSTS:
            return {"allowed": False, "reason": "CLOUD_IMDS_BLOCKED"}
        if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
            return {"allowed": False, "reason": "LOCALHOST_BLOCKED"}
        # Check literal IP (IPv4 or IPv6)
        try:
            ip_obj = ipaddress.ip_address(host)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                return {"allowed": False, "reason": f"NON_PUBLIC_IP_BLOCKED:{ip_obj}"}
            return {"allowed": False, "reason": "RAW_IP_EGRESS_DENIED"}
        except ValueError:
            pass
        # Domain allowlist match (exact or subdomain)
        if host in self.allowed_domains:
            return {"allowed": True, "reason": "ALLOWLIST_EXACT_MATCH", "host": host}
        for dom in self.allowed_domains:
            if host.endswith("." + dom):
                return {"allowed": True, "reason": "ALLOWLIST_SUBDOMAIN_MATCH", "host": host}
        return {"allowed": False, "reason": f"DOMAIN_NOT_ALLOWLISTED:{host}"}


class ToolAuthorizationEngine:
    TYPE_MAP = {"str": str, "int": int, "float": (int, float), "bool": bool, "list": list, "dict": dict}

    def __init__(
        self,
        cap_secret: bytes,
        hitl_secret: bytes,
        max_ttl_seconds: int = 300,
        max_session_calls: int = 20,
        max_duplicate_calls: int = 3,
        max_session_usd: float = 5.0,
    ) -> None:
        self._cap_secret = cap_secret
        self._hitl_secret = hitl_secret
        self.max_ttl_seconds = max_ttl_seconds
        self.max_session_calls = max_session_calls
        self.max_duplicate_calls = max_duplicate_calls
        self.max_session_usd = max_session_usd
        self._tools: dict[str, ToolDefinition] = {}
        self._pinned_hashes: dict[str, str] = {}
        self._revoked_jti: set[str] = set()
        self._used_hitl_nonces: set[str] = set()
        self._session_calls: dict[str, int] = {}
        self._session_dup_counts: dict[tuple[str, str], int] = {}
        self._session_usd: dict[str, float] = {}

    def register_tool(self, tool: ToolDefinition, pinned_sha256: str | None = None) -> str:
        digest = tool.canonical_digest()
        if pinned_sha256 is not None and not hmac.compare_digest(digest, pinned_sha256):
            raise ValueError(f"Tool manifest digest mismatch for {tool.name}")
        self._tools[tool.name] = tool
        self._pinned_hashes[tool.name] = digest
        return digest

    def verify_manifest_integrity(self, tool: ToolDefinition) -> bool:
        expected = self._pinned_hashes.get(tool.name)
        if expected is None:
            return False
        return hmac.compare_digest(tool.canonical_digest(), expected)

    def _sign(self, secret: bytes, payload_obj: dict[str, Any]) -> str:
        raw = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(secret, raw, hashlib.sha256).hexdigest()

    def issue_capability_token(
        self,
        *,
        jti: str,
        tenant_id: str,
        agent_id: str,
        session_id: str,
        scopes: list[str],
        issued_at: int,
        ttl_seconds: int = 180,
    ) -> dict[str, Any]:
        if ttl_seconds <= 0 or ttl_seconds > self.max_ttl_seconds:
            raise ValueError(f"Capability token TTL must be in (0, {self.max_ttl_seconds}]")
        claims = {
            "jti": jti,
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "session_id": session_id,
            "scopes": sorted(set(scopes)),
            "iat": issued_at,
            "exp": issued_at + ttl_seconds,
        }
        return {"claims": claims, "sig": self._sign(self._cap_secret, claims)}

    def revoke_capability_token(self, jti: str) -> None:
        self._revoked_jti.add(jti)

    def issue_hitl_approval(
        self,
        *,
        nonce: str,
        approver_id: str,
        tenant_id: str,
        tool_name: str,
        args: dict[str, Any],
        issued_at: int,
        ttl_seconds: int = 120,
    ) -> dict[str, Any]:
        args_hash = hashlib.sha256(json.dumps(args, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        claims = {
            "nonce": nonce,
            "approver_id": approver_id,
            "tenant_id": tenant_id,
            "tool_name": tool_name,
            "args_sha256": args_hash,
            "iat": issued_at,
            "exp": issued_at + ttl_seconds,
        }
        return {"claims": claims, "sig": self._sign(self._hitl_secret, claims)}

    def authorize_call(
        self,
        *,
        tool_name: str,
        args: dict[str, Any],
        cap_token: dict[str, Any],
        expected_tenant: str,
        expected_agent: str,
        now_ts: int,
        estimated_usd: float = 0.01,
        hitl_token: dict[str, Any] | None = None,
        live_tool_def: ToolDefinition | None = None,
    ) -> dict[str, Any]:
        # 1. Tool allowlist & manifest pin integrity
        if tool_name not in self._tools:
            return {"allowed": False, "reason": "TOOL_NOT_ALLOWLISTED"}
        tool = self._tools[tool_name]
        if live_tool_def is not None and not self.verify_manifest_integrity(live_tool_def):
            return {"allowed": False, "reason": "TOOL_MANIFEST_RUG_PULL_DETECTED"}

        # 2. Verify capability token HMAC & claims
        claims = cap_token.get("claims")
        sig = cap_token.get("sig", "")
        if not isinstance(claims, dict) or not isinstance(sig, str):
            return {"allowed": False, "reason": "MALFORMED_CAP_TOKEN"}
        expected_sig = self._sign(self._cap_secret, claims)
        if not hmac.compare_digest(sig, expected_sig):
            return {"allowed": False, "reason": "INVALID_CAP_SIGNATURE"}
        jti = str(claims.get("jti", ""))
        if not jti or jti in self._revoked_jti:
            return {"allowed": False, "reason": "CAP_TOKEN_REVOKED"}
        if int(claims.get("exp", 0)) < now_ts or int(claims.get("iat", 0)) > now_ts + 5:
            return {"allowed": False, "reason": "CAP_TOKEN_EXPIRED_OR_FUTURE"}
        if int(claims.get("exp", 0)) - int(claims.get("iat", 0)) > self.max_ttl_seconds:
            return {"allowed": False, "reason": "CAP_TOKEN_TTL_EXCEEDS_MAX"}
        if claims.get("tenant_id") != expected_tenant or claims.get("agent_id") != expected_agent:
            return {"allowed": False, "reason": "CAP_TOKEN_BINDING_MISMATCH"}
        scopes = set(claims.get("scopes", []))
        if "*" in scopes:
            return {"allowed": False, "reason": "WILDCARD_SCOPE_FORBIDDEN"}
        if tool.required_scope not in scopes:
            return {"allowed": False, "reason": f"MISSING_SCOPE:{tool.required_scope}"}

        # 3. Strict JSON schema & size check
        if not isinstance(args, dict):
            return {"allowed": False, "reason": "ARGS_NOT_OBJECT"}
        encoded_args = json.dumps(args, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(encoded_args) > tool.max_arg_bytes:
            return {"allowed": False, "reason": "ARGS_SIZE_EXCEEDED"}
        for rp in tool.required_params:
            if rp not in args:
                return {"allowed": False, "reason": f"MISSING_PARAM:{rp}"}
        for k, v in args.items():
            if k not in tool.param_types:
                return {"allowed": False, "reason": f"UNEXPECTED_PARAM:{k}"}
            tname = tool.param_types[k]
            py_t = self.TYPE_MAP.get(tname)
            if py_t is None:
                return {"allowed": False, "reason": f"UNKNOWN_SCHEMA_TYPE:{tname}"}
            # Guard bool being subclass of int in Python
            if tname in ("int", "float") and isinstance(v, bool):
                return {"allowed": False, "reason": f"PARAM_TYPE_MISMATCH:{k}"}
            if not isinstance(v, py_t):
                return {"allowed": False, "reason": f"PARAM_TYPE_MISMATCH:{k}"}

        # 4. Loop, call-count & USD FinOps circuit breakers
        sid = str(claims.get("session_id", ""))
        cur_calls = self._session_calls.get(sid, 0)
        if cur_calls >= self.max_session_calls:
            return {"allowed": False, "reason": "SESSION_CALL_LIMIT_REACHED"}
        call_fp = hashlib.sha256(f"{tool_name}:".encode("utf-8") + encoded_args).hexdigest()
        dup_n = self._session_dup_counts.get((sid, call_fp), 0)
        if dup_n >= self.max_duplicate_calls:
            return {"allowed": False, "reason": "DUPLICATE_LOOP_BREAKER_TRIPPED"}
        cur_usd = self._session_usd.get(sid, 0.0)
        if estimated_usd < 0 or (cur_usd + estimated_usd) > self.max_session_usd + 1e-9:
            return {"allowed": False, "reason": "SESSION_USD_BUDGET_EXCEEDED"}

        # 5. Dual-key signed HITL check for mutating tools
        if tool.mutating:
            if not isinstance(hitl_token, dict):
                return {"allowed": False, "reason": "HITL_APPROVAL_REQUIRED"}
            hc = hitl_token.get("claims")
            hs = hitl_token.get("sig", "")
            if not isinstance(hc, dict) or not isinstance(hs, str):
                return {"allowed": False, "reason": "MALFORMED_HITL_TOKEN"}
            if not hmac.compare_digest(hs, self._sign(self._hitl_secret, hc)):
                return {"allowed": False, "reason": "INVALID_HITL_SIGNATURE"}
            nonce = str(hc.get("nonce", ""))
            if not nonce or nonce in self._used_hitl_nonces:
                return {"allowed": False, "reason": "HITL_NONCE_REPLAYED"}
            if int(hc.get("exp", 0)) < now_ts or int(hc.get("iat", 0)) > now_ts + 5:
                return {"allowed": False, "reason": "HITL_TOKEN_EXPIRED"}
            args_hash = hashlib.sha256(encoded_args).hexdigest()
            if (
                hc.get("tenant_id") != expected_tenant
                or hc.get("tool_name") != tool_name
                or hc.get("args_sha256") != args_hash
            ):
                return {"allowed": False, "reason": "HITL_BINDING_MISMATCH"}
            self._used_hitl_nonces.add(nonce)

        self._session_calls[sid] = cur_calls + 1
        self._session_dup_counts[(sid, call_fp)] = dup_n + 1
        self._session_usd[sid] = round(cur_usd + estimated_usd, 6)
        return {
            "allowed": True,
            "reason": "AUTHORIZED",
            "tool": tool_name,
            "session_calls": self._session_calls[sid],
            "session_usd": self._session_usd[sid],
            "mutating_hitl_verified": tool.mutating,
        }
