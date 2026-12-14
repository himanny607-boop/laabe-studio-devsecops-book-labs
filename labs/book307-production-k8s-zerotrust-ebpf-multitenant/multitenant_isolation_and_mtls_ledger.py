#!/usr/bin/env python3
"""
Book307 (Lab #106): Multi-Tenant Kubernetes Namespace Isolation, SPIFFE mTLS Verification & HMAC Audit Ledger.
Zero-dependency Python 3.11+ engine validating namespace isolation boundaries, PodSecurity restricted specs,
ResourceQuota/LimitRange noisy-neighbor guards, Gateway host ownership, SPIFFE SVIDs, and hash-chained audit trails.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any

SPIFFE_RE = re.compile(r"^spiffe://([a-z0-9.-]+)/ns/([a-z0-9-]+)/sa/([a-z0-9-]+)$")


@dataclass(frozen=True)
class TenantNamespaceSpec:
    name: str
    tenant_id: str
    pod_security_enforce: str
    has_default_deny_ingress: bool
    has_default_deny_egress: bool
    cpu_quota_millicores: int
    memory_quota_mib: int
    pod_quota: int
    has_limit_range: bool
    automount_default_sa: bool
    allowed_gateway_hosts: tuple[str, ...] = ()


class MultiTenantIsolationValidator:
    def __init__(self, max_cpu_per_tenant: int = 32000, max_mem_mib_per_tenant: int = 65536) -> None:
        self.max_cpu_per_tenant = max_cpu_per_tenant
        self.max_mem_mib_per_tenant = max_mem_mib_per_tenant

    def validate_namespace(self, spec: TenantNamespaceSpec) -> dict[str, Any]:
        errors: list[str] = []
        if spec.pod_security_enforce.lower() != "restricted":
            errors.append("pod_security_not_restricted")
        if not spec.has_default_deny_ingress:
            errors.append("missing_default_deny_ingress")
        if not spec.has_default_deny_egress:
            errors.append("missing_default_deny_egress")
        if spec.cpu_quota_millicores <= 0 or spec.cpu_quota_millicores > self.max_cpu_per_tenant:
            errors.append("invalid_cpu_quota")
        if spec.memory_quota_mib <= 0 or spec.memory_quota_mib > self.max_mem_mib_per_tenant:
            errors.append("invalid_memory_quota")
        if spec.pod_quota <= 0 or spec.pod_quota > 500:
            errors.append("invalid_pod_quota")
        if not spec.has_limit_range:
            errors.append("missing_limit_range")
        if spec.automount_default_sa:
            errors.append("default_sa_automount_enabled")
        return {"namespace": spec.name, "tenant_id": spec.tenant_id, "compliant": not errors, "errors": errors}

    def validate_pod_spec(self, pod: dict[str, Any]) -> dict[str, Any]:
        errors: list[str] = []
        if pod.get("hostNetwork") or pod.get("hostPID") or pod.get("hostIPC"):
            errors.append("host_namespace_shared")
        if pod.get("automountServiceAccountToken", True):
            errors.append("sa_token_automount_true")
        sec = pod.get("securityContext", {})
        if not sec.get("runAsNonRoot", False):
            errors.append("run_as_non_root_missing")
        if int(sec.get("runAsUser", 0)) == 0:
            errors.append("uid_zero_forbidden")
        seccomp = sec.get("seccompProfile", {}).get("type", "")
        if seccomp not in ("RuntimeDefault", "Localhost"):
            errors.append("seccomp_not_enforced")

        for c in pod.get("containers", []):
            cname = c.get("name", "unnamed")
            csec = c.get("securityContext", {})
            if csec.get("privileged", False):
                errors.append(f"{cname}:privileged_forbidden")
            if csec.get("allowPrivilegeEscalation", True):
                errors.append(f"{cname}:privilege_escalation_allowed")
            if not csec.get("readOnlyRootFilesystem", False):
                errors.append(f"{cname}:writable_rootfs")
            drop = {str(x).upper() for x in csec.get("capabilities", {}).get("drop", [])}
            if "ALL" not in drop:
                errors.append(f"{cname}:capabilities_drop_all_missing")
            add_caps = {str(x).upper() for x in csec.get("capabilities", {}).get("add", [])}
            if add_caps - {"NET_BIND_SERVICE"}:
                errors.append(f"{cname}:disallowed_added_capabilities")
            if any(p.get("hostPort") for p in c.get("ports", [])):
                errors.append(f"{cname}:host_port_forbidden")
            res = c.get("resources", {})
            if not res.get("limits", {}).get("cpu") or not res.get("limits", {}).get("memory"):
                errors.append(f"{cname}:missing_resource_limits")
        return {"pod": pod.get("name", "unknown"), "compliant": not errors, "errors": errors}

    def detect_gateway_host_collisions(self, specs: list[TenantNamespaceSpec]) -> dict[str, Any]:
        owner_map: dict[str, list[str]] = {}
        for s in specs:
            for h in s.allowed_gateway_hosts:
                norm = h.strip().lower()
                owner_map.setdefault(norm, []).append(f"{s.tenant_id}/{s.name}")
        collisions = {h: owners for h, owners in owner_map.items() if len(set(owners)) > 1}
        return {"collision_free": not collisions, "collisions": collisions}


class SpiffeMtlsVerifier:
    def __init__(self, trusted_domain: str = "cluster.prod.laabe.internal", max_ttl_seconds: int = 86400) -> None:
        self.trusted_domain = trusted_domain
        self.max_ttl_seconds = max_ttl_seconds

    def parse_spiffe_id(self, uri: str) -> dict[str, str] | None:
        m = SPIFFE_RE.fullmatch(uri.strip())
        if not m:
            return None
        return {"trust_domain": m.group(1), "namespace": m.group(2), "service_account": m.group(3)}

    def verify_svid(
        self,
        *,
        spiffe_id: str,
        issued_at: int,
        expires_at: int,
        now_ts: int,
        expected_namespace: str | None = None,
        tls_version: str = "TLSv1.3",
    ) -> dict[str, Any]:
        errors: list[str] = []
        parsed = self.parse_spiffe_id(spiffe_id)
        if not parsed:
            errors.append("invalid_spiffe_uri")
        else:
            if parsed["trust_domain"] != self.trusted_domain:
                errors.append("untrusted_spiffe_domain")
            if expected_namespace is not None and parsed["namespace"] != expected_namespace:
                errors.append("namespace_mismatch")
        ttl = expires_at - issued_at
        if ttl <= 0:
            errors.append("invalid_ttl")
        elif ttl > self.max_ttl_seconds:
            errors.append("ttl_exceeds_policy")
        if now_ts < issued_at:
            errors.append("svid_not_yet_valid")
        if now_ts >= expires_at:
            errors.append("svid_expired")
        if tls_version not in ("TLSv1.3", "TLSv1.2"):
            errors.append("weak_tls_version")
        return {
            "valid": not errors,
            "errors": errors,
            "parsed": parsed,
            "remaining_seconds": max(0, expires_at - now_ts),
        }


class ZeroTrustAuditLedger:
    """Tamper-evident HMAC-SHA256 hash-chained decision ledger for zero-trust admission & flow decisions."""

    def __init__(self, secret_key: bytes) -> None:
        if len(secret_key) < 16:
            raise ValueError("secret_key must be at least 16 bytes")
        self._key = secret_key
        self._entries: list[dict[str, Any]] = []

    def append(self, event_type: str, tenant_id: str, verdict: str, details: dict[str, Any], timestamp: int) -> dict[str, Any]:
        prev_hash = self._entries[-1]["chain_hmac"] if self._entries else "0" * 64
        seq = len(self._entries) + 1
        payload = {
            "seq": seq,
            "timestamp": timestamp,
            "event_type": event_type,
            "tenant_id": tenant_id,
            "verdict": verdict,
            "details": details,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        mac = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
        record = dict(payload, chain_hmac=mac)
        self._entries.append(record)
        return record

    def entries(self) -> list[dict[str, Any]]:
        return [dict(e) for e in self._entries]

    def verify_chain(self) -> dict[str, Any]:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self._entries, 1):
            if rec.get("seq") != idx:
                return {"valid": False, "failed_seq": idx, "reason": "sequence_gap"}
            if rec.get("prev_hash") != expected_prev:
                return {"valid": False, "failed_seq": idx, "reason": "broken_prev_hash"}
            payload = {k: v for k, v in rec.items() if k != "chain_hmac"}
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            expected_mac = hmac.new(self._key, canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected_mac, str(rec.get("chain_hmac", ""))):
                return {"valid": False, "failed_seq": idx, "reason": "hmac_mismatch"}
            expected_prev = expected_mac
        return {"valid": True, "length": len(self._entries)}
