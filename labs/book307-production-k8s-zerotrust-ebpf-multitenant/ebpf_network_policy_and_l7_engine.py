#!/usr/bin/env python3
"""
Book307 (Lab #106): Deterministic eBPF Identity-Aware Network Policy, L7 HTTP/DNS Filter & Tetragon Runtime Engine.
Zero-dependency Python 3.11+ implementation modeling Cilium eBPF security identities, CIDR/IMDS blocks,
L3/L4/L7 policy evaluation, eBPF map pressure checks, and Tetragon syscall confinement.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

CLOUD_IMDS_CIDRS = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

RFC1918_CIDRS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


@dataclass(frozen=True)
class WorkloadEndpoint:
    pod_name: str
    namespace: str
    tenant_id: str
    labels: dict[str, str]
    ip: str
    spiffe_id: str = ""

    def security_identity(self) -> int:
        canonical = "|".join(
            [f"ns={self.namespace}", f"tenant={self.tenant_id}"]
            + [f"{k}={v}" for k, v in sorted(self.labels.items())]
        )
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return 10000 + (int(digest[:8], 16) % 55000)


@dataclass(frozen=True)
class L7HttpRule:
    methods: tuple[str, ...]
    path_regex: str
    required_headers: dict[str, str] = field(default_factory=dict)

    def matches(self, method: str, path: str, headers: dict[str, str] | None = None) -> bool:
        if method.upper() not in {m.upper() for m in self.methods}:
            return False
        if not re.fullmatch(self.path_regex, path):
            return False
        hdrs = {k.lower(): v for k, v in (headers or {}).items()}
        for rk, rv in self.required_headers.items():
            if hdrs.get(rk.lower()) != rv:
                return False
        return True


@dataclass(frozen=True)
class EbpfPolicyRule:
    name: str
    direction: str  # "ingress" or "egress"
    namespace: str
    endpoint_selector: dict[str, str]
    peer_namespace: str | None = None
    peer_labels: dict[str, str] = field(default_factory=dict)
    allowed_cidrs: tuple[str, ...] = ()
    denied_cidrs: tuple[str, ...] = ()
    allowed_fqdns: tuple[str, ...] = ()
    protocol: str = "TCP"
    ports: tuple[int, ...] = ()
    l7_http_rules: tuple[L7HttpRule, ...] = ()
    require_cross_tenant_explicit: bool = False


def labels_match(target: dict[str, str], selector: dict[str, str]) -> bool:
    for k, v in selector.items():
        if target.get(k) != v:
            return False
    return True


def is_cloud_imds_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in CLOUD_IMDS_CIDRS)


def is_rfc1918_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in RFC1918_CIDRS)


def fqdn_matches_pattern(fqdn: str, pattern: str) -> bool:
    host = fqdn.strip().rstrip(".").lower()
    pat = pattern.strip().rstrip(".").lower()
    if not host or not pat:
        return False
    if pat.startswith("*."):
        suffix = pat[1:]
        return host.endswith(suffix) and host.count(".") >= suffix.count(".")
    return host == pat


class EbpfPolicyEvaluator:
    def __init__(self, rules: list[EbpfPolicyRule] | None = None, block_imds: bool = True, default_deny: bool = True) -> None:
        self.rules: list[EbpfPolicyRule] = list(rules or [])
        self.block_imds = block_imds
        self.default_deny = default_deny

    def add_rule(self, rule: EbpfPolicyRule) -> None:
        self.rules.append(rule)

    def evaluate_flow(
        self,
        *,
        src: WorkloadEndpoint,
        dst: WorkloadEndpoint | None = None,
        dst_ip: str = "",
        dst_fqdn: str = "",
        protocol: str = "TCP",
        port: int = 443,
        http_method: str | None = None,
        http_path: str | None = None,
        http_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        target_ip = dst.ip if dst is not None else dst_ip
        if self.block_imds and target_ip and is_cloud_imds_ip(target_ip):
            return {
                "allowed": False,
                "verdict": "DENY",
                "reason": "cloud_imds_blocked",
                "src_identity": src.security_identity(),
                "dst_identity": dst.security_identity() if dst else 0,
            }

        egress_ok, egress_reason = self._check_egress(
            src=src,
            dst=dst,
            target_ip=target_ip,
            dst_fqdn=dst_fqdn,
            protocol=protocol,
            port=port,
            http_method=http_method,
            http_path=http_path,
            http_headers=http_headers,
        )
        if not egress_ok:
            return {
                "allowed": False,
                "verdict": "DENY",
                "reason": egress_reason,
                "src_identity": src.security_identity(),
                "dst_identity": dst.security_identity() if dst else 0,
            }

        if dst is not None:
            ingress_ok, ingress_reason = self._check_ingress(
                src=src,
                dst=dst,
                protocol=protocol,
                port=port,
                http_method=http_method,
                http_path=http_path,
                http_headers=http_headers,
            )
            if not ingress_ok:
                return {
                    "allowed": False,
                    "verdict": "DENY",
                    "reason": ingress_reason,
                    "src_identity": src.security_identity(),
                    "dst_identity": dst.security_identity(),
                }

        return {
            "allowed": True,
            "verdict": "ALLOW",
            "reason": "policy_matched",
            "src_identity": src.security_identity(),
            "dst_identity": dst.security_identity() if dst else 0,
        }

    def _check_egress(
        self,
        *,
        src: WorkloadEndpoint,
        dst: WorkloadEndpoint | None,
        target_ip: str,
        dst_fqdn: str,
        protocol: str,
        port: int,
        http_method: str | None,
        http_path: str | None,
        http_headers: dict[str, str] | None,
    ) -> tuple[bool, str]:
        applicable = [
            r for r in self.rules
            if r.direction == "egress" and r.namespace == src.namespace and labels_match(src.labels, r.endpoint_selector)
        ]
        if not applicable:
            return (False, "egress_default_deny") if self.default_deny else (True, "no_egress_policy")

        ip_obj = None
        if target_ip:
            try:
                ip_obj = ipaddress.ip_address(target_ip)
            except ValueError:
                return False, "invalid_target_ip"

        # Explicit deny takes precedence
        for r in applicable:
            if ip_obj is not None:
                for dcidr in r.denied_cidrs:
                    if ip_obj in ipaddress.ip_network(dcidr, strict=False):
                        return False, f"egress_explicit_deny:{r.name}"

        for r in applicable:
            if r.protocol.upper() != protocol.upper():
                continue
            if r.ports and port not in r.ports:
                continue

            peer_matched = False
            if dst is not None and (r.peer_namespace is not None or r.peer_labels):
                if dst.tenant_id != src.tenant_id and not r.require_cross_tenant_explicit:
                    continue
                ns_ok = r.peer_namespace is None or r.peer_namespace == dst.namespace
                lbl_ok = labels_match(dst.labels, r.peer_labels)
                if ns_ok and lbl_ok:
                    peer_matched = True
            if not peer_matched and r.allowed_fqdns and dst_fqdn:
                if any(fqdn_matches_pattern(dst_fqdn, pat) for pat in r.allowed_fqdns):
                    peer_matched = True
            if not peer_matched and r.allowed_cidrs and ip_obj is not None:
                if any(ip_obj in ipaddress.ip_network(ac, strict=False) for ac in r.allowed_cidrs):
                    peer_matched = True

            if not peer_matched:
                continue

            if r.l7_http_rules:
                if http_method is None or http_path is None:
                    return False, f"egress_l7_missing_http_context:{r.name}"
                if not any(lr.matches(http_method, http_path, http_headers) for lr in r.l7_http_rules):
                    continue
            return True, f"egress_allow:{r.name}"

        return False, "egress_no_matching_rule"

    def _check_ingress(
        self,
        *,
        src: WorkloadEndpoint,
        dst: WorkloadEndpoint,
        protocol: str,
        port: int,
        http_method: str | None,
        http_path: str | None,
        http_headers: dict[str, str] | None,
    ) -> tuple[bool, str]:
        applicable = [
            r for r in self.rules
            if r.direction == "ingress" and r.namespace == dst.namespace and labels_match(dst.labels, r.endpoint_selector)
        ]
        if not applicable:
            return (False, "ingress_default_deny") if self.default_deny else (True, "no_ingress_policy")

        for r in applicable:
            if r.protocol.upper() != protocol.upper():
                continue
            if r.ports and port not in r.ports:
                continue
            if src.tenant_id != dst.tenant_id and not r.require_cross_tenant_explicit:
                continue
            ns_ok = r.peer_namespace is None or r.peer_namespace == src.namespace
            lbl_ok = labels_match(src.labels, r.peer_labels)
            if not (ns_ok and lbl_ok):
                continue
            if r.l7_http_rules:
                if http_method is None or http_path is None:
                    return False, f"ingress_l7_missing_http_context:{r.name}"
                if not any(lr.matches(http_method, http_path, http_headers) for lr in r.l7_http_rules):
                    continue
            return True, f"ingress_allow:{r.name}"

        return False, "ingress_no_matching_rule"


class EbpfMapHealthMonitor:
    """Monitors Cilium eBPF conntrack, NAT, and policy map utilization to prevent silent drop outages."""

    def __init__(self, warn_ratio: float = 0.75, critical_ratio: float = 0.90) -> None:
        self.warn_ratio = warn_ratio
        self.critical_ratio = critical_ratio

    def evaluate_maps(self, map_stats: dict[str, tuple[int, int]]) -> dict[str, Any]:
        alerts: list[dict[str, Any]] = []
        status = "HEALTHY"
        for map_name, (used, capacity) in sorted(map_stats.items()):
            if capacity <= 0:
                alerts.append({"map": map_name, "level": "CRITICAL", "ratio": 1.0, "reason": "invalid_capacity"})
                status = "CRITICAL"
                continue
            ratio = round(used / capacity, 4)
            if ratio >= self.critical_ratio:
                alerts.append({"map": map_name, "level": "CRITICAL", "ratio": ratio, "used": used, "capacity": capacity})
                status = "CRITICAL"
            elif ratio >= self.warn_ratio:
                alerts.append({"map": map_name, "level": "WARN", "ratio": ratio, "used": used, "capacity": capacity})
                if status != "CRITICAL":
                    status = "WARN"
        return {"status": status, "alert_count": len(alerts), "alerts": alerts}


class TetragonRuntimeGuard:
    """Evaluates kernel syscall/process events against zero-trust eBPF TracingPolicy boundaries."""

    BLOCKED_BINARIES = frozenset({"/bin/nc", "/usr/bin/nc", "/usr/bin/curl", "/usr/bin/wget", "/sbin/iptables", "/usr/sbin/bpftool"})
    SENSITIVE_FILES = ("/etc/shadow", "/var/run/secrets/kubernetes.io/serviceaccount/token", "/proc/kcore", "/sys/fs/bpf")
    FORBIDDEN_CAPS = frozenset({"CAP_BPF", "CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_MODULE"})

    def inspect_event(self, event: dict[str, Any]) -> dict[str, Any]:
        violations: list[str] = []
        binary = str(event.get("binary", ""))
        path_accessed = str(event.get("file_path", ""))
        caps = {str(c).upper() for c in event.get("capabilities", [])}
        uid = int(event.get("uid", 65532))
        syscall = str(event.get("syscall", "")).lower()

        if binary in self.BLOCKED_BINARIES:
            violations.append(f"blocked_binary:{binary}")
        if any(path_accessed.startswith(sf) for sf in self.SENSITIVE_FILES):
            violations.append(f"sensitive_file_access:{path_accessed}")
        bad_caps = sorted(caps & self.FORBIDDEN_CAPS)
        if bad_caps:
            violations.append(f"forbidden_capabilities:{','.join(bad_caps)}")
        if uid == 0 and event.get("tenant_workload", True):
            violations.append("tenant_root_uid_execution")
        if syscall in ("bpf", "ptrace", "init_module", "mount", "setns") and event.get("tenant_workload", True):
            violations.append(f"forbidden_syscall:{syscall}")

        action = "SIGKILL" if violations else "ALLOW"
        return {"allowed": not violations, "action": action, "violations": violations}
