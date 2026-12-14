#!/usr/bin/env python3
"""
Book304 Companion Module 2 -- Rootless User-Namespace Validator, Distroless Image Surface Analyzer,
Seccomp/Capability Enforcer & OCI Image Digest Pin Verifier.
Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import re
from typing import Any


class RootlessUserNamespaceValidator:
    """Validate rootless container daemon user-namespace subuid/subgid mappings and socket safety."""

    MIN_HOST_SUBUID = 100000
    MIN_RANGE_LENGTH = 65536

    def validate_mapping(
        self,
        *,
        daemon_uid: int,
        container_uid: int,
        host_subuid_start: int,
        range_length: int,
        mounted_paths: list[str] | None = None,
    ) -> dict[str, Any]:
        violations: list[str] = []
        if daemon_uid == 0:
            violations.append("rootful_daemon_uid_zero")
        if container_uid == 0 or container_uid < 10000:
            violations.append("container_uid_privileged_or_low")
        if host_subuid_start < self.MIN_HOST_SUBUID:
            violations.append("host_subuid_below_100000")
        if range_length < self.MIN_RANGE_LENGTH:
            violations.append("subuid_range_too_small")
        if container_uid >= range_length:
            violations.append("container_uid_outside_subuid_range")

        for mp in mounted_paths or []:
            low = mp.lower()
            if "docker.sock" in low or "containerd.sock" in low or low in ("/", "/etc", "/proc", "/sys"):
                violations.append(f"dangerous_host_mount:{mp}")

        mapped_host_uid = host_subuid_start + container_uid if not violations else -1
        return {
            "valid": len(violations) == 0,
            "mapped_host_uid": mapped_host_uid,
            "violations": violations,
        }

    def check_range_overlap(self, ranges: list[tuple[str, int, int]]) -> dict[str, Any]:
        """Verify multi-tenant rootless subuid ranges do not overlap."""
        intervals = sorted((start, start + length - 1, name) for name, start, length in ranges)
        overlaps: list[tuple[str, str]] = []
        for idx in range(len(intervals) - 1):
            s1, e1, n1 = intervals[idx]
            s2, e2, n2 = intervals[idx + 1]
            _ = (s1, e2)
            if e1 >= s2:
                overlaps.append((n1, n2))
        return {"disjoint": len(overlaps) == 0, "overlaps": overlaps}


class DistrolessImageSurfaceAnalyzer:
    """Analyze final OCI image filesystem entries to enforce distroless attack-surface invariants."""

    FORBIDDEN_BINARIES = {
        "/bin/sh",
        "/bin/bash",
        "/bin/dash",
        "/bin/ash",
        "/usr/bin/apt",
        "/usr/bin/apt-get",
        "/sbin/apk",
        "/usr/bin/yum",
        "/usr/bin/dnf",
        "/usr/bin/curl",
        "/usr/bin/wget",
        "/usr/bin/nc",
        "/usr/bin/ssh",
        "/usr/bin/sudo",
        "/bin/su",
    }

    def __init__(self, max_size_mb: float = 80.0, max_layers: int = 8) -> None:
        self.max_size_mb = max_size_mb
        self.max_layers = max_layers

    def analyze(
        self,
        *,
        files: list[dict[str, Any]],
        image_size_mb: float,
        layer_count: int,
    ) -> dict[str, Any]:
        forbidden_found: list[str] = []
        suid_found: list[str] = []
        world_writable: list[str] = []

        for entry in files:
            path = str(entry.get("path", ""))
            mode = int(entry.get("mode", 0o644))
            if path in self.FORBIDDEN_BINARIES:
                forbidden_found.append(path)
            if mode & 0o6000:
                suid_found.append(path)
            if (mode & 0o002) and not path.startswith("/tmp"):
                world_writable.append(path)

        size_exceeded = image_size_mb > self.max_size_mb
        layers_exceeded = layer_count > self.max_layers
        passed = not (forbidden_found or suid_found or world_writable or size_exceeded or layers_exceeded)
        return {
            "distroless_clean": passed,
            "forbidden_binaries": sorted(forbidden_found),
            "suid_sgid_files": sorted(suid_found),
            "world_writable_files": sorted(world_writable),
            "size_exceeded": size_exceeded,
            "layers_exceeded": layers_exceeded,
        }


class SeccompAndCapabilityEnforcer:
    """Validate runtime capabilities, Seccomp syscall filtering, read-only rootfs & tmpfs flags."""

    DANGEROUS_SYSCALLS = {"ptrace", "mount", "umount2", "bpf", "kexec_load", "unshare", "setns", "reboot", "init_module"}
    ALLOWED_EXTRA_CAPS = {"NET_BIND_SERVICE"}

    def evaluate_runtime_spec(self, spec: dict[str, Any]) -> dict[str, Any]:
        reasons: list[str] = []
        if spec.get("privileged", False):
            reasons.append("privileged_mode_enabled")
        if spec.get("allow_privilege_escalation", True):
            reasons.append("privilege_escalation_allowed")
        if not spec.get("read_only_root_filesystem", False):
            reasons.append("writable_root_filesystem")

        drop_caps = set(spec.get("capabilities_drop", []))
        add_caps = set(spec.get("capabilities_add", []))
        if "ALL" not in drop_caps:
            reasons.append("missing_drop_all_capabilities")
        bad_caps = add_caps - self.ALLOWED_EXTRA_CAPS
        if bad_caps:
            reasons.append(f"disallowed_capabilities:{','.join(sorted(bad_caps))}")

        seccomp = spec.get("seccomp", {})
        default_action = seccomp.get("default_action", "")
        allowed_syscalls = set(seccomp.get("allowed_syscalls", []))
        if default_action != "SCMP_ACT_ERRNO":
            reasons.append("seccomp_not_default_deny")
        leaked_syscalls = allowed_syscalls & self.DANGEROUS_SYSCALLS
        if leaked_syscalls:
            reasons.append(f"dangerous_syscalls_permitted:{','.join(sorted(leaked_syscalls))}")

        for mount in spec.get("tmpfs_mounts", []):
            opts = set(mount.get("options", []))
            if not {"noexec", "nosuid", "nodev"}.issubset(opts):
                reasons.append(f"unsafe_tmpfs_options:{mount.get('target', 'unknown')}")

        return {"compliant": len(reasons) == 0, "reasons": reasons}


class OCIImageDigestPinVerifier:
    """Verify immutable OCI image @sha256 digests and allowlisted registries."""

    REF_RE = re.compile(r"^([a-z0-9.-]+(?::\d+)?)/([a-z0-9._/-]+)@sha256:([0-9a-f]{64})$")

    def __init__(self, allowed_registries: set[str]) -> None:
        self.allowed_registries = {r.lower() for r in allowed_registries}

    def verify_reference(self, image_ref: str) -> dict[str, Any]:
        m = self.REF_RE.match(image_ref.strip())
        if not m:
            return {"valid": False, "reason": "missing_or_invalid_sha256_digest_pin"}
        registry, repo, digest = m.group(1).lower(), m.group(2), m.group(3)
        if registry not in self.allowed_registries:
            return {"valid": False, "reason": f"registry_not_allowlisted:{registry}"}
        return {"valid": True, "registry": registry, "repository": repo, "digest": f"sha256:{digest}"}
