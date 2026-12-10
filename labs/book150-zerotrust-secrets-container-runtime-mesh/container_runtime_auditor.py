#!/usr/bin/env python3
"""
Book150 Zero-Dependency Container Runtime & Dockerfile Hardening Auditor (150th Edition)
Aligned with LS-77 & tool_142 — Container Runtime & Supply-Chain Hardening.

Pure Python 3.11+ standard library only. No third-party packages.
Run with: PYTHONDONTWRITEBYTECODE=1 python3 -B container_runtime_auditor.py <path> [--json]
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
from typing import Any


SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "RUNTIME-001": {
        "title": "Dockerfile Missing Non-Root USER or Final Stage Runs as Root",
        "severity": "HIGH",
        "cwe": "CWE-250",
        "security_severity": "8.4",
        "remediation": "Add a non-root USER (e.g., USER 65532:65532 or USER nonroot) in the final Dockerfile stage.",
    },
    "RUNTIME-002": {
        "title": "Mutable Base Image Tag (:latest, Untagged, or Missing @sha256 Digest)",
        "severity": "HIGH",
        "cwe": "CWE-829",
        "security_severity": "7.9",
        "remediation": "Pin every external FROM base image to an immutable @sha256:<64-hex> digest.",
    },
    "RUNTIME-003": {
        "title": "Dockerfile ADD Instruction Used for Remote URL or Unverified Archive",
        "severity": "HIGH",
        "cwe": "CWE-494",
        "security_severity": "7.6",
        "remediation": "Replace ADD with COPY for local files, or fetch remote artifacts with curl + explicit SHA-256 verification.",
    },
    "RUNTIME-004": {
        "title": "Plaintext Secret or Credential Embedded in Dockerfile ENV/ARG",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "security_severity": "9.4",
        "remediation": "Never bake secrets into ENV/ARG layers; use BuildKit --mount=type=secret during builds and Vault/CSI at runtime.",
    },
    "RUNTIME-005": {
        "title": "Unverified Pipe-to-Shell (curl/wget | sh) or sudo Usage in Dockerfile RUN",
        "severity": "CRITICAL",
        "cwe": "CWE-494",
        "security_severity": "9.1",
        "remediation": "Download scripts to disk, verify cryptographic SHA-256/Cosign signatures before executing, and remove sudo from images.",
    },
    "RUNTIME-006": {
        "title": "Build Toolchain Retained in Single-Stage Final Runtime Image",
        "severity": "MEDIUM",
        "cwe": "CWE-1104",
        "security_severity": "5.8",
        "remediation": "Adopt a multi-stage Dockerfile: compile in a builder stage and COPY only minimal binaries into a distroless/slim final stage.",
    },
    "RUNTIME-007": {
        "title": "Package Manager Cache Not Cleaned or Missing Hardening Flags",
        "severity": "MEDIUM",
        "cwe": "CWE-459",
        "security_severity": "5.2",
        "remediation": "Use apt-get install --no-install-recommends && rm -rf /var/lib/apt/lists/* or pip install --no-cache-dir.",
    },
    "RUNTIME-008": {
        "title": "Missing or Disabled HEALTHCHECK Instruction in Final Stage",
        "severity": "LOW",
        "cwe": "CWE-693",
        "security_severity": "3.5",
        "remediation": "Define a deterministic HEALTHCHECK instruction in the final Dockerfile stage (or verify Kubernetes liveness/readiness probes).",
    },
    "RUNTIME-009": {
        "title": "Dangerous Exposed Admin Port or World-Writable/SUID Permissions in Image",
        "severity": "HIGH",
        "cwe": "CWE-732",
        "security_severity": "8.0",
        "remediation": "Do not EXPOSE ports 22/23/2375/3389 and eliminate chmod 777, a+rwx, or SUID/SGID permission bits.",
    },
    "RUNTIME-010": {
        "title": "Sensitive Local Files Copied into Image Layer (.env, .git, Private Keys)",
        "severity": "MEDIUM",
        "cwe": "CWE-200",
        "security_severity": "6.7",
        "remediation": "Copy explicit application directories only and exclude .env, .git, and *.pem via .dockerignore.",
    },
    "RUNTIME-011": {
        "title": "Privileged Container Execution Enabled (privileged: true)",
        "severity": "CRITICAL",
        "cwe": "CWE-250",
        "security_severity": "9.8",
        "remediation": "Set securityContext.privileged: false and remove privileged container mode completely.",
    },
    "RUNTIME-012": {
        "title": "Container Allows Privilege Escalation (allowPrivilegeEscalation != false)",
        "severity": "HIGH",
        "cwe": "CWE-269",
        "security_severity": "8.5",
        "remediation": "Explicitly set securityContext.allowPrivilegeEscalation: false on every container and initContainer.",
    },
    "RUNTIME-013": {
        "title": "Mutable Container Root Filesystem (readOnlyRootFilesystem != true)",
        "severity": "HIGH",
        "cwe": "CWE-732",
        "security_severity": "7.8",
        "remediation": "Set securityContext.readOnlyRootFilesystem: true and mount bounded emptyDir volumes for /tmp or writable scratch paths.",
    },
    "RUNTIME-014": {
        "title": "Linux Capabilities Not Dropped (ALL) or Dangerous Capabilities Added",
        "severity": "HIGH",
        "cwe": "CWE-250",
        "security_severity": "8.6",
        "remediation": "Set securityContext.capabilities.drop: ['ALL'] and never add SYS_ADMIN, NET_ADMIN, SYS_PTRACE, SYS_MODULE, DAC_OVERRIDE, or NET_RAW.",
    },
    "RUNTIME-015": {
        "title": "Host Namespace Shared with Container (hostNetwork, hostPID, or hostIPC)",
        "severity": "CRITICAL",
        "cwe": "CWE-668",
        "security_severity": "9.4",
        "remediation": "Disable hostNetwork, hostPID, and hostIPC on workload pod specs to enforce kernel namespace isolation.",
    },
    "RUNTIME-016": {
        "title": "Sensitive Host Filesystem Mounted via hostPath Volume",
        "severity": "CRITICAL",
        "cwe": "CWE-668",
        "security_severity": "9.6",
        "remediation": "Eliminate hostPath mounts (especially /, /etc, /var/run/docker.sock, /run/containerd, /proc, /sys) in favor of CSI volumes.",
    },
    "RUNTIME-017": {
        "title": "Missing or Unconfined Seccomp-BPF Profile",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "security_severity": "7.9",
        "remediation": "Enforce seccompProfile.type: RuntimeDefault (or a vetted Localhost profile) at pod or container securityContext.",
    },
    "RUNTIME-018": {
        "title": "Unconfined AppArmor Profile or Super-Privileged SELinux Type",
        "severity": "MEDIUM",
        "cwe": "CWE-693",
        "security_severity": "6.5",
        "remediation": "Use appArmorProfile.type: RuntimeDefault or Localhost (never Unconfined) and avoid spc_t SELinux contexts.",
    },
    "RUNTIME-019": {
        "title": "Workload Missing runAsNonRoot: true or Configured with runAsUser: 0",
        "severity": "HIGH",
        "cwe": "CWE-250",
        "security_severity": "8.2",
        "remediation": "Set runAsNonRoot: true and a high non-zero runAsUser/runAsGroup (e.g., 10001 or 65532) in securityContext.",
    },
    "RUNTIME-020": {
        "title": "Default ServiceAccount Token Automounted or Missing Resource Limits",
        "severity": "MEDIUM",
        "cwe": "CWE-770",
        "security_severity": "6.1",
        "remediation": "Set automountServiceAccountToken: false unless K8s API access is required, and declare explicit CPU/memory limits.",
    },
}

DANGEROUS_CAPABILITIES = {
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "NET_RAW",
    "SYS_RAWIO",
    "SYS_CHROOT",
    "SETUID",
    "SETGID",
    "BPF",
    "PERFMON",
}

SENSITIVE_HOST_PATHS = (
    "/",
    "/etc",
    "/root",
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd",
    "/var/run/crio",
    "/proc",
    "/sys",
    "/dev",
    "/var/log",
    "/var/lib/kubelet",
)

DANGEROUS_PORTS = {"22", "23", "2375", "2376", "3389", "5900"}
BUILD_TOOLCHAINS = ("gcc", "g++", "make", "build-essential", "cargo", "rustc", "maven", "mvn", "gradle", "cmake")


@dataclasses.dataclass(frozen=True)
class RuntimeFinding:
    rule_id: str
    severity: str
    title: str
    file_path: str
    line: int
    message: str
    remediation: str
    cwe: str = ""
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _make_finding(rule_id: str, file_path: str, line: int, message: str, evidence: str = "") -> RuntimeFinding:
    meta = RULE_CATALOG[rule_id]
    return RuntimeFinding(
        rule_id=rule_id,
        severity=meta["severity"],
        title=meta["title"],
        file_path=file_path,
        line=max(1, line),
        message=message,
        remediation=meta["remediation"],
        cwe=meta["cwe"],
        evidence=evidence[:160],
    )


def _join_dockerfile_continuations(content: str) -> list[tuple[int, str]]:
    """Collapse backslash-continued Dockerfile instructions while keeping the starting line number."""
    raw_lines = content.splitlines()
    logical: list[tuple[int, str]] = []
    i = 0
    while i < len(raw_lines):
        line = raw_lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        start_line = i + 1
        buf = stripped
        while buf.endswith("\\") and i + 1 < len(raw_lines):
            buf = buf[:-1].rstrip() + " " + raw_lines[i + 1].strip()
            i += 1
        logical.append((start_line, buf))
        i += 1
    return logical


def audit_dockerfile(content: str, file_path: str = "Dockerfile") -> list[RuntimeFinding]:
    """Audit a Dockerfile for build-time and runtime hardening violations (RUNTIME-001..010)."""
    findings: list[RuntimeFinding] = []
    instructions = _join_dockerfile_continuations(content)
    if not instructions:
        return findings

    # Group into stages separated by FROM
    stages: list[dict[str, Any]] = []
    defined_aliases: set[str] = set()
    current_stage: dict[str, Any] | None = None

    for line_no, stmt in instructions:
        parts = stmt.split(None, 1)
        if not parts:
            continue
        cmd = parts[0].upper()
        rest = parts[1].strip() if len(parts) > 1 else ""

        if cmd == "FROM":
            # Parse optional --platform=... and optional AS alias
            tokens = rest.split()
            filtered = [t for t in tokens if not t.startswith("--")]
            image_ref = filtered[0] if filtered else ""
            alias = ""
            for idx_t, tok in enumerate(filtered):
                if tok.upper() == "AS" and idx_t + 1 < len(filtered):
                    alias = filtered[idx_t + 1].lower()
                    break
            current_stage = {
                "line": line_no,
                "image": image_ref,
                "alias": alias,
                "instructions": [],
            }
            stages.append(current_stage)

            # RUNTIME-002: Check digest pinning (skip scratch & previously defined stage alias)
            img_low = image_ref.lower()
            if img_low != "scratch" and img_low not in defined_aliases and not image_ref.startswith("$"):
                has_digest = bool(re.search(r"@sha256:[0-9a-f]{64}$", img_low))
                is_latest = img_low.endswith(":latest") or (":" not in img_low.split("/")[-1] and "@" not in img_low)
                if is_latest or not has_digest:
                    findings.append(
                        _make_finding(
                            "RUNTIME-002",
                            file_path,
                            line_no,
                            f"Base image '{image_ref}' is not pinned to an immutable @sha256 digest.",
                            evidence=f"FROM {image_ref}",
                        )
                    )
            if alias:
                defined_aliases.add(alias)
        else:
            if current_stage is not None:
                current_stage["instructions"].append((line_no, cmd, rest))

    if not stages:
        return findings

    # Inspect all stages for universal rules (RUNTIME-003, 004, 005, 007, 009, 010)
    secret_env_re = re.compile(
        r"(?i)\b([A-Za-z0-9_]*(?:password|passwd|secret|api[_-]?key|token|private[_-]?key|aws_secret_access_key|db_pass)[A-Za-z0-9_]*)\b\s*(?:=|\s+)\s*(\S+)"
    )
    for st_idx, stage in enumerate(stages):
        is_final = st_idx == len(stages) - 1
        for line_no, cmd, rest in stage["instructions"]:
            # RUNTIME-003: ADD with remote URL or unverified archive
            if cmd == "ADD":
                if re.search(r"https?://|ftp://", rest, re.IGNORECASE) or not rest.startswith("--checksum="):
                    if re.search(r"https?://|ftp://|\.(tar|tgz|tar\.gz|bz2|xz)\b", rest, re.IGNORECASE):
                        findings.append(
                            _make_finding(
                                "RUNTIME-003",
                                file_path,
                                line_no,
                                f"Dockerfile uses ADD '{rest[:80]}'; prefer COPY or checksum-verified curl downloads.",
                                evidence=f"ADD {rest[:80]}",
                            )
                        )

            # RUNTIME-004: Plaintext secrets in ENV or ARG
            if cmd in {"ENV", "ARG"}:
                m_sec = secret_env_re.search(rest)
                if m_sec:
                    val = m_sec.group(2).strip('"').strip("'")
                    if val and not val.startswith("$") and val.lower() not in {"", "true", "false", "none", "null"}:
                        findings.append(
                            _make_finding(
                                "RUNTIME-004",
                                file_path,
                                line_no,
                                f"Dockerfile {cmd} embeds secret-bearing variable '{m_sec.group(1)}' directly in image metadata/layers.",
                                evidence=f"{cmd} {m_sec.group(1)}=<redacted>",
                            )
                        )

            # RUNTIME-005: curl/wget | sh/bash or sudo inside RUN
            if cmd == "RUN":
                if re.search(r"\b(curl|wget)\b[^|]*\|\s*(ba|z|a|da)?sh\b", rest, re.IGNORECASE):
                    findings.append(
                        _make_finding(
                            "RUNTIME-005",
                            file_path,
                            line_no,
                            "Dockerfile RUN executes remote script directly via pipe-to-shell without integrity verification.",
                            evidence=rest[:100],
                        )
                    )
                if re.search(r"(?:^|[;&|]\s*)sudo\s+", rest):
                    findings.append(
                        _make_finding(
                            "RUNTIME-005",
                            file_path,
                            line_no,
                            "Dockerfile RUN invokes 'sudo'; container build steps should drop privileges cleanly via USER.",
                            evidence=rest[:100],
                        )
                    )

                # RUNTIME-007: apt-get / pip cache hygiene
                if re.search(r"\bapt-get\s+install\b", rest):
                    if "--no-install-recommends" not in rest or "rm -rf /var/lib/apt/lists" not in rest:
                        findings.append(
                            _make_finding(
                                "RUNTIME-007",
                                file_path,
                                line_no,
                                "apt-get install lacks '--no-install-recommends' or '/var/lib/apt/lists/*' cleanup.",
                                evidence=rest[:100],
                            )
                        )
                if re.search(r"\bpip3?\s+install\b", rest) and "--no-cache-dir" not in rest:
                    findings.append(
                        _make_finding(
                            "RUNTIME-007",
                            file_path,
                            line_no,
                            "pip install lacks '--no-cache-dir', bloating image layers with cached archives.",
                            evidence=rest[:100],
                        )
                    )

                # RUNTIME-009: chmod 777 / a+rwx / SUID
                if re.search(r"\bchmod\b[^\n;&|]*(?:0?777|a\+rwx|[246]7\d\d|[ug]\+s)", rest):
                    findings.append(
                        _make_finding(
                            "RUNTIME-009",
                            file_path,
                            line_no,
                            "Dockerfile RUN sets world-writable (777/a+rwx) or SUID/SGID permission bits.",
                            evidence=rest[:100],
                        )
                    )

                # RUNTIME-006: build toolchain installed in single-stage final image
                if is_final and len(stages) == 1:
                    found_tools = [t for t in BUILD_TOOLCHAINS if re.search(rf"\b{re.escape(t)}\b", rest)]
                    if found_tools:
                        findings.append(
                            _make_finding(
                                "RUNTIME-006",
                                file_path,
                                line_no,
                                f"Single-stage Dockerfile installs build toolchain ({', '.join(found_tools)}) in final runtime image.",
                                evidence=rest[:100],
                            )
                        )

            # RUNTIME-009: Dangerous EXPOSE ports
            if cmd == "EXPOSE":
                ports = re.findall(r"\b(\d+)(?:/(?:tcp|udp))?\b", rest)
                bad_ports = [p for p in ports if p in DANGEROUS_PORTS]
                if bad_ports:
                    findings.append(
                        _make_finding(
                            "RUNTIME-009",
                            file_path,
                            line_no,
                            f"Dockerfile exposes dangerous administrative port(s): {', '.join(bad_ports)}.",
                            evidence=f"EXPOSE {rest}",
                        )
                    )

            # RUNTIME-010: Copying sensitive local paths
            if cmd == "COPY":
                if re.search(r"(?:^|\s)(?:\.env(?:\.\w+)?|\.git/?|id_rsa|[^/\s]+\.pem|[^/\s]+\.key)(?:\s|$)", rest):
                    findings.append(
                        _make_finding(
                            "RUNTIME-010",
                            file_path,
                            line_no,
                            f"Dockerfile COPY transfers sensitive file pattern into image layer: '{rest[:80]}'.",
                            evidence=f"COPY {rest[:80]}",
                        )
                    )

    # Final stage specific checks: RUNTIME-001 (USER) and RUNTIME-008 (HEALTHCHECK)
    final_stage = stages[-1]
    final_users = [(ln, r) for ln, c, r in final_stage["instructions"] if c == "USER"]
    final_img_low = final_stage["image"].lower()
    is_distroless_nonroot = "nonroot" in final_img_low
    if not final_users:
        if not is_distroless_nonroot:
            findings.append(
                _make_finding(
                    "RUNTIME-001",
                    file_path,
                    final_stage["line"],
                    "Final Dockerfile stage omits USER instruction and defaults to root (UID 0).",
                    evidence=f"FROM {final_stage['image']}",
                )
            )
    else:
        last_user_line, last_user_val = final_users[-1]
        user_part = last_user_val.split(":")[0].strip().lower()
        if user_part in {"root", "0"}:
            findings.append(
                _make_finding(
                    "RUNTIME-001",
                    file_path,
                    last_user_line,
                    f"Final Dockerfile stage runs as privileged user '{last_user_val}'.",
                    evidence=f"USER {last_user_val}",
                )
            )

    healthchecks = [(ln, r) for ln, c, r in final_stage["instructions"] if c == "HEALTHCHECK"]
    if not healthchecks:
        findings.append(
            _make_finding(
                "RUNTIME-008",
                file_path,
                final_stage["line"],
                "Final Dockerfile stage lacks a HEALTHCHECK instruction.",
                evidence=f"FROM {final_stage['image']}",
            )
        )
    elif healthchecks[-1][1].strip().upper() == "NONE":
        findings.append(
            _make_finding(
                "RUNTIME-008",
                file_path,
                healthchecks[-1][0],
                "Final Dockerfile stage explicitly disables health monitoring with HEALTHCHECK NONE.",
                evidence="HEALTHCHECK NONE",
            )
        )

    return findings


def _split_yaml_docs(content: str) -> list[tuple[int, str]]:
    docs: list[tuple[int, str]] = []
    cur: list[str] = []
    start = 1
    for idx, line in enumerate(content.splitlines(), start=1):
        if re.match(r"^\s*---\s*$", line):
            if cur and any(l.strip() and not l.strip().startswith("#") for l in cur):
                docs.append((start, "\n".join(cur)))
            cur = []
            start = idx + 1
        else:
            cur.append(line)
    if cur and any(l.strip() and not l.strip().startswith("#") for l in cur):
        docs.append((start, "\n".join(cur)))
    return docs


def _extract_containers_blocks(doc: str, doc_start: int) -> list[dict[str, Any]]:
    """Extract container/initContainer YAML sections deterministically by indentation."""
    lines = doc.splitlines()
    containers: list[dict[str, Any]] = []
    i = 0
    while i < len(lines):
        m = re.match(r"^(\s*)(containers|initContainers|ephemeralContainers)\s*:\s*$", lines[i])
        if not m:
            i += 1
            continue
        list_indent = len(m.group(1))
        i += 1
        cur_item_lines: list[str] = []
        cur_item_start = doc_start + i
        item_indent: int | None = None
        while i < len(lines):
            ln = lines[i]
            stripped = ln.strip()
            if not stripped or stripped.startswith("#"):
                if cur_item_lines:
                    cur_item_lines.append(ln)
                i += 1
                continue
            indent = len(ln) - len(ln.lstrip())
            if indent <= list_indent and not stripped.startswith("-"):
                break
            if stripped.startswith("- ") or stripped == "-":
                if item_indent is None:
                    item_indent = indent
                if indent == item_indent:
                    if cur_item_lines:
                        containers.append({"start": cur_item_start, "text": "\n".join(cur_item_lines)})
                    cur_item_lines = [ln]
                    cur_item_start = doc_start + i
                    i += 1
                    continue
            if item_indent is not None and indent < item_indent:
                break
            cur_item_lines.append(ln)
            i += 1
        if cur_item_lines:
            containers.append({"start": cur_item_start, "text": "\n".join(cur_item_lines)})
    return containers


def audit_k8s_pod_runtime(content: str, file_path: str = "workload.yaml") -> list[RuntimeFinding]:
    """Audit Kubernetes Pod/Deployment/StatefulSet/DaemonSet/Job/CronJob runtime securityContext (RUNTIME-011..020)."""
    findings: list[RuntimeFinding] = []
    workload_kinds = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}

    for doc_start, doc in _split_yaml_docs(content):
        kind_m = re.search(r"^\s*kind\s*:\s*([A-Za-z0-9_-]+)", doc, re.MULTILINE)
        if not kind_m or kind_m.group(1) not in workload_kinds:
            continue

        # RUNTIME-015: Host namespaces
        for ns_key in ("hostNetwork", "hostPID", "hostIPC"):
            m_ns = re.search(rf"^\s*{ns_key}\s*:\s*true\b", doc, re.MULTILINE | re.IGNORECASE)
            if m_ns:
                ln = doc_start + doc[: m_ns.start()].count("\n")
                findings.append(
                    _make_finding(
                        "RUNTIME-015",
                        file_path,
                        ln,
                        f"Workload enables {ns_key}: true, breaking kernel namespace isolation with host node.",
                        evidence=m_ns.group(0).strip(),
                    )
                )

        # RUNTIME-016: Sensitive hostPath mounts
        for m_hp in re.finditer(r"^\s*hostPath\s*:\s*\n(?:\s+#.*\n)*\s*path\s*:\s*['\"]?([^\s'\"]+)", doc, re.MULTILINE):
            hp = m_hp.group(1).strip()
            ln = doc_start + doc[: m_hp.start()].count("\n")
            is_sensitive = hp in SENSITIVE_HOST_PATHS or any(hp.startswith(p + "/") for p in SENSITIVE_HOST_PATHS if p != "/")
            if is_sensitive or hp.startswith("/"):
                findings.append(
                    _make_finding(
                        "RUNTIME-016",
                        file_path,
                        ln,
                        f"Workload mounts host filesystem via hostPath '{hp}', creating container breakout vector.",
                        evidence=f"hostPath.path: {hp}",
                    )
                )

        # RUNTIME-018: Unconfined AppArmor or spc_t SELinux at pod or annotation level
        for m_aa in re.finditer(
            r"(?:apparmor\.security\.beta\.kubernetes\.io/[^\s:]+\s*:\s*['\"]?unconfined['\"]?|appArmorProfile\s*:\s*\n\s*type\s*:\s*Unconfined)",
            doc,
            re.IGNORECASE,
        ):
            ln = doc_start + doc[: m_aa.start()].count("\n")
            findings.append(
                _make_finding(
                    "RUNTIME-018",
                    file_path,
                    ln,
                    "Workload configures Unconfined AppArmor profile, disabling MAC confinement.",
                    evidence=m_aa.group(0).strip()[:100],
                )
            )
        m_sel = re.search(r"^\s*type\s*:\s*spc_t\b", doc, re.MULTILINE)
        if m_sel:
            ln = doc_start + doc[: m_sel.start()].count("\n")
            findings.append(
                _make_finding(
                    "RUNTIME-018",
                    file_path,
                    ln,
                    "Workload sets super-privileged SELinux type 'spc_t'.",
                    evidence="seLinuxOptions.type: spc_t",
                )
            )

        # Pod-level defaults
        pod_has_seccomp_safe = bool(
            re.search(r"seccompProfile\s*:\s*\n(?:\s+#.*\n)*\s*type\s*:\s*(RuntimeDefault|Localhost)\b", doc)
        )
        pod_has_seccomp_unconfined = bool(
            re.search(r"seccompProfile\s*:\s*\n(?:\s+#.*\n)*\s*type\s*:\s*Unconfined\b", doc)
        )
        pod_has_nonroot = bool(re.search(r"^\s*runAsNonRoot\s*:\s*true\b", doc, re.MULTILINE))
        pod_automount_false = bool(re.search(r"^\s*automountServiceAccountToken\s*:\s*false\b", doc, re.MULTILINE))

        # RUNTIME-017: Unconfined seccomp explicitly set
        if pod_has_seccomp_unconfined:
            m_u = re.search(r"seccompProfile\s*:\s*\n(?:\s+#.*\n)*\s*type\s*:\s*Unconfined\b", doc)
            ln = doc_start + (doc[: m_u.start()].count("\n") if m_u else 0)
            findings.append(
                _make_finding(
                    "RUNTIME-017",
                    file_path,
                    ln,
                    "Workload explicitly sets seccompProfile.type: Unconfined, disabling syscall filtering.",
                    evidence="seccompProfile.type: Unconfined",
                )
            )
        elif not pod_has_seccomp_safe:
            findings.append(
                _make_finding(
                    "RUNTIME-017",
                    file_path,
                    doc_start,
                    "Workload omits seccompProfile (require RuntimeDefault or Localhost).",
                    evidence="missing seccompProfile",
                )
            )

        # RUNTIME-020: automountServiceAccountToken check
        if not pod_automount_false:
            findings.append(
                _make_finding(
                    "RUNTIME-020",
                    file_path,
                    doc_start,
                    "Workload does not set automountServiceAccountToken: false, exposing K8s API bearer token by default.",
                    evidence="missing automountServiceAccountToken: false",
                )
            )

        # Per-container checks
        containers = _extract_containers_blocks(doc, doc_start)
        for c in containers:
            ctext = c["text"]
            cline = c["start"]
            cname_m = re.search(r"name\s*:\s*([A-Za-z0-9_.-]+)", ctext)
            cname = cname_m.group(1) if cname_m else "container"

            # RUNTIME-011: privileged: true
            m_priv = re.search(r"^\s*privileged\s*:\s*true\b", ctext, re.MULTILINE | re.IGNORECASE)
            if m_priv:
                ln = cline + ctext[: m_priv.start()].count("\n")
                findings.append(
                    _make_finding(
                        "RUNTIME-011",
                        file_path,
                        ln,
                        f"Container '{cname}' sets privileged: true, granting host-root kernel capabilities.",
                        evidence=f"container={cname} privileged: true",
                    )
                )

            # RUNTIME-012: allowPrivilegeEscalation != false
            if not re.search(r"^\s*allowPrivilegeEscalation\s*:\s*false\b", ctext, re.MULTILINE | re.IGNORECASE):
                findings.append(
                    _make_finding(
                        "RUNTIME-012",
                        file_path,
                        cline,
                        f"Container '{cname}' does not set allowPrivilegeEscalation: false.",
                        evidence=f"container={cname} allowPrivilegeEscalation missing/true",
                    )
                )

            # RUNTIME-013: readOnlyRootFilesystem != true
            if not re.search(r"^\s*readOnlyRootFilesystem\s*:\s*true\b", ctext, re.MULTILINE | re.IGNORECASE):
                findings.append(
                    _make_finding(
                        "RUNTIME-013",
                        file_path,
                        cline,
                        f"Container '{cname}' mounts a writable root filesystem (readOnlyRootFilesystem: true required).",
                        evidence=f"container={cname} readOnlyRootFilesystem missing/false",
                    )
                )

            # RUNTIME-014: capabilities drop ALL and no dangerous adds
            has_drop_all = bool(
                re.search(r"drop\s*:\s*(?:\[\s*['\"]?ALL['\"]?\s*\]|\n\s*-\s*['\"]?ALL['\"]?)", ctext)
            )
            if not has_drop_all:
                findings.append(
                    _make_finding(
                        "RUNTIME-014",
                        file_path,
                        cline,
                        f"Container '{cname}' does not drop ALL Linux capabilities (capabilities.drop: ['ALL']).",
                        evidence=f"container={cname} missing drop: ALL",
                    )
                )
            add_caps_inline = re.search(r"add\s*:\s*\[([^\]]*)\]", ctext)
            added_caps: list[str] = []
            if add_caps_inline:
                added_caps.extend([x.strip().strip('"').strip("'").upper() for x in add_caps_inline.group(1).split(",") if x.strip()])
            add_caps_block = re.search(r"add\s*:\s*\n((?:\s*-\s*[A-Za-z0-9_'\"]+\s*\n?)+)", ctext)
            if add_caps_block:
                added_caps.extend([x.strip().strip('"').strip("'").upper() for x in re.findall(r"-\s*([A-Za-z0-9_'\"]+)", add_caps_block.group(1))])
            bad_added = [cap for cap in added_caps if cap in DANGEROUS_CAPABILITIES]
            if bad_added:
                findings.append(
                    _make_finding(
                        "RUNTIME-014",
                        file_path,
                        cline,
                        f"Container '{cname}' adds dangerous Linux capabilities: {', '.join(sorted(set(bad_added)))}.",
                        evidence=f"container={cname} capabilities.add={sorted(set(bad_added))}",
                    )
                )

            # RUNTIME-019: runAsNonRoot or runAsUser: 0
            c_run_as_zero = re.search(r"^\s*runAsUser\s*:\s*0\b", ctext, re.MULTILINE)
            c_nonroot_false = re.search(r"^\s*runAsNonRoot\s*:\s*false\b", ctext, re.MULTILINE | re.IGNORECASE)
            c_nonroot_true = re.search(r"^\s*runAsNonRoot\s*:\s*true\b", ctext, re.MULTILINE | re.IGNORECASE)
            if c_run_as_zero or c_nonroot_false or (not c_nonroot_true and not pod_has_nonroot):
                findings.append(
                    _make_finding(
                        "RUNTIME-019",
                        file_path,
                        cline,
                        f"Container '{cname}' lacks runAsNonRoot: true or explicitly sets runAsUser: 0.",
                        evidence=f"container={cname} root execution allowed",
                    )
                )

            # RUNTIME-020: Missing resource limits
            if not re.search(r"^\s*limits\s*:\s*$", ctext, re.MULTILINE):
                findings.append(
                    _make_finding(
                        "RUNTIME-020",
                        file_path,
                        cline,
                        f"Container '{cname}' omits resources.limits (CPU/memory bounds required for DoS resilience).",
                        evidence=f"container={cname} missing resources.limits",
                    )
                )

    return findings


def is_dockerfile_name(path: str | pathlib.Path) -> bool:
    name = pathlib.Path(path).name.lower()
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def audit_runtime_content(content: str, file_path: str = "<memory>") -> list[RuntimeFinding]:
    """Dispatch content to Dockerfile and/or Kubernetes runtime auditors."""
    findings: list[RuntimeFinding] = []
    lower_path = file_path.lower()
    if is_dockerfile_name(file_path) or re.search(r"^\s*FROM\s+\S+", content, re.MULTILINE):
        findings.extend(audit_dockerfile(content, file_path))
    if lower_path.endswith((".yaml", ".yml")) or re.search(r"^\s*kind\s*:\s*(Pod|Deployment|StatefulSet|DaemonSet|ReplicaSet|Job|CronJob)\b", content, re.MULTILINE):
        findings.extend(audit_k8s_pod_runtime(content, file_path))
    return findings


def audit_runtime_path(target: str | pathlib.Path) -> list[RuntimeFinding]:
    p = pathlib.Path(target)
    findings: list[RuntimeFinding] = []
    if p.is_file():
        return audit_runtime_content(p.read_text(encoding="utf-8", errors="replace"), str(p))
    if p.is_dir():
        for child in sorted(p.rglob("*")):
            if not child.is_file() or "__pycache__" in child.parts or ".git" in child.parts:
                continue
            if is_dockerfile_name(child) or child.suffix.lower() in {".yaml", ".yml"}:
                findings.extend(audit_runtime_content(child.read_text(encoding="utf-8", errors="replace"), str(child)))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Book150 Zero-Dependency Container Runtime Auditor (RUNTIME-001..020)")
    parser.add_argument("target", help="Dockerfile, YAML manifest, or directory to audit")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default="HIGH")
    args = parser.parse_args(argv)

    target = pathlib.Path(args.target)
    if not target.exists():
        print(f"Error: target not found: {target}", file=sys.stderr)
        return 1

    findings = audit_runtime_path(target)
    if args.as_json:
        print(json.dumps({"tool": "container_runtime_auditor", "count": len(findings), "findings": [f.to_dict() for f in findings]}, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.message}")
        print(f"Total Container Runtime findings: {len(findings)}")

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
