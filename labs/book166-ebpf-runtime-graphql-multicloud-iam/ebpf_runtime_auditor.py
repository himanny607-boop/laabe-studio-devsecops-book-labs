#!/usr/bin/env python3
"""
Book166 Pillar 1 Auditor — eBPF Kernel Runtime Security & Tetragon/BPF-LSM Governance.
Companion Tool: LS-88 (eBPFRuntimeGuard Pro) / tool_173.
Rules: EBPF-001 through EBPF-020 (20 deterministic zero-dependency security rules).
Python 3.11+ standard library only. Never emits bytecode when run with python3 -B.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

TOOL_ID = "tool_173"
SKU_ID = "LS-88"
PRODUCT_NAME = "eBPFRuntimeGuard Pro"
PILLAR = "eBPF Kernel Runtime Security"
VERSION = "1.0.0"

RULE_METADATA: dict[str, dict[str, str]] = {
    "EBPF-001": {
        "title": "Privileged eBPF Container or Workload Enabled",
        "severity": "CRITICAL",
        "cwe": "CWE-250",
        "remediation": "Set securityContext.privileged: false and grant only granular capabilities (CAP_BPF, CAP_PERFMON) on Linux 5.8+.",
    },
    "EBPF-002": {
        "title": "Overbroad CAP_SYS_ADMIN or ALL Capabilities Granted",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "remediation": "Drop ALL capabilities and grant only least-privilege CAP_BPF and CAP_PERFMON instead of CAP_SYS_ADMIN.",
    },
    "EBPF-003": {
        "title": "Host Namespace Sharing (hostPID / hostIPC / Unguarded hostNetwork)",
        "severity": "HIGH",
        "cwe": "CWE-284",
        "remediation": "Disable hostPID, hostIPC, and hostNetwork on application workloads; restrict host namespaces strictly to attested DaemonSets.",
    },
    "EBPF-004": {
        "title": "Unprivileged BPF Syscall Allowed (kernel.unprivileged_bpf_disabled != 1/2)",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "remediation": "Set kernel.unprivileged_bpf_disabled = 1 (or 2 for permanent lock) in node sysctl hardening profiles.",
    },
    "EBPF-005": {
        "title": "BPF JIT Hardening Disabled (net.core.bpf_jit_harden < 2)",
        "severity": "HIGH",
        "cwe": "CWE-119",
        "remediation": "Configure net.core.bpf_jit_harden = 2 to blind JIT constants and mitigate eBPF JIT spraying attacks.",
    },
    "EBPF-006": {
        "title": "Tetragon TracingPolicy Lacks Active Enforcement Action (Sigkill / Override / Signal)",
        "severity": "HIGH",
        "cwe": "CWE-693",
        "remediation": "Add an inline enforcement action (Sigkill, Override, or Signal) in matchActions for critical TracingPolicy rules.",
    },
    "EBPF-007": {
        "title": "Tetragon TracingPolicy Missing Namespace, Pod, or Binary Scope Selector",
        "severity": "HIGH",
        "cwe": "CWE-732",
        "remediation": "Constrain kprobe/tracepoint/lsm selectors using matchNamespaces, matchPodLabels, or matchBinaries to prevent cluster-wide unintended kills.",
    },
    "EBPF-008": {
        "title": "Missing Container Escape Syscall Coverage (ptrace / mount / setns / unshare / bpf)",
        "severity": "CRITICAL",
        "cwe": "CWE-265",
        "remediation": "Ensure runtime eBPF policies monitor and enforce against sys_ptrace, sys_mount, sys_setns, sys_unshare, and sys_bpf.",
    },
    "EBPF-009": {
        "title": "Writable /sys/fs/bpf, /sys/kernel/debug, or /sys/kernel/tracing HostPath Mount",
        "severity": "HIGH",
        "cwe": "CWE-732",
        "remediation": "Mount host kernel tracing/BPF paths readOnly: true for consumers, or isolate BPF map pinning to an attested privileged init phase.",
    },
    "EBPF-010": {
        "title": "Overly Permissive BPF Map or Pinned Object Permissions",
        "severity": "HIGH",
        "cwe": "CWE-276",
        "remediation": "Restrict pinned BPF map permissions to 0600/0640 and mark policy lookup maps BPF_F_RDONLY_PROG.",
    },
    "EBPF-011": {
        "title": "Legacy BPF_MAP_TYPE_PERF_EVENT_ARRAY Used Instead of BPF_MAP_TYPE_RINGBUF",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "remediation": "Migrate event streaming from BPF_MAP_TYPE_PERF_EVENT_ARRAY to BPF_MAP_TYPE_RINGBUF for ordered, memory-efficient telemetry.",
    },
    "EBPF-012": {
        "title": "Unsafe Kernel Memory Write Helper (bpf_probe_write_user / bpf_override_return) Without Integrity Guard",
        "severity": "HIGH",
        "cwe": "CWE-787",
        "remediation": "Disable allowUnsafeHelpers and restrict bpf_probe_write_user / bpf_override_return to signed, kernel-allowlisted policies.",
    },
    "EBPF-013": {
        "title": "BPF LSM Hook Disabled in Kernel Boot or Runtime Enforcement Profile",
        "severity": "HIGH",
        "cwe": "CWE-367",
        "remediation": "Enable bpf in kernel boot lsm=... parameter and set bpfLsmEnabled: true to eliminate kprobe TOCTOU race windows.",
    },
    "EBPF-014": {
        "title": "Missing or Unconfined Seccomp-BPF Profile",
        "severity": "HIGH",
        "cwe": "CWE-250",
        "remediation": "Set securityContext.seccompProfile.type to RuntimeDefault or Localhost on every pod and container.",
    },
    "EBPF-015": {
        "title": "Dangerous Kernel-Adjacent Capabilities Retained (SYS_PTRACE / SYS_MODULE / DAC_OVERRIDE / NET_RAW)",
        "severity": "HIGH",
        "cwe": "CWE-250",
        "remediation": "Explicitly drop ALL capabilities and never grant SYS_PTRACE, SYS_MODULE, DAC_OVERRIDE, or NET_RAW to application workloads.",
    },
    "EBPF-016": {
        "title": "BTF / CO-RE Disabled or On-Node Runtime Kernel Header Compilation Enabled",
        "severity": "MEDIUM",
        "cwe": "CWE-829",
        "remediation": "Enable BTF and CO-RE (enableBTF: true) and ship pre-compiled eBPF ELF objects instead of invoking clang/gcc on production nodes.",
    },
    "EBPF-017": {
        "title": "Unsigned eBPF Program / Policy Bundle or Mutable :latest Agent Image Tag",
        "severity": "HIGH",
        "cwe": "CWE-345",
        "remediation": "Require cryptographic signature verification (verifySignature: true) for eBPF bytecode/policies and pin agent images by SHA-256 digest.",
    },
    "EBPF-018": {
        "title": "Missing Ring Buffer Backpressure Limits or Dropped-Event Alerting",
        "severity": "MEDIUM",
        "cwe": "CWE-778",
        "remediation": "Configure explicit ringBufferSizeMB bounds and enable lostEventAlert / dropMetricsEnabled to detect syscall-flood blinding.",
    },
    "EBPF-019": {
        "title": "Writable Root Filesystem or Root UID 0 Execution",
        "severity": "MEDIUM",
        "cwe": "CWE-250",
        "remediation": "Set readOnlyRootFilesystem: true, runAsNonRoot: true, and a non-zero runAsUser for non-kernel-loader containers.",
    },
    "EBPF-020": {
        "title": "eBPF Verifier Strictness Disabled or Unbounded Loop Construct Detected",
        "severity": "MEDIUM",
        "cwe": "CWE-835",
        "remediation": "Keep verifier strict bounds checking enabled and replace unbounded loops or deep #pragma unroll blocks with bounded bpf_loop helpers.",
    },
}

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    pillar: str
    tool_id: str
    sku_id: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    cwe: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _find_line(text: str, pattern: str, flags: int = re.IGNORECASE) -> int:
    for idx, line in enumerate(text.splitlines(), start=1):
        if re.search(pattern, line, flags):
            return idx
    return 1


def _make_finding(rule_id: str, message: str, file_path: str, line: int, evidence: str = "") -> Finding:
    meta = RULE_METADATA[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR,
        tool_id=TOOL_ID,
        sku_id=SKU_ID,
        severity=meta["severity"],
        title=meta["title"],
        message=message,
        file_path=file_path,
        line=max(1, line),
        cwe=meta["cwe"],
        remediation=meta["remediation"],
        evidence=evidence[:240],
    )


def _split_yaml_docs(content: str) -> list[tuple[int, str]]:
    """Split multi-document YAML preserving starting 1-based line numbers."""
    docs: list[tuple[int, str]] = []
    lines = content.splitlines()
    buf: list[str] = []
    start_line = 1
    for i, line in enumerate(lines, start=1):
        if re.match(r"^\s*---\s*$", line):
            if buf and any(l.strip() and not l.strip().startswith("#") for l in buf):
                docs.append((start_line, "\n".join(buf)))
            buf = []
            start_line = i + 1
        else:
            buf.append(line)
    if buf and any(l.strip() and not l.strip().startswith("#") for l in buf):
        docs.append((start_line, "\n".join(buf)))
    return docs if docs else [(1, content)]


def _audit_json_dict(data: dict[str, Any], raw: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()

    def add(rule_id: str, msg: str, pat: str, ev: str = "") -> None:
        if rule_id not in seen:
            seen.add(rule_id)
            findings.append(_make_finding(rule_id, msg, file_path, _find_line(raw, pat), ev))

    # Security context / capabilities
    sc = data.get("securityContext", data.get("security_context"))
    if isinstance(sc, dict) and sc:
        if sc.get("privileged") is True or data.get("privileged") is True:
            add("EBPF-001", "Container runs with privileged: true in eBPF runtime config.", r"privileged", "privileged=true")
        caps = sc.get("capabilities", {})
        add_caps = [str(c).upper() for c in caps.get("add", [])] if isinstance(caps, dict) else []
        if "SYS_ADMIN" in add_caps or "CAP_SYS_ADMIN" in add_caps or "ALL" in add_caps:
            add("EBPF-002", f"Overbroad capability granted: {add_caps}.", r"SYS_ADMIN|ALL", str(add_caps))
        bad_caps = [c for c in add_caps if c in {"SYS_PTRACE", "CAP_SYS_PTRACE", "SYS_MODULE", "CAP_SYS_MODULE", "DAC_OVERRIDE", "CAP_DAC_OVERRIDE", "NET_RAW", "CAP_NET_RAW"}]
        if bad_caps:
            add("EBPF-015", f"Dangerous kernel-adjacent capabilities granted: {bad_caps}.", r"SYS_PTRACE|SYS_MODULE|DAC_OVERRIDE|NET_RAW", str(bad_caps))
        seccomp = sc.get("seccompProfile", {})
        if not seccomp or (isinstance(seccomp, dict) and str(seccomp.get("type", "")).lower() in {"", "unconfined"}):
            add("EBPF-014", "Missing or Unconfined seccompProfile in runtime securityContext.", r"seccomp|securityContext", str(seccomp))
        if sc.get("readOnlyRootFilesystem") is False or sc.get("runAsNonRoot") is False or sc.get("runAsUser") == 0:
            add("EBPF-019", "Writable root filesystem or UID 0 configured.", r"readOnlyRootFilesystem|runAsNonRoot|runAsUser", str(sc))
    elif data.get("privileged") is True:
        add("EBPF-001", "Top-level privileged: true enabled.", r"privileged", "privileged=true")

    # Host namespaces
    if data.get("hostPID") is True or data.get("hostIPC") is True or (data.get("hostNetwork") is True and not data.get("allowHostNetworkAttested")):
        add("EBPF-003", "Host namespace sharing (hostPID/hostIPC/hostNetwork) enabled.", r"hostPID|hostIPC|hostNetwork", "host namespace enabled")

    # Sysctl / kernel hardening
    sysctl = data.get("sysctl", data.get("kernel", {}))
    if isinstance(sysctl, dict):
        unpriv = sysctl.get("kernel.unprivileged_bpf_disabled", sysctl.get("unprivileged_bpf_disabled"))
        if unpriv is not None and str(unpriv) not in {"1", "2"}:
            add("EBPF-004", f"kernel.unprivileged_bpf_disabled={unpriv} permits unprivileged bpf() calls.", r"unprivileged_bpf_disabled", f"unprivileged_bpf_disabled={unpriv}")
        jit_harden = sysctl.get("net.core.bpf_jit_harden", sysctl.get("bpf_jit_harden"))
        if jit_harden is not None:
            try:
                if int(jit_harden) < 2:
                    add("EBPF-005", f"net.core.bpf_jit_harden={jit_harden} is below hardened level 2.", r"bpf_jit_harden", f"bpf_jit_harden={jit_harden}")
            except (TypeError, ValueError):
                add("EBPF-005", f"Invalid net.core.bpf_jit_harden value: {jit_harden}.", r"bpf_jit_harden", str(jit_harden))

    # TracingPolicy JSON fields
    if data.get("kind") in {"TracingPolicy", "TracingPolicyNamespaced"} or "kprobes" in data or "tracepoints" in data:
        spec = data.get("spec", data)
        hooks = (spec.get("kprobes", []) if isinstance(spec, dict) else []) + (spec.get("tracepoints", []) if isinstance(spec, dict) else []) + (spec.get("lsmhooks", []) if isinstance(spec, dict) else [])
        raw_hooks = json.dumps(hooks)
        if hooks:
            if not re.search(r"Sigkill|Override|Signal", raw_hooks):
                add("EBPF-006", "TracingPolicy lacks Sigkill/Override/Signal enforcement action.", r"matchActions|kprobes|lsmhooks", "audit-only hook")
            if not re.search(r"matchNamespaces|matchPodLabels|matchBinaries", raw_hooks):
                add("EBPF-007", "TracingPolicy lacks namespace, pod label, or binary scope selector.", r"selectors|kprobes|lsmhooks", "unscoped hook")

    # Escape syscall coverage
    monitored = data.get("monitored_syscalls", data.get("monitoredSyscalls"))
    if isinstance(monitored, list):
        mset = {str(s).lower().replace("__x64_", "") for s in monitored}
        required = {"sys_ptrace", "sys_mount", "sys_setns", "sys_unshare", "sys_bpf"}
        missing = sorted(s for s in required if s not in mset and s.replace("sys_", "") not in mset)
        if missing:
            add("EBPF-008", f"Missing critical container-escape syscall hooks: {', '.join(missing)}.", r"monitored_syscalls|monitoredSyscalls", ", ".join(missing))

    # Writable BPF hostPath mounts
    mounts = data.get("volumeMounts", data.get("mounts", []))
    if isinstance(mounts, list):
        for m in mounts:
            if isinstance(m, dict):
                mp = str(m.get("mountPath", m.get("path", "")))
                if any(p in mp for p in ("/sys/fs/bpf", "/sys/kernel/debug", "/sys/kernel/tracing")):
                    if m.get("readOnly") is not True:
                        add("EBPF-009", f"Sensitive kernel path {mp} mounted writable.", r"/sys/fs/bpf|/sys/kernel/", mp)

    # Map permissions
    map_cfg = data.get("bpf_maps", data.get("bpfMaps", {}))
    if isinstance(map_cfg, dict):
        mode = str(map_cfg.get("pin_mode", map_cfg.get("pinMode", "")))
        if mode in {"0666", "0777", "666", "777"} or map_cfg.get("readonly_prog") is False:
            add("EBPF-010", f"Weak BPF map permission or writable policy map: {map_cfg}.", r"pin_mode|pinMode|readonly_prog", str(map_cfg))
        map_type = str(map_cfg.get("event_map_type", map_cfg.get("eventMapType", "")))
        if "PERF_EVENT_ARRAY" in map_type.upper():
            add("EBPF-011", "Legacy BPF_MAP_TYPE_PERF_EVENT_ARRAY configured instead of BPF_MAP_TYPE_RINGBUF.", r"PERF_EVENT_ARRAY", map_type)

    # Unsafe helpers
    if data.get("allowUnsafeHelpers") is True or data.get("allow_unsafe_helpers") is True:
        add("EBPF-012", "Unsafe kernel memory write helpers (bpf_probe_write_user/bpf_override_return) explicitly enabled.", r"allowUnsafeHelpers|allow_unsafe_helpers", "allowUnsafeHelpers=true")
    helpers = data.get("allowed_helpers", [])
    if isinstance(helpers, list) and any(h in {"bpf_probe_write_user", "bpf_override_return"} for h in helpers) and not data.get("signed_helper_allowlist"):
        add("EBPF-012", "Destructive eBPF helpers enabled without signed_helper_allowlist.", r"bpf_probe_write_user|bpf_override_return", str(helpers))

    # BPF LSM
    if data.get("bpfLsmEnabled") is False or data.get("bpf_lsm_enabled") is False:
        add("EBPF-013", "BPF LSM preventative enforcement disabled (vulnerable to kprobe TOCTOU).", r"bpfLsmEnabled|bpf_lsm_enabled", "bpfLsmEnabled=false")
    if isinstance(data.get("kernel_boot_params"), str) and "lsm=" in data["kernel_boot_params"] and "bpf" not in data["kernel_boot_params"]:
        add("EBPF-013", "Kernel boot lsm= parameter omits bpf LSM module.", r"kernel_boot_params", data["kernel_boot_params"])

    # BTF / CO-RE
    if data.get("enableBTF") is False or data.get("btf_enabled") is False or data.get("compileOnNode") is True:
        add("EBPF-016", "BTF/CO-RE disabled or on-node clang/gcc compilation enabled.", r"enableBTF|btf_enabled|compileOnNode", "BTF disabled")

    # Signature / immutable image
    if data.get("verifySignature") is False or data.get("allowUnsignedBpf") is True:
        add("EBPF-017", "Unsigned eBPF bytecode or policy bundles permitted.", r"verifySignature|allowUnsignedBpf", "verifySignature=false")
    img = str(data.get("image", ""))
    if img.endswith(":latest") or (img and ":" not in img and "@sha256:" not in img):
        add("EBPF-017", f"Mutable eBPF agent image reference without digest: {img}.", r"image", img)

    # Ring buffer backpressure & drop alerting
    telemetry = data.get("telemetry", {})
    if isinstance(telemetry, dict) and telemetry:
        if not telemetry.get("ringBufferSizeMB") or telemetry.get("lostEventAlert") is False or telemetry.get("dropMetricsEnabled") is False:
            add("EBPF-018", "Missing ringBufferSizeMB bound or lost-event drop alerting in eBPF telemetry config.", r"telemetry|lostEventAlert|ringBufferSizeMB", str(telemetry))

    # Verifier strictness
    if data.get("verifier_strict") is False or data.get("allow_unbounded_loops") is True:
        add("EBPF-020", "eBPF verifier strict mode disabled or unbounded loops allowed.", r"verifier_strict|allow_unbounded_loops", "verifier_strict=false")

    return findings


def _audit_text_or_yaml(content: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    docs = _split_yaml_docs(content)

    for doc_offset, doc in docs:
        seen_doc: set[str] = set()

        def add(rule_id: str, msg: str, pat: str, ev: str = "") -> None:
            if rule_id not in seen_doc:
                seen_doc.add(rule_id)
                rel_line = _find_line(doc, pat)
                findings.append(_make_finding(rule_id, msg, file_path, doc_offset + rel_line - 1, ev))

        # EBPF-001: privileged: true
        if re.search(r"^\s*privileged\s*:\s*true\b", doc, re.M | re.I):
            add("EBPF-001", "Container securityContext sets privileged: true.", r"privileged\s*:\s*true", "privileged: true")

        # EBPF-002: CAP_SYS_ADMIN / ALL in add capabilities
        if re.search(r"add\s*:\s*(?:\n(?:\s*-\s*.*?\n)*?\s*-\s*|\[\s*[^\]]*?)(?:CAP_)?(?:SYS_ADMIN|ALL)\b", doc, re.I):
            add("EBPF-002", "Container adds CAP_SYS_ADMIN or ALL capabilities.", r"SYS_ADMIN|add\s*:", "CAP_SYS_ADMIN/ALL")

        # EBPF-003: hostPID / hostIPC / hostNetwork
        if re.search(r"^\s*host(?:PID|IPC)\s*:\s*true\b", doc, re.M) or (
            re.search(r"^\s*hostNetwork\s*:\s*true\b", doc, re.M) and not re.search(r"allow-host-network-attested\s*:\s*[\"']?true", doc, re.I)
        ):
            add("EBPF-003", "Workload enables hostPID, hostIPC, or unattested hostNetwork.", r"host(?:PID|IPC|Network)", "host namespace true")

        # EBPF-004: unprivileged_bpf_disabled
        m_unpriv = re.search(r"kernel\.unprivileged_bpf_disabled\s*[:=]\s*[\"']?(\d+)", doc)
        if m_unpriv and m_unpriv.group(1) not in {"1", "2"}:
            add("EBPF-004", f"kernel.unprivileged_bpf_disabled={m_unpriv.group(1)} allows unprivileged bpf().", r"unprivileged_bpf_disabled", m_unpriv.group(0))

        # EBPF-005: bpf_jit_harden
        m_jit = re.search(r"net\.core\.bpf_jit_harden\s*[:=]\s*[\"']?(\d+)", doc)
        if m_jit and int(m_jit.group(1)) < 2:
            add("EBPF-005", f"net.core.bpf_jit_harden={m_jit.group(1)} is weaker than required value 2.", r"bpf_jit_harden", m_jit.group(0))

        # EBPF-006 & EBPF-007: Tetragon TracingPolicy
        is_tracing_policy = bool(re.search(r"^\s*kind\s*:\s*TracingPolicy(?:Namespaced)?\b", doc, re.M))
        if is_tracing_policy:
            if not re.search(r"action\s*:\s*[\"']?(?:Sigkill|Override|Signal)\b", doc):
                add("EBPF-006", "Tetragon TracingPolicy defines observation hooks without Sigkill/Override/Signal enforcement.", r"kind\s*:\s*TracingPolicy", "no enforcement action")
            if not re.search(r"\b(?:matchNamespaces|matchPodLabels|matchBinaries)\s*:", doc):
                add("EBPF-007", "Tetragon TracingPolicy omits matchNamespaces, matchPodLabels, or matchBinaries scoping.", r"kprobes|tracepoints|lsmhooks|spec", "unscoped TracingPolicy")

        # EBPF-008: Escape syscall coverage in policy/Falco/Tetragon bundles
        if re.search(r"ebpf-escape-profile|escape_syscall_policy|monitored_syscalls", doc, re.I):
            required = ["ptrace", "mount", "setns", "unshare", "bpf"]
            missing = [s for s in required if not re.search(rf"\b(?:sys_|__x64_sys_)?{s}\b", doc, re.I)]
            if missing:
                add("EBPF-008", f"Escape syscall profile missing hooks for: {', '.join(missing)}.", r"ebpf-escape-profile|escape_syscall_policy|monitored_syscalls", ", ".join(missing))

        # EBPF-009: Writable /sys/fs/bpf or /sys/kernel/debug mount
        for m_mount in re.finditer(r"mountPath\s*:\s*[\"']?(/sys/fs/bpf|/sys/kernel/debug|/sys/kernel/tracing)[^\n]*", doc):
            window = doc[m_mount.start() : m_mount.start() + 260]
            if not re.search(r"readOnly\s*:\s*true\b", window):
                add("EBPF-009", f"Kernel path {m_mount.group(1)} mounted without readOnly: true.", r"/sys/fs/bpf|/sys/kernel/", m_mount.group(0))

        # EBPF-010: Permissive BPF map / pin permissions
        if re.search(r"(?:pin_mode|pinMode|chmod|BPF_MAP_PERM)\s*[:=(]\s*[\"']?0?(?:666|777)\b", doc) or re.search(r"readonly_prog\s*:\s*false\b", doc, re.I):
            add("EBPF-010", "World-writable BPF map/pin mode (0666/0777) or writable policy map detected.", r"666|777|readonly_prog", "permissive BPF map")

        # EBPF-011: Legacy PERF_EVENT_ARRAY
        if re.search(r"\bBPF_MAP_TYPE_PERF_EVENT_ARRAY\b", doc):
            add("EBPF-011", "Legacy BPF_MAP_TYPE_PERF_EVENT_ARRAY detected; migrate to BPF_MAP_TYPE_RINGBUF.", r"BPF_MAP_TYPE_PERF_EVENT_ARRAY", "BPF_MAP_TYPE_PERF_EVENT_ARRAY")

        # EBPF-012: Unsafe helpers in C or YAML
        if re.search(r"\b(?:bpf_probe_write_user|bpf_override_return)\s*\(", doc) or re.search(r"allowUnsafeHelpers\s*:\s*true\b", doc, re.I):
            if not re.search(r"signed_helper_allowlist\s*:\s*true|//\s*BPF_HELPER_SIGNED_ALLOWLIST", doc):
                add("EBPF-012", "Destructive eBPF helper (bpf_probe_write_user/bpf_override_return) used without signed integrity guard.", r"bpf_probe_write_user|bpf_override_return|allowUnsafeHelpers", "unsafe helper")

        # EBPF-013: BPF LSM disabled
        if re.search(r"(?:bpfLsmEnabled|bpf_lsm_enabled)\s*[:=]\s*false\b", doc, re.I):
            add("EBPF-013", "BPF LSM enforcement explicitly disabled.", r"bpfLsmEnabled|bpf_lsm_enabled", "bpfLsmEnabled=false")
        m_lsm = re.search(r"\blsm=([a-zA-Z0-9_,]+)", doc)
        if m_lsm and "bpf" not in m_lsm.group(1).split(","):
            add("EBPF-013", f"Kernel boot parameter lsm={m_lsm.group(1)} excludes 'bpf'.", r"\blsm=", m_lsm.group(0))

        # EBPF-014: Seccomp missing or Unconfined (for K8s workload kinds)
        is_k8s_workload = bool(re.search(r"^\s*kind\s*:\s*(?:Pod|Deployment|DaemonSet|StatefulSet|Job|CronJob)\b", doc, re.M))
        if is_k8s_workload:
            if re.search(r"seccompProfile\s*:\s*\n\s*type\s*:\s*Unconfined\b", doc) or not re.search(r"seccompProfile\s*:", doc):
                add("EBPF-014", "Kubernetes workload omits seccompProfile or sets type: Unconfined.", r"seccompProfile|containers|kind\s*:", "missing/unconfined seccomp")

        # EBPF-015: Dangerous kernel-adjacent capabilities
        if re.search(r"add\s*:\s*(?:\n(?:\s*-\s*.*?\n)*?\s*-\s*|\[\s*[^\]]*?)(?:CAP_)?(?:SYS_PTRACE|SYS_MODULE|DAC_OVERRIDE|NET_RAW)\b", doc, re.I):
            add("EBPF-015", "Container grants SYS_PTRACE, SYS_MODULE, DAC_OVERRIDE, or NET_RAW.", r"SYS_PTRACE|SYS_MODULE|DAC_OVERRIDE|NET_RAW", "dangerous capability")

        # EBPF-016: BTF / CO-RE disabled or runtime compilation
        if re.search(r"(?:enableBTF|btf_enabled|useCO_RE)\s*[:=]\s*false\b|compileOnNode\s*:\s*true\b", doc, re.I):
            add("EBPF-016", "BTF/CO-RE disabled or on-node runtime compilation enabled.", r"enableBTF|btf_enabled|compileOnNode", "BTF disabled")

        # EBPF-017: Unsigned eBPF bytecode or :latest agent image
        if re.search(r"verifySignature\s*:\s*false\b|allowUnsignedBpf\s*:\s*true\b", doc, re.I):
            add("EBPF-017", "eBPF policy/bytecode signature verification disabled.", r"verifySignature|allowUnsignedBpf", "unsigned eBPF")
        if is_k8s_workload and re.search(r"image\s*:\s*[^\s]+:latest\b", doc):
            add("EBPF-017", "Container uses mutable :latest image tag instead of immutable SHA-256 digest.", r"image\s*:\s*[^\s]+:latest", ":latest tag")

        # EBPF-018: Ring buffer backpressure / lost-event alerting
        if re.search(r"lostEventAlert\s*:\s*false\b|dropMetricsEnabled\s*:\s*false\b", doc, re.I):
            add("EBPF-018", "Ring buffer lost-event alerting or drop metrics explicitly disabled.", r"lostEventAlert|dropMetricsEnabled", "drop alert disabled")

        # EBPF-019: Writable root FS or UID 0
        if re.search(r"readOnlyRootFilesystem\s*:\s*false\b|runAsNonRoot\s*:\s*false\b|runAsUser\s*:\s*0\b", doc):
            add("EBPF-019", "Container sets readOnlyRootFilesystem: false or runs as root UID 0.", r"readOnlyRootFilesystem|runAsNonRoot|runAsUser", "root/writable fs")

        # EBPF-020: Verifier strictness disabled or unbounded loop in eBPF C
        if re.search(r"verifier_strict\s*:\s*false\b|allow_unbounded_loops\s*:\s*true\b", doc, re.I) or re.search(r"\bwhile\s*\(\s*1\s*\)|\bfor\s*\(\s*;\s*;\s*\)|#pragma\s+unroll\s+(?:[5-9]\d\d|\d{4,})", doc):
            add("EBPF-020", "Unbounded loop, excessive #pragma unroll, or disabled verifier strictness detected.", r"verifier_strict|allow_unbounded_loops|while\s*\(\s*1\s*\)|for\s*\(\s*;\s*;\s*\)|#pragma\s+unroll", "verifier loop risk")

    return findings


def audit_content(content: str, file_path: str = "<memory>") -> list[Finding]:
    stripped = content.strip()
    if not stripped:
        return []
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                return _audit_json_dict(parsed, content, file_path)
        except json.JSONDecodeError:
            pass
    return _audit_text_or_yaml(content, file_path)


def audit_file(path: Path) -> list[Finding]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return audit_content(text, str(path))


def audit_path(target: Path) -> list[Finding]:
    if target.is_file():
        return audit_file(target)
    findings: list[Finding] = []
    exts = {".yaml", ".yml", ".json", ".conf", ".sysctl", ".c", ".h"}
    for file_path in sorted(target.rglob("*")):
        if file_path.is_file() and file_path.suffix.lower() in exts:
            findings.extend(audit_file(file_path))
    return findings


def build_report(target: str, findings: list[Finding]) -> dict[str, Any]:
    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    payload = {
        "tool": {"id": TOOL_ID, "sku": SKU_ID, "name": PRODUCT_NAME, "version": VERSION, "pillar": PILLAR},
        "target": target,
        "summary": {"total_findings": len(findings), "by_severity": counts, "rules_evaluated": len(RULE_METADATA)},
        "findings": [f.to_dict() for f in findings],
    }
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
    payload["sha256"] = digest
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{PRODUCT_NAME} ({SKU_ID}/{TOOL_ID}) — eBPF Runtime Security Auditor")
    parser.add_argument("target", help="File or directory to audit (YAML, JSON, sysctl, eBPF C)")
    parser.add_argument("--fail-on", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
    parser.add_argument("--json-out", help="Optional path to write JSON report")
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    if not target_path.exists():
        print(f"[ERROR] Target not found: {target_path}", file=sys.stderr)
        return 2

    findings = audit_path(target_path)
    report = build_report(str(target_path), findings)
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.json_out:
        Path(args.json_out).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on == "NONE":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    return 1 if any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
