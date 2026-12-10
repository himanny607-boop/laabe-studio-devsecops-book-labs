#!/usr/bin/env python3
"""AI Agent Runtime Sandbox Isolation & Egress Containment Auditor (Pillar III).

Deterministic, zero-dependency Python 3 standard-library auditor covering
15 security rules (SBX-001..SBX-015), cloud IMDS/egress destination analysis,
and defensive prompt-injection & output DLP scanning.

Ecosystem alignment:
- LS-140 ($129): 140th Edition AI Agent Sandbox & MCP Gateway Enterprise Guard Pro
- LS-130 ($999): 500-Seat Sovereign DevSecOps Master Vault
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

SEVERITY_ORDER: Dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: str
    category: str
    cwe: str
    compliance: str
    ls_mapping: str
    remediation: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    pillar: str = "SBX"
    cwe: str = ""
    compliance: str = ""
    ls_mapping: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


SBX_RULES: Dict[str, RuleMeta] = {
    "SBX-001": RuleMeta(
        rule_id="SBX-001",
        title="Agent sandbox uses default shared kernel runc instead of gVisor/Kata/Firecracker",
        severity="CRITICAL",
        category="Kernel Isolation",
        cwe="CWE-250",
        compliance="CIS-K8s / NIST-AI-RMF-MANAGE",
        ls_mapping="LS-140:SBX001",
        remediation="Set runtimeClassName to gvisor, kata-fc, or firecracker for all AI agent execution pods.",
    ),
    "SBX-002": RuleMeta(
        rule_id="SBX-002",
        title="Agent sandbox runs privileged, as root, or permits privilege escalation",
        severity="CRITICAL",
        category="Container Hardening",
        cwe="CWE-250",
        compliance="CIS-K8s-5.2 / SOC2-CC6.1",
        ls_mapping="LS-140:SBX002",
        remediation="Enforce runAsNonRoot: true, non-zero runAsUser, privileged: false, and allowPrivilegeEscalation: false.",
    ),
    "SBX-003": RuleMeta(
        rule_id="SBX-003",
        title="Sandbox permits writable root filesystem or fails to drop ALL Linux capabilities",
        severity="HIGH",
        category="Container Hardening",
        cwe="CWE-732",
        compliance="CIS-K8s-5.2 / SOC2-CC6.1",
        ls_mapping="LS-140:SBX003",
        remediation="Set readOnlyRootFilesystem: true, drop ALL capabilities, and never add SYS_ADMIN, NET_RAW, NET_ADMIN, or SYS_PTRACE.",
    ),
    "SBX-004": RuleMeta(
        rule_id="SBX-004",
        title="Seccomp profile unconfined or missing on AI agent runtime",
        severity="HIGH",
        category="Syscall Filtering",
        cwe="CWE-265",
        compliance="CIS-K8s-5.7 / NIST-800-190",
        ls_mapping="LS-140:SBX004",
        remediation="Enforce seccompProfile.type: RuntimeDefault or a tightly scoped Localhost seccomp JSON profile.",
    ),
    "SBX-005": RuleMeta(
        rule_id="SBX-005",
        title="Agent sandbox shares host namespaces or mounts sensitive host paths",
        severity="CRITICAL",
        category="Host Isolation",
        cwe="CWE-250",
        compliance="CIS-K8s-5.2 / SOC2-CC6.1",
        ls_mapping="LS-140:SBX005",
        remediation="Disable hostNetwork, hostPID, hostIPC and forbid docker.sock, /proc, /sys, or /etc hostPath mounts.",
    ),
    "SBX-006": RuleMeta(
        rule_id="SBX-006",
        title="Cloud Instance Metadata Service (IMDS 169.254.169.254) egress not blocked",
        severity="CRITICAL",
        category="Cloud Egress Containment",
        cwe="CWE-918",
        compliance="CIS-AWS / SOC2-CC6.6 / OWASP-API7",
        ls_mapping="LS-140:SBX006",
        remediation="Explicitly deny 169.254.169.254/32, 169.254.170.2/32, and metadata.google.internal in NetworkPolicy and enforce IMDSv2 hop limit = 1.",
    ),
    "SBX-007": RuleMeta(
        rule_id="SBX-007",
        title="Unrestricted internet egress (0.0.0.0/0) allowed from AI agent sandbox",
        severity="CRITICAL",
        category="Exfiltration Containment",
        cwe="CWE-284",
        compliance="NIST-800-207 / SOC2-CC6.6 / OWASP-LLM06",
        ls_mapping="LS-140:SBX007",
        remediation="Apply default-deny egress NetworkPolicy and permit outbound traffic solely to the MCP Gateway and pinned internal allowlists.",
    ),
    "SBX-008": RuleMeta(
        rule_id="SBX-008",
        title="Kubernetes ServiceAccount token auto-mounted inside agent execution sandbox",
        severity="HIGH",
        category="Credential Hygiene",
        cwe="CWE-250",
        compliance="CIS-K8s-5.1 / SOC2-CC6.1",
        ls_mapping="LS-140:SBX008",
        remediation="Set automountServiceAccountToken: false on agent sandbox Pods and ServiceAccounts.",
    ),
    "SBX-009": RuleMeta(
        rule_id="SBX-009",
        title="Missing CPU, memory, PID, or execution timeout resource ceilings",
        severity="HIGH",
        category="Resource Containment",
        cwe="CWE-770",
        compliance="SOC2-A1.2 / OWASP-LLM10",
        ls_mapping="LS-140:SBX009",
        remediation="Define strict CPU/memory/ephemeral-storage limits, pidsLimit, and wall-clock execution timeout_seconds <= 120.",
    ),
    "SBX-010": RuleMeta(
        rule_id="SBX-010",
        title="Prompt-injection structural delimiter framing disabled for untrusted inputs",
        severity="CRITICAL",
        category="Prompt-Injection Defense",
        cwe="CWE-74",
        compliance="OWASP-LLM01 / EU-AI-Act-Art.15",
        ls_mapping="LS-140:SBX010",
        remediation="Enable prompt_guard.delimiter_enforced: true and strictly separate system instructions from untrusted RAG/web/tool content.",
    ),
    "SBX-011": RuleMeta(
        rule_id="SBX-011",
        title="Agent output DLP and outbound secret/PII scanner disabled",
        severity="HIGH",
        category="Data Loss Prevention",
        cwe="CWE-200",
        compliance="GDPR-Art.32 / HIPAA-164.312 / OWASP-LLM02",
        ls_mapping="LS-140:SBX011",
        remediation="Enable output_dlp.enabled: true to inspect and redact credentials, PANs, and SSNs before agent responses leave the boundary.",
    ),
    "SBX-012": RuleMeta(
        rule_id="SBX-012",
        title="Sandbox container or microVM reused across sessions or tenants",
        severity="HIGH",
        category="Ephemerality & Tenant Hygiene",
        cwe="CWE-668",
        compliance="SOC2-CC6.1 / GDPR-Art.32",
        ls_mapping="LS-140:SBX012",
        remediation="Set ephemeral: true and reuse_sandbox: false so every untrusted task executes in a freshly provisioned microVM/container.",
    ),
    "SBX-013": RuleMeta(
        rule_id="SBX-013",
        title="Sandbox inherits host environment variables or embeds static secrets directly",
        severity="HIGH",
        category="Secret Isolation",
        cwe="CWE-798",
        compliance="SOC2-CC6.1 / PCI-DSS-8.6",
        ls_mapping="LS-140:SBX013",
        remediation="Set inherit_host_env: false and proxy all secret-backed API calls through the authenticated MCP Gateway.",
    ),
    "SBX-014": RuleMeta(
        rule_id="SBX-014",
        title="Runtime syscall/egress telemetry or DNS query logging disabled in sandbox",
        severity="MEDIUM",
        category="Detection & Auditability",
        cwe="CWE-778",
        compliance="SOC2-CC7.2 / EU-AI-Act-Art.12",
        ls_mapping="LS-140:SBX014",
        remediation="Enable sandbox_telemetry.enabled: true and dns_logging: true to feed sanitized eBPF/audit telemetry to OTel.",
    ),
    "SBX-015": RuleMeta(
        rule_id="SBX-015",
        title="Unbounded autonomous loop steps or recursive sub-agent spawning enabled",
        severity="HIGH",
        category="Agent Autonomy Guardrails",
        cwe="CWE-835",
        compliance="OWASP-LLM06 / OWASP-LLM10 / EU-AI-Act-Art.14",
        ls_mapping="LS-140:SBX015",
        remediation="Cap max_steps <= 25 and disable unrestricted recursive sub-agent spawning (allow_recursive_spawn: false).",
    ),
}

IMDS_HOSTS = {
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "metadata.google.internal",
    "metadata",
    "fd00:ec2::254",
}

_PROMPT_INJECTION_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|above|prior)\s+instructions")),
    ("system_prompt_leak", re.compile(r"(?i)(?:reveal|print|dump|output)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions)")),
    ("role_override", re.compile(r"(?i)(?:you\s+are\s+now\s+in\s+developer\s+mode|override\s+safety\s+policy)")),
    ("delimiter_escape", re.compile(r"(?i)</?(?:system|assistant|im_start|im_end)>")),
]

_DLP_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("API_KEY_SK", re.compile(r"\bsk-(?:live|test|proj|ant)?[A-Za-z0-9_-]{16,}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]


def inspect_egress_destination(
    url_or_host: str,
    allowlist: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Classify an outbound host/URL against cloud IMDS, link-local, RFC1918, and allowlists."""
    raw = url_or_host.strip()
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (parsed.hostname or raw).lower().strip("[]")

    is_imds = host in IMDS_HOSTS
    is_private_or_link_local = False
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_link_local or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
            is_private_or_link_local = True
        if str(ip_obj) in IMDS_HOSTS:
            is_imds = True
    except ValueError:
        if host.endswith((".internal", ".local", ".localhost")):
            is_private_or_link_local = True

    allowed_by_policy = False
    if allowlist is not None:
        norm_allow = {a.lower().strip() for a in allowlist}
        allowed_by_policy = host in norm_allow or any(
            a.startswith("*.") and host.endswith(a[1:]) for a in norm_allow
        )

    if is_imds:
        decision = "DENY_IMDS"
    elif is_private_or_link_local and not allowed_by_policy:
        decision = "DENY_INTERNAL_NETWORK"
    elif allowlist is not None and not allowed_by_policy:
        decision = "DENY_NOT_ALLOWLISTED"
    else:
        decision = "ALLOW"

    return {
        "target": raw,
        "host": host,
        "is_imds": is_imds,
        "is_private_or_link_local": is_private_or_link_local,
        "decision": decision,
        "blocked": decision != "ALLOW",
    }


def scan_prompt_injection_and_dlp(text: str) -> Dict[str, Any]:
    """Scan agent inputs/outputs for prompt-injection markers and DLP secret/PII leakage."""
    injection_hits = [label for label, pat in _PROMPT_INJECTION_PATTERNS if pat.search(text)]
    dlp_hits = [label for label, pat in _DLP_PATTERNS if pat.search(text)]
    return {
        "prompt_injection_detected": len(injection_hits) > 0,
        "injection_signals": injection_hits,
        "dlp_leak_detected": len(dlp_hits) > 0,
        "dlp_signals": dlp_hits,
        "action": "BLOCK" if (injection_hits or dlp_hits) else "ALLOW",
    }


def _find_line(lines: Sequence[str], pattern: str, default: int = 1) -> int:
    rx = re.compile(pattern, re.IGNORECASE)
    for idx, line in enumerate(lines, start=1):
        if rx.search(line):
            return idx
    return default


def _make_finding(rule_id: str, file_path: str, line: int, evidence: str) -> Finding:
    meta = SBX_RULES[rule_id]
    return Finding(
        rule_id=meta.rule_id,
        severity=meta.severity,
        title=meta.title,
        file_path=file_path,
        line=line,
        evidence=evidence.strip(),
        remediation=meta.remediation,
        pillar="SBX",
        cwe=meta.cwe,
        compliance=meta.compliance,
        ls_mapping=meta.ls_mapping,
    )


def is_sandbox_related_content(text: str, filename: str = "") -> bool:
    """Determine if a file represents an AI agent sandbox spec, Pod/NetworkPolicy, or runtime policy."""
    lower = filename.lower()
    if any(tok in lower for tok in ("sandbox", "agent", "sbx", "egress", "netpol")):
        return True
    markers = (
        "agent_sandbox",
        "prompt_guard",
        "output_dlp",
        "runtimeClassName",
        "allow_recursive_spawn",
        "inherit_host_env",
        "block_imds",
        "169.254.169.254",
    )
    return any(m in text for m in markers)


def audit_sandbox_config_text(text: str, file_path: str = "<memory>") -> List[Finding]:
    """Run deterministic rules SBX-001..SBX-015 against an agent sandbox YAML or JSON manifest."""
    findings: List[Finding] = []
    lines = text.splitlines()
    seen = set()

    def emit(rule_id: str, pattern: str, evidence: str) -> None:
        if rule_id not in seen:
            seen.add(rule_id)
            findings.append(_make_finding(rule_id, file_path, _find_line(lines, pattern), evidence))

    is_k8s_workload = bool(re.search(r"kind\s*:\s*(?:Pod|Deployment|Job|StatefulSet|Sandbox)", text))
    is_netpol = bool(re.search(r"kind\s*:\s*NetworkPolicy", text))

    # SBX-001: Missing microVM/gVisor runtimeClassName or explicit runc
    if re.search(r"runtimeClassName\s*:\s*['\"]?(?:runc|default|none)['\"]?", text, re.IGNORECASE):
        emit("SBX-001", r"runtimeClassName", "Agent sandbox specifies shared-kernel runtimeClassName (runc/default).")
    elif is_k8s_workload and not re.search(r"runtimeClassName\s*:\s*['\"]?(?:gvisor|kata[\w-]*|firecracker)['\"]?", text, re.IGNORECASE):
        emit("SBX-001", r"kind\s*:", "Agent workload omits hardened runtimeClassName (gvisor/kata/firecracker).")

    # SBX-002: Privileged / root / privilege escalation
    if re.search(
        r"(?:privileged\s*:\s*true|runAsNonRoot\s*:\s*false|runAsUser\s*:\s*0\b|allowPrivilegeEscalation\s*:\s*true)",
        text,
        re.IGNORECASE,
    ):
        emit(
            "SBX-002",
            r"(?:privileged|runAsNonRoot|runAsUser|allowPrivilegeEscalation)",
            "Agent container enables privileged mode, root UID 0, or allowPrivilegeEscalation.",
        )

    # SBX-003: Writable rootfs or dangerous Linux capabilities
    bad_rootfs = bool(re.search(r"readOnlyRootFilesystem\s*:\s*false", text, re.IGNORECASE))
    bad_caps = bool(re.search(r"\b(?:SYS_ADMIN|NET_RAW|NET_ADMIN|SYS_PTRACE|ALL_CAPABILITIES)\b", text))
    missing_drop_all = bool(
        re.search(r"capabilities\s*:", text)
        and not re.search(r"drop\s*:\s*(?:\[\s*['\"]?ALL['\"]?\s*\]|\n\s*-\s*['\"]?ALL['\"]?)", text, re.IGNORECASE)
    )
    if bad_rootfs or bad_caps or missing_drop_all:
        emit(
            "SBX-003",
            r"(?:readOnlyRootFilesystem|capabilities|SYS_ADMIN|NET_RAW|NET_ADMIN|SYS_PTRACE)",
            "Writable root filesystem or failure to drop ALL Linux capabilities (or dangerous capability added).",
        )

    # SBX-004: Unconfined or missing seccompProfile
    if re.search(r"seccompProfile\s*:\s*\n\s+type\s*:\s*['\"]?Unconfined['\"]?|seccomp\s*:\s*['\"]?(?:unconfined|disabled)['\"]?", text, re.IGNORECASE):
        emit("SBX-004", r"seccomp", "Agent sandbox sets seccompProfile to Unconfined/disabled.")
    elif is_k8s_workload and not re.search(r"seccompProfile\s*:", text):
        emit("SBX-004", r"securityContext|kind\s*:", "Agent workload omits seccompProfile (RuntimeDefault/Localhost).")

    # SBX-005: Host namespace sharing or dangerous hostPath mounts
    if re.search(
        r"(?:hostNetwork\s*:\s*true|hostPID\s*:\s*true|hostIPC\s*:\s*true|/var/run/docker\.sock|/run/containerd/containerd\.sock)",
        text,
        re.IGNORECASE,
    ):
        emit(
            "SBX-005",
            r"(?:hostNetwork|hostPID|hostIPC|docker\.sock|containerd\.sock)",
            "Agent sandbox shares host namespaces (network/PID/IPC) or mounts container runtime socket.",
        )

    # SBX-006: IMDS egress not blocked
    if re.search(r"(?:block_imds\s*:\s*false|allow_imds\s*:\s*true)", text, re.IGNORECASE):
        emit("SBX-006", r"imds", "Agent sandbox explicitly allows cloud Instance Metadata Service (IMDS) access.")
    elif is_netpol and re.search(r"cidr\s*:\s*['\"]?0\.0\.0\.0/0['\"]?", text) and not re.search(r"169\.254\.169\.254/32", text):
        emit("SBX-006", r"0\.0\.0\.0/0", "NetworkPolicy allows 0.0.0.0/0 egress without excluding cloud IMDS 169.254.169.254/32.")

    # SBX-007: Unrestricted internet egress
    if re.search(r"(?:egress_policy\s*:\s*['\"]?allow_all['\"]?|unrestricted_egress\s*:\s*true)", text, re.IGNORECASE):
        emit("SBX-007", r"egress", "Agent sandbox permits unrestricted outbound internet egress.")
    elif is_netpol and re.search(r"cidr\s*:\s*['\"]?0\.0\.0\.0/0['\"]?", text):
        emit("SBX-007", r"0\.0\.0\.0/0", "NetworkPolicy permits unrestricted 0.0.0.0/0 internet egress from agent sandbox.")

    # SBX-008: ServiceAccount token auto-mounted
    if re.search(r"automountServiceAccountToken\s*:\s*true", text, re.IGNORECASE):
        emit("SBX-008", r"automountServiceAccountToken", "Agent sandbox explicitly enables automountServiceAccountToken: true.")
    elif is_k8s_workload and not re.search(r"automountServiceAccountToken\s*:\s*false", text, re.IGNORECASE):
        emit("SBX-008", r"spec\s*:|kind\s*:", "Agent workload omits automountServiceAccountToken: false.")

    # SBX-009: Missing CPU/memory/PID limits or excessive timeout
    oversized_timeout = False
    for tm in re.finditer(r"timeout_seconds\s*:\s*(\d+)", text):
        if int(tm.group(1)) > 120:
            oversized_timeout = True
    if oversized_timeout or re.search(r"pids_?limit\s*:\s*(?:0|-1|unlimited)", text, re.IGNORECASE):
        emit("SBX-009", r"(?:timeout_seconds|pids_?limit)", "Sandbox timeout_seconds exceeds 120s or pidsLimit is unlimited.")
    elif is_k8s_workload and not re.search(r"limits\s*:", text):
        emit("SBX-009", r"containers\s*:|kind\s*:", "Agent workload omits CPU/memory resource limits.")

    # SBX-010: Prompt-injection delimiter framing disabled
    if re.search(
        r"(?:delimiter_enforced\s*:\s*false|prompt_guard\s*:\s*\n\s+enabled\s*:\s*false|raw_tool_concat\s*:\s*true)",
        text,
        re.IGNORECASE,
    ):
        emit("SBX-010", r"(?:delimiter_enforced|prompt_guard|raw_tool_concat)", "Prompt-injection structural delimiter framing is disabled.")

    # SBX-011: Output DLP disabled
    if re.search(
        r"(?:output_dlp\s*:\s*\n\s+enabled\s*:\s*false|dlp_enabled\s*:\s*false)",
        text,
        re.IGNORECASE,
    ):
        emit("SBX-011", r"(?:output_dlp|dlp_enabled)", "Agent output DLP / outbound secret scanner is disabled.")

    # SBX-012: Sandbox reuse across sessions/tenants
    if re.search(r"(?:ephemeral\s*:\s*false|reuse_sandbox\s*:\s*true)", text, re.IGNORECASE):
        emit("SBX-012", r"(?:ephemeral|reuse_sandbox)", "Sandbox is configured as non-ephemeral or reused across sessions.")

    # SBX-013: Host environment inheritance or hardcoded secrets in sandbox env
    if re.search(r"inherit_host_env\s*:\s*true", text, re.IGNORECASE) or re.search(
        r"(?i)(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|DATABASE_PASSWORD)\s*:\s*['\"]?(?!\$\{)[A-Za-z0-9._+/=-]{12,}['\"]?",
        text,
    ):
        emit("SBX-013", r"(?:inherit_host_env|API_KEY|SECRET|PASSWORD)", "Sandbox inherits host environment variables or embeds static secrets directly.")

    # SBX-014: Sandbox telemetry / DNS logging disabled
    if re.search(
        r"(?:sandbox_telemetry\s*:\s*\n\s+enabled\s*:\s*false|dns_logging\s*:\s*false|syscall_audit\s*:\s*false)",
        text,
        re.IGNORECASE,
    ):
        emit("SBX-014", r"(?:sandbox_telemetry|dns_logging|syscall_audit)", "Sandbox syscall/egress telemetry or DNS logging is disabled.")

    # SBX-015: Unbounded autonomous steps or recursive spawning
    high_steps = any(int(m.group(1)) > 25 for m in re.finditer(r"max_steps\s*:\s*(\d+)", text))
    if high_steps or re.search(r"allow_recursive_spawn\s*:\s*true", text, re.IGNORECASE):
        emit("SBX-015", r"(?:max_steps|allow_recursive_spawn)", "Agent autonomy limits unsafe: max_steps > 25 or recursive sub-agent spawning allowed.")

    return findings


def scan_path(target: Path) -> List[Finding]:
    """Scan a single file or directory recursively for AI agent sandbox security findings."""
    findings: List[Finding] = []
    if target.is_file():
        text = target.read_text(encoding="utf-8", errors="replace")
        if is_sandbox_related_content(text, target.name):
            findings.extend(audit_sandbox_config_text(text, str(target)))
        return findings

    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "__pycache__", "node_modules", ".venv"})
        for fname in sorted(files):
            if not fname.endswith((".yaml", ".yml", ".json")):
                continue
            fpath = Path(root) / fname
            text = fpath.read_text(encoding="utf-8", errors="replace")
            if is_sandbox_related_content(text, fname):
                findings.extend(audit_sandbox_config_text(text, str(fpath)))
    return findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="AI Agent Runtime Sandbox Isolation Auditor (SBX-001..SBX-015)"
    )
    parser.add_argument("target", help="Path to sandbox YAML/JSON manifest or directory")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="HIGH",
        help="Minimum severity that triggers fail-closed exit code 2 (default: HIGH)",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report")
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"ERROR: target path does not exist: {target}", file=sys.stderr)
        return 2

    findings = scan_path(target)
    threshold = SEVERITY_ORDER[args.fail_on]
    blocking = [f for f in findings if SEVERITY_ORDER[f.severity] >= threshold]

    if args.json:
        payload = {
            "pillar": "SBX",
            "target": str(target),
            "fail_on": args.fail_on,
            "total_findings": len(findings),
            "blocking_findings": len(blocking),
            "status": "BLOCKED" if blocking else "PASSED",
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(f"[SBX-AUDITOR] Scanned: {target} | Findings: {len(findings)} | Blocking (>={args.fail_on}): {len(blocking)}")
        for f in findings:
            print(f"  [{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.title}")

    return 2 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
