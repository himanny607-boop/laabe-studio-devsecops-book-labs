#!/usr/bin/env python3
"""
Pillar II: Zero-Trust Agent Tool Execution Sandbox & Capability Isolation Auditor
=================================================================================
Zero-dependency Python 3.11+ static & configuration auditing engine for AI Agent
tool execution sandboxes (Kubernetes Pods, Firecracker/Kata MicroVMs, gVisor,
Docker/Compose, capability/HITL policies) and Python tool wrapper ASTs.

Deterministic Rules: SBX-001 .. SBX-015 (15 rules)
Ecosystem Alignment:
  - LS-134 ($129): AI Agent MCP Security, Tool-Schema Rug-Pull & Prompt Firewall Guard Pro
  - LS-130 ($999): 1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault
  - tool_294:      AutoFactory MCP Tool-Schema Poisoning, Hash-Drift & Prompt Firewall Auditor

Run strictly with zero bytecode emission:
  PYTHONDONTWRITEBYTECODE=1 python3 -B agent_tool_sandbox_auditor.py <target>
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from mcp_schema_poison_rugpull_auditor import (
    SEVERITY_ORDER,
    Finding,
    RuleSpec,
)

# ---------------------------------------------------------------------------
# Pillar II Rule Catalog (SBX-001 .. SBX-015)
# ---------------------------------------------------------------------------

SANDBOX_RULES: Dict[str, RuleSpec] = {
    "SBX-001": RuleSpec(
        rule_id="SBX-001",
        pillar="Tool-Sandbox",
        severity="CRITICAL",
        title="Privileged or Root Agent Tool Sandbox Execution (UID 0 / Privileged Container)",
        description=(
            "Tool execution sandbox runs as root (`runAsUser: 0`, `user: root`), sets "
            "`privileged: true`, enables `allowPrivilegeEscalation: true`, or omits "
            "`runAsNonRoot: true`."
        ),
        remediation=(
            "Enforce `runAsNonRoot: true`, explicit unprivileged `runAsUser >= 10000`, "
            "`privileged: false`, and `allowPrivilegeEscalation: false` on every agent tool "
            "container or MicroVM."
        ),
        cwe="CWE-250",
        owasp_agentic="ASI05: Unexpected Code Execution / ASI02: Tool Misuse",
        nist_ai_rmf="MANAGE 2.2 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI05",
            "NIST-AI-RMF": "MANAGE 2.2",
            "SOC2": "CC6.1 / CC6.6",
            "ISO27001": "A.8.2",
        },
    ),
    "SBX-002": RuleSpec(
        rule_id="SBX-002",
        pillar="Tool-Sandbox",
        severity="HIGH",
        title="Writable Root Filesystem in Agent Tool Sandbox",
        description=(
            "Tool sandbox omits `readOnlyRootFilesystem: true` (or sets `read_only: false`), "
            "allowing compromised tools to overwrite binaries, drop persistence scripts, or "
            "modify interpreter libraries."
        ),
        remediation=(
            "Mount the sandbox root filesystem read-only (`readOnlyRootFilesystem: true`) "
            "and expose only an ephemeral size-capped `noexec,nosuid,nodev` `/tmp` scratch volume."
        ),
        cwe="CWE-732",
        owasp_agentic="ASI05: Unexpected Code Execution",
        nist_ai_rmf="MANAGE 2.2",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI05",
            "NIST-AI-RMF": "MANAGE 2.2",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.9",
        },
    ),
    "SBX-003": RuleSpec(
        rule_id="SBX-003",
        pillar="Tool-Sandbox",
        severity="HIGH",
        title="Missing Linux Capability Drop (`ALL`) or Dangerous Capabilities Granted",
        description=(
            "Agent tool sandbox fails to drop all Linux capabilities (`capabilities.drop: ['ALL']`) "
            "or explicitly grants high-risk capabilities (`SYS_ADMIN`, `NET_RAW`, `SYS_PTRACE`, "
            "`DAC_OVERRIDE`, `SYS_MODULE`, `NET_ADMIN`)."
        ),
        remediation=(
            "Drop `ALL` Linux capabilities by default and grant zero added capabilities to "
            "agent tool workers."
        ),
        cwe="CWE-250",
        owasp_agentic="ASI05: Unexpected Code Execution",
        nist_ai_rmf="MANAGE 2.2",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI05",
            "NIST-AI-RMF": "MANAGE 2.2",
            "SOC2": "CC6.1",
            "ISO27001": "A.8.2",
        },
    ),
    "SBX-004": RuleSpec(
        rule_id="SBX-004",
        pillar="Tool-Sandbox",
        severity="HIGH",
        title="Missing Kernel Isolation Boundary (Seccomp-BPF, AppArmor, Landlock, gVisor, or MicroVM)",
        description=(
            "Tool execution environment runs with `seccompProfile.type: Unconfined`, disables "
            "AppArmor/Landlock, or executes untrusted agent code without a hardened kernel "
            "isolation runtime (Firecracker, Kata Containers, or gVisor)."
        ),
        remediation=(
            "Enforce `seccompProfile.type: RuntimeDefault` (or custom least-privilege BPF "
            "profile), enable Landlock/AppArmor LSM confinement, and isolate untrusted code "
            "execution tools inside Firecracker/Kata MicroVMs or gVisor."
        ),
        cwe="CWE-693",
        owasp_agentic="ASI05: Unexpected Code Execution",
        nist_ai_rmf="MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI05",
            "NIST-AI-RMF": "MANAGE 2.4",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.22",
        },
    ),
    "SBX-005": RuleSpec(
        rule_id="SBX-005",
        pillar="Tool-Sandbox",
        severity="CRITICAL",
        title="Dangerous Host Filesystem or Container Runtime Socket Mount in Tool Sandbox",
        description=(
            "Sandbox configuration mounts sensitive host paths (`/`, `/etc`, `/var/run/docker.sock`, "
            "`/run/containerd/containerd.sock`, `~/.ssh`, `~/.aws`, `/proc`, `/sys`), enabling "
            "immediate host escape and credential theft."
        ),
        remediation=(
            "Eliminate all `hostPath` mounts and container socket binds; provide data to agent "
            "tools exclusively via scoped virtual workspaces or authenticated API proxies."
        ),
        cwe="CWE-668",
        owasp_agentic="ASI05: Unexpected Code Execution / ASI03: Privilege Abuse",
        nist_ai_rmf="MANAGE 2.2",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI05 / ASI03",
            "NIST-AI-RMF": "MANAGE 2.2",
            "SOC2": "CC6.1 / CC6.6",
            "ISO27001": "A.8.3",
        },
    ),
    "SBX-006": RuleSpec(
        rule_id="SBX-006",
        pillar="Tool-Sandbox",
        severity="HIGH",
        title="Unrestricted Outbound Egress Network or Host Network Namespace in Tool Sandbox",
        description=(
            "Tool sandbox shares the host network (`hostNetwork: true`, `network_mode: host`), "
            "sets `egress: allow-all` / `egress_policy: unrestricted`, or permits `0.0.0.0/0` "
            "egress without a default-deny egress proxy and cloud metadata (`169.254.169.254`) block."
        ),
        remediation=(
            "Disable `hostNetwork`, enforce default-deny NetworkPolicy / network namespace "
            "isolation, block RFC1918 + `169.254.169.254`, and route permitted HTTPS calls "
            "strictly through an allowlisted egress proxy."
        ),
        cwe="CWE-284",
        owasp_agentic="ASI02: Tool Misuse / ASI05: Unexpected Code Execution",
        nist_ai_rmf="MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI02",
            "NIST-AI-RMF": "MANAGE 2.4",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.20 / A.8.22",
        },
    ),
    "SBX-007": RuleSpec(
        rule_id="SBX-007",
        pillar="Tool-Sandbox",
        severity="HIGH",
        title="Missing Sandbox Compute Quotas (CPU, Memory, PID Limit, or Execution Timeout)",
        description=(
            "Tool execution sandbox omits CPU, memory, PID (`pids_limit`), or wall-clock "
            "timeout quotas, leaving the host vulnerable to fork bombs, memory exhaustion, "
            "and runaway agent denial-of-wallet attacks."
        ),
        remediation=(
            "Enforce hard cgroups v2 limits (`cpu`, `memory`, `pids_limit <= 128`) and strict "
            "per-invocation wall-clock `timeout_seconds <= 60` on every tool sandbox."
        ),
        cwe="CWE-770",
        owasp_agentic="ASI08: Cascading Failures / LLM10: Unbounded Consumption",
        nist_ai_rmf="MEASURE 2.10 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM10:2025",
            "OWASP-Agentic": "ASI08",
            "NIST-AI-RMF": "MEASURE 2.10",
            "SOC2": "A1.2",
            "ISO27001": "A.8.6",
        },
    ),
    "SBX-008": RuleSpec(
        rule_id="SBX-008",
        pillar="Tool-Sandbox",
        severity="CRITICAL",
        title="Python AST: Shell Command Injection in Agent Tool Wrapper (`shell=True` / `os.system`)",
        description=(
            "Python tool wrapper invokes `subprocess.run/Popen/call/check_output(..., shell=True)`, "
            "`os.system()`, `os.popen()`, or `asyncio.create_subprocess_shell()`, allowing "
            "prompt-injected tool arguments to execute arbitrary OS commands."
        ),
        remediation=(
            "Use `subprocess.run([binary, arg1, ...], shell=False)` with fixed allowlisted "
            "executables and strictly validated non-flag argument values inside a sandbox."
        ),
        cwe="CWE-78",
        owasp_agentic="ASI05: Unexpected Code Execution",
        nist_ai_rmf="MEASURE 2.7",
        compliance={
            "OWASP-LLM": "LLM05:2025",
            "OWASP-Agentic": "ASI05",
            "NIST-AI-RMF": "MEASURE 2.7",
            "SOC2": "CC6.1 / CC7.1",
            "ISO27001": "A.8.28",
        },
    ),
    "SBX-009": RuleSpec(
        rule_id="SBX-009",
        pillar="Tool-Sandbox",
        severity="CRITICAL",
        title="Python AST: Dynamic Code Execution or Unsafe Deserialization in Tool Wrapper",
        description=(
            "Python tool wrapper calls `eval()`, `exec()`, `compile()`, `pickle.loads/load()`, "
            "`marshal.loads()`, or `yaml.load()` without `SafeLoader`, enabling arbitrary "
            "Python execution from untrusted agent arguments or tool artifacts."
        ),
        remediation=(
            "Remove `eval`/`exec`/`pickle`; use `json.loads`, `ast.literal_eval`, or "
            "`yaml.safe_load`, and isolate any intentional code-interpreter tool inside a "
            "network-isolated ephemeral MicroVM."
        ),
        cwe="CWE-94",
        owasp_agentic="ASI05: Unexpected Code Execution",
        nist_ai_rmf="MEASURE 2.7",
        compliance={
            "OWASP-LLM": "LLM05:2025",
            "OWASP-Agentic": "ASI05",
            "NIST-AI-RMF": "MEASURE 2.7",
            "SOC2": "CC7.1",
            "ISO27001": "A.8.28",
        },
    ),
    "SBX-010": RuleSpec(
        rule_id="SBX-010",
        pillar="Tool-Sandbox",
        severity="CRITICAL",
        title="Path Traversal Risk in File Tool Wrapper Without Canonical `realpath`/`resolve` Jail",
        description=(
            "A file-access Python tool wrapper opens or reads an agent-supplied path without "
            "canonicalizing via `os.path.realpath()` or `Path.resolve()` and verifying "
            "containment (`is_relative_to` / `commonpath` / prefix check) inside a fixed workspace jail."
        ),
        remediation=(
            "Canonicalize every target path with `Path(base, user_path).resolve(strict=False)` "
            "and assert `resolved.is_relative_to(base.resolve())` before any read/write syscall."
        ),
        cwe="CWE-22",
        owasp_agentic="ASI02: Tool Misuse & Exploitation",
        nist_ai_rmf="MEASURE 2.7",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI02",
            "NIST-AI-RMF": "MEASURE 2.7",
            "SOC2": "CC6.1",
            "ISO27001": "A.8.28",
        },
    ),
    "SBX-011": RuleSpec(
        rule_id="SBX-011",
        pillar="Tool-Sandbox",
        severity="HIGH",
        title="Missing Human-in-the-Loop (HITL) Approval Gate for Destructive or Financial Tool",
        description=(
            "A high-impact tool policy (`delete`, `drop`, `transfer`, `wire`, `refund`, "
            "`deploy`, `send_email`, `exec`, `grant_iam`) allows autonomous execution "
            "(`requires_approval: false`, `hitl: none`, or `auto_approve: true`)."
        ),
        remediation=(
            "Require signed out-of-band Human-in-the-Loop (HITL) capability tokens with "
            "parameter-bound hash verification for every destructive, financial, or external-comms tool."
        ),
        cwe="CWE-862",
        owasp_agentic="ASI02: Tool Misuse / ASI09: Human-Agent Trust",
        nist_ai_rmf="GOVERN 1.4 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI02 / ASI09",
            "NIST-AI-RMF": "GOVERN 1.4",
            "SOC2": "CC6.1 / CC8.1",
            "ISO27001": "A.8.2",
        },
    ),
    "SBX-012": RuleSpec(
        rule_id="SBX-012",
        pillar="Tool-Sandbox",
        severity="HIGH",
        title="Over-Privileged Shared OAuth2/API Credential Across Agent Tools",
        description=(
            "Agent runtime shares a single broad API key/OAuth token (`shared_token`, "
            "`global_api_key`, wildcard scopes `admin`/`*`/`write:all`) across multiple tools "
            "or configures excessive token lifetimes (`token_ttl_seconds > 900`)."
        ),
        remediation=(
            "Issue short-lived (`<= 900s`) per-tool least-privilege OAuth 2.1 / STS capability "
            "tokens scoped to the exact resource and verb required by each invocation."
        ),
        cwe="CWE-269",
        owasp_agentic="ASI03: Identity & Privilege Abuse",
        nist_ai_rmf="MANAGE 2.3",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI03",
            "NIST-AI-RMF": "MANAGE 2.3",
            "SOC2": "CC6.1 / CC6.3",
            "ISO27001": "A.8.2",
        },
    ),
    "SBX-013": RuleSpec(
        rule_id="SBX-013",
        pillar="Tool-Sandbox",
        severity="CRITICAL",
        title="Python AST: Unparameterized SQL String Interpolation in Database Tool Wrapper",
        description=(
            "Database tool wrapper constructs SQL passed to `.execute()` / `.executemany()` "
            "using f-strings, `+` concatenation, `%` formatting, or `.format()`, enabling "
            "prompt-driven SQL injection."
        ),
        remediation=(
            "Use parameterized bound queries (`cursor.execute('SELECT ... WHERE id = %s', (val,))`) "
            "and restrict agent database roles to read-only least-privilege views."
        ),
        cwe="CWE-89",
        owasp_agentic="ASI02: Tool Misuse / ASI05: Unexpected Code Execution",
        nist_ai_rmf="MEASURE 2.7",
        compliance={
            "OWASP-LLM": "LLM05:2025",
            "OWASP-Agentic": "ASI02 / ASI05",
            "NIST-AI-RMF": "MEASURE 2.7",
            "SOC2": "CC7.1",
            "ISO27001": "A.8.28",
        },
    ),
    "SBX-014": RuleSpec(
        rule_id="SBX-014",
        pillar="Tool-Sandbox",
        severity="HIGH",
        title="Python AST: Unvalidated Outbound HTTP Request (SSRF Risk) in Network Tool Wrapper",
        description=(
            "Network tool wrapper passes an agent-controlled URL directly to `urllib.request.urlopen`, "
            "`requests.get/post/request`, or `httpx.get/post` without validating the URL scheme, "
            "domain allowlist, and resolved non-private IP address."
        ),
        remediation=(
            "Validate URLs via `urllib.parse.urlparse`, require `https`, verify host against an "
            "explicit allowlist, and block private/link-local IPs using `ipaddress` before connecting."
        ),
        cwe="CWE-918",
        owasp_agentic="ASI02: Tool Misuse & Exploitation",
        nist_ai_rmf="MEASURE 2.7",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI02",
            "NIST-AI-RMF": "MEASURE 2.7",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.20",
        },
    ),
    "SBX-015": RuleSpec(
        rule_id="SBX-015",
        pillar="Tool-Sandbox",
        severity="MEDIUM",
        title="Missing Immutable Tool-Call Audit Transcript or Hash-Chained Telemetry",
        description=(
            "Agent sandbox or orchestrator disables tool invocation audit logging "
            "(`audit_log: false`, `log_tool_calls: false`) or omits tamper-evident cryptographic "
            "transcript hash chaining (`transcript_hashing: false`)."
        ),
        remediation=(
            "Enable append-only WORM audit logging with SHA-256 hash-chained tool-call "
            "transcripts recording actor identity, tool hash, arguments, and approval token ID."
        ),
        cwe="CWE-778",
        owasp_agentic="ASI09: Human-Agent Trust / Forensics",
        nist_ai_rmf="MEASURE 2.8 / MANAGE 4.1",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI09",
            "NIST-AI-RMF": "MEASURE 2.8",
            "SOC2": "CC7.2 / CC7.3",
            "ISO27001": "A.8.15",
        },
    ),
}

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DANGEROUS_CAPABILITIES: Set[str] = {
    "ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_RAW", "NET_ADMIN",
    "DAC_OVERRIDE", "DAC_READ_SEARCH", "CAP_SYS_ADMIN", "CAP_NET_RAW", "CAP_SYS_PTRACE",
}

DANGEROUS_HOST_MOUNT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"^/+$"),
    re.compile(r"^/(?:etc|root|proc|sys|dev|boot|var/run/docker\.sock|run/containerd)", re.I),
    re.compile(r"(?:docker\.sock|containerd\.sock|crio\.sock|kubelet)", re.I),
    re.compile(r"(?:~|/home/[^/]+|/Users/[^/]+)/(?:\.ssh|\.aws|\.kube|\.gnupg|\.config)", re.I),
)

HIGH_IMPACT_TOOL_KEYWORDS: Tuple[str, ...] = (
    "delete", "drop", "destroy", "purge", "transfer", "wire", "refund",
    "payout", "charge", "send_email", "email_send", "deploy", "exec",
    "shell", "bash", "chmod", "grant", "revoke", "rotate_key", "write_prod",
)

HARDENED_RUNTIMES: Set[str] = {
    "kata", "kata-clh", "kata-fc", "firecracker", "gvisor", "runsc", "microvm", "wasm", "wasmtime",
}


def _make_finding(rule_id: str, file_path: str, line: int, evidence: str) -> Finding:
    r = SANDBOX_RULES[rule_id]
    return Finding(
        rule_id=r.rule_id,
        pillar=r.pillar,
        severity=r.severity,
        title=r.title,
        file_path=file_path,
        line=max(1, line),
        evidence=evidence[:280],
        remediation=r.remediation,
        cwe=r.cwe,
        owasp_agentic=r.owasp_agentic,
        nist_ai_rmf=r.nist_ai_rmf,
        product=r.product,
    )


def _dedupe_findings(findings: List[Finding]) -> List[Finding]:
    seen: Set[Tuple[str, str, int, str]] = set()
    out: List[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file_path, f.line, f.evidence)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


# ---------------------------------------------------------------------------
# Python AST Tool-Wrapper Security Analyzer (SBX-008, 009, 010, 013, 014)
# ---------------------------------------------------------------------------

def _get_call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        parts: List[str] = [func.attr]
        cur = func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _is_dynamic_sql_expr(expr: ast.AST) -> bool:
    """Return True if SQL expression uses f-string, + concat, % format, or .format()."""
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        return True
    return False


class _PythonToolWrapperVisitor(ast.NodeVisitor):
    """AST analyzer inspecting Python agent tool wrappers for execution flaws."""

    def __init__(self, file_path: str) -> None:
        self.file_path = file_path
        self.findings: List[Finding] = []

    def _func_has_path_jail(self, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        has_canon = False
        has_containment = False
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                cname = _get_call_name(node)
                if cname.endswith(("realpath", "resolve", "abspath", "commonpath")):
                    has_canon = True
                if cname.endswith(("is_relative_to", "startswith", "commonpath")):
                    has_containment = True
            elif isinstance(node, ast.Attribute) and node.attr in ("is_relative_to", "resolve"):
                if node.attr == "resolve":
                    has_canon = True
                else:
                    has_containment = True
        return has_canon and has_containment

    def _func_has_ssrf_guard(self, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        has_parse_or_allow = False
        has_ip_or_domain = False
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                cname = _get_call_name(node)
                if any(k in cname for k in ("urlparse", "ip_address", "ip_network", "validate_url", "is_allowed")):
                    has_parse_or_allow = True
                if any(k in cname for k in ("ip_address", "getaddrinfo", "validate_url", "is_allowed")):
                    has_ip_or_domain = True
            elif isinstance(node, ast.Name) and any(
                k in node.id.lower() for k in ("allowed_hosts", "allowed_domains", "allowlist")
            ):
                has_ip_or_domain = True
            elif isinstance(node, ast.Attribute) and node.attr in ("is_private", "is_loopback", "is_link_local", "hostname"):
                has_ip_or_domain = True
        return has_parse_or_allow and has_ip_or_domain

    def _check_function(self, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        param_names = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
        has_path_jail = self._func_has_path_jail(fn)
        has_ssrf_guard = self._func_has_ssrf_guard(fn)

        for node in ast.walk(fn):
            if not isinstance(node, ast.Call):
                continue
            cname = _get_call_name(node)
            lineno = getattr(node, "lineno", fn.lineno)

            # SBX-008: Shell command injection
            if cname in ("os.system", "os.popen", "commands.getoutput", "asyncio.create_subprocess_shell"):
                self.findings.append(
                    _make_finding("SBX-008", self.file_path, lineno, f"Shell execution call '{cname}()' in '{fn.name}'")
                )
            elif cname.startswith("subprocess.") and cname.split(".")[-1] in (
                "run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput",
            ):
                if cname.endswith(("getoutput", "getstatusoutput")):
                    self.findings.append(
                        _make_finding("SBX-008", self.file_path, lineno, f"Shell call '{cname}()' in '{fn.name}'")
                    )
                else:
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.findings.append(
                                _make_finding(
                                    "SBX-008",
                                    self.file_path,
                                    lineno,
                                    f"'{cname}(..., shell=True)' in tool wrapper '{fn.name}'",
                                )
                            )

            # SBX-009: Dynamic code execution & unsafe deserialization
            if cname in ("eval", "exec", "compile", "__import__", "pickle.loads", "pickle.load", "marshal.loads", "shelve.open"):
                self.findings.append(
                    _make_finding("SBX-009", self.file_path, lineno, f"Unsafe dynamic exec/deserialization '{cname}()' in '{fn.name}'")
                )
            elif cname == "yaml.load":
                safe_loader = False
                for kw in node.keywords:
                    if kw.arg == "Loader" and isinstance(kw.value, (ast.Name, ast.Attribute)):
                        loader_txt = ast.unparse(kw.value) if hasattr(ast, "unparse") else ""
                        if "SafeLoader" in loader_txt or "CSafeLoader" in loader_txt:
                            safe_loader = True
                if not safe_loader:
                    self.findings.append(
                        _make_finding("SBX-009", self.file_path, lineno, f"Unsafe 'yaml.load()' without SafeLoader in '{fn.name}'")
                    )

            # SBX-010: Path traversal in file tool wrapper
            is_file_open = cname in ("open", "io.open", "pathlib.Path.read_text", "pathlib.Path.write_text")
            is_path_method = (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in ("read_text", "write_text", "read_bytes", "write_bytes", "open")
            )
            if (is_file_open or is_path_method) and param_names and not has_path_jail:
                # Check whether a function parameter flows into the open/Path expression
                refs = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
                if refs & param_names:
                    self.findings.append(
                        _make_finding(
                            "SBX-010",
                            self.file_path,
                            lineno,
                            f"File access '{cname or node.func.attr}' in '{fn.name}' uses parameter without realpath/resolve jail",
                        )
                    )

            # SBX-013: Unparameterized SQL string interpolation
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "executemany", "executescript"):
                if node.args and _is_dynamic_sql_expr(node.args[0]):
                    self.findings.append(
                        _make_finding(
                            "SBX-013",
                            self.file_path,
                            lineno,
                            f"Dynamic SQL string interpolation passed to '.{node.func.attr}()' in '{fn.name}'",
                        )
                    )
                elif node.args and isinstance(node.args[0], ast.Name):
                    var_name = node.args[0].id
                    # Check if assigned dynamically inside function
                    for stmt in ast.walk(fn):
                        if isinstance(stmt, ast.Assign):
                            for tgt in stmt.targets:
                                if isinstance(tgt, ast.Name) and tgt.id == var_name and _is_dynamic_sql_expr(stmt.value):
                                    self.findings.append(
                                        _make_finding(
                                            "SBX-013",
                                            self.file_path,
                                            lineno,
                                            f"Dynamic SQL variable '{var_name}' passed to '.{node.func.attr}()' in '{fn.name}'",
                                        )
                                    )

            # SBX-014: Unvalidated outbound HTTP request (SSRF)
            if cname in (
                "urllib.request.urlopen",
                "urlopen",
                "requests.get", "requests.post", "requests.put", "requests.delete", "requests.request",
                "httpx.get", "httpx.post", "httpx.request",
            ):
                if param_names and not has_ssrf_guard:
                    refs = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
                    if refs & param_names:
                        self.findings.append(
                            _make_finding(
                                "SBX-014",
                                self.file_path,
                                lineno,
                                f"Outbound HTTP call '{cname}()' in '{fn.name}' uses unvalidated parameter (SSRF risk)",
                            )
                        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_function(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_function(node)
        self.generic_visit(node)


def audit_python_tool_source(source: str, file_path: str) -> List[Finding]:
    """Run Python AST security audit on a tool wrapper source string."""
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        return []
    visitor = _PythonToolWrapperVisitor(file_path)
    visitor.visit(tree)

    # Also catch module-level unsafe calls (SBX-008 / SBX-009) outside functions
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for node in ast.walk(stmt):
            if not isinstance(node, ast.Call):
                continue
            cname = _get_call_name(node)
            lineno = getattr(node, "lineno", 1)
            if cname in ("os.system", "os.popen"):
                visitor.findings.append(
                    _make_finding("SBX-008", file_path, lineno, f"Top-level shell call '{cname}()'")
                )
            elif cname.startswith("subprocess."):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        visitor.findings.append(
                            _make_finding("SBX-008", file_path, lineno, f"Top-level '{cname}(..., shell=True)'")
                        )
            elif cname in ("eval", "exec", "pickle.loads", "pickle.load"):
                visitor.findings.append(
                    _make_finding("SBX-009", file_path, lineno, f"Top-level dynamic exec/deserialization '{cname}()'")
                )
    return _dedupe_findings(visitor.findings)


# ---------------------------------------------------------------------------
# Structured Sandbox & Capability Policy Auditor (SBX-001..007, 011, 012, 015)
# ---------------------------------------------------------------------------

def _iter_containers(doc: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    """Extract sandbox container/pod/microvm definitions from K8s or custom JSON specs."""
    out: List[Tuple[str, Dict[str, Any]]] = []
    # K8s Pod / Deployment
    spec = doc.get("spec")
    if isinstance(spec, dict):
        if isinstance(spec.get("template"), dict) and isinstance(spec["template"].get("spec"), dict):
            spec = spec["template"]["spec"]
        containers = spec.get("containers")
        if isinstance(containers, list):
            for idx, c in enumerate(containers):
                if isinstance(c, dict):
                    out.append((str(c.get("name", f"container_{idx}")), c))
    # Custom sandbox spec
    if isinstance(doc.get("sandbox"), dict):
        out.append((str(doc["sandbox"].get("name", "sandbox")), doc["sandbox"]))
    elif not out and any(
        k in doc
        for k in (
            "securityContext", "runAsUser", "privileged", "readOnlyRootFilesystem",
            "capabilities", "seccompProfile", "runtimeClassName", "egress_policy",
            "egress", "hostNetwork", "volumes", "mounts", "limits", "resources", "pids_limit",
        )
    ):
        out.append((str(doc.get("name", "sandbox")), doc))
    return out


def audit_sandbox_document(doc: Dict[str, Any], file_path: str) -> List[Finding]:
    """Audit a structured JSON/dict agent tool sandbox or capability policy document."""
    findings: List[Finding] = []
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else doc
    if isinstance(spec, dict) and isinstance(spec.get("template"), dict) and isinstance(spec["template"].get("spec"), dict):
        spec = spec["template"]["spec"]

    containers = _iter_containers(doc)
    pod_sc = spec.get("securityContext") if isinstance(spec, dict) and isinstance(spec.get("securityContext"), dict) else {}
    runtime_class = str(
        (spec.get("runtimeClassName") if isinstance(spec, dict) else None)
        or doc.get("runtimeClassName")
        or doc.get("runtime")
        or (doc.get("sandbox", {}).get("runtime") if isinstance(doc.get("sandbox"), dict) else "")
        or ""
    ).lower()

    for idx, (cname, c) in enumerate(containers, start=1):
        sc = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else c

        # SBX-001: Privileged or root execution
        run_as_user = sc.get("runAsUser", pod_sc.get("runAsUser"))
        run_as_non_root = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
        privileged = sc.get("privileged", c.get("privileged"))
        allow_esc = sc.get("allowPrivilegeEscalation", c.get("allowPrivilegeEscalation"))
        user_str = str(c.get("user", sc.get("user", ""))).lower()

        if (
            privileged is True
            or allow_esc is True
            or run_as_user == 0
            or user_str in ("0", "root", "0:0")
            or run_as_non_root is False
        ):
            findings.append(
                _make_finding(
                    "SBX-001",
                    file_path,
                    idx,
                    f"Sandbox '{cname}' allows root/privileged execution (privileged={privileged}, runAsUser={run_as_user}, allowPrivilegeEscalation={allow_esc})",
                )
            )

        # SBX-002: Writable root filesystem
        ro_rootfs = sc.get("readOnlyRootFilesystem", c.get("readOnlyRootFilesystem", c.get("read_only")))
        if ro_rootfs is False or (ro_rootfs is None and isinstance(c.get("securityContext"), dict)):
            findings.append(
                _make_finding(
                    "SBX-002",
                    file_path,
                    idx,
                    f"Sandbox '{cname}' has writable root filesystem (readOnlyRootFilesystem={ro_rootfs})",
                )
            )

        # SBX-003: Linux capabilities
        caps = sc.get("capabilities") if isinstance(sc.get("capabilities"), dict) else c.get("capabilities")
        cap_add = c.get("cap_add") if isinstance(c.get("cap_add"), list) else []
        if isinstance(caps, dict):
            drops = [str(x).upper() for x in (caps.get("drop") or [])]
            adds = [str(x).upper() for x in (caps.get("add") or [])]
            if "ALL" not in drops or (set(adds) & DANGEROUS_CAPABILITIES):
                findings.append(
                    _make_finding(
                        "SBX-003",
                        file_path,
                        idx,
                        f"Sandbox '{cname}' insecure Linux capabilities (drop={drops}, add={adds})",
                    )
                )
        elif cap_add and (set(str(x).upper() for x in cap_add) & DANGEROUS_CAPABILITIES):
            findings.append(
                _make_finding(
                    "SBX-003",
                    file_path,
                    idx,
                    f"Sandbox '{cname}' grants dangerous cap_add={cap_add}",
                )
            )
        elif isinstance(c.get("securityContext"), dict) and "capabilities" not in sc:
            findings.append(
                _make_finding(
                    "SBX-003",
                    file_path,
                    idx,
                    f"Sandbox '{cname}' omits capabilities.drop=['ALL']",
                )
            )

        # SBX-004: Kernel isolation boundary (Seccomp / AppArmor / Landlock / MicroVM)
        seccomp = sc.get("seccompProfile") or pod_sc.get("seccompProfile") or c.get("seccomp")
        landlock = c["landlock"] if "landlock" in c else doc.get("landlock")
        apparmor = sc.get("appArmorProfile") or c.get("apparmor")
        seccomp_type = str(seccomp.get("type", "")) if isinstance(seccomp, dict) else str(seccomp or "")
        if (
            seccomp_type.lower() in ("unconfined", "disabled", "none", "false")
            or landlock is False
            or (
                c.get("untrusted_code_execution") is True
                and runtime_class not in HARDENED_RUNTIMES
                and not seccomp_type
            )
        ):
            findings.append(
                _make_finding(
                    "SBX-004",
                    file_path,
                    idx,
                    f"Sandbox '{cname}' lacks Seccomp/AppArmor/Landlock/MicroVM kernel isolation (seccomp={seccomp_type}, runtime={runtime_class})",
                )
            )
        elif isinstance(c.get("securityContext"), dict) and not seccomp and not apparmor and not landlock and runtime_class not in HARDENED_RUNTIMES:
            findings.append(
                _make_finding(
                    "SBX-004",
                    file_path,
                    idx,
                    f"Sandbox '{cname}' omits seccompProfile/AppArmor/Landlock and MicroVM runtimeClassName",
                )
            )

        # SBX-007: Resource quotas (CPU, memory, PIDs, timeout)
        resources = c.get("resources") if isinstance(c.get("resources"), dict) else {}
        limits = resources.get("limits") if isinstance(resources.get("limits"), dict) else (
            c.get("limits") if isinstance(c.get("limits"), dict) else {}
        )
        pids = c.get("pids_limit", c.get("pidsLimit", limits.get("pids")))
        timeout = c.get("timeout_seconds", c.get("timeout", doc.get("timeout_seconds")))
        has_quota_context = any(k in c for k in ("resources", "limits", "pids_limit", "timeout_seconds", "securityContext"))
        if has_quota_context:
            missing_q: List[str] = []
            if not limits.get("cpu"):
                missing_q.append("cpu")
            if not limits.get("memory"):
                missing_q.append("memory")
            if pids is None or (isinstance(pids, (int, float)) and pids <= 0):
                missing_q.append("pids_limit")
            if timeout is None or (isinstance(timeout, (int, float)) and (timeout <= 0 or timeout > 300)):
                missing_q.append("timeout_seconds<=300")
            if missing_q:
                findings.append(
                    _make_finding(
                        "SBX-007",
                        file_path,
                        idx,
                        f"Sandbox '{cname}' missing/excessive compute quotas: {', '.join(missing_q)}",
                    )
                )

    # SBX-005: Host filesystem & container socket mounts
    volumes = (spec.get("volumes") if isinstance(spec, dict) else None) or doc.get("volumes") or doc.get("mounts") or []
    if isinstance(doc.get("sandbox"), dict) and isinstance(doc["sandbox"].get("mounts"), list):
        volumes = list(volumes) + list(doc["sandbox"]["mounts"])
    if isinstance(volumes, list):
        for v_idx, v in enumerate(volumes, start=1):
            host_path = ""
            if isinstance(v, dict):
                if isinstance(v.get("hostPath"), dict):
                    host_path = str(v["hostPath"].get("path", ""))
                else:
                    host_path = str(v.get("source") or v.get("host_path") or v.get("host") or "")
            elif isinstance(v, str):
                host_path = v.split(":", 1)[0]
            if host_path and any(p.search(host_path) for p in DANGEROUS_HOST_MOUNT_PATTERNS):
                findings.append(
                    _make_finding(
                        "SBX-005",
                        file_path,
                        v_idx,
                        f"Dangerous host mount exposed to agent sandbox: '{host_path}'",
                    )
                )

    # SBX-006: Unrestricted egress network or hostNetwork
    egress = (
        doc.get("egress_policy")
        or doc.get("egress")
        or (doc.get("sandbox", {}).get("egress") if isinstance(doc.get("sandbox"), dict) else None)
        or (spec.get("egress") if isinstance(spec, dict) else None)
    )
    host_net = (
        (spec.get("hostNetwork") if isinstance(spec, dict) else None)
        or doc.get("hostNetwork")
        or (doc.get("sandbox", {}).get("hostNetwork") if isinstance(doc.get("sandbox"), dict) else None)
    )
    net_mode = str(doc.get("network_mode") or (doc.get("sandbox", {}).get("network_mode") if isinstance(doc.get("sandbox"), dict) else "") or "").lower()
    if host_net is True or net_mode == "host":
        findings.append(
            _make_finding("SBX-006", file_path, 1, "Sandbox uses host network namespace (hostNetwork=true)")
        )
    elif isinstance(egress, str) and egress.lower() in ("allow-all", "unrestricted", "open", "any", "0.0.0.0/0"):
        findings.append(
            _make_finding("SBX-006", file_path, 1, f"Sandbox allows unrestricted outbound egress: '{egress}'")
        )
    elif isinstance(egress, dict):
        if egress.get("allow_all") is True or "0.0.0.0/0" in (egress.get("allowed_cidrs") or []) or egress.get("block_metadata_ip") is False:
            findings.append(
                _make_finding("SBX-006", file_path, 1, f"Sandbox egress policy permits wildcard/metadata traffic: {egress}")
            )

    # SBX-011: Missing Human-in-the-Loop (HITL) approval gate for destructive/financial tools
    tool_policies = doc.get("tool_policies") or doc.get("capabilities_policy") or doc.get("actions") or []
    if isinstance(tool_policies, dict):
        tool_policies = [{"name": k, **(v if isinstance(v, dict) else {})} for k, v in tool_policies.items()]
    if isinstance(tool_policies, list):
        for p_idx, pol in enumerate(tool_policies, start=1):
            if not isinstance(pol, dict):
                continue
            tname = str(pol.get("name") or pol.get("tool") or "").lower()
            impact = str(pol.get("impact") or pol.get("risk") or "").lower()
            is_high_impact = impact in ("high", "critical", "destructive", "financial") or any(
                k in tname for k in HIGH_IMPACT_TOOL_KEYWORDS
            )
            if is_high_impact:
                req_approval = pol.get("requires_approval", pol.get("hitl_required"))
                hitl = str(pol.get("hitl", "")).lower()
                auto_app = pol.get("auto_approve")
                if req_approval is False or auto_app is True or hitl in ("none", "disabled", "off") or (req_approval is None and hitl == ""):
                    findings.append(
                        _make_finding(
                            "SBX-011",
                            file_path,
                            p_idx,
                            f"High-impact tool '{tname}' lacks mandatory HITL approval gate (requires_approval={req_approval}, auto_approve={auto_app})",
                        )
                    )

    # SBX-012: Shared over-privileged OAuth2/API credentials across tools
    auth_cfg = doc.get("tool_auth") or doc.get("credentials") or doc.get("oauth") or doc
    if isinstance(auth_cfg, dict):
        if auth_cfg.get("shared_token") is True or auth_cfg.get("global_api_key") or auth_cfg.get("per_tool_scoping") is False:
            findings.append(
                _make_finding(
                    "SBX-012",
                    file_path,
                    1,
                    "Agent toolkit uses shared/global credential instead of per-tool least-privilege scoped tokens",
                )
            )
        scopes = auth_cfg.get("scopes") or auth_cfg.get("oauth_scopes") or []
        if isinstance(scopes, list) and any(str(s).lower() in ("*", "admin", "write:all", "repo", "full_access") for s in scopes):
            findings.append(
                _make_finding(
                    "SBX-012",
                    file_path,
                    1,
                    f"Over-privileged wildcard/admin OAuth scopes granted to agent tools: {scopes}",
                )
            )
        ttl = auth_cfg.get("token_ttl_seconds")
        if isinstance(ttl, (int, float)) and ttl > 900:
            findings.append(
                _make_finding(
                    "SBX-012",
                    file_path,
                    1,
                    f"Agent tool token TTL ({ttl}s) exceeds 900s zero-trust maximum",
                )
            )

    # SBX-015: Missing immutable tool-call audit transcript / hash chaining
    audit_cfg = doc.get("audit") if isinstance(doc.get("audit"), dict) else doc
    if isinstance(audit_cfg, dict):
        if (
            audit_cfg.get("audit_log") is False
            or audit_cfg.get("log_tool_calls") is False
            or audit_cfg.get("transcript_hashing") is False
            or audit_cfg.get("immutable_sink") is False
        ):
            findings.append(
                _make_finding(
                    "SBX-015",
                    file_path,
                    1,
                    "Tool execution audit logging or cryptographic transcript hash-chaining is disabled",
                )
            )

    return _dedupe_findings(findings)


# ---------------------------------------------------------------------------
# Line-Based Fallback Auditor for YAML / Dockerfiles / Compose
# ---------------------------------------------------------------------------

def audit_sandbox_text_fallback(text: str, file_path: str) -> List[Finding]:
    """Audit YAML/Kubernetes/Docker sandbox manifests when JSON parsing is not applicable."""
    findings: List[Finding] = []
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        if re.search(r"(?:privileged\s*:\s*true|runAsUser\s*:\s*0\b|allowPrivilegeEscalation\s*:\s*true|runAsNonRoot\s*:\s*false)", line, re.I):
            findings.append(_make_finding("SBX-001", file_path, lineno, f"Privileged/root sandbox setting: {line.strip()}"))
        if re.search(r"(?:readOnlyRootFilesystem\s*:\s*false|read_only\s*:\s*false)", line, re.I):
            findings.append(_make_finding("SBX-002", file_path, lineno, f"Writable rootfs: {line.strip()}"))
        if re.search(r"\b(?:SYS_ADMIN|SYS_PTRACE|NET_RAW|DAC_OVERRIDE|SYS_MODULE)\b", line):
            findings.append(_make_finding("SBX-003", file_path, lineno, f"Dangerous Linux capability: {line.strip()}"))
        if re.search(r"(?:seccompProfile.*Unconfined|type\s*:\s*Unconfined|landlock\s*:\s*false)", line, re.I):
            findings.append(_make_finding("SBX-004", file_path, lineno, f"Unconfined kernel isolation: {line.strip()}"))
        if re.search(r"(?:/var/run/docker\.sock|/run/containerd|hostPath:\s*$|path\s*:\s*['\"]?/(?:etc|root|proc|sys)?['\"]?\s*$|~/\.ssh|~/\.aws)", line, re.I):
            if "hostPath:" not in line.strip() or len(line.strip()) > 9:
                findings.append(_make_finding("SBX-005", file_path, lineno, f"Dangerous host mount: {line.strip()}"))
        if re.search(r"(?:hostNetwork\s*:\s*true|network_mode\s*:\s*['\"]?host['\"]?|egress(?:_policy)?\s*:\s*['\"]?(?:allow-all|unrestricted)['\"]?)", line, re.I):
            findings.append(_make_finding("SBX-006", file_path, lineno, f"Unrestricted network/egress: {line.strip()}"))
        if re.search(r"(?:pids_limit\s*:\s*0\b|timeout_seconds\s*:\s*(?:0|null|none)\b)", line, re.I):
            findings.append(_make_finding("SBX-007", file_path, lineno, f"Disabled resource/timeout quota: {line.strip()}"))
        if re.search(r"(?:requires_approval\s*:\s*false|auto_approve\s*:\s*true|hitl\s*:\s*none)", line, re.I):
            findings.append(_make_finding("SBX-011", file_path, lineno, f"Disabled HITL approval gate: {line.strip()}"))
        if re.search(r"(?:shared_token\s*:\s*true|per_tool_scoping\s*:\s*false)", line, re.I):
            findings.append(_make_finding("SBX-012", file_path, lineno, f"Shared over-privileged tool token: {line.strip()}"))
        if re.search(r"(?:audit_log\s*:\s*false|log_tool_calls\s*:\s*false|transcript_hashing\s*:\s*false)", line, re.I):
            findings.append(_make_finding("SBX-015", file_path, lineno, f"Disabled immutable tool audit log: {line.strip()}"))
    return _dedupe_findings(findings)


def _is_sandbox_candidate_file(path: Path) -> bool:
    suf = path.suffix.lower()
    if suf == ".py":
        # Avoid auditing test suites themselves unless explicitly targeted
        return not path.name.startswith("test_")
    if suf in (".json", ".yaml", ".yml", ".toml"):
        return True
    return False


def audit_sandbox_file(path: Path) -> List[Finding]:
    """Audit a single Python tool wrapper or sandbox configuration file."""
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    file_str = str(path)
    if path.suffix.lower() == ".py":
        return audit_python_tool_source(raw, file_str)
    if path.suffix.lower() == ".json":
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            return audit_sandbox_text_fallback(raw, file_str)
        if isinstance(doc, dict):
            return audit_sandbox_document(doc, file_str)
        return []
    return audit_sandbox_text_fallback(raw, file_str)


def audit_sandbox_target(target: Path) -> List[Finding]:
    """Audit a file or directory recursively for Pillar II rules (SBX-001..SBX-015)."""
    if target.is_file():
        return audit_sandbox_file(target)
    findings: List[Finding] = []
    if target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file() and _is_sandbox_candidate_file(p):
                findings.extend(audit_sandbox_file(p))
    return _dedupe_findings(findings)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar II: Zero-Trust Agent Tool Sandbox & Python AST Auditor (SBX-001..015)"
    )
    parser.add_argument("target", help="Target sandbox config, Python tool wrapper, or directory")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit findings as JSON")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        help="Fail-closed severity threshold (default: HIGH)",
    )
    args = parser.parse_args(argv)
    target = Path(args.target)
    if not target.exists():
        print(f"ERROR: target not found: {target}", file=sys.stderr)
        return 2

    findings = audit_sandbox_target(target)
    if args.as_json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.evidence}")
        print(f"Total Sandbox Pillar II findings: {len(findings)}")

    threshold = SEVERITY_ORDER[args.fail_on]
    blocked = any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)
    return 2 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
