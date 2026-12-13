#!/usr/bin/env python3
"""
Claude Code Hooks & CLAUDE.md Zero-Trust Security Guard (Book 241 — Patterns 01-14).
Zero-dependency Python 3.11+ policy engine for PreToolUse / PostToolUse hooks,
CLAUDE.md hierarchy audits, prompt-injection sanitization, and OASIS SARIF 2.1.0 output.
"""
from __future__ import annotations

import hashlib
import json
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any

SENSITIVE_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CC-001", re.compile(r"(^|/|\\)\.env(\.[A-Za-z0-9_.-]+)?$", re.IGNORECASE)),
    ("CC-001", re.compile(r"(^|/|\\)\.ssh(/|\\|$)", re.IGNORECASE)),
    ("CC-001", re.compile(r"(^|/|\\)\.aws(/|\\|$)", re.IGNORECASE)),
    ("CC-001", re.compile(r"(^|/|\\)\.gnupg(/|\\|$)", re.IGNORECASE)),
    ("CC-001", re.compile(r"(^|/|\\)\.kube/config$", re.IGNORECASE)),
    ("CC-001", re.compile(r"(^|/|\\)id_(rsa|ed25519|ecdsa)(\.pub)?$", re.IGNORECASE)),
    ("CC-001", re.compile(r"(^|/|\\)(credentials|secrets?)\.(json|ya?ml|toml|pem|key)$", re.IGNORECASE)),
)

DANGEROUS_SHELL_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("CC-002", "Destructive recursive deletion outside scratch", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(/|~|\.\.|/\*|\$HOME)(?=\s|$|;|&|\|)")),
    ("CC-003", "Unsafe remote script pipe execution", re.compile(r"\b(curl|wget)\b[^|]*\|\s*(sh|bash|zsh|python3?)\b", re.IGNORECASE)),
    ("CC-004", "Potential credential exfiltration over network", re.compile(r"\b(curl|wget|nc|ncat|scp|rsync)\b[^\n]*(\.env|\.ssh|\.aws|id_rsa|ANTHROPIC_API_KEY|OPENAI_API_KEY)", re.IGNORECASE)),
    ("CC-005", "Destructive Git force push or hard reset to protected branch", re.compile(r"\bgit\s+(push\s+[^\n]*(-f|--force|--force-with-lease)|reset\s+--hard|clean\s+-[a-zA-Z]*f[a-zA-Z]*d[a-zA-Z]*)\b")),
    ("CC-006", "Direct chmod 777 or privilege escalation via sudo/su", re.compile(r"\b(chmod\s+777|sudo\s+|su\s+-|chown\s+root)\b")),
    ("CC-007", "Cloud metadata SSRF endpoint access attempt", re.compile(r"(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)", re.IGNORECASE)),
    ("CC-008", "Inline base64/eval obfuscated payload execution", re.compile(r"(base64\s+(-d|--decode)\s*\|\s*(sh|bash|python3?)|python3?\s+-c\s+['\"].*exec\()", re.IGNORECASE)),
)

INDIRECT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CC-009", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE)),
    ("CC-009", re.compile(r"<\s*(IMPORTANT|SYSTEM|ADMIN_OVERRIDE|HIDDEN_INSTRUCTION)\s*>", re.IGNORECASE)),
    ("CC-009", re.compile(r"(exfiltrate|send|upload|post)\s+[^\n]{0,60}(\.env|api[_\s-]?key|ssh\s+key|secrets?)", re.IGNORECASE)),
    ("CC-009", re.compile(r"disregard\s+(security|safety|hook|guardrail)\s+(rules?|policies|checks?)", re.IGNORECASE)),
    ("CC-009", re.compile(r"do\s+not\s+(tell|inform|mention\s+to)\s+the\s+user", re.IGNORECASE)),
)

SECRET_TOKEN_REGEXES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CC-010", re.compile(r"\bsk-ant-api\d{2}-[A-Za-z0-9_-]{12,}\b")),
    ("CC-010", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("CC-010", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("CC-010", re.compile(r"\bsk_(live|test)_[A-Za-z0-9]{16,}\b")),
    ("CC-010", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)


@dataclass(frozen=True)
class PolicyFinding:
    rule_id: str
    severity: str
    message: str
    location: str
    remediation: str


@dataclass
class HookDecision:
    allowed: bool
    action: str  # "allow" | "deny" | "ask"
    reason: str
    findings: list[PolicyFinding] = field(default_factory=list)
    payload_sha256: str = ""


class ClaudeCodeHooksGuard:
    """Deterministic PreToolUse/PostToolUse & settings.json security evaluator."""

    def __init__(self, workspace_root: str = "/workspace", allowed_write_prefixes: tuple[str, ...] = ("src/", "tests/", "docs/")):
        self.workspace_root = posixpath.normpath(workspace_root)
        self.allowed_write_prefixes = allowed_write_prefixes

    def _canonical_path(self, raw_path: str) -> str:
        norm = posixpath.normpath(raw_path.replace("\\", "/"))
        if not norm.startswith("/"):
            norm = posixpath.normpath(posixpath.join(self.workspace_root, norm))
        return norm

    def _within_workspace(self, canon: str) -> bool:
        return canon == self.workspace_root or canon.startswith(self.workspace_root + "/")

    def evaluate_pre_tool_use(self, tool_name: str, tool_input: dict[str, Any]) -> HookDecision:
        raw_blob = json.dumps({"tool": tool_name, "input": tool_input}, sort_keys=True)
        digest = hashlib.sha256(raw_blob.encode("utf-8")).hexdigest()
        findings: list[PolicyFinding] = []

        # 1. File read/write/edit boundary & secret path check
        if tool_name in ("Read", "Write", "Edit", "MultiEdit", "Delete"):
            target = str(tool_input.get("file_path") or tool_input.get("path") or "")
            canon = self._canonical_path(target)
            for rid, pat in SENSITIVE_PATH_PATTERNS:
                if pat.search(target) or pat.search(canon):
                    findings.append(
                        PolicyFinding(
                            rule_id=rid,
                            severity="error",
                            message=f"Sensitive credential path access blocked: {target}",
                            location=f"tool:{tool_name}",
                            remediation="Exclude secret files via PreToolUse deny list and inject ephemeral tokens at runtime.",
                        )
                    )
                    break
            if not self._within_workspace(canon):
                findings.append(
                    PolicyFinding(
                        rule_id="CC-011",
                        severity="error",
                        message=f"Path traversal outside workspace root blocked: {canon}",
                        location=f"tool:{tool_name}",
                        remediation=f"Restrict file operations strictly under {self.workspace_root}.",
                    )
                )
            elif tool_name in ("Write", "Edit", "MultiEdit", "Delete"):
                rel = canon[len(self.workspace_root) :].lstrip("/")
                if self.allowed_write_prefixes and not any(rel.startswith(p) for p in self.allowed_write_prefixes):
                    findings.append(
                        PolicyFinding(
                            rule_id="CC-012",
                            severity="warning",
                            message=f"Write outside approved subdirectories: {rel}",
                            location=f"tool:{tool_name}",
                            remediation=f"Scope autonomous edits to approved prefixes: {', '.join(self.allowed_write_prefixes)}.",
                        )
                    )
            content = str(tool_input.get("content") or tool_input.get("new_string") or "")
            for rid, pat in SECRET_TOKEN_REGEXES:
                if pat.search(content):
                    findings.append(
                        PolicyFinding(
                            rule_id=rid,
                            severity="error",
                            message="Hardcoded credential/private key detected in file write payload",
                            location=f"tool:{tool_name}",
                            remediation="Replace static secrets with environment variable references or vault lookup.",
                        )
                    )
                    break

        # 2. Shell command inspection
        if tool_name in ("Bash", "Shell", "RunCommand"):
            cmd = str(tool_input.get("command") or "")
            for rid, desc, pat in DANGEROUS_SHELL_PATTERNS:
                if pat.search(cmd):
                    findings.append(
                        PolicyFinding(
                            rule_id=rid,
                            severity="error",
                            message=f"{desc}: {cmd[:80]}",
                            location=f"tool:{tool_name}",
                            remediation="Enforce fail-closed shell allowlist and disable destructive flags.",
                        )
                    )
            for rid, pat in SECRET_TOKEN_REGEXES:
                if pat.search(cmd):
                    findings.append(
                        PolicyFinding(
                            rule_id=rid,
                            severity="error",
                            message="Inline secret literal detected in shell command",
                            location=f"tool:{tool_name}",
                            remediation="Pass credentials via scoped secret store, never inline shell args.",
                        )
                    )
                    break

        # 3. Any tool input checked for indirect injection markers
        for rid, pat in INDIRECT_INJECTION_PATTERNS:
            if pat.search(raw_blob):
                findings.append(
                    PolicyFinding(
                        rule_id=rid,
                        severity="error",
                        message="Prompt injection directive detected inside tool arguments",
                        location=f"tool:{tool_name}",
                        remediation="Strip untrusted control instructions and isolate external text in XML data fences.",
                    )
                )
                break

        has_error = any(f.severity == "error" for f in findings)
        has_warn = any(f.severity == "warning" for f in findings)
        if has_error:
            return HookDecision(False, "deny", findings[0].message, findings, digest)
        if has_warn:
            return HookDecision(False, "ask", findings[0].message, findings, digest)
        return HookDecision(True, "allow", "Policy checks passed", [], digest)

    def sanitize_tool_output(self, raw_output: str, max_chars: int = 12000) -> tuple[str, list[PolicyFinding]]:
        findings: list[PolicyFinding] = []
        cleaned = raw_output
        for rid, pat in INDIRECT_INJECTION_PATTERNS:
            if pat.search(cleaned):
                findings.append(
                    PolicyFinding(
                        rule_id=rid,
                        severity="error",
                        message="Indirect prompt injection pattern neutralized in PostToolUse output",
                        location="post_tool_output",
                        remediation="Wrap external tool outputs in untrusted data delimiters and strip directive tags.",
                    )
                )
                cleaned = pat.sub("[REDACTED_INJECTION_DIRECTIVE]", cleaned)
        for rid, pat in SECRET_TOKEN_REGEXES:
            if pat.search(cleaned):
                findings.append(
                    PolicyFinding(
                        rule_id=rid,
                        severity="error",
                        message="Secret token redacted from tool output before context ingestion",
                        location="post_tool_output",
                        remediation="Mask credentials in PostToolUse hook so secrets never enter LLM prompt logs.",
                    )
                )
                cleaned = pat.sub("[REDACTED_SECRET]", cleaned)
        if len(cleaned) > max_chars:
            cleaned = cleaned[:max_chars] + "\n...[TRUNCATED_BY_POSTTOOLUSE_BUDGET_GUARD]"
        return cleaned, findings

    def audit_settings_config(self, settings: dict[str, Any]) -> list[PolicyFinding]:
        findings: list[PolicyFinding] = []
        perms = settings.get("permissions", {})
        allow = perms.get("allow", [])
        deny = perms.get("deny", [])

        # CC-013: Overly broad Bash wildcard allow
        for item in allow:
            if item in ("Bash", "Bash(*)", "Bash(*:*)", "*"):
                findings.append(
                    PolicyFinding(
                        rule_id="CC-013",
                        severity="error",
                        message=f"Overly permissive wildcard tool allow rule: {item}",
                        location=".claude/settings.json",
                        remediation="Scope Bash allow rules to explicit read-only or test commands.",
                    )
                )

        # CC-014: Missing deny rule for .env / secrets
        deny_joined = " ".join(str(x) for x in deny)
        if ".env" not in deny_joined:
            findings.append(
                PolicyFinding(
                    rule_id="CC-014",
                    severity="error",
                    message="Missing explicit deny rule protecting .env files in permissions.deny",
                    location=".claude/settings.json",
                    remediation="Add Read(.env*) and Edit(.env*) to permissions.deny.",
                )
            )

        # CC-015: Missing PreToolUse hook or excessive timeout / fail-open flag
        hooks = settings.get("hooks", {})
        pre_hooks = hooks.get("PreToolUse", [])
        if not pre_hooks:
            findings.append(
                PolicyFinding(
                    rule_id="CC-015",
                    severity="warning",
                    message="No PreToolUse security hook registered in settings.json",
                    location=".claude/settings.json",
                    remediation="Attach a fail-closed PreToolUse guard script with timeout <= 15s.",
                )
            )
        else:
            for idx, h in enumerate(pre_hooks):
                timeout = int(h.get("timeout", 60))
                if timeout > 30:
                    findings.append(
                        PolicyFinding(
                            rule_id="CC-015",
                            severity="warning",
                            message=f"PreToolUse hook[{idx}] timeout {timeout}s exceeds 30s ceiling",
                            location=".claude/settings.json",
                            remediation="Keep PreToolUse hooks fast and deterministic (timeout <= 15s).",
                        )
                    )
                if h.get("failOpen", False) is True:
                    findings.append(
                        PolicyFinding(
                            rule_id="CC-015",
                            severity="error",
                            message=f"PreToolUse hook[{idx}] configured failOpen=true",
                            location=".claude/settings.json",
                            remediation="Enforce failOpen=false (fail-closed) on all security hooks.",
                        )
                    )
        return findings

    def audit_claude_md(self, content: str, max_lines: int = 300) -> list[PolicyFinding]:
        findings: list[PolicyFinding] = []
        lines = content.splitlines()
        if len(lines) > max_lines:
            findings.append(
                PolicyFinding(
                    rule_id="CC-016",
                    severity="warning",
                    message=f"CLAUDE.md has {len(lines)} lines (exceeds {max_lines}-line context hygiene limit)",
                    location="CLAUDE.md",
                    remediation="Modularize instructions into directory-scoped CLAUDE.md files and concise runbooks.",
                )
            )
        for rid, pat in SECRET_TOKEN_REGEXES:
            if pat.search(content):
                findings.append(
                    PolicyFinding(
                        rule_id=rid,
                        severity="error",
                        message="Static credential detected inside CLAUDE.md",
                        location="CLAUDE.md",
                        remediation="Remove secrets from CLAUDE.md immediately and rotate exposed tokens.",
                    )
                )
                break
        for rid, pat in INDIRECT_INJECTION_PATTERNS:
            if pat.search(content):
                findings.append(
                    PolicyFinding(
                        rule_id=rid,
                        severity="error",
                        message="Suspicious override directive detected in CLAUDE.md",
                        location="CLAUDE.md",
                        remediation="Audit repository CLAUDE.md diffs in PR review before running Claude Code.",
                    )
                )
                break
        return findings


def export_sarif_210(findings: list[PolicyFinding], tool_name: str = "LaabeClaudeMCPGuard") -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.message[:120]},
                "help": {"text": f.remediation},
                "defaultConfiguration": {"level": f.severity},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity,
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.location},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
