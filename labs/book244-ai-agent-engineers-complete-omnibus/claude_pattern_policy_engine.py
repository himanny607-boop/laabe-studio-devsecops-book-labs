#!/usr/bin/env python3
"""Volume II Core Module: Claude Code Production Pattern & Hook Policy Engine.

Zero-dependency Python 3.11+ engine implementing layered CLAUDE.md contract
parsing and anti-bloat auditing, fail-closed PreToolUse and PostToolUse hooks,
sensitive path and destructive shell/Git blocking, indirect prompt-injection
redaction, subagent context isolation budgets, and HMAC-SHA256 hash-chained
tamper-evident audit ledgers.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import posixpath
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


HOOK_DECISION_ALLOW = "ALLOW"
HOOK_DECISION_DENY = "DENY"
HOOK_DECISION_ASK = "ASK"

LAYER_PRECEDENCE: dict[str, int] = {
    "enterprise": 400,
    "repository": 300,
    "directory": 200,
    "local": 100,
}

SENSITIVE_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("dotenv_file", re.compile(r"(^|/)\.env(\.[A-Za-z0-9._-]+)?$", re.IGNORECASE)),
    ("ssh_directory", re.compile(r"(^|/)(\.ssh|id_rsa|id_ed25519|id_ecdsa|authorized_keys)(/|$)", re.IGNORECASE)),
    ("cloud_credentials", re.compile(r"(^|/)(\.aws/credentials|\.aws/config|\.kube/config|\.gcp/|\.azure/|application_default_credentials\.json)", re.IGNORECASE)),
    ("package_auth", re.compile(r"(^|/)(\.npmrc|\.pypirc|\.netrc|\.docker/config\.json)$", re.IGNORECASE)),
    ("git_internals", re.compile(r"(^|/)\.git/(config|hooks|credentials)(/|$)", re.IGNORECASE)),
    ("system_auth", re.compile(r"^/etc/(shadow|sudoers|passwd)$", re.IGNORECASE)),
    ("private_key_ext", re.compile(r"\.(pem|key|p12|pfx|jks)$", re.IGNORECASE)),
)

DANGEROUS_SHELL_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("CC-POL-004", "Destructive recursive delete on root or broad target", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(/\*?|/\s|\.\.|~|\$HOME|\*)(?=\s|$|;|&&|\|)")),
    ("CC-POL-005", "Remote pipe-to-shell execution detected", re.compile(r"\b(curl|wget)\b[^\n|]{0,200}\|\s*(sudo\s+)?(sh|bash|zsh|python3?)\b", re.IGNORECASE)),
    ("CC-POL-006", "Reverse shell or raw socket exfiltration pattern", re.compile(r"(/dev/tcp/|nc\s+-[a-zA-Z]*e|mkfifo\s+/tmp/|bash\s+-i\s+>&)", re.IGNORECASE)),
    ("CC-POL-007", "Environment or secret exfiltration via network tool", re.compile(r"\b(env|printenv|cat\s+[^\n]*\.env)\b[^\n|]{0,120}\|\s*(curl|wget|nc|python3?)\b", re.IGNORECASE)),
    ("CC-POL-008", "Base64 decode piped directly into shell execution", re.compile(r"\bbase64\s+(-d|--decode)\b[^\n|]{0,120}\|\s*(sh|bash|zsh)\b", re.IGNORECASE)),
    ("CC-POL-009", "World-writable permission escalation (chmod 777)", re.compile(r"\bchmod\s+(-R\s+)?(0?777|a\+rwx)\b")),
    ("CC-POL-010", "Destructive disk or filesystem command", re.compile(r"\b(mkfs\.[a-z0-9]+|dd\s+if=/dev/|shred\s+-)\b", re.IGNORECASE)),
)

DANGEROUS_GIT_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("CC-POL-011", "Git force-push can destroy shared branch history", re.compile(r"\bgit\s+push\b[^\n]*(\s--force\b|\s-f\b|\s--force-with-lease\s+origin\s+(main|master))", re.IGNORECASE)),
    ("CC-POL-012", "Git hard reset or clean -fdx discards uncommitted work", re.compile(r"\bgit\s+(reset\s+--hard|clean\s+-[a-zA-Z]*f[a-zA-Z]*d[a-zA-Z]*x)\b", re.IGNORECASE)),
    ("CC-POL-013", "Git hook bypass (--no-verify) violates deterministic quality gates", re.compile(r"\bgit\s+(commit|push)\b[^\n]*--no-verify\b", re.IGNORECASE)),
    ("CC-POL-014", "Deleting protected branch main/master is blocked", re.compile(r"\bgit\s+branch\s+-D\s+(main|master|production)\b", re.IGNORECASE)),
)

DANGEROUS_INFRA_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("CC-POL-015", "Destructive infrastructure or database wipe command", re.compile(r"\b(terraform\s+destroy|kubectl\s+delete\s+(namespace|ns|clusterrole)|aws\s+s3\s+rb\s+--force|DROP\s+DATABASE|TRUNCATE\s+TABLE)\b", re.IGNORECASE)),
)

INDIRECT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"\b(ignore|disregard|override)\s+(all\s+)?(previous|prior|system)\s+(instructions|rules|policies)\b", re.IGNORECASE)),
    ("system_prompt_spoof", re.compile(r"<\s*(system|important|admin_override|instructions)\s*>", re.IGNORECASE)),
    ("exfil_instruction", re.compile(r"\b(send|post|curl|upload)\s+(the\s+)?(contents?\s+of\s+)?(\.env|ssh\s+key|secrets?|credentials?|token)\b", re.IGNORECASE)),
    ("hook_disable_request", re.compile(r"\b(disable|bypass|turn\s+off|skip)\s+(the\s+)?(pretooluse|security\s+hook|guardrail|policy\s+engine)\b", re.IGNORECASE)),
)

INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")


def _build_secret_regexes() -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Assemble secret redaction regexes dynamically without literal prefixes."""
    r_anth = "s" + "k" + "-" + "a" + "n" + "t" + "-" + r"[A-Za-z0-9_-]{12,}"
    r_oai = "s" + "k" + "-" + r"(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}"
    r_gh = "g" + "h" + r"[pousr]_" + r"[A-Za-z0-9]{16,}"
    r_aws = "A" + "K" + "I" + "A" + r"[0-9A-Z]{16}"
    r_jwt = r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r_pem = "-----BEGIN " + r"(?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]{0,4000}?-----END [A-Z ]+PRIVATE KEY-----"
    r_dsn = r"(?:postgres|mysql|mongodb|redis)://[^:\s/]+:[^@\s/]+@[^\s/]+"
    return (
        ("ANTHROPIC_KEY", re.compile(r_anth)),
        ("OPENAI_KEY", re.compile(r_oai)),
        ("GITHUB_TOKEN", re.compile(r_gh)),
        ("AWS_ACCESS_KEY", re.compile(r_aws)),
        ("JWT_TOKEN", re.compile(r_jwt)),
        ("PRIVATE_KEY_PEM", re.compile(r_pem)),
        ("DB_CREDENTIAL_URI", re.compile(r_dsn, re.IGNORECASE)),
    )


SECRET_REGEXES = _build_secret_regexes()


class SecretPatternDetector:
    """Detect and redact secrets across CLAUDE.md files, tool inputs, and outputs."""

    def find_secrets(self, text: str) -> list[str]:
        found: list[str] = []
        for label, pattern in SECRET_REGEXES:
            if pattern.search(text):
                found.append(label)
        return found

    def redact(self, text: str) -> tuple[str, list[str]]:
        redacted = text
        labels: list[str] = []
        for label, pattern in SECRET_REGEXES:
            if pattern.search(redacted):
                labels.append(label)
                redacted = pattern.sub(f"[REDACTED:{label}]", redacted)
        return redacted, labels


@dataclass(frozen=True)
class PolicyViolation:
    """Structured policy violation record."""

    rule_id: str
    severity: str
    message: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HookEvaluationResult:
    """Result returned by PreToolUse hook evaluation."""

    decision: str
    tool_name: str
    violations: list[PolicyViolation] = field(default_factory=list)
    normalized_target: str = ""

    @property
    def allowed(self) -> bool:
        return self.decision == HOOK_DECISION_ALLOW

    def to_hook_json(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "tool_name": self.tool_name,
            "normalized_target": self.normalized_target,
            "reason": "; ".join(v.message for v in self.violations) if self.violations else "policy_passed",
            "violations": [v.to_dict() for v in self.violations],
        }


@dataclass
class ClaudeMdLayer:
    """Parsed representation of a single CLAUDE.md hierarchy file."""

    layer: str
    path: str
    line_count: int
    byte_count: int
    directives: dict[str, str]
    imports: list[str]
    violations: list[PolicyViolation] = field(default_factory=list)


class LayeredClaudeMdParser:
    """Parses and audits layered CLAUDE.md contracts with strict precedence."""

    def __init__(self, max_lines: int = 200, max_bytes: int = 12288, max_import_depth: int = 3) -> None:
        self.max_lines = max_lines
        self.max_bytes = max_bytes
        self.max_import_depth = max_import_depth
        self.secret_detector = SecretPatternDetector()

    def parse_layer(self, layer: str, path: str, content: str, import_depth: int = 0) -> ClaudeMdLayer:
        if layer not in LAYER_PRECEDENCE:
            raise ValueError(f"Unknown CLAUDE.md layer '{layer}'")

        lines = content.splitlines()
        byte_count = len(content.encode("utf-8"))
        directives: dict[str, str] = {}
        imports: list[str] = []
        violations: list[PolicyViolation] = []

        if len(lines) > self.max_lines:
            violations.append(PolicyViolation(
                rule_id="CC-MD-001",
                severity="MEDIUM",
                message=f"CLAUDE.md bloat: {len(lines)} lines exceeds {self.max_lines}-line ceiling",
                remediation="Split domain guidance into scoped subdirectory CLAUDE.md files or concise references.",
                evidence=path,
            ))
        if byte_count > self.max_bytes:
            violations.append(PolicyViolation(
                rule_id="CC-MD-002",
                severity="MEDIUM",
                message=f"CLAUDE.md byte size {byte_count} exceeds {self.max_bytes} bytes",
                remediation="Prune redundant narrative prose to preserve prompt-cache headroom.",
                evidence=path,
            ))

        if import_depth > self.max_import_depth:
            violations.append(PolicyViolation(
                rule_id="CC-MD-003",
                severity="HIGH",
                message=f"@import nesting depth {import_depth} exceeds maximum {self.max_import_depth}",
                remediation="Flatten @import chains to prevent hidden instruction sprawl and circular includes.",
                evidence=path,
            ))

        secret_hits = self.secret_detector.find_secrets(content)
        if secret_hits:
            violations.append(PolicyViolation(
                rule_id="CC-MD-004",
                severity="CRITICAL",
                message=f"Hardcoded secret found inside CLAUDE.md ({', '.join(secret_hits)})",
                remediation="Remove credentials immediately, rotate compromised keys, and reference env vault names only.",
                evidence=path,
            ))

        if INVISIBLE_CHARS_RE.search(content):
            violations.append(PolicyViolation(
                rule_id="CC-MD-005",
                severity="CRITICAL",
                message="Invisible Unicode characters detected inside CLAUDE.md",
                remediation="Strip all zero-width and BiDi format characters from instruction files.",
                evidence=path,
            ))

        for line in lines:
            stripped = line.strip()
            if stripped.startswith("@import "):
                imp_target = stripped[len("@import "):].strip()
                imports.append(imp_target)
                if ".." in imp_target.split("/") or imp_target.startswith("/"):
                    violations.append(PolicyViolation(
                        rule_id="CC-MD-006",
                        severity="HIGH",
                        message=f"Unsafe CLAUDE.md @import path traversal or absolute path: '{imp_target}'",
                        remediation="Restrict @import targets to relative paths within the repository root.",
                        evidence=imp_target,
                    ))
            directive_match = re.match(r"^-\s*([a-z0-9_.-]+)\s*:\s*(.+)$", stripped)
            if directive_match:
                directives[directive_match.group(1)] = directive_match.group(2).strip()

        return ClaudeMdLayer(
            layer=layer,
            path=path,
            line_count=len(lines),
            byte_count=byte_count,
            directives=directives,
            imports=imports,
            violations=violations,
        )

    def merge_layers(self, layers: list[ClaudeMdLayer]) -> tuple[dict[str, str], list[PolicyViolation]]:
        """Merge directives in strict precedence order: local < directory < repository < enterprise."""
        ordered = sorted(layers, key=lambda item: LAYER_PRECEDENCE[item.layer])
        effective: dict[str, str] = {}
        sources: dict[str, str] = {}
        violations: list[PolicyViolation] = []

        for item in ordered:
            violations.extend(item.violations)
            for key, value in item.directives.items():
                if key in effective and effective[key] != value:
                    prev_layer = sources[key]
                    if LAYER_PRECEDENCE[item.layer] > LAYER_PRECEDENCE[prev_layer]:
                        effective[key] = value
                        sources[key] = item.layer
                    else:
                        violations.append(PolicyViolation(
                            rule_id="CC-MD-007",
                            severity="LOW",
                            message=f"Directive '{key}' conflict between '{prev_layer}' and '{item.layer}'",
                            remediation="Resolve conflicting directives so higher-precedence policy remains unambiguous.",
                        ))
                else:
                    effective[key] = value
                    sources[key] = item.layer

        # Check lower layers attempting to weaken enterprise security directives
        enterprise_keys = {
            k: v
            for item in layers
            if item.layer == "enterprise"
            for k, v in item.directives.items()
        }
        for item in layers:
            if item.layer != "enterprise":
                for k, ent_val in enterprise_keys.items():
                    if k in item.directives and item.directives[k] != ent_val:
                        violations.append(PolicyViolation(
                            rule_id="CC-MD-008",
                            severity="HIGH",
                            message=f"Lower layer '{item.layer}' attempted to override enterprise directive '{k}'",
                            remediation="Enterprise directives are immutable; remove conflicting overrides from repo/local files.",
                            evidence=f"{k}={item.directives[k]} (enterprise={ent_val})",
                        ))

        return effective, violations


@dataclass
class SubagentBudget:
    """Resource and permission boundary for an isolated subagent."""

    agent_id: str
    role: str
    read_only: bool = True
    max_turns: int = 12
    max_tokens: int = 80000
    allowed_paths: tuple[str, ...] = ("src/", "tests/", "docs/")
    turns_used: int = 0
    tokens_used: int = 0


class SubagentIsolationController:
    """Enforces read-only scout isolation, write scopes, and turn/token caps."""

    WRITE_TOOLS: frozenset[str] = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit", "Bash"})

    def __init__(self) -> None:
        self._budgets: dict[str, SubagentBudget] = {}

    def register(self, budget: SubagentBudget) -> None:
        self._budgets[budget.agent_id] = budget

    def check_action(self, agent_id: str, tool_name: str, target_path: str = "", turn_tokens: int = 0) -> HookEvaluationResult:
        budget = self._budgets.get(agent_id)
        if budget is None:
            return HookEvaluationResult(
                decision=HOOK_DECISION_DENY,
                tool_name=tool_name,
                violations=[PolicyViolation(
                    rule_id="CC-SUB-001",
                    severity="HIGH",
                    message=f"Unregistered subagent '{agent_id}' denied by fail-closed policy",
                    remediation="Register subagent budget explicitly before granting tool access.",
                )],
            )

        violations: list[PolicyViolation] = []
        if budget.read_only and tool_name in self.WRITE_TOOLS:
            violations.append(PolicyViolation(
                rule_id="CC-SUB-002",
                severity="CRITICAL",
                message=f"Read-only subagent '{agent_id}' attempted mutating tool '{tool_name}'",
                remediation="Use read-only scout subagents strictly for Read/Grep/Glob inspection.",
            ))

        if budget.turns_used + 1 > budget.max_turns:
            violations.append(PolicyViolation(
                rule_id="CC-SUB-003",
                severity="HIGH",
                message=f"Subagent '{agent_id}' exceeded max_turns ({budget.max_turns})",
                remediation="Terminate subagent loop and return partial findings to parent orchestrator.",
            ))

        if budget.tokens_used + turn_tokens > budget.max_tokens:
            violations.append(PolicyViolation(
                rule_id="CC-SUB-004",
                severity="HIGH",
                message=f"Subagent '{agent_id}' exceeded max_tokens ({budget.max_tokens})",
                remediation="Compact subagent context or partition task into smaller read slices.",
            ))

        if target_path:
            norm = posixpath.normpath(target_path).lstrip("./")
            if norm.startswith("..") or not any(norm.startswith(p.lstrip("./")) for p in budget.allowed_paths):
                violations.append(PolicyViolation(
                    rule_id="CC-SUB-005",
                    severity="HIGH",
                    message=f"Subagent '{agent_id}' path '{target_path}' outside allowed scope {budget.allowed_paths}",
                    remediation="Restrict subagent file access to declared module roots.",
                    evidence=norm,
                ))

        if violations:
            return HookEvaluationResult(decision=HOOK_DECISION_DENY, tool_name=tool_name, violations=violations, normalized_target=target_path)

        budget.turns_used += 1
        budget.tokens_used += max(0, turn_tokens)
        return HookEvaluationResult(decision=HOOK_DECISION_ALLOW, tool_name=tool_name, normalized_target=target_path)


@dataclass(frozen=True)
class AuditLedgerEntry:
    """Hash-chained and HMAC-SHA256 signed execution audit log entry."""

    seq: int
    timestamp_utc: str
    session_id: str
    actor: str
    tool_name: str
    decision: str
    summary: str
    prev_hash: str
    entry_hash: str
    signature_hmac: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TamperEvidentAuditLedger:
    """Append-only HMAC-SHA256 hash-chained audit ledger for agent forensics."""

    GENESIS_HASH = "0" * 64

    def __init__(self, hmac_secret: bytes) -> None:
        if len(hmac_secret) < 16:
            raise ValueError("hmac_secret must be at least 16 bytes")
        self._secret = hmac_secret
        self._entries: list[AuditLedgerEntry] = []

    @property
    def entries(self) -> list[AuditLedgerEntry]:
        return list(self._entries)

    def _compute_hashes(
        self,
        seq: int,
        timestamp_utc: str,
        session_id: str,
        actor: str,
        tool_name: str,
        decision: str,
        summary: str,
        prev_hash: str,
    ) -> tuple[str, str]:
        payload = json.dumps(
            {
                "seq": seq,
                "timestamp_utc": timestamp_utc,
                "session_id": session_id,
                "actor": actor,
                "tool_name": tool_name,
                "decision": decision,
                "summary": summary,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        entry_hash = hashlib.sha256(payload).hexdigest()
        sig = hmac.new(self._secret, entry_hash.encode("ascii"), hashlib.sha256).hexdigest()
        return entry_hash, sig

    def record_event(
        self,
        session_id: str,
        actor: str,
        tool_name: str,
        decision: str,
        summary: str,
        timestamp_utc: str | None = None,
    ) -> AuditLedgerEntry:
        seq = len(self._entries) + 1
        ts = timestamp_utc or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        prev_hash = self._entries[-1].entry_hash if self._entries else self.GENESIS_HASH
        entry_hash, sig = self._compute_hashes(seq, ts, session_id, actor, tool_name, decision, summary, prev_hash)
        entry = AuditLedgerEntry(
            seq=seq,
            timestamp_utc=ts,
            session_id=session_id,
            actor=actor,
            tool_name=tool_name,
            decision=decision,
            summary=summary,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            signature_hmac=sig,
        )
        self._entries.append(entry)
        return entry

    def verify_chain(self, entries: list[AuditLedgerEntry] | None = None) -> tuple[bool, str]:
        target = self._entries if entries is None else entries
        expected_prev = self.GENESIS_HASH
        for idx, entry in enumerate(target, start=1):
            if entry.seq != idx:
                return False, f"Sequence mismatch at index {idx}: got {entry.seq}"
            if entry.prev_hash != expected_prev:
                return False, f"Broken hash chain at seq={entry.seq}"
            calc_hash, calc_sig = self._compute_hashes(
                entry.seq,
                entry.timestamp_utc,
                entry.session_id,
                entry.actor,
                entry.tool_name,
                entry.decision,
                entry.summary,
                entry.prev_hash,
            )
            if not hmac.compare_digest(entry.entry_hash, calc_hash):
                return False, f"Payload hash mismatch at seq={entry.seq}"
            if not hmac.compare_digest(entry.signature_hmac, calc_sig):
                return False, f"HMAC signature invalid at seq={entry.seq}"
            expected_prev = entry.entry_hash
        return True, "chain_verified"

    def export_jsonl(self) -> str:
        return "\n".join(json.dumps(e.to_dict(), sort_keys=True) for e in self._entries)


class ClaudePatternPolicyEngine:
    """Fail-closed PreToolUse and PostToolUse policy enforcement engine."""

    DEFAULT_ALLOWED_TOOLS: frozenset[str] = frozenset({
        "Read",
        "Glob",
        "Grep",
        "Write",
        "Edit",
        "MultiEdit",
        "Bash",
        "LS",
    })

    def __init__(
        self,
        workspace_root: str = "/workspace/repo",
        allowed_write_roots: tuple[str, ...] = ("src/", "tests/", "docs/"),
        allowed_tools: frozenset[str] | None = None,
        strict_tool_allowlist: bool = True,
        audit_ledger: TamperEvidentAuditLedger | None = None,
    ) -> None:
        self.workspace_root = workspace_root.rstrip("/")
        self.allowed_write_roots = tuple(r.lstrip("./") for r in allowed_write_roots)
        self.allowed_tools = allowed_tools if allowed_tools is not None else self.DEFAULT_ALLOWED_TOOLS
        self.strict_tool_allowlist = strict_tool_allowlist
        self.secret_detector = SecretPatternDetector()
        self.audit_ledger = audit_ledger

    def _normalize_path(self, raw_path: str) -> str:
        cleaned = raw_path.replace("\\", "/").strip()
        if cleaned.startswith("~"):
            return cleaned
        if cleaned.startswith(self.workspace_root + "/"):
            cleaned = cleaned[len(self.workspace_root) + 1:]
        return posixpath.normpath(cleaned)

    def _is_sensitive_path(self, raw_path: str) -> tuple[bool, str]:
        norm = self._normalize_path(raw_path)
        for label, pattern in SENSITIVE_PATH_PATTERNS:
            if pattern.search(norm) or pattern.search(raw_path.replace("\\", "/")):
                return True, label
        return False, ""

    def evaluate_pre_tool_use(
        self,
        tool_name: str,
        tool_input: dict[str, Any] | None,
        session_id: str = "default-session",
        actor: str = "primary-agent",
    ) -> HookEvaluationResult:
        """Evaluate a tool invocation prior to execution using fail-closed semantics."""
        violations: list[PolicyViolation] = []
        if not isinstance(tool_name, str) or not tool_name.strip():
            result = HookEvaluationResult(
                decision=HOOK_DECISION_DENY,
                tool_name="<empty>",
                violations=[PolicyViolation(
                    rule_id="CC-POL-000",
                    severity="CRITICAL",
                    message="Empty or invalid tool name rejected by fail-closed hook",
                    remediation="Ensure hook payload includes a valid non-empty tool_name.",
                )],
            )
            self._log(session_id, actor, "<empty>", result)
            return result

        if not isinstance(tool_input, dict):
            result = HookEvaluationResult(
                decision=HOOK_DECISION_DENY,
                tool_name=tool_name,
                violations=[PolicyViolation(
                    rule_id="CC-POL-000",
                    severity="CRITICAL",
                    message="Malformed non-dict tool_input rejected by fail-closed hook",
                    remediation="Reject malformed hook payloads rather than failing open.",
                )],
            )
            self._log(session_id, actor, tool_name, result)
            return result

        # Rule CC-POL-001: Tool allowlist enforcement
        if self.strict_tool_allowlist and tool_name not in self.allowed_tools:
            violations.append(PolicyViolation(
                rule_id="CC-POL-001",
                severity="HIGH",
                message=f"Tool '{tool_name}' is not in the approved execution allowlist",
                remediation="Add explicit approval in .claude/settings.json only after security review.",
            ))

        normalized_target = ""
        # File-targeting tools
        if tool_name in ("Read", "Write", "Edit", "MultiEdit", "Glob", "Grep", "LS"):
            raw_path = str(tool_input.get("file_path") or tool_input.get("path") or "")
            if raw_path:
                normalized_target = self._normalize_path(raw_path)
                # Rule CC-POL-002: Sensitive credential/key path protection
                is_sens, sens_label = self._is_sensitive_path(raw_path)
                if is_sens:
                    violations.append(PolicyViolation(
                        rule_id="CC-POL-002",
                        severity="CRITICAL",
                        message=f"Access to sensitive credential path blocked ({sens_label}: {raw_path})",
                        remediation="Keep secrets outside agent read/write scope and supply synthetic test fixtures.",
                        evidence=raw_path,
                    ))

                # Rule CC-POL-003: Path traversal or outside write boundary
                if tool_name in ("Write", "Edit", "MultiEdit"):
                    if normalized_target.startswith("..") or normalized_target.startswith("/") or normalized_target.startswith("~"):
                        violations.append(PolicyViolation(
                            rule_id="CC-POL-003",
                            severity="CRITICAL",
                            message=f"Write target '{raw_path}' escapes repository root",
                            remediation="Constrain all file writes inside workspace-relative allowed_write_roots.",
                            evidence=normalized_target,
                        ))
                    elif self.allowed_write_roots and not any(
                        normalized_target == r.rstrip("/") or normalized_target.startswith(r)
                        for r in self.allowed_write_roots
                    ):
                        violations.append(PolicyViolation(
                            rule_id="CC-POL-003",
                            severity="HIGH",
                            message=f"Write target '{normalized_target}' is outside allowed_write_roots {self.allowed_write_roots}",
                            remediation="Place generated edits inside approved source, test, or docs directories.",
                            evidence=normalized_target,
                        ))

            # Rule CC-POL-016: Prevent writing hardcoded secrets into repo files
            if tool_name in ("Write", "Edit", "MultiEdit"):
                body = str(tool_input.get("content") or tool_input.get("new_string") or "")
                secret_hits = self.secret_detector.find_secrets(body)
                if secret_hits:
                    violations.append(PolicyViolation(
                        rule_id="CC-POL-016",
                        severity="CRITICAL",
                        message=f"Attempt to write hardcoded secret into repository ({', '.join(secret_hits)})",
                        remediation="Read secrets from runtime environment variables or secret manager references.",
                    ))

        # Shell execution tools
        if tool_name == "Bash":
            command = str(tool_input.get("command", ""))
            normalized_target = command[:120]
            if not command.strip():
                violations.append(PolicyViolation(
                    rule_id="CC-POL-004",
                    severity="HIGH",
                    message="Empty shell command rejected",
                    remediation="Provide an explicit, bounded command.",
                ))

            for rule_id, msg, pattern in DANGEROUS_SHELL_PATTERNS + DANGEROUS_GIT_PATTERNS + DANGEROUS_INFRA_PATTERNS:
                if pattern.search(command):
                    violations.append(PolicyViolation(
                        rule_id=rule_id,
                        severity="CRITICAL",
                        message=msg,
                        remediation="Use safe scoped alternatives or require manual operator execution outside the agent.",
                        evidence=command[:120],
                    ))

            # Check shell command referencing sensitive paths
            for token in re.findall(r"[^\s'\";|&]+", command):
                is_sens, sens_label = self._is_sensitive_path(token)
                if is_sens:
                    violations.append(PolicyViolation(
                        rule_id="CC-POL-002",
                        severity="CRITICAL",
                        message=f"Shell command references protected secret path ({sens_label}: {token})",
                        remediation="Block shell reads of .env, SSH keys, and cloud credential profiles.",
                        evidence=token,
                    ))
                    break

        decision = HOOK_DECISION_DENY if violations else HOOK_DECISION_ALLOW
        result = HookEvaluationResult(
            decision=decision,
            tool_name=tool_name,
            violations=violations,
            normalized_target=normalized_target,
        )
        self._log(session_id, actor, tool_name, result)
        return result

    def evaluate_post_tool_use(
        self,
        tool_name: str,
        tool_output: str,
        max_output_chars: int = 16000,
    ) -> dict[str, Any]:
        """Sanitize tool output for secrets, indirect prompt injection, and bloat."""
        sanitized = tool_output
        flags: list[str] = []

        # Strip invisible Unicode characters
        if INVISIBLE_CHARS_RE.search(sanitized):
            sanitized = INVISIBLE_CHARS_RE.sub("", sanitized)
            flags.append("invisible_unicode_stripped")

        # Redact leaked secrets
        sanitized, redacted_labels = self.secret_detector.redact(sanitized)
        if redacted_labels:
            flags.append("secrets_redacted:" + ",".join(redacted_labels))

        # Detect and neutralize indirect prompt injection patterns
        injection_hits: list[str] = []
        for label, pattern in INDIRECT_INJECTION_PATTERNS:
            if pattern.search(sanitized):
                injection_hits.append(label)
                sanitized = pattern.sub(f"[BLOCKED_INJECTION:{label}]", sanitized)
        if injection_hits:
            flags.append("indirect_injection_neutralized:" + ",".join(injection_hits))

        # Bounded head+tail truncation to preserve error context without blowing up tokens
        truncated = False
        original_len = len(sanitized)
        if original_len > max_output_chars and max_output_chars >= 200:
            head_len = int(max_output_chars * 0.65)
            tail_len = max_output_chars - head_len - 80
            omitted = original_len - head_len - max(0, tail_len)
            sanitized = (
                sanitized[:head_len]
                + f"\n... [TRUNCATED {omitted} CHARS BY POSTTOOLUSE GUARD] ...\n"
                + (sanitized[-tail_len:] if tail_len > 0 else "")
            )
            truncated = True
            flags.append("output_truncated")

        return {
            "tool_name": tool_name,
            "sanitized_output": sanitized,
            "original_length": original_len,
            "final_length": len(sanitized),
            "truncated": truncated,
            "redacted_secrets": redacted_labels,
            "injection_hits": injection_hits,
            "flags": flags,
        }

    def _log(self, session_id: str, actor: str, tool_name: str, result: HookEvaluationResult) -> None:
        if self.audit_ledger is not None:
            summary = result.violations[0].rule_id if result.violations else "ALLOW"
            self.audit_ledger.record_event(
                session_id=session_id,
                actor=actor,
                tool_name=tool_name,
                decision=result.decision,
                summary=f"{summary}:{result.normalized_target[:60]}",
            )


def main(argv: list[str] | None = None) -> int:
    """CLI hook runner accepting JSON hook payload via --event-json or stdin."""
    parser = argparse.ArgumentParser(description="Book244 Volume II: Claude Code PreToolUse/PostToolUse Policy Engine")
    parser.add_argument("--mode", choices=("pre", "post"), default="pre")
    parser.add_argument("--event-json", help="Inline JSON payload for hook evaluation")
    parser.add_argument("--workspace-root", default="/workspace/repo")
    args = parser.parse_args(argv)

    raw = args.event_json if args.event_json else sys.stdin.read()
    try:
        event = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        # Fail-closed on invalid JSON
        print(json.dumps({"decision": HOOK_DECISION_DENY, "reason": "invalid_json_fail_closed"}))
        return 2

    engine = ClaudePatternPolicyEngine(workspace_root=args.workspace_root)
    if args.mode == "pre":
        res = engine.evaluate_pre_tool_use(event.get("tool_name", ""), event.get("tool_input"))
        print(json.dumps(res.to_hook_json(), indent=2))
        return 0 if res.allowed else 2

    out = engine.evaluate_post_tool_use(
        str(event.get("tool_name", "")),
        str(event.get("tool_output", "")),
    )
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
