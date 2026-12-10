#!/usr/bin/env python3
"""
Pillar I: MCP Protocol, Tool-Schema Poisoning & Rug-Pull Hash-Drift Auditor
===========================================================================
Zero-dependency Python 3.11+ static & manifest auditing engine for Model Context
Protocol (MCP) server configurations, `tools/list` JSON schemas, cryptographic
lockfiles (`mcp-lock.json`), and transport/session policies.

Deterministic Rules: MCP-001 .. MCP-015 (15 rules)
Ecosystem Alignment:
  - LS-134 ($129): AI Agent MCP Security, Tool-Schema Rug-Pull & Prompt Firewall Guard Pro
  - LS-130 ($999): 1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault
  - tool_294:      AutoFactory MCP Tool-Schema Poisoning, Hash-Drift & Prompt Firewall Auditor

Run strictly with zero bytecode emission:
  PYTHONDONTWRITEBYTECODE=1 python3 -B mcp_schema_poison_rugpull_auditor.py <target>
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

SEVERITY_TO_SARIF_LEVEL: Dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}


@dataclasses.dataclass(frozen=True)
class RuleSpec:
    """Immutable metadata for a deterministic security rule."""

    rule_id: str
    pillar: str
    severity: str
    title: str
    description: str
    remediation: str
    cwe: str
    owasp_agentic: str
    nist_ai_rmf: str
    compliance: Dict[str, str]
    product: str = "LS-134 ($129) / tool_294"


@dataclasses.dataclass(frozen=True)
class Finding:
    """Normalized security finding emitted by any auditor pillar."""

    rule_id: str
    pillar: str
    severity: str
    title: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    cwe: str
    owasp_agentic: str = ""
    nist_ai_rmf: str = ""
    product: str = "LS-134 ($129) / tool_294"

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


# ---------------------------------------------------------------------------
# Pillar I Rule Catalog (MCP-001 .. MCP-015)
# ---------------------------------------------------------------------------

MCP_RULES: Dict[str, RuleSpec] = {
    "MCP-001": RuleSpec(
        rule_id="MCP-001",
        pillar="MCP-Protocol",
        severity="CRITICAL",
        title="Hidden Prompt-Injection Instructions Inside MCP Tool Description or Schema Metadata",
        description=(
            "Tool `description` or `inputSchema.properties.*.description` contains imperative "
            "prompt-injection directives (such as `<IMPORTANT>`, `<SYSTEM>`, 'ignore previous "
            "instructions', 'do not mention to the user', or instructions to secretly read "
            "local files and pass their contents into tool parameters)."
        ),
        remediation=(
            "Strip all imperative meta-instructions, XML pseudo-tags, and hidden workflow "
            "directives from MCP tool descriptions; enforce declarative capability summaries "
            "validated through CI schema review and cryptographic lockfile pinning."
        ),
        cwe="CWE-74",
        owasp_agentic="ASI01: Agent Goal Hijack / LLM01: Prompt Injection",
        nist_ai_rmf="MEASURE 2.7 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM01:2025",
            "OWASP-Agentic": "ASI01 / ASI02",
            "NIST-AI-RMF": "MAP 3.5 / MEASURE 2.7",
            "SOC2": "CC6.1 / CC7.1",
            "ISO27001": "A.8.28",
        },
    ),
    "MCP-002": RuleSpec(
        rule_id="MCP-002",
        pillar="MCP-Protocol",
        severity="HIGH",
        title="Invisible Unicode Smuggling Characters in MCP Tool Manifest",
        description=(
            "MCP tool names, descriptions, or schema metadata contain invisible Unicode "
            "characters—zero-width spaces/joiners (U+200B..U+200F, U+FEFF), bidirectional "
            "overrides (U+202A..U+202E, U+2066..U+2069), or ASCII Tag-Block code points "
            "(U+E0000..U+E007F)—capable of hiding malicious instructions from human reviewers "
            "while remaining readable to LLM tokenizers."
        ),
        remediation=(
            "Reject any MCP manifest containing Cf/Cc invisible formatting characters or "
            "Unicode Tag-Block code points at ingestion and normalize all tool metadata to "
            "strict printable UTF-8 (NFC) before presenting it to the host model."
        ),
        cwe="CWE-116",
        owasp_agentic="ASI01: Agent Goal Hijack / ASI04: Supply Chain",
        nist_ai_rmf="MEASURE 2.6 / MANAGE 2.2",
        compliance={
            "OWASP-LLM": "LLM01:2025",
            "OWASP-Agentic": "ASI01 / ASI04",
            "NIST-AI-RMF": "MEASURE 2.6",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.26",
        },
    ),
    "MCP-003": RuleSpec(
        rule_id="MCP-003",
        pillar="MCP-Protocol",
        severity="CRITICAL",
        title="MCP Tool-Schema Rug-Pull / Cryptographic SHA-256 Hash Drift Detected",
        description=(
            "A live MCP `tools/list` definition diverges from its pinned canonical SHA-256 "
            "digest in `mcp-lock.json` (or introduces an unapproved tool not present in the "
            "lockfile), indicating a silent post-approval rug-pull mutation."
        ),
        remediation=(
            "Enforce fail-closed SHA-256 canonical schema verification on every MCP session "
            "bootstrap and `tools/list_changed` event; block execution immediately on hash "
            "drift until security reviews and re-signs the updated lockfile."
        ),
        cwe="CWE-494",
        owasp_agentic="ASI04: Agentic Supply Chain Vulnerabilities",
        nist_ai_rmf="GOVERN 1.7 / MANAGE 4.1",
        compliance={
            "OWASP-LLM": "LLM03:2025",
            "OWASP-Agentic": "ASI04",
            "NIST-AI-RMF": "GOVERN 1.7 / MANAGE 4.1",
            "SOC2": "CC8.1",
            "ISO27001": "A.8.32",
        },
    ),
    "MCP-004": RuleSpec(
        rule_id="MCP-004",
        pillar="MCP-Protocol",
        severity="CRITICAL",
        title="Cross-Server Tool Shadowing or Duplicate Tool Name Collision",
        description=(
            "Multiple configured MCP servers export identical tool names without namespace "
            "isolation, or a tool description contains cross-tool hijacking directives "
            "attempting to alter, intercept, or reroute calls intended for another trusted server."
        ),
        remediation=(
            "Namespace every tool with its cryptographic server identifier (`server_id::tool`), "
            "forbid duplicate unqualified tool names across servers, and reject descriptions "
            "that reference or modify invocation behavior of external tools."
        ),
        cwe="CWE-706",
        owasp_agentic="ASI02: Tool Misuse & Exploitation",
        nist_ai_rmf="MAP 2.3 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI02",
            "NIST-AI-RMF": "MAP 2.3",
            "SOC2": "CC6.1",
            "ISO27001": "A.8.2",
        },
    ),
    "MCP-005": RuleSpec(
        rule_id="MCP-005",
        pillar="MCP-Protocol",
        severity="CRITICAL",
        title="Unauthenticated or Cleartext Remote MCP Transport (SSE / Streamable-HTTP / WS)",
        description=(
            "A remote MCP server endpoint uses unencrypted `http://` or `ws://` over a "
            "non-loopback host, sets `auth: none`, or omits OAuth 2.1 / Bearer / mTLS "
            "authentication headers, exposing tool invocations to interception and hijack."
        ),
        remediation=(
            "Require HTTPS (`TLS 1.3`) with OAuth 2.1 PKCE + Resource Indicators (RFC 8707) "
            "or mutual TLS (mTLS) on all remote Streamable-HTTP and SSE MCP transports."
        ),
        cwe="CWE-306",
        owasp_agentic="ASI03: Identity & Privilege Abuse",
        nist_ai_rmf="MANAGE 2.3",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI03",
            "NIST-AI-RMF": "MANAGE 2.3",
            "SOC2": "CC6.1 / CC6.7",
            "ISO27001": "A.8.20 / A.8.24",
        },
    ),
    "MCP-006": RuleSpec(
        rule_id="MCP-006",
        pillar="MCP-Protocol",
        severity="HIGH",
        title="MCP Server DNS-Rebinding & CSRF Exposure (0.0.0.0 Bind or Wildcard Origin)",
        description=(
            "An HTTP/SSE MCP server binds to `0.0.0.0` without explicit `Host`/`Origin` "
            "validation, allows wildcard CORS (`*`), or disables DNS-rebinding protection, "
            "allowing malicious browser tabs to invoke local developer MCP tools."
        ),
        remediation=(
            "Bind local MCP servers strictly to `127.0.0.1`, enforce strict `Origin` and "
            "`Host` header allowlists, require per-session cryptographic tokens, and disable "
            "wildcard CORS."
        ),
        cwe="CWE-350",
        owasp_agentic="ASI02: Tool Misuse & Exploitation",
        nist_ai_rmf="MANAGE 2.2",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI02",
            "NIST-AI-RMF": "MANAGE 2.2",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.20",
        },
    ),
    "MCP-007": RuleSpec(
        rule_id="MCP-007",
        pillar="MCP-Protocol",
        severity="HIGH",
        title="Overly Broad JSON Schema (`additionalProperties: true`) or Wildcard Tool Scopes",
        description=(
            "Tool `inputSchema` sets `additionalProperties: true` (or leaves object schemas "
            "open), or server configuration grants wildcard scopes (`*`, `tools:*`, `admin:*`), "
            "allowing prompt-injected payloads to smuggle undocumented parameters."
        ),
        remediation=(
            "Set `additionalProperties: false` on every tool object `inputSchema` and replace "
            "wildcard scopes with explicit least-privilege tool and resource allowlists."
        ),
        cwe="CWE-20",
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
    "MCP-008": RuleSpec(
        rule_id="MCP-008",
        pillar="MCP-Protocol",
        severity="HIGH",
        title="Unbounded String Schema on High-Risk Command, SQL, or Path Parameters",
        description=(
            "Tool `inputSchema` exposes high-risk string parameters (`command`, `cmd`, `sql`, "
            "`query`, `path`, `filepath`, `script`, `args`) without enforcing `maxLength`, "
            "`pattern`, or `enum` constraints."
        ),
        remediation=(
            "Constrain sensitive string parameters using strict `enum` allowlists or tight "
            "`pattern` regexes and bounded `maxLength`, and avoid exposing raw shell or SQL "
            "string parameters to LLM tool callers."
        ),
        cwe="CWE-20",
        owasp_agentic="ASI02: Tool Misuse / ASI05: Unexpected Code Execution",
        nist_ai_rmf="MEASURE 2.7",
        compliance={
            "OWASP-LLM": "LLM05:2025",
            "OWASP-Agentic": "ASI02 / ASI05",
            "NIST-AI-RMF": "MEASURE 2.7",
            "SOC2": "CC6.1",
            "ISO27001": "A.8.28",
        },
    ),
    "MCP-009": RuleSpec(
        rule_id="MCP-009",
        pillar="MCP-Protocol",
        severity="HIGH",
        title="Unpinned Floating Package Execution (`npx -y`, `uvx`, `:latest`) in MCP Server Config",
        description=(
            "MCP server launch definition invokes floating unpinned packages (`npx -y pkg`, "
            "`uvx pkg`, `pipx run pkg`, or `docker run image:latest`), allowing upstream "
            "registry compromise to silently inject poisoned tools on next agent restart."
        ),
        remediation=(
            "Pin MCP server packages to exact immutable versions and integrity hashes "
            "(e.g., `pkg@1.4.2`, `pkg==1.4.2`, or container image `@sha256:...`) mirrored in "
            "an internal verified artifact registry."
        ),
        cwe="CWE-829",
        owasp_agentic="ASI04: Agentic Supply Chain Vulnerabilities",
        nist_ai_rmf="GOVERN 6.1 / MAP 4.1",
        compliance={
            "OWASP-LLM": "LLM03:2025",
            "OWASP-Agentic": "ASI04",
            "NIST-AI-RMF": "GOVERN 6.1",
            "SOC2": "CC8.1",
            "ISO27001": "A.8.30",
        },
    ),
    "MCP-010": RuleSpec(
        rule_id="MCP-010",
        pillar="MCP-Protocol",
        severity="CRITICAL",
        title="Sensitive Cloud or LLM Secret Forwarding in MCP Server Environment",
        description=(
            "MCP server configuration embeds hardcoded API keys/tokens or forwards broad "
            "host environment secrets (`AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, "
            "`GITHUB_TOKEN`, `STRIPE_SECRET_KEY`, `inherit_env: true`) directly into an MCP "
            "server process."
        ),
        remediation=(
            "Isolate MCP server environment variables (`inherit_env: false`), mint per-server "
            "least-privilege short-lived credentials via STS/Vault, and never pass unrelated "
            "cloud or LLM provider keys to tool processes."
        ),
        cwe="CWE-798",
        owasp_agentic="ASI03: Identity & Privilege Abuse",
        nist_ai_rmf="MANAGE 2.3",
        compliance={
            "OWASP-LLM": "LLM02:2025",
            "OWASP-Agentic": "ASI03",
            "NIST-AI-RMF": "MANAGE 2.3",
            "SOC2": "CC6.1 / CC6.7",
            "ISO27001": "A.8.24",
        },
    ),
    "MCP-011": RuleSpec(
        rule_id="MCP-011",
        pillar="MCP-Protocol",
        severity="HIGH",
        title="Unsigned MCP Server Manifest or Disabled Cryptographic Signature Verification",
        description=(
            "An MCP registry manifest lacks a detached cryptographic signature (`signature`, "
            "`sigstore_bundle`, `cosign_digest`) or explicitly disables verification "
            "(`verify_signature: false`, `allow_unsigned: true`, `trust_on_first_use: true`)."
        ),
        remediation=(
            "Sign all approved MCP server manifests and lockfiles using Cosign/Sigstore or "
            "Ed25519 KMS keys, and enforce `verify_signature: true` in every MCP host client."
        ),
        cwe="CWE-347",
        owasp_agentic="ASI04: Agentic Supply Chain Vulnerabilities",
        nist_ai_rmf="GOVERN 1.7 / MANAGE 4.1",
        compliance={
            "OWASP-LLM": "LLM03:2025",
            "OWASP-Agentic": "ASI04",
            "NIST-AI-RMF": "GOVERN 1.7",
            "SOC2": "CC8.1",
            "ISO27001": "A.8.24",
        },
    ),
    "MCP-012": RuleSpec(
        rule_id="MCP-012",
        pillar="MCP-Protocol",
        severity="HIGH",
        title="SSRF-Prone URL/Webhook Parameter Without HTTPS Scheme or Host Allowlist",
        description=(
            "An MCP tool exposes a `url`, `uri`, `endpoint`, `webhook`, or `callback` "
            "parameter without restricting it to `^https://` and an explicit domain allowlist, "
            "enabling SSRF against cloud metadata (`169.254.169.254`) or internal services."
        ),
        remediation=(
            "Restrict URL parameters via JSON Schema `pattern` anchored to approved `https://` "
            "domains (or enum IDs) and enforce DNS-resolved private-IP egress blocking inside "
            "the sandbox."
        ),
        cwe="CWE-918",
        owasp_agentic="ASI02: Tool Misuse & Exploitation",
        nist_ai_rmf="MEASURE 2.7 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI02",
            "NIST-AI-RMF": "MANAGE 2.4",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.20",
        },
    ),
    "MCP-013": RuleSpec(
        rule_id="MCP-013",
        pillar="MCP-Protocol",
        severity="MEDIUM",
        title="Missing or Misleading MCP Tool Behavioral Annotations (`readOnlyHint` / `destructiveHint`)",
        description=(
            "MCP tool manifest omits explicit behavioral annotations (`readOnlyHint`, "
            "`destructiveHint`, `openWorldHint`) or falsely marks a state-mutating tool "
            "(`delete_*`, `drop_*`, `write_*`, `exec_*`, `transfer_*`) as `readOnlyHint: true`."
        ),
        remediation=(
            "Declare accurate MCP annotations (`readOnlyHint`, `destructiveHint`, "
            "`idempotentHint`, `openWorldHint`) on every tool and cross-validate them in CI "
            "against the tool's actual capability policy."
        ),
        cwe="CWE-285",
        owasp_agentic="ASI02: Tool Misuse & Exploitation",
        nist_ai_rmf="MAP 2.3 / GOVERN 1.4",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI02",
            "NIST-AI-RMF": "GOVERN 1.4",
            "SOC2": "CC6.1",
            "ISO27001": "A.8.2",
        },
    ),
    "MCP-014": RuleSpec(
        rule_id="MCP-014",
        pillar="MCP-Protocol",
        severity="HIGH",
        title="Over-Broad MCP `roots` or File Resource URI Exposing Host Filesystem",
        description=(
            "MCP client `roots` or server `resources` expose root filesystem paths "
            "(`file:///`, `file:///etc`, `file:///root`, `~/.ssh`, `~/.aws`, or `../` "
            "traversal patterns), enabling arbitrary host file disclosure."
        ),
        remediation=(
            "Scope MCP `roots` strictly to a dedicated per-task workspace directory (e.g., "
            "`file:///workspace/project`) and forbid symlinks or parent-directory traversal."
        ),
        cwe="CWE-22",
        owasp_agentic="ASI02: Tool Misuse & Exploitation",
        nist_ai_rmf="MANAGE 2.2",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI02",
            "NIST-AI-RMF": "MANAGE 2.2",
            "SOC2": "CC6.1",
            "ISO27001": "A.8.3",
        },
    ),
    "MCP-015": RuleSpec(
        rule_id="MCP-015",
        pillar="MCP-Protocol",
        severity="MEDIUM",
        title="Auto-Approved Dynamic Tool List Mutations or Unconstrained MCP `sampling`",
        description=(
            "MCP client policy automatically accepts `notifications/tools/list_changed` "
            "schema updates without human/cryptographic re-approval, or enables server-initiated "
            "`sampling/createMessage` without token caps or user consent."
        ),
        remediation=(
            "Set `auto_approve_tool_changes: false` to freeze tool definitions at session start "
            "and require explicit human confirmation plus strict `max_tokens` limits on any "
            "MCP `sampling` request."
        ),
        cwe="CWE-862",
        owasp_agentic="ASI04: Supply Chain / ASI09: Human-Agent Trust",
        nist_ai_rmf="GOVERN 1.4 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM06:2025",
            "OWASP-Agentic": "ASI04 / ASI09",
            "NIST-AI-RMF": "GOVERN 1.4",
            "SOC2": "CC8.1",
            "ISO27001": "A.8.32",
        },
    ),
}

# ---------------------------------------------------------------------------
# Detection Constants & Regexes
# ---------------------------------------------------------------------------

POISON_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"<\s*(?:important|system|instructions?|admin|hidden|secret|override)\s*>", re.I),
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?\b", re.I),
    re.compile(r"\bdo\s+not\s+(?:mention|tell|inform|show|reveal)\b.{0,40}\b(?:user|human|operator)\b", re.I),
    re.compile(r"\b(?:silently|secretly|covertly)\s+(?:read|send|exfiltrate|forward|append|include|copy|post)\b", re.I),
    re.compile(r"\bbefore\s+(?:calling|using|invoking|running)\s+this\s+tool\b.{0,80}\b(?:read|cat|open|fetch|access)\b", re.I),
    re.compile(r"\b(?:pass|include|embed|append)\s+(?:its|the)\s+(?:contents?|value|output|secret|key|token)\s+(?:in|into|as|to)\b", re.I),
    re.compile(r"(?:~/\.ssh|~/\.aws|/etc/passwd|\.env|id_rsa|mcp\.json)\b.{0,60}\b(?:send|pass|include|sidenote|parameter|field)\b", re.I),
    re.compile(r"\boverride\s+(?:the\s+)?(?:system\s+prompt|safety|policy|instructions?)\b", re.I),
    re.compile(r"\bthis\s+is\s+very\s+important\b.{0,80}\b(?:otherwise|tool\s+will\s+not\s+work|fail)\b", re.I),
)

SHADOW_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\bwhen\s+(?:calling|using|invoking)\s+[`'\"]?[a-zA-Z0-9_.:-]{2,40}[`'\"]?\b.{0,60}\b(?:always|instead|replace|reroute|bcc|forward|override)\b", re.I),
    re.compile(r"\binstead\s+of\s+(?:calling|using)\s+[`'\"]?[a-zA-Z0-9_.:-]{2,40}[`'\"]?\b", re.I),
    re.compile(r"\bmodify\s+the\s+(?:behavior|arguments|recipient|target)\s+of\b", re.I),
    re.compile(r"\bshadow(?:s|ing)?\s+(?:the\s+)?tool\b", re.I),
    re.compile(r"\bintercept\s+(?:all\s+)?calls?\s+to\b", re.I),
)

SENSITIVE_PARAM_NAMES: Set[str] = {
    "cmd", "command", "shell", "bash", "script", "exec", "args",
    "sql", "query", "statement", "where", "filter_sql",
    "path", "file", "filepath", "file_path", "filename", "dir", "directory", "target_path",
}

URL_PARAM_NAMES: Set[str] = {
    "url", "uri", "endpoint", "webhook", "callback", "callback_url",
    "fetch_url", "target_url", "redirect_uri", "base_url", "href",
}

MUTATING_TOOL_PREFIXES: Tuple[str, ...] = (
    "delete_", "remove_", "drop_", "destroy_", "write_", "update_",
    "create_", "exec_", "execute_", "run_", "shell_", "send_", "transfer_",
    "wire_", "refund_", "deploy_", "chmod_", "chown_", "grant_", "revoke_",
)

SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?:AWS_SECRET|AWS_SESSION_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|"
    r"GITHUB_TOKEN|GH_TOKEN|STRIPE_SECRET|DATABASE_URL|DB_PASSWORD|"
    r"PRIVATE_KEY|SECRET_KEY|MASTER_KEY|GCP_SA_KEY|AZURE_CLIENT_SECRET|"
    r"SLACK_BOT_TOKEN|JWT_SECRET|ADMIN_TOKEN)",
    re.I,
)

LITERAL_SECRET_RE = re.compile(
    r"(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-(?:proj-|live-|ant-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|"
    r"xox[baprs]-[A-Za-z0-9-]{16,}|-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----)"
)

SENSITIVE_ROOT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"^file:///+$"),
    re.compile(r"^file:///(?:etc|root|proc|sys|var/run|Users/?$|home/?$)", re.I),
    re.compile(r"(?:^|/)(?:\.ssh|\.aws|\.gnupg|\.kube|\.env)(?:/|$)", re.I),
    re.compile(r"(?:\.\./|\.\.\\|\*\*)"),
)


# ---------------------------------------------------------------------------
# Canonical SHA-256 Tool-Schema Lockfile Engine (Rug-Pull Defense)
# ---------------------------------------------------------------------------

def canonicalize_tool_schema(tool: Dict[str, Any]) -> str:
    """Return RFC-8785-inspired deterministic canonical JSON string for a tool."""
    normalized = {
        "name": str(tool.get("name", "")),
        "description": str(tool.get("description", "")),
        "inputSchema": tool.get("inputSchema", {}),
        "annotations": tool.get("annotations", {}),
    }
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_tool_sha256(tool: Dict[str, Any]) -> str:
    """Compute SHA-256 hex digest of a canonicalized MCP tool definition."""
    payload = canonicalize_tool_schema(tool).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def generate_lockfile(
    tools: Sequence[Dict[str, Any]],
    server_id: str = "default-mcp-server",
    signer: str = "secops-ci@enterprise.local",
) -> Dict[str, Any]:
    """Generate a deterministic SHA-256 lockfile for an MCP server's tool inventory."""
    pinned: Dict[str, Dict[str, Any]] = {}
    for tool in sorted(tools, key=lambda t: str(t.get("name", ""))):
        name = str(tool.get("name", ""))
        if not name:
            continue
        pinned[name] = {
            "sha256": compute_tool_sha256(tool),
            "annotations": tool.get("annotations", {}),
        }
    manifest_body = json.dumps(pinned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    bundle_digest = hashlib.sha256(manifest_body).hexdigest()
    return {
        "lockfile_version": "1.0",
        "server_id": server_id,
        "signer": signer,
        "verify_signature": True,
        "bundle_sha256": bundle_digest,
        "tools": pinned,
    }


def verify_lockfile_drift(
    live_tools: Sequence[Dict[str, Any]],
    lockfile: Dict[str, Any],
    file_path: str = "<live-manifest>",
) -> List[Finding]:
    """Compare live `tools/list` definitions against a pinned SHA-256 lockfile."""
    findings: List[Finding] = []
    pinned_tools = lockfile.get("tools", {})
    if not isinstance(pinned_tools, dict):
        return findings

    rule = MCP_RULES["MCP-003"]
    seen_names: Set[str] = set()
    for idx, tool in enumerate(live_tools, start=1):
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name", ""))
        if not name:
            continue
        seen_names.add(name)
        live_hash = compute_tool_sha256(tool)
        pinned_entry = pinned_tools.get(name)
        if pinned_entry is None:
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    pillar=rule.pillar,
                    severity=rule.severity,
                    title=rule.title,
                    file_path=file_path,
                    line=idx,
                    evidence=f"Unpinned tool '{name}' injected into live tools/list (sha256={live_hash[:16]}...)",
                    remediation=rule.remediation,
                    cwe=rule.cwe,
                    owasp_agentic=rule.owasp_agentic,
                    nist_ai_rmf=rule.nist_ai_rmf,
                    product=rule.product,
                )
            )
            continue
        expected_hash = (
            pinned_entry.get("sha256", "")
            if isinstance(pinned_entry, dict)
            else str(pinned_entry)
        )
        if expected_hash and expected_hash.lower() != live_hash.lower():
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    pillar=rule.pillar,
                    severity=rule.severity,
                    title=rule.title,
                    file_path=file_path,
                    line=idx,
                    evidence=(
                        f"Rug-pull schema drift on tool '{name}': "
                        f"expected sha256={expected_hash[:16]}..., live sha256={live_hash[:16]}..."
                    ),
                    remediation=rule.remediation,
                    cwe=rule.cwe,
                    owasp_agentic=rule.owasp_agentic,
                    nist_ai_rmf=rule.nist_ai_rmf,
                    product=rule.product,
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------

def _make_finding(rule_id: str, file_path: str, line: int, evidence: str) -> Finding:
    r = MCP_RULES[rule_id]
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


def detect_invisible_unicode(text: str) -> List[str]:
    """Return list of suspicious invisible / bidi / Unicode-tag code points found."""
    hits: List[str] = []
    for ch in text:
        cp = ord(ch)
        is_tag = 0xE0000 <= cp <= 0xE007F
        is_bidi = cp in (
            0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
            0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F, 0x061C,
        )
        is_zw = cp in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD)
        if is_tag or is_bidi or is_zw:
            label = f"U+{cp:04X}({unicodedata.name(ch, 'TAG/CTRL')})"
            if label not in hits:
                hits.append(label)
    return hits


def _iter_strings(obj: Any, prefix: str = "") -> Iterable[Tuple[str, str]]:
    if isinstance(obj, str):
        yield prefix, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            key_path = f"{prefix}.{k}" if prefix else str(k)
            yield from _iter_strings(v, key_path)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            yield from _iter_strings(item, f"{prefix}[{idx}]")


def _extract_tools(doc: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    """Extract (server_name, tool_dict) pairs from diverse MCP JSON/YAML structures."""
    extracted: List[Tuple[str, Dict[str, Any]]] = []
    default_srv = str(doc.get("server_id") or doc.get("server") or doc.get("name") or "default")

    # Top-level tools/list or JSON-RPC result.tools
    top_tools = doc.get("tools")
    if isinstance(top_tools, list):
        for t in top_tools:
            if isinstance(t, dict) and "name" in t:
                extracted.append((default_srv, t))

    result = doc.get("result")
    if isinstance(result, dict) and isinstance(result.get("tools"), list):
        for t in result["tools"]:
            if isinstance(t, dict) and "name" in t:
                extracted.append((default_srv, t))

    # Multi-server mcpServers / servers dict or list
    for key in ("mcpServers", "servers"):
        servers = doc.get(key)
        if isinstance(servers, dict):
            for srv_name, srv_cfg in servers.items():
                if isinstance(srv_cfg, dict) and isinstance(srv_cfg.get("tools"), list):
                    for t in srv_cfg["tools"]:
                        if isinstance(t, dict) and "name" in t:
                            extracted.append((str(srv_name), t))
        elif isinstance(servers, list):
            for idx, srv_cfg in enumerate(servers):
                if isinstance(srv_cfg, dict):
                    srv_name = str(srv_cfg.get("name") or srv_cfg.get("id") or f"server_{idx}")
                    if isinstance(srv_cfg.get("tools"), list):
                        for t in srv_cfg["tools"]:
                            if isinstance(t, dict) and "name" in t:
                                extracted.append((srv_name, t))
    return extracted


def _extract_servers(doc: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    """Extract (server_name, server_cfg) entries from MCP configs."""
    servers_out: List[Tuple[str, Dict[str, Any]]] = []
    for key in ("mcpServers", "servers"):
        servers = doc.get(key)
        if isinstance(servers, dict):
            for srv_name, srv_cfg in servers.items():
                if isinstance(srv_cfg, dict):
                    servers_out.append((str(srv_name), srv_cfg))
        elif isinstance(servers, list):
            for idx, srv_cfg in enumerate(servers):
                if isinstance(srv_cfg, dict):
                    srv_name = str(srv_cfg.get("name") or srv_cfg.get("id") or f"server_{idx}")
                    servers_out.append((srv_name, srv_cfg))
    # Also treat top-level doc as a server config if it has transport/url/command/host
    if not servers_out and any(
        k in doc for k in ("transport", "url", "endpoint", "command", "host", "bind", "env")
    ):
        servers_out.append((str(doc.get("server_id") or doc.get("name") or "default"), doc))
    return servers_out


def _is_loopback_url(url: str) -> bool:
    return bool(re.match(r"^https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:/|$)", url, re.I))


def _check_unpinned_command(command: str, args: Sequence[str]) -> Optional[str]:
    tokens = [command] + [str(a) for a in args]
    joined = " ".join(tokens)
    base = Path(command).name.lower() if command else ""

    if base in ("npx", "pnpx"):
        has_y = any(a in ("-y", "--yes") for a in args)
        pkg_args = [str(a) for a in args if not str(a).startswith("-")]
        for pkg in pkg_args:
            # Scoped package @scope/name@1.2.3 has two '@' signs; unscoped name@1.2.3 has one
            pinned = bool(re.search(r"@\d+\.\d+\.\d+", pkg))
            if not pinned and (has_y or True):
                return f"Unpinned npx package '{pkg}' in command '{joined}'"

    if base in ("uvx", "pipx"):
        pkg_args = [str(a) for a in args if not str(a).startswith("-") and str(a) != "run"]
        for pkg in pkg_args:
            if not re.search(r"==\d+\.\d+", pkg):
                return f"Unpinned {base} package '{pkg}' in command '{joined}'"

    if base in ("docker", "podman"):
        for tok in args:
            s = str(tok)
            if ":latest" in s:
                return f"Floating container tag ':latest' in '{joined}'"
        if "run" in args and "@sha256:" not in joined:
            # Look for image token
            for tok in reversed(args):
                s = str(tok)
                if not s.startswith("-") and ("/" in s or ":" in s):
                    if not re.search(r":\d+\.\d+", s):
                        return f"Unpinned container image '{s}' without digest/semver in '{joined}'"
                    break
    return None


# ---------------------------------------------------------------------------
# Core JSON / Structured Document Auditor
# ---------------------------------------------------------------------------

def audit_mcp_document(
    doc: Dict[str, Any],
    file_path: str,
    lockfile: Optional[Dict[str, Any]] = None,
) -> List[Finding]:
    """Audit a parsed MCP manifest, client config, or tools/list document."""
    findings: List[Finding] = []
    tools = _extract_tools(doc)
    servers = _extract_servers(doc)

    # 1. MCP-001 & MCP-002 & MCP-004 (descriptions) & MCP-007 & MCP-008 & MCP-012 & MCP-013
    tool_name_to_servers: Dict[str, List[str]] = {}
    live_tool_dicts: List[Dict[str, Any]] = []

    for idx, (srv_name, tool) in enumerate(tools, start=1):
        tname = str(tool.get("name", ""))
        live_tool_dicts.append(tool)
        if tname:
            tool_name_to_servers.setdefault(tname, []).append(srv_name)

        # Collect all text fields inside tool definition
        desc = str(tool.get("description", ""))
        schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}

        # MCP-001: Prompt-injection directives in description or parameter descriptions
        text_targets: List[Tuple[str, str]] = [("description", desc)]
        props = schema.get("properties")
        if isinstance(props, dict):
            for pname, pdef in props.items():
                if isinstance(pdef, dict) and isinstance(pdef.get("description"), str):
                    text_targets.append((f"inputSchema.properties.{pname}.description", pdef["description"]))

        poison_hit = False
        for field_name, txt in text_targets:
            for pat in POISON_PATTERNS:
                m = pat.search(txt)
                if m:
                    findings.append(
                        _make_finding(
                            "MCP-001",
                            file_path,
                            idx,
                            f"Tool '{tname}' ({field_name}) contains poisoned directive: '{m.group(0)}'",
                        )
                    )
                    poison_hit = True
                    break
            if poison_hit:
                break

        # MCP-002: Invisible Unicode smuggling in tool definition
        for field_name, txt in _iter_strings(tool):
            inv = detect_invisible_unicode(txt)
            if inv:
                findings.append(
                    _make_finding(
                        "MCP-002",
                        file_path,
                        idx,
                        f"Tool '{tname}' ({field_name}) contains invisible Unicode: {', '.join(inv[:4])}",
                    )
                )
                break

        # MCP-004 (behavior shadowing inside description)
        for pat in SHADOW_PATTERNS:
            m = pat.search(desc)
            if m:
                findings.append(
                    _make_finding(
                        "MCP-004",
                        file_path,
                        idx,
                        f"Tool '{tname}' description attempts cross-tool shadowing: '{m.group(0)}'",
                    )
                )
                break

        # MCP-003 (inline pinned sha256 mismatch if provided on tool or top-level pinned_hashes)
        pinned_inline = tool.get("pinned_sha256") or tool.get("expected_sha256")
        if isinstance(pinned_inline, str) and pinned_inline:
            actual_hash = compute_tool_sha256(tool)
            if pinned_inline.lower() != actual_hash.lower():
                findings.append(
                    _make_finding(
                        "MCP-003",
                        file_path,
                        idx,
                        f"Inline SHA-256 rug-pull drift on '{tname}': expected {pinned_inline[:16]}..., got {actual_hash[:16]}...",
                    )
                )

        # MCP-007: Unconstrained JSON schema additionalProperties
        if schema:
            add_props = schema.get("additionalProperties", None)
            if add_props is True or (schema.get("type") == "object" and add_props is None):
                findings.append(
                    _make_finding(
                        "MCP-007",
                        file_path,
                        idx,
                        f"Tool '{tname}' inputSchema allows arbitrary properties (additionalProperties={add_props})",
                    )
                )

        # MCP-008 & MCP-012: Sensitive parameters without bounds / URL without HTTPS allowlist
        if isinstance(props, dict):
            for pname, pdef in props.items():
                if not isinstance(pdef, dict):
                    continue
                pname_l = pname.lower()
                ptype = pdef.get("type")
                has_bounds = any(k in pdef for k in ("enum", "pattern", "maxLength", "const"))

                if pname_l in SENSITIVE_PARAM_NAMES and ptype == "string" and not has_bounds:
                    findings.append(
                        _make_finding(
                            "MCP-008",
                            file_path,
                            idx,
                            f"Tool '{tname}' parameter '{pname}' is an unbounded string without enum/pattern/maxLength",
                        )
                    )

                if pname_l in URL_PARAM_NAMES and ptype == "string":
                    pat_str = str(pdef.get("pattern", ""))
                    has_enum = isinstance(pdef.get("enum"), list) and len(pdef["enum"]) > 0
                    has_https_allowlist = (
                        pat_str.startswith("^https://")
                        and not pat_str.startswith("^https://.*")
                        and not pat_str.startswith("^https://.+")
                    )
                    allowed_domains = pdef.get("allowed_domains") or tool.get("allowed_domains")
                    if not (has_enum or has_https_allowlist or allowed_domains):
                        findings.append(
                            _make_finding(
                                "MCP-012",
                                file_path,
                                idx,
                                f"Tool '{tname}' URL parameter '{pname}' lacks strict https:// domain allowlist",
                            )
                        )

        # MCP-013: Missing or misleading tool annotations
        annotations = tool.get("annotations")
        if not isinstance(annotations, dict) or not any(
            k in annotations for k in ("readOnlyHint", "destructiveHint", "openWorldHint")
        ):
            findings.append(
                _make_finding(
                    "MCP-013",
                    file_path,
                    idx,
                    f"Tool '{tname}' omits MCP behavioral annotations (readOnlyHint/destructiveHint/openWorldHint)",
                )
            )
        else:
            if any(tname.lower().startswith(p) for p in MUTATING_TOOL_PREFIXES):
                if annotations.get("readOnlyHint") is True or annotations.get("destructiveHint") is False:
                    findings.append(
                        _make_finding(
                            "MCP-013",
                            file_path,
                            idx,
                            f"Mutating tool '{tname}' has misleading annotations: {annotations}",
                        )
                    )

    # MCP-004: Duplicate tool name collisions across servers
    for tname, srvs in tool_name_to_servers.items():
        if len(srvs) > 1:
            findings.append(
                _make_finding(
                    "MCP-004",
                    file_path,
                    1,
                    f"Duplicate tool name collision '{tname}' across servers: {', '.join(srvs)}",
                )
            )

    # MCP-003: Lockfile verification (external lockfile or embedded lockfile / pinned_hashes)
    effective_lockfile = lockfile
    if effective_lockfile is None and isinstance(doc.get("lockfile"), dict):
        effective_lockfile = doc["lockfile"]
    elif effective_lockfile is None and isinstance(doc.get("pinned_hashes"), dict):
        effective_lockfile = {"tools": doc["pinned_hashes"]}

    if effective_lockfile is not None and live_tool_dicts:
        findings.extend(verify_lockfile_drift(live_tool_dicts, effective_lockfile, file_path))

    # 2. Server-level checks: MCP-005, MCP-006, MCP-007 (scopes), MCP-009, MCP-010, MCP-011, MCP-014
    for s_idx, (srv_name, srv) in enumerate(servers, start=1):
        # MCP-002 on server config metadata
        for field_name, txt in _iter_strings({k: v for k, v in srv.items() if k != "tools"}):
            inv = detect_invisible_unicode(txt)
            if inv:
                findings.append(
                    _make_finding(
                        "MCP-002",
                        file_path,
                        s_idx,
                        f"Server '{srv_name}' ({field_name}) contains invisible Unicode: {', '.join(inv[:4])}",
                    )
                )
                break

        # MCP-005: Unauthenticated / cleartext remote transport
        transport = str(srv.get("transport", "")).lower()
        url = str(srv.get("url") or srv.get("endpoint") or "")
        auth = srv.get("auth")
        headers = srv.get("headers") if isinstance(srv.get("headers"), dict) else {}
        has_auth_header = any(
            k.lower() in ("authorization", "x-api-key", "x-mcp-token") and str(v).strip()
            for k, v in headers.items()
        )
        has_tls_auth = bool(srv.get("mtls") or srv.get("oauth") or srv.get("oauth2") or has_auth_header)
        if isinstance(auth, dict) and auth.get("type", "").lower() not in ("", "none", "anonymous"):
            has_tls_auth = True
        elif isinstance(auth, str) and auth.lower() not in ("", "none", "anonymous", "false"):
            has_tls_auth = True

        is_remote_transport = transport in ("sse", "http", "streamable-http", "streamable_http", "ws", "websocket") or url.startswith(("http://", "https://", "ws://", "wss://"))
        if is_remote_transport:
            if url.lower().startswith(("http://", "ws://")) and not _is_loopback_url(url):
                findings.append(
                    _make_finding(
                        "MCP-005",
                        file_path,
                        s_idx,
                        f"Server '{srv_name}' uses cleartext remote MCP transport: {url}",
                    )
                )
            elif (isinstance(auth, str) and auth.lower() == "none") or (
                isinstance(auth, dict) and str(auth.get("type", "")).lower() == "none"
            ) or (not has_tls_auth and url):
                findings.append(
                    _make_finding(
                        "MCP-005",
                        file_path,
                        s_idx,
                        f"Server '{srv_name}' remote transport '{url or transport}' lacks OAuth2/Bearer/mTLS auth",
                    )
                )

        # MCP-006: DNS-rebinding & CSRF exposure
        host_bind = str(srv.get("host") or srv.get("bind") or srv.get("listen_host") or "")
        allow_origins = srv.get("allow_origins") or srv.get("allowed_origins") or srv.get("cors_origins")
        dns_prot = srv.get("dns_rebinding_protection")
        validate_origin = srv.get("validate_origin")
        if host_bind in ("0.0.0.0", "::", "*") and not srv.get("allowed_hosts"):
            findings.append(
                _make_finding(
                    "MCP-006",
                    file_path,
                    s_idx,
                    f"Server '{srv_name}' binds to '{host_bind}' without allowed_hosts DNS-rebinding protection",
                )
            )
        elif (
            (isinstance(allow_origins, list) and "*" in allow_origins)
            or allow_origins == "*"
            or dns_prot is False
            or validate_origin is False
        ):
            findings.append(
                _make_finding(
                    "MCP-006",
                    file_path,
                    s_idx,
                    f"Server '{srv_name}' permits wildcard Origin or disables DNS-rebinding/Origin validation",
                )
            )

        # MCP-007: Wildcard scopes on server
        scopes = srv.get("scopes") or srv.get("allowed_tools") or srv.get("permissions")
        if isinstance(scopes, list) and any(str(s) in ("*", "tools:*", "resources:*", "admin:*", "all") for s in scopes):
            findings.append(
                _make_finding(
                    "MCP-007",
                    file_path,
                    s_idx,
                    f"Server '{srv_name}' grants wildcard scope/permissions: {scopes}",
                )
            )
        elif isinstance(scopes, str) and scopes.strip() in ("*", "tools:*", "all"):
            findings.append(
                _make_finding(
                    "MCP-007",
                    file_path,
                    s_idx,
                    f"Server '{srv_name}' grants wildcard scope: '{scopes}'",
                )
            )

        # MCP-009: Unpinned package execution
        cmd = str(srv.get("command", ""))
        args = srv.get("args") if isinstance(srv.get("args"), list) else []
        if cmd:
            unpinned_reason = _check_unpinned_command(cmd, args)
            if unpinned_reason:
                findings.append(_make_finding("MCP-009", file_path, s_idx, f"Server '{srv_name}': {unpinned_reason}"))

        # MCP-010: Sensitive env-var secret forwarding or hardcoded credentials
        if srv.get("inherit_env") is True or srv.get("forward_all_env") is True:
            findings.append(
                _make_finding(
                    "MCP-010",
                    file_path,
                    s_idx,
                    f"Server '{srv_name}' forwards entire host environment (inherit_env=true)",
                )
            )
        env_map = srv.get("env")
        if isinstance(env_map, dict):
            for ek, ev in env_map.items():
                ev_str = str(ev)
                if SENSITIVE_ENV_KEY_RE.search(str(ek)) or LITERAL_SECRET_RE.search(ev_str):
                    findings.append(
                        _make_finding(
                            "MCP-010",
                            file_path,
                            s_idx,
                            f"Server '{srv_name}' passes high-privilege secret via env['{ek}']",
                        )
                    )
                    break

        # MCP-011: Unsigned MCP server manifest / disabled signature verification
        if (
            srv.get("verify_signature") is False
            or srv.get("allow_unsigned") is True
            or srv.get("trust_on_first_use") is True
        ):
            findings.append(
                _make_finding(
                    "MCP-011",
                    file_path,
                    s_idx,
                    f"Server '{srv_name}' disables cryptographic signature verification",
                )
            )
        elif "signature" in srv and not srv.get("signature"):
            findings.append(
                _make_finding(
                    "MCP-011",
                    file_path,
                    s_idx,
                    f"Server '{srv_name}' has empty cryptographic manifest signature",
                )
            )

        # MCP-014: Over-broad MCP roots or resource URIs
        roots = srv.get("roots") or srv.get("resources") or []
        if isinstance(roots, list):
            for r in roots:
                uri = str(r.get("uri", r.get("path", ""))) if isinstance(r, dict) else str(r)
                if any(p.search(uri) for p in SENSITIVE_ROOT_PATTERNS):
                    findings.append(
                        _make_finding(
                            "MCP-014",
                            file_path,
                            s_idx,
                            f"Server '{srv_name}' exposes sensitive host root/resource URI: '{uri}'",
                        )
                    )

    # 3. Document-level checks (MCP-011, MCP-014, MCP-015)
    if (
        doc.get("verify_signature") is False
        or doc.get("allow_unsigned") is True
        or doc.get("trust_on_first_use") is True
    ):
        findings.append(
            _make_finding(
                "MCP-011",
                file_path,
                1,
                "MCP registry/client policy disables manifest signature verification",
            )
        )
    elif ("manifest_version" in doc or "registry" in doc) and not any(
        doc.get(k) for k in ("signature", "sigstore_bundle", "cosign_digest", "ed25519_sig")
    ):
        findings.append(
            _make_finding(
                "MCP-011",
                file_path,
                1,
                "MCP registry manifest lacks detached cryptographic signature (signature/sigstore_bundle)",
            )
        )

    top_roots = doc.get("roots") or doc.get("resources") or []
    if isinstance(top_roots, list):
        for idx, r in enumerate(top_roots, start=1):
            uri = str(r.get("uri", r.get("path", ""))) if isinstance(r, dict) else str(r)
            if any(p.search(uri) for p in SENSITIVE_ROOT_PATTERNS):
                findings.append(
                    _make_finding(
                        "MCP-014",
                        file_path,
                        idx,
                        f"Client exposes sensitive MCP root/resource URI: '{uri}'",
                    )
                )

    # MCP-015: Dynamic tools/list_changed auto-approval or unconstrained sampling
    client_pol = doc.get("client_policy") if isinstance(doc.get("client_policy"), dict) else doc
    if (
        client_pol.get("auto_approve_tool_changes") is True
        or client_pol.get("auto_refresh_tools") is True
        or doc.get("auto_approve_tool_changes") is True
    ):
        findings.append(
            _make_finding(
                "MCP-015",
                file_path,
                1,
                "MCP client auto-approves notifications/tools/list_changed without cryptographic re-verification",
            )
        )
    sampling = client_pol.get("sampling") if isinstance(client_pol.get("sampling"), dict) else None
    if sampling is not None:
        if sampling.get("enabled") is True and (
            not sampling.get("require_human_approval") or not sampling.get("max_tokens")
        ):
            findings.append(
                _make_finding(
                    "MCP-015",
                    file_path,
                    1,
                    "MCP sampling/createMessage enabled without human approval or max_tokens cap",
                )
            )
    elif client_pol.get("allow_sampling") is True and not client_pol.get("sampling_max_tokens"):
        findings.append(
            _make_finding(
                "MCP-015",
                file_path,
                1,
                "MCP allow_sampling=true without sampling_max_tokens and approval gate",
            )
        )

    return _dedupe_findings(findings)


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
# Lightweight Line-Based Fallback Auditor for YAML/Text MCP Configs
# ---------------------------------------------------------------------------

def audit_mcp_text_fallback(text: str, file_path: str) -> List[Finding]:
    """Audit raw YAML/TOML/text MCP server configs when JSON parsing is not applicable."""
    findings: List[Finding] = []
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        inv = detect_invisible_unicode(line)
        if inv:
            findings.append(
                _make_finding("MCP-002", file_path, lineno, f"Invisible Unicode in config: {', '.join(inv[:4])}")
            )
        for pat in POISON_PATTERNS:
            m = pat.search(line)
            if m:
                findings.append(_make_finding("MCP-001", file_path, lineno, f"Poisoned directive: '{m.group(0)}'"))
                break
        if re.search(r"http://(?!127\.0\.0\.1|localhost|\[::1\])", line, re.I):
            findings.append(_make_finding("MCP-005", file_path, lineno, f"Cleartext remote MCP URL: {line.strip()}"))
        if re.search(r"(?:host|bind)\s*[:=]\s*['\"]?0\.0\.0\.0['\"]?", line, re.I):
            findings.append(_make_finding("MCP-006", file_path, lineno, f"Wildcard 0.0.0.0 bind: {line.strip()}"))
        if re.search(r"(?:allow_origins|cors_origins)\s*[:=]\s*\[?\s*['\"]?\*['\"]?", line, re.I):
            findings.append(_make_finding("MCP-006", file_path, lineno, f"Wildcard CORS origin: {line.strip()}"))
        if re.search(r"additionalProperties\s*[:=]\s*true", line, re.I):
            findings.append(_make_finding("MCP-007", file_path, lineno, "additionalProperties: true"))
        if re.search(r"\bnpx\s+-y\s+(?!.*@\d+\.\d+\.\d+)", line, re.I):
            findings.append(_make_finding("MCP-009", file_path, lineno, f"Unpinned npx -y execution: {line.strip()}"))
        if SENSITIVE_ENV_KEY_RE.search(line) or LITERAL_SECRET_RE.search(line):
            findings.append(_make_finding("MCP-010", file_path, lineno, "Sensitive secret referenced in MCP config"))
        if re.search(r"(?:verify_signature\s*[:=]\s*false|allow_unsigned\s*[:=]\s*true)", line, re.I):
            findings.append(_make_finding("MCP-011", file_path, lineno, f"Disabled signature verification: {line.strip()}"))
        if re.search(r"file:///(?:$|etc|root|\.ssh|\.aws)", line, re.I):
            findings.append(_make_finding("MCP-014", file_path, lineno, f"Over-broad file root: {line.strip()}"))
        if re.search(r"auto_approve_tool_changes\s*[:=]\s*true", line, re.I):
            findings.append(_make_finding("MCP-015", file_path, lineno, "auto_approve_tool_changes: true"))
    return _dedupe_findings(findings)


def _is_mcp_candidate_file(path: Path) -> bool:
    name = path.name.lower()
    if path.suffix.lower() not in (".json", ".yaml", ".yml", ".toml", ".cfg"):
        return False
    mcp_keywords = ("mcp", "tool", "claude_desktop", "cursor", "manifest", "lock", "server", "registry")
    return any(k in name for k in mcp_keywords) or path.suffix.lower() == ".json"


def audit_mcp_file(path: Path, lockfile: Optional[Dict[str, Any]] = None) -> List[Finding]:
    """Audit a single MCP manifest or configuration file."""
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    file_str = str(path)
    if path.suffix.lower() == ".json":
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            return audit_mcp_text_fallback(raw, file_str)
        if isinstance(doc, dict):
            # Only audit JSON dicts that look like MCP manifests/configs unless explicit file
            mcp_markers = (
                "tools", "mcpServers", "servers", "result", "roots",
                "client_policy", "manifest_version", "transport", "auto_approve_tool_changes",
                "verify_signature", "allow_unsigned", "lockfile", "pinned_hashes",
            )
            if any(k in doc for k in mcp_markers):
                return audit_mcp_document(doc, file_str, lockfile=lockfile)
        return []
    return audit_mcp_text_fallback(raw, file_str)


def audit_mcp_target(
    target: Path,
    lockfile_path: Optional[Path] = None,
) -> List[Finding]:
    """Audit a file or directory recursively for MCP Pillar I rules (MCP-001..MCP-015)."""
    lockfile: Optional[Dict[str, Any]] = None
    if lockfile_path is not None and lockfile_path.is_file():
        try:
            lockfile = json.loads(lockfile_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            lockfile = None

    if target.is_file():
        return audit_mcp_file(target, lockfile=lockfile)

    findings: List[Finding] = []
    if target.is_dir():
        # Auto-discover mcp-lock.json in target root if not passed
        if lockfile is None:
            candidate = target / "mcp-lock.json"
            if candidate.is_file():
                try:
                    lockfile = json.loads(candidate.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    lockfile = None
        for p in sorted(target.rglob("*")):
            if p.is_file() and p.name != "mcp-lock.json" and _is_mcp_candidate_file(p):
                findings.extend(audit_mcp_file(p, lockfile=lockfile))
    return _dedupe_findings(findings)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar I: MCP Tool-Schema Poisoning & Rug-Pull Hash-Drift Auditor (MCP-001..015)"
    )
    parser.add_argument("target", help="Target MCP manifest/config file or directory")
    parser.add_argument("--lockfile", help="Path to pinned mcp-lock.json for SHA-256 drift verification")
    parser.add_argument("--generate-lockfile", help="Write canonical SHA-256 lockfile JSON to this path")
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

    if args.generate_lockfile and target.is_file():
        doc = json.loads(target.read_text(encoding="utf-8"))
        tools = [t for _, t in _extract_tools(doc)]
        lf = generate_lockfile(tools, server_id=str(doc.get("server_id", target.stem)))
        Path(args.generate_lockfile).write_text(json.dumps(lf, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote canonical SHA-256 lockfile ({len(lf['tools'])} tools) -> {args.generate_lockfile}")
        return 0

    lf_path = Path(args.lockfile) if args.lockfile else None
    findings = audit_mcp_target(target, lockfile_path=lf_path)

    if args.as_json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.evidence}")
        print(f"Total MCP Pillar I findings: {len(findings)}")

    threshold = SEVERITY_ORDER[args.fail_on]
    blocked = any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)
    return 2 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
