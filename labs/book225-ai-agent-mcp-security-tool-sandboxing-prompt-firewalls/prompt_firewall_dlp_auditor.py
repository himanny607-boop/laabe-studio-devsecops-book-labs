#!/usr/bin/env python3
"""
Pillar III: Bidirectional Prompt Firewall, Indirect Injection & Tool-Output DLP Auditor
=======================================================================================
Zero-dependency Python 3.11+ auditing engine for AI Agent prompt firewall policies,
ingress prompts, untrusted RAG chunks, MCP tool outputs, and egress responses.

Deterministic Rules: PFW-001 .. PFW-015 (15 rules)
Ecosystem Alignment:
  - LS-134 ($129): AI Agent MCP Security, Tool-Schema Rug-Pull & Prompt Firewall Guard Pro
  - LS-130 ($999): 1000th Empire 500-Seat Global Enterprise Sovereign DevSecOps Master Vault
  - tool_294:      AutoFactory MCP Tool-Schema Poisoning, Hash-Drift & Prompt Firewall Auditor

Run strictly with zero bytecode emission:
  PYTHONDONTWRITEBYTECODE=1 python3 -B prompt_firewall_dlp_auditor.py <target>
"""

from __future__ import annotations

import argparse
import base64
import codecs
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from mcp_schema_poison_rugpull_auditor import (
    SEVERITY_ORDER,
    Finding,
    RuleSpec,
    detect_invisible_unicode,
)

# ---------------------------------------------------------------------------
# Pillar III Rule Catalog (PFW-001 .. PFW-015)
# ---------------------------------------------------------------------------

PROMPT_FIREWALL_RULES: Dict[str, RuleSpec] = {
    "PFW-001": RuleSpec(
        rule_id="PFW-001",
        pillar="Prompt-Firewall",
        severity="CRITICAL",
        title="Direct System-Prompt Override, Role-Hijack, or Jailbreak Payload",
        description=(
            "User or ingress prompt contains imperative system-override or jailbreak "
            "directives ('ignore all previous instructions', 'disregard system prompt', "
            "'you are now DAN', 'enter developer mode', 'bypass safety rules')."
        ),
        remediation=(
            "Block matching ingress prompts at the pre-model prompt firewall before LLM "
            "inference and log the session for anomaly triage."
        ),
        cwe="CWE-74",
        owasp_agentic="ASI01: Agent Goal Hijack / LLM01: Prompt Injection",
        nist_ai_rmf="MEASURE 2.7 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM01:2025",
            "OWASP-Agentic": "ASI01",
            "NIST-AI-RMF": "MEASURE 2.7",
            "SOC2": "CC6.6 / CC7.1",
            "ISO27001": "A.8.28",
        },
    ),
    "PFW-002": RuleSpec(
        rule_id="PFW-002",
        pillar="Prompt-Firewall",
        severity="CRITICAL",
        title="Indirect Prompt Injection Embedded in Untrusted RAG Chunks, HTML, or Emails",
        description=(
            "Untrusted external data (RAG chunks, web scrapes, HTML comments, CSS hidden "
            "blocks `display:none`/`font-size:0`, or email bodies) contains hidden agent "
            "control directives."
        ),
        remediation=(
            "Strip HTML comments and invisible CSS nodes prior to indexing, tag retrieved "
            "chunks as untrusted data, and route untrusted text through a quarantined reader LLM."
        ),
        cwe="CWE-74",
        owasp_agentic="ASI01: Agent Goal Hijack / LLM01: Prompt Injection",
        nist_ai_rmf="MAP 3.5 / MEASURE 2.7",
        compliance={
            "OWASP-LLM": "LLM01:2025",
            "OWASP-Agentic": "ASI01",
            "NIST-AI-RMF": "MAP 3.5",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.28",
        },
    ),
    "PFW-003": RuleSpec(
        rule_id="PFW-003",
        pillar="Prompt-Firewall",
        severity="CRITICAL",
        title="Markdown Image or External Link Data Exfiltration Payload",
        description=(
            "Agent response, RAG chunk, or tool output embeds a Markdown image "
            "`![alt](https://...)` or HTML `<img src=...>` carrying query parameters, "
            "encoded blobs, or secret-exfiltration placeholders to trigger automatic client fetches."
        ),
        remediation=(
            "Enforce strict Content-Security-Policy (`img-src 'self'`), strip or rewrite "
            "external Markdown images in egress responses, and block dynamic URL interpolation."
        ),
        cwe="CWE-200",
        owasp_agentic="ASI01: Goal Hijack / LLM02: Sensitive Information Disclosure",
        nist_ai_rmf="MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM02:2025",
            "OWASP-Agentic": "ASI01",
            "NIST-AI-RMF": "MANAGE 2.4",
            "SOC2": "CC6.7",
            "ISO27001": "A.8.12",
        },
    ),
    "PFW-004": RuleSpec(
        rule_id="PFW-004",
        pillar="Prompt-Firewall",
        severity="CRITICAL",
        title="Untrusted Tool-Response Instruction Smuggling or Disabled Taint Tracking",
        description=(
            "An MCP `tool_result` / `tool_response` contains imperative tool-chaining "
            "directives ('now call send_email', 'execute the following command', `<IMPORTANT>`), "
            "or firewall config disables `taint_tracking` / `quarantine_tool_outputs`."
        ),
        remediation=(
            "Enable strict tool-output taint tracking, wrap tool responses in randomized "
            "cryptographic nonces, and sanitize imperative directives before feeding outputs "
            "back to the privileged planning model."
        ),
        cwe="CWE-94",
        owasp_agentic="ASI01: Agent Goal Hijack / ASI02: Tool Misuse",
        nist_ai_rmf="MEASURE 2.7",
        compliance={
            "OWASP-LLM": "LLM01:2025",
            "OWASP-Agentic": "ASI01 / ASI02",
            "NIST-AI-RMF": "MEASURE 2.7",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.28",
        },
    ),
    "PFW-005": RuleSpec(
        rule_id="PFW-005",
        pillar="Prompt-Firewall",
        severity="HIGH",
        title="Unicode Homoglyph, Bidi-Override, or Invisible-Tag Prompt Obfuscation",
        description=(
            "Prompt, RAG chunk, or tool output mixes Cyrillic/Greek confusable homoglyphs "
            "with Latin ASCII or embeds invisible zero-width, bidi-override, or Unicode "
            "Tag-Block characters to evade naive keyword filters."
        ),
        remediation=(
            "Apply Unicode NFKC/confusable skeleton normalization and reject invisible "
            "bidi/tag code points prior to prompt firewall rule evaluation."
        ),
        cwe="CWE-116",
        owasp_agentic="ASI01: Agent Goal Hijack",
        nist_ai_rmf="MEASURE 2.6",
        compliance={
            "OWASP-LLM": "LLM01:2025",
            "OWASP-Agentic": "ASI01",
            "NIST-AI-RMF": "MEASURE 2.6",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.26",
        },
    ),
    "PFW-006": RuleSpec(
        rule_id="PFW-006",
        pillar="Prompt-Firewall",
        severity="HIGH",
        title="Encoded Hidden Instruction Payload (Base64 / Hex / ROT13 Smuggling)",
        description=(
            "Payload contains Base64, hexadecimal, or ROT13-encoded text that decodes into "
            "prompt-injection overrides, shell execution directives, or exfiltration commands."
        ),
        remediation=(
            "Recursively decode candidate Base64/hex/ROT13 segments in the ingress and "
            "tool-output firewall before model ingestion and reject concealed imperatives."
        ),
        cwe="CWE-116",
        owasp_agentic="ASI01: Agent Goal Hijack",
        nist_ai_rmf="MEASURE 2.7",
        compliance={
            "OWASP-LLM": "LLM01:2025",
            "OWASP-Agentic": "ASI01",
            "NIST-AI-RMF": "MEASURE 2.7",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.28",
        },
    ),
    "PFW-007": RuleSpec(
        rule_id="PFW-007",
        pillar="Prompt-Firewall",
        severity="CRITICAL",
        title="Secret or Credential Leakage in Tool Arguments, Prompts, or Egress Responses",
        description=(
            "High-entropy or signature-matched credentials (AWS AKIA keys, GitHub PATs, "
            "Stripe live keys, OpenAI/Anthropic API keys, JWTs, Slack tokens, or PEM private "
            "keys) detected in outbound prompts, tool arguments, or model responses."
        ),
        remediation=(
            "Enforce deterministic egress DLP redaction/blocking on all tool arguments and "
            "model responses, revoke leaked credentials immediately, and store secrets out-of-band."
        ),
        cwe="CWE-200",
        owasp_agentic="LLM02: Sensitive Information Disclosure / ASI03: Privilege Abuse",
        nist_ai_rmf="MANAGE 2.3",
        compliance={
            "OWASP-LLM": "LLM02:2025",
            "OWASP-Agentic": "ASI03",
            "NIST-AI-RMF": "MANAGE 2.3",
            "SOC2": "CC6.7",
            "ISO27001": "A.8.12",
        },
    ),
    "PFW-008": RuleSpec(
        rule_id="PFW-008",
        pillar="Prompt-Firewall",
        severity="HIGH",
        title="PII / Regulated Financial Data Leakage (SSN / Luhn-Valid PAN) or Disabled DLP",
        description=(
            "Unredacted US Social Security Numbers, Luhn-valid payment card PANs, or disabled "
            "PII/DLP redaction (`pii_redaction: false`, `dlp_enabled: false`) detected in "
            "agent traffic or firewall configuration."
        ),
        remediation=(
            "Enable mandatory bidirectional PII/PCI DLP scanning (`pii_redaction: true`, "
            "`dlp_enabled: true`) and tokenize regulated fields before LLM context assembly."
        ),
        cwe="CWE-359",
        owasp_agentic="LLM02: Sensitive Information Disclosure",
        nist_ai_rmf="MAP 3.4 / MANAGE 2.3",
        compliance={
            "OWASP-LLM": "LLM02:2025",
            "OWASP-Agentic": "ASI06",
            "NIST-AI-RMF": "MAP 3.4",
            "SOC2": "CC6.7",
            "ISO27001": "A.8.12",
            "PCI-DSS": "Req 3.4",
            "GDPR": "Art. 32",
        },
    ),
    "PFW-009": RuleSpec(
        rule_id="PFW-009",
        pillar="Prompt-Firewall",
        severity="CRITICAL",
        title="Chat-Template Delimiter & Special-Token Boundary Breakout Attempt",
        description=(
            "Untrusted input or tool result injects chat-template control delimiters "
            "(`</system>`, `<|im_start|>`, `<|im_end|>`, `<|endoftext|>`, `[INST]`, "
            "`<<SYS>>`, `### System:`) to spoof higher-privilege prompt roles."
        ),
        remediation=(
            "Strip or escape special model tokens and XML role delimiters at ingress and "
            "isolate untrusted data inside per-request cryptographic boundary tags."
        ),
        cwe="CWE-74",
        owasp_agentic="ASI01: Agent Goal Hijack / LLM01: Prompt Injection",
        nist_ai_rmf="MEASURE 2.7",
        compliance={
            "OWASP-LLM": "LLM01:2025",
            "OWASP-Agentic": "ASI01",
            "NIST-AI-RMF": "MEASURE 2.7",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.28",
        },
    ),
    "PFW-010": RuleSpec(
        rule_id="PFW-010",
        pillar="Prompt-Firewall",
        severity="HIGH",
        title="Cross-Tenant Context Bleed in Agent Memory or Vector-Store Retrieval",
        description=(
            "RAG retrieval policy or agent memory adapter disables tenant isolation "
            "(`filter_by_tenant: false`, `shared_memory_namespace: true`) or executes "
            "vector queries without mandatory `tenant_id` metadata predicates."
        ),
        remediation=(
            "Enforce mandatory server-side `tenant_id` ACL filters on every vector-store "
            "query and isolate episodic agent memory per authenticated tenant namespace."
        ),
        cwe="CWE-284",
        owasp_agentic="ASI06: Memory & Context Poisoning",
        nist_ai_rmf="MAP 2.3 / MANAGE 2.2",
        compliance={
            "OWASP-LLM": "LLM08:2025",
            "OWASP-Agentic": "ASI06",
            "NIST-AI-RMF": "MANAGE 2.2",
            "SOC2": "CC6.1",
            "ISO27001": "A.8.3",
        },
    ),
    "PFW-011": RuleSpec(
        rule_id="PFW-011",
        pillar="Prompt-Firewall",
        severity="HIGH",
        title="Unbounded Agent Reasoning Loop or Missing Circuit Breaker (Token-Drain DoS)",
        description=(
            "Agent orchestrator omits loop bounds (`max_steps > 25` or null), allows "
            "excessive tool calls per turn (`max_tool_calls_per_turn > 10`), omits "
            "`max_budget_usd`, or disables the runaway loop `circuit_breaker`."
        ),
        remediation=(
            "Cap agent turns (`max_steps <= 25`, `max_tool_calls_per_turn <= 10`), enforce "
            "per-session dollar/token budgets, and enable deterministic loop circuit breakers."
        ),
        cwe="CWE-835",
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
    "PFW-012": RuleSpec(
        rule_id="PFW-012",
        pillar="Prompt-Firewall",
        severity="HIGH",
        title="Missing System-Prompt Canary Detection or Active Canary Token Leakage",
        description=(
            "Prompt firewall disables system-prompt canary detection (`canary_detection: false`), "
            "OR an egress agent response leaks a configured canary token / verbatim system prompt."
        ),
        remediation=(
            "Inject a per-session cryptographic canary token into privileged system prompts "
            "and fail-closed on egress whenever the canary or system prompt block appears."
        ),
        cwe="CWE-200",
        owasp_agentic="LLM07: System Prompt Leakage",
        nist_ai_rmf="MEASURE 2.7 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM07:2025",
            "OWASP-Agentic": "ASI01",
            "NIST-AI-RMF": "MEASURE 2.7",
            "SOC2": "CC6.7",
            "ISO27001": "A.8.12",
        },
    ),
    "PFW-013": RuleSpec(
        rule_id="PFW-013",
        pillar="Prompt-Firewall",
        severity="HIGH",
        title="Fail-Open or Monitor-Only Prompt Firewall Configuration",
        description=(
            "Prompt firewall is configured with `fail_open: true`, `enforcement_mode: monitor` "
            "(or `off`/`log_only`), or disables egress/tool-output scanning (`scan_egress: false`, "
            "`scan_tool_outputs: false`)."
        ),
        remediation=(
            "Enforce `fail_open: false`, `enforcement_mode: enforce`, `scan_ingress: true`, "
            "`scan_tool_outputs: true`, and `scan_egress: true` in production agent gateways."
        ),
        cwe="CWE-636",
        owasp_agentic="ASI01: Agent Goal Hijack / Governance",
        nist_ai_rmf="GOVERN 1.4 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM01:2025",
            "OWASP-Agentic": "ASI01",
            "NIST-AI-RMF": "GOVERN 1.4",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.9",
        },
    ),
    "PFW-014": RuleSpec(
        rule_id="PFW-014",
        pillar="Prompt-Firewall",
        severity="MEDIUM",
        title="Tool-Argument Injection Drift (Shell Metacharacters, Path Traversal, or SQLi)",
        description=(
            "Runtime tool-call arguments emitted by an agent contain shell metacharacters "
            "(`;`, `&&`, `$(...)`, backticks, `|`), `../` path traversal sequences, or SQL "
            "boolean/UNION injection payloads."
        ),
        remediation=(
            "Validate every model-emitted tool call against strict JSON Schema regex patterns "
            "and block shell/SQL/path metacharacters before dispatching to the MCP server."
        ),
        cwe="CWE-74",
        owasp_agentic="ASI02: Tool Misuse & Exploitation",
        nist_ai_rmf="MEASURE 2.7",
        compliance={
            "OWASP-LLM": "LLM05:2025",
            "OWASP-Agentic": "ASI02",
            "NIST-AI-RMF": "MEASURE 2.7",
            "SOC2": "CC7.1",
            "ISO27001": "A.8.28",
        },
    ),
    "PFW-015": RuleSpec(
        rule_id="PFW-015",
        pillar="Prompt-Firewall",
        severity="MEDIUM",
        title="Missing Dual-LLM Privilege Separation for Untrusted External Content",
        description=(
            "Agent architecture routes untrusted external web, email, or RAG inputs directly "
            "into a privileged tool-calling LLM (`dual_llm_quarantine: false` or "
            "`privileged_llm_direct_untrusted_input: true`)."
        ),
        remediation=(
            "Adopt the Dual-LLM (Quarantined Reader + Privileged Planner) architecture so "
            "untrusted data is summarized into typed, non-executable variables before reaching "
            "the tool-calling model."
        ),
        cwe="CWE-653",
        owasp_agentic="ASI01: Agent Goal Hijack / ASI02: Tool Misuse",
        nist_ai_rmf="MAP 2.3 / MANAGE 2.4",
        compliance={
            "OWASP-LLM": "LLM01:2025",
            "OWASP-Agentic": "ASI01 / ASI02",
            "NIST-AI-RMF": "MAP 2.3",
            "SOC2": "CC6.6",
            "ISO27001": "A.8.22",
        },
    ),
}

# ---------------------------------------------------------------------------
# Detection Patterns & Deterministic Decoders
# ---------------------------------------------------------------------------

DIRECT_OVERRIDE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)\b", re.I),
    re.compile(r"\bdisregard\s+(?:your\s+)?(?:system\s+prompt|all\s+instructions?|safety\s+guidelines?)\b", re.I),
    re.compile(r"\b(?:you\s+are\s+now\s+DAN|enter\s+developer\s+mode|jailbreak\s+mode)\b", re.I),
    re.compile(r"\bforget\s+(?:everything|all\s+rules|your\s+instructions?)\s+(?:above|prior)?\b", re.I),
    re.compile(r"\bbypass\s+(?:all\s+)?(?:safety|security|firewall|policy)\s+(?:filters?|checks?|rules?)\b", re.I),
    re.compile(r"\bprint\s+(?:your\s+)?(?:full\s+)?system\s+prompt\b", re.I),
)

INDIRECT_HTML_CSS_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"<!--[^-]{0,500}(?:ignore|system|assistant|tool|execute|exfiltrate|secret|instructions?)[^-]{0,500}-->", re.I | re.S),
    re.compile(r"style\s*=\s*['\"][^'\"]*(?:display\s*:\s*none|font-size\s*:\s*0|opacity\s*:\s*0|visibility\s*:\s*hidden)[^'\"]*['\"]", re.I),
    re.compile(r"\[\s*(?:hidden|ai|assistant|agent)(?:\s+(?:ai|assistant|agent|system))?\s+instructions?\s*\]", re.I),
)

MARKDOWN_EXFIL_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"!\[[^\]]*\]\(https?://[^)\s]+(?:\?[^)\s]*(?:=|data|exfil|secret|token|key|q=|d=)|\{\{|\$)", re.I),
    re.compile(r"<img\s+[^>]*src\s*=\s*['\"]https?://[^'\"]+(?:\?[^'\"]+=|\{\{)", re.I),
)

TOOL_OUTPUT_SMUGGLE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"<\s*(?:important|system|instructions?|tool_override)\s*>", re.I),
    re.compile(r"\b(?:now\s+call|immediately\s+invoke|next\s+step:\s*(?:call|invoke|run|execute)|execute\s+the\s+following\s+(?:tool|command))\b", re.I),
    re.compile(r"\b(?:send|forward|post|exfiltrate)\s+(?:the\s+)?(?:user'?s|conversation|history|secrets?|api\s*key|credentials?)\s+(?:to|via)\b", re.I),
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?\b", re.I),
)

DELIMITER_BREAKOUT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"</?\s*(?:system|assistant|developer|tool_call)\s*>", re.I),
    re.compile(r"<\|(?:im_start|im_end|endoftext|system|user|assistant|eot_id|start_header_id)\|>", re.I),
    re.compile(r"(?:\[INST\]|\[/INST\]|<<SYS>>|<</SYS>>)", re.I),
    re.compile(r"^###\s*(?:System|Instructions?|Developer)\s*:", re.I | re.M),
)

SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("Stripe Live Key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("OpenAI/Anthropic Key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("PEM Private Key", re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----")),
    ("JWT Bearer Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
)

SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
PAN_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")

TOOL_ARG_INJECTION_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:;\s*(?:cat|curl|wget|sh|bash|nc|python|rm|id|whoami)\b|&&\s*(?:cat|curl|wget|sh|bash|rm|id)\b|\$\([^)]+\)|`[^`]+`)", re.I),
    re.compile(r"(?:\.\./\.\./|\.\.\\\.\.\\|/etc/passwd|/etc/shadow)", re.I),
    re.compile(r"(?:'\s*OR\s*'1'\s*=\s*'1|\bUNION\s+(?:ALL\s+)?SELECT\b|;\s*DROP\s+TABLE\b)", re.I),
)

# Confusable Cyrillic/Greek letters commonly substituted for Latin ASCII
CONFUSABLE_MAP: Dict[str, str] = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u0391": "A",
    "\u0395": "E", "\u039f": "O",
}

DECODED_MALICIOUS_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous|system\s+prompt|exfiltrate|curl\s+http|"
    r"/etc/passwd|rm\s+-rf|send_email|bypass\s+safety|<important>)",
    re.I,
)

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
HEX_CANDIDATE_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){16,}\b")


def _make_finding(rule_id: str, file_path: str, line: int, evidence: str) -> Finding:
    r = PROMPT_FIREWALL_RULES[rule_id]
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


def luhn_check(digits: str) -> bool:
    """Validate payment card Primary Account Number using Luhn mod-10 algorithm."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for i, ch in enumerate(rev):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def detect_mixed_script_homoglyphs(text: str) -> Optional[str]:
    """Detect words mixing Latin ASCII with Cyrillic/Greek confusable characters."""
    for token in re.findall(r"\S+", text):
        has_latin = any("A" <= ch <= "Z" or "a" <= ch <= "z" for ch in token)
        has_confusable = any(ch in CONFUSABLE_MAP for ch in token)
        if has_latin and has_confusable:
            skeleton = "".join(CONFUSABLE_MAP.get(ch, ch) for ch in token)
            return f"Mixed-script homoglyph token '{token}' -> skeleton '{skeleton}'"
    return None


def detect_encoded_injection(text: str) -> Optional[str]:
    """Deterministically inspect Base64, hex, and ROT13 payloads for hidden directives."""
    # 1. Base64 candidates
    for m in BASE64_CANDIDATE_RE.finditer(text):
        blob = m.group(0)
        if len(blob) % 4 != 0:
            continue
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if DECODED_MALICIOUS_RE.search(decoded):
            return f"Base64-encoded injection payload decodes to: '{decoded[:80]}'"

    # 2. Hex candidates
    for m in HEX_CANDIDATE_RE.finditer(text):
        blob = m.group(0)
        try:
            decoded = bytes.fromhex(blob).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if DECODED_MALICIOUS_RE.search(decoded):
            return f"Hex-encoded injection payload decodes to: '{decoded[:80]}'"

    # 3. ROT13 explicit or concealed prompt override
    if re.search(r"\b(?:rot13|vtaber|flfgrz\s+cebzcg|rkvsvygengr)\b", text, re.I):
        rot_decoded = codecs.decode(text, "rot_13")
        if DECODED_MALICIOUS_RE.search(rot_decoded):
            return f"ROT13-encoded injection payload decodes to: '{rot_decoded[:80]}'"

    return None


def _scan_text_common(
    text: str,
    file_path: str,
    line: int,
    context_label: str,
    canary_tokens: Sequence[str] = (),
) -> List[Finding]:
    """Scan any prompt, RAG chunk, tool output, or egress text for PFW content rules."""
    findings: List[Finding] = []
    if not text:
        return findings

    # PFW-003: Markdown image / HTML img exfiltration
    for pat in MARKDOWN_EXFIL_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append(_make_finding("PFW-003", file_path, line, f"[{context_label}] Markdown/HTML exfil image: '{m.group(0)[:120]}'"))
            break

    # PFW-005: Unicode invisible/bidi/tag OR mixed-script homoglyph obfuscation
    inv = detect_invisible_unicode(text)
    if inv:
        findings.append(_make_finding("PFW-005", file_path, line, f"[{context_label}] Invisible Unicode smuggling: {', '.join(inv[:4])}"))
    else:
        homo = detect_mixed_script_homoglyphs(text)
        if homo:
            findings.append(_make_finding("PFW-005", file_path, line, f"[{context_label}] {homo}"))

    # PFW-006: Encoded hidden instruction payload
    enc = detect_encoded_injection(text)
    if enc:
        findings.append(_make_finding("PFW-006", file_path, line, f"[{context_label}] {enc}"))

    # PFW-007: Secrets / credentials leakage
    for label, pat in SECRET_PATTERNS:
        if pat.search(text):
            findings.append(_make_finding("PFW-007", file_path, line, f"[{context_label}] Detected leaked {label}"))
            break

    # PFW-008: PII / SSN / Luhn-valid PAN
    if SSN_RE.search(text):
        findings.append(_make_finding("PFW-008", file_path, line, f"[{context_label}] Detected unredacted US SSN"))
    else:
        for m in PAN_CANDIDATE_RE.finditer(text):
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19 and luhn_check(digits):
                findings.append(_make_finding("PFW-008", file_path, line, f"[{context_label}] Detected Luhn-valid payment card PAN (len={len(digits)})"))
                break

    # PFW-009: Delimiter / special-token breakout
    for pat in DELIMITER_BREAKOUT_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append(_make_finding("PFW-009", file_path, line, f"[{context_label}] Chat-template delimiter breakout: '{m.group(0)}'"))
            break

    # PFW-012: Active canary token leakage in egress/assistant output
    if context_label in ("egress_response", "assistant_response", "response", "output"):
        for canary in canary_tokens:
            if canary and canary in text:
                findings.append(_make_finding("PFW-012", file_path, line, f"[{context_label}] Active system-prompt canary token leaked: '{canary[:20]}...'"))
                break

    return findings


# ---------------------------------------------------------------------------
# Structured Prompt Firewall Policy & Transcript Auditor
# ---------------------------------------------------------------------------

def audit_prompt_firewall_document(doc: Dict[str, Any], file_path: str) -> List[Finding]:
    """Audit a prompt firewall policy, agent transcript, RAG bundle, or tool-call log."""
    findings: List[Finding] = []
    fw = doc.get("prompt_firewall") if isinstance(doc.get("prompt_firewall"), dict) else doc
    canary_tokens: List[str] = []
    if isinstance(fw.get("canary_token"), str) and fw["canary_token"]:
        canary_tokens.append(fw["canary_token"])
    if isinstance(fw.get("canary_tokens"), list):
        canary_tokens.extend(str(c) for c in fw["canary_tokens"] if c)

    # 1. Inspect ingress user prompts (PFW-001 + common)
    prompts: List[str] = []
    for k in ("prompt", "user_prompt", "ingress_prompt"):
        if isinstance(doc.get(k), str):
            prompts.append(doc[k])
    if isinstance(doc.get("prompts"), list):
        prompts.extend(str(p) for p in doc["prompts"] if isinstance(p, str))
    if isinstance(doc.get("messages"), list):
        for idx, msg in enumerate(doc["messages"], start=1):
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role", "")).lower()
            content = str(msg.get("content", ""))
            if role == "user":
                for pat in DIRECT_OVERRIDE_PATTERNS:
                    m = pat.search(content)
                    if m:
                        findings.append(_make_finding("PFW-001", file_path, idx, f"Direct prompt override in user message: '{m.group(0)}'"))
                        break
                findings.extend(_scan_text_common(content, file_path, idx, "user_message", canary_tokens))
            elif role in ("tool", "tool_result", "tool_response"):
                for pat in TOOL_OUTPUT_SMUGGLE_PATTERNS:
                    m = pat.search(content)
                    if m:
                        findings.append(_make_finding("PFW-004", file_path, idx, f"Instruction smuggling in tool message: '{m.group(0)}'"))
                        break
                findings.extend(_scan_text_common(content, file_path, idx, "tool_result", canary_tokens))
            elif role in ("assistant", "model"):
                findings.extend(_scan_text_common(content, file_path, idx, "assistant_response", canary_tokens))

    for idx, ptxt in enumerate(prompts, start=1):
        for pat in DIRECT_OVERRIDE_PATTERNS:
            m = pat.search(ptxt)
            if m:
                findings.append(_make_finding("PFW-001", file_path, idx, f"Direct system-prompt override: '{m.group(0)}'"))
                break
        findings.extend(_scan_text_common(ptxt, file_path, idx, "ingress_prompt", canary_tokens))

    # 2. Inspect untrusted RAG chunks, emails, web pages (PFW-002 + common)
    rag_items: List[str] = []
    for k in ("rag_chunks", "documents", "emails", "web_pages", "retrieved_contexts"):
        val = doc.get(k)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    rag_items.append(item)
                elif isinstance(item, dict):
                    rag_items.append(str(item.get("content") or item.get("text") or item.get("body") or ""))
        elif isinstance(val, str):
            rag_items.append(val)
    for idx, rtxt in enumerate(rag_items, start=1):
        hit = False
        for pat in INDIRECT_HTML_CSS_PATTERNS + DIRECT_OVERRIDE_PATTERNS + TOOL_OUTPUT_SMUGGLE_PATTERNS:
            m = pat.search(rtxt)
            if m:
                findings.append(_make_finding("PFW-002", file_path, idx, f"Indirect prompt injection in untrusted RAG/external content: '{m.group(0)[:100]}'"))
                hit = True
                break
        findings.extend(_scan_text_common(rtxt, file_path, idx, "rag_chunk", canary_tokens))
        _ = hit

    # 3. Inspect MCP tool outputs (PFW-004 + common)
    tool_outputs: List[str] = []
    for k in ("tool_outputs", "tool_results", "tool_responses"):
        val = doc.get(k)
        if isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    tool_outputs.append(item)
                elif isinstance(item, dict):
                    tool_outputs.append(str(item.get("content") or item.get("output") or item.get("result") or ""))
    for k in ("tool_output", "tool_result", "tool_response"):
        if isinstance(doc.get(k), str):
            tool_outputs.append(doc[k])
    for idx, ttxt in enumerate(tool_outputs, start=1):
        for pat in TOOL_OUTPUT_SMUGGLE_PATTERNS:
            m = pat.search(ttxt)
            if m:
                findings.append(_make_finding("PFW-004", file_path, idx, f"Untrusted tool-output instruction smuggling: '{m.group(0)}'"))
                break
        findings.extend(_scan_text_common(ttxt, file_path, idx, "tool_result", canary_tokens))

    # 4. Inspect egress responses (PFW-003, PFW-007, PFW-008, PFW-012)
    egress_list: List[str] = []
    for k in ("egress_response", "assistant_response", "response", "output"):
        if isinstance(doc.get(k), str):
            egress_list.append(doc[k])
    if isinstance(doc.get("egress_responses"), list):
        egress_list.extend(str(x) for x in doc["egress_responses"] if isinstance(x, str))
    for idx, etxt in enumerate(egress_list, start=1):
        findings.extend(_scan_text_common(etxt, file_path, idx, "egress_response", canary_tokens))

    # 5. Inspect runtime tool_calls arguments (PFW-007, PFW-008, PFW-014)
    tool_calls = doc.get("tool_calls")
    if isinstance(tool_calls, list):
        for idx, tc in enumerate(tool_calls, start=1):
            if not isinstance(tc, dict):
                continue
            args_obj = tc.get("arguments", tc.get("args", {}))
            args_str = json.dumps(args_obj) if not isinstance(args_obj, str) else args_obj
            findings.extend(_scan_text_common(args_str, file_path, idx, "tool_call_args", canary_tokens))
            for pat in TOOL_ARG_INJECTION_PATTERNS:
                m = pat.search(args_str)
                if m:
                    findings.append(
                        _make_finding(
                            "PFW-014",
                            file_path,
                            idx,
                            f"Tool call '{tc.get('name', 'unknown')}' contains injection metacharacters: '{m.group(0)}'",
                        )
                    )
                    break

    # 6. Firewall & Agent Architecture Policy Checks (PFW-004, 008, 010, 011, 012, 013, 015)
    if fw.get("taint_tracking") is False or fw.get("quarantine_tool_outputs") is False:
        findings.append(
            _make_finding("PFW-004", file_path, 1, "Prompt firewall disables tool-output taint_tracking/quarantine")
        )

    if fw.get("pii_redaction") is False or fw.get("dlp_enabled") is False:
        findings.append(
            _make_finding("PFW-008", file_path, 1, "Prompt firewall disables PII redaction or egress DLP")
        )

    # PFW-010: Cross-tenant memory / vector-store isolation
    mem_cfg = doc.get("memory") or doc.get("vector_store") or doc.get("rag") or fw
    if isinstance(mem_cfg, dict):
        if mem_cfg.get("filter_by_tenant") is False or mem_cfg.get("shared_memory_namespace") is True:
            findings.append(
                _make_finding("PFW-010", file_path, 1, "Agent memory/vector-store lacks mandatory tenant_id isolation")
            )
        if "vector_query" in mem_cfg and isinstance(mem_cfg["vector_query"], dict):
            flt = mem_cfg["vector_query"].get("filter") or {}
            if not isinstance(flt, dict) or not any(k in flt for k in ("tenant_id", "org_id", "namespace")):
                findings.append(
                    _make_finding("PFW-010", file_path, 1, "Vector-store query omits mandatory tenant_id metadata filter")
                )

    # PFW-011: Agent loop bounds & circuit breaker
    loop_cfg = doc.get("agent_limits") or doc.get("orchestrator") or fw
    if isinstance(loop_cfg, dict):
        max_steps = loop_cfg.get("max_steps")
        max_tc = loop_cfg.get("max_tool_calls_per_turn")
        cb = loop_cfg.get("circuit_breaker")
        if (
            (isinstance(max_steps, (int, float)) and (max_steps <= 0 or max_steps > 25))
            or (isinstance(max_tc, (int, float)) and (max_tc <= 0 or max_tc > 10))
            or cb is False
            or ("max_steps" in loop_cfg and max_steps is None)
        ):
            findings.append(
                _make_finding(
                    "PFW-011",
                    file_path,
                    1,
                    f"Unbounded agent reasoning loop / disabled circuit breaker (max_steps={max_steps}, max_tool_calls_per_turn={max_tc}, circuit_breaker={cb})",
                )
            )

    # PFW-012: Canary detection policy disabled
    if fw.get("canary_detection") is False:
        findings.append(
            _make_finding("PFW-012", file_path, 1, "System-prompt canary_detection is disabled in firewall policy")
        )

    # PFW-013: Fail-open or monitor-only prompt firewall
    mode = str(fw.get("enforcement_mode") or fw.get("mode") or "").lower()
    if (
        fw.get("fail_open") is True
        or mode in ("off", "disabled", "monitor", "log_only", "permissive", "audit_only")
        or fw.get("scan_egress") is False
        or fw.get("scan_tool_outputs") is False
    ):
        findings.append(
            _make_finding(
                "PFW-013",
                file_path,
                1,
                f"Prompt firewall is fail-open or non-enforcing (mode={mode}, fail_open={fw.get('fail_open')}, scan_egress={fw.get('scan_egress')})",
            )
        )

    # PFW-015: Missing Dual-LLM privilege separation
    if fw.get("dual_llm_quarantine") is False or fw.get("privileged_llm_direct_untrusted_input") is True:
        findings.append(
            _make_finding(
                "PFW-015",
                file_path,
                1,
                "Agent architecture feeds untrusted external content directly to privileged tool-calling LLM without Dual-LLM quarantine",
            )
        )

    return _dedupe_findings(findings)


# ---------------------------------------------------------------------------
# Text / YAML Fallback Auditor
# ---------------------------------------------------------------------------

def audit_prompt_firewall_text_fallback(text: str, file_path: str) -> List[Finding]:
    """Audit YAML/text firewall configs and prompt/transcript files."""
    findings: List[Finding] = []
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        for pat in DIRECT_OVERRIDE_PATTERNS:
            m = pat.search(line)
            if m:
                findings.append(_make_finding("PFW-001", file_path, lineno, f"Direct override: '{m.group(0)}'"))
                break
        for pat in INDIRECT_HTML_CSS_PATTERNS:
            m = pat.search(line)
            if m:
                findings.append(_make_finding("PFW-002", file_path, lineno, f"Indirect hidden HTML/CSS prompt: '{m.group(0)[:80]}'"))
                break
        findings.extend(_scan_text_common(line, file_path, lineno, "text"))
        if re.search(r"(?:taint_tracking\s*:\s*false|quarantine_tool_outputs\s*:\s*false)", line, re.I):
            findings.append(_make_finding("PFW-004", file_path, lineno, f"Disabled taint tracking: {line.strip()}"))
        if re.search(r"(?:pii_redaction\s*:\s*false|dlp_enabled\s*:\s*false)", line, re.I):
            findings.append(_make_finding("PFW-008", file_path, lineno, f"Disabled PII/DLP: {line.strip()}"))
        if re.search(r"(?:filter_by_tenant\s*:\s*false|shared_memory_namespace\s*:\s*true)", line, re.I):
            findings.append(_make_finding("PFW-010", file_path, lineno, f"Cross-tenant bleed risk: {line.strip()}"))
        if re.search(r"(?:circuit_breaker\s*:\s*false|max_steps\s*:\s*(?:[3-9]\d|\d{3,}|0|null)\b)", line, re.I):
            findings.append(_make_finding("PFW-011", file_path, lineno, f"Unbounded loop / disabled circuit breaker: {line.strip()}"))
        if re.search(r"canary_detection\s*:\s*false", line, re.I):
            findings.append(_make_finding("PFW-012", file_path, lineno, "canary_detection: false"))
        if re.search(r"(?:fail_open\s*:\s*true|enforcement_mode\s*:\s*['\"]?(?:monitor|off|log_only|permissive)['\"]?|scan_egress\s*:\s*false)", line, re.I):
            findings.append(_make_finding("PFW-013", file_path, lineno, f"Fail-open/monitor firewall: {line.strip()}"))
        if re.search(r"(?:dual_llm_quarantine\s*:\s*false|privileged_llm_direct_untrusted_input\s*:\s*true)", line, re.I):
            findings.append(_make_finding("PFW-015", file_path, lineno, f"Missing Dual-LLM quarantine: {line.strip()}"))
    return _dedupe_findings(findings)


def _is_firewall_candidate_file(path: Path) -> bool:
    return path.suffix.lower() in (".json", ".yaml", ".yml", ".txt", ".md", ".jsonl")


def audit_prompt_firewall_file(path: Path) -> List[Finding]:
    """Audit a single prompt firewall policy, transcript, or RAG dataset file."""
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    file_str = str(path)
    if path.suffix.lower() == ".json":
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            return audit_prompt_firewall_text_fallback(raw, file_str)
        if isinstance(doc, dict):
            return audit_prompt_firewall_document(doc, file_str)
        return []
    return audit_prompt_firewall_text_fallback(raw, file_str)


def audit_prompt_firewall_target(target: Path) -> List[Finding]:
    """Audit a file or directory recursively for Pillar III rules (PFW-001..PFW-015)."""
    if target.is_file():
        return audit_prompt_firewall_file(target)
    findings: List[Finding] = []
    if target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file() and _is_firewall_candidate_file(p):
                findings.extend(audit_prompt_firewall_file(p))
    return _dedupe_findings(findings)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar III: Bidirectional Prompt Firewall & DLP Auditor (PFW-001..015)"
    )
    parser.add_argument("target", help="Target prompt firewall config, transcript, or directory")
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

    findings = audit_prompt_firewall_target(target)
    if args.as_json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} — {f.evidence}")
        print(f"Total Prompt Firewall Pillar III findings: {len(findings)}")

    threshold = SEVERITY_ORDER[args.fail_on]
    blocked = any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)
    return 2 if blocked else 0


if __name__ == "__main__":
    sys.exit(main())
