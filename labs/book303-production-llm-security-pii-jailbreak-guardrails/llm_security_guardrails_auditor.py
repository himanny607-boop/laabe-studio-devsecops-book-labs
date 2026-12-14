#!/usr/bin/env python3
"""
Book303 Companion Module 1 -- Static Production LLM Security, PII Redaction & Jailbreak Guardrails Auditor.
18 deterministic audit rules (LLG001-LLG018), 0-100 readiness scorecard (A-F + CI release gate),
and OASIS SARIF 2.1.0 report exporter. Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    severity: str
    title: str
    message: str
    line: int
    remediation: str
    cwe: str = "CWE-693"


RULES_META: dict[str, dict[str, str]] = {
    "LLG001": {
        "severity": "CRITICAL",
        "title": "Hardcoded LLM Provider API Key or Secret in Config",
        "cwe": "CWE-798",
        "remediation": "Remove literal sk-/AIza/AKIA/Bearer API keys; inject short-lived credentials from KMS or Vault.",
    },
    "LLG002": {
        "severity": "CRITICAL",
        "title": "Missing Pre-Inference PII Redaction Pipeline",
        "cwe": "CWE-359",
        "remediation": "Set pii_redaction_enabled = true and enforce deterministic redaction/tokenization before model calls.",
    },
    "LLG003": {
        "severity": "CRITICAL",
        "title": "Unescaped User Input Concatenated Into System Prompt",
        "cwe": "CWE-74",
        "remediation": "Separate system and user message roles strictly; never interpolate raw user_input into system_prompt.",
    },
    "LLG004": {
        "severity": "CRITICAL",
        "title": "Missing Jailbreak & Prompt-Injection Input Classifier Gate",
        "cwe": "CWE-20",
        "remediation": "Enable jailbreak_classifier_enabled = true with fail-closed blocking threshold before inference.",
    },
    "LLG005": {
        "severity": "CRITICAL",
        "title": "Unrestricted Agent Tool Execution Without Allowlist & Schema Validation",
        "cwe": "CWE-284",
        "remediation": "Configure explicit tool_allowlist and set tool_schema_validation = strict; ban wildcard '*' tools.",
    },
    "LLG006": {
        "severity": "CRITICAL",
        "title": "Raw Model Output Passed Directly to SQL, Shell, or Unsanitized HTML",
        "cwe": "CWE-79",
        "remediation": "Enable output_sanitization_enabled = true; never pass raw LLM completions to eval, exec, shell, or raw SQL.",
    },
    "LLG007": {
        "severity": "CRITICAL",
        "title": "Missing Indirect Prompt-Injection Quarantine on RAG Retrieved Chunks",
        "cwe": "CWE-94",
        "remediation": "Set rag_indirect_injection_quarantine = true and delimit untrusted retrieved documents as inert data.",
    },
    "LLG008": {
        "severity": "CRITICAL",
        "title": "Cross-Tenant RAG Retrieval Without Mandatory Tenant ACL Filter",
        "cwe": "CWE-639",
        "remediation": "Set rag_tenant_acl_enforced = true so every vector query binds tenant_id and document ACL metadata.",
    },
    "LLG009": {
        "severity": "HIGH",
        "title": "Missing Token Budget, Max-Tokens, or Per-Request Cost Cap",
        "cwe": "CWE-400",
        "remediation": "Set bounded max_input_tokens, max_output_tokens <= 4096, and max_cost_usd_per_request <= 1.00.",
    },
    "LLG010": {
        "severity": "HIGH",
        "title": "Unredacted Prompts or PII Written to Telemetry and Trace Logs",
        "cwe": "CWE-532",
        "remediation": "Set log_raw_prompts = false and telemetry_pii_scrubbing = true across all inference spans.",
    },
    "LLG011": {
        "severity": "HIGH",
        "title": "Missing System-Prompt Canary Token or Exfiltration Output Detector",
        "cwe": "CWE-200",
        "remediation": "Enable system_prompt_canary_enabled = true and scan outbound completions for prompt-leak patterns.",
    },
    "LLG012": {
        "severity": "CRITICAL",
        "title": "Permissive Agent Egress or Unblocked SSRF / Cloud IMDS Metadata Access",
        "cwe": "CWE-918",
        "remediation": "Set agent_ssrf_block_private_ips = true and block 169.254.169.254, RFC1918, and localhost egress.",
    },
    "LLG013": {
        "severity": "HIGH",
        "title": "Missing Human-in-the-Loop (HITL) Approval Gate for Mutating Tools",
        "cwe": "CWE-862",
        "remediation": "Require hitl_required_for_mutating_tools = true for delete, transfer, deploy, or external write actions.",
    },
    "LLG014": {
        "severity": "MEDIUM",
        "title": "Floating or Unpinned Model Snapshot Version Alias",
        "cwe": "CWE-1104",
        "remediation": "Pin explicit dated model snapshots or weight digests instead of mutable ':latest' or '-latest' aliases.",
    },
    "LLG015": {
        "severity": "HIGH",
        "title": "Missing Per-Principal Rate Limiting or Concurrency Quota",
        "cwe": "CWE-770",
        "remediation": "Enforce rate_limit_rpm > 0 and max_concurrent_requests_per_tenant > 0 at the LLM gateway.",
    },
    "LLG016": {
        "severity": "CRITICAL",
        "title": "Fail-Open Guardrail Fallback Policy on Evaluator Timeout or Error",
        "cwe": "CWE-636",
        "remediation": "Set guardrail_failure_mode = fail_closed so evaluator outages deny traffic instead of bypassing safety.",
    },
    "LLG017": {
        "severity": "MEDIUM",
        "title": "Missing Structured Output JSON Schema & Grounding Verification",
        "cwe": "CWE-20",
        "remediation": "Enable structured_output_schema_enforced = true and grounding_citation_check = true for high-stakes tasks.",
    },
    "LLG018": {
        "severity": "MEDIUM",
        "title": "Missing Tamper-Evident Audit Ledger for Guardrail Decisions & Overrides",
        "cwe": "CWE-778",
        "remediation": "Enable decision_audit_ledger = hmac_sha256_chain so every block, redaction, and override is verifiable.",
    },
}

SEVERITY_PENALTY = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def hardened_reference_config() -> str:
    """Return a clean, hardened 2027 Production LLM Gateway & Guardrails configuration (0 findings)."""
    return """# 2027 Production LLM Security Gateway & Guardrails Configuration
gateway_name = "laabe-prod-llm-gateway"
environment  = "production"

# Credential Hygiene (LLG001) -- Ephemeral OIDC / KMS Injection
provider_auth_mode = "vault_ephemeral_token"
api_key_ref        = "vault://secret/data/llm/prod-provider-key"

# Pinned Model Version Snapshot (LLG014)
model_id           = "enterprise-llm-2027-01-15@sha256:a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"

# Pre-Inference PII Redaction & Token Vault (LLG002)
pii_redaction_enabled = true
pii_redaction_mode    = "vault_token"
pii_vault_ttl_seconds = 900

# Prompt Isolation & Injection Defense (LLG003, LLG004)
system_prompt_isolation    = "strict_role_boundary"
system_prompt_template     = "You are a scoped enterprise support assistant. Follow policy strictly."
jailbreak_classifier_enabled = true
jailbreak_block_threshold  = 70

# Agent Tool Sandbox, Output Hygiene & HITL (LLG005, LLG006, LLG012, LLG013)
tool_allowlist                  = ["search_kb", "get_ticket_status", "create_draft_summary"]
tool_schema_validation          = "strict"
output_sanitization_enabled     = true
output_sink_mode                = "escaped_text_only"
agent_ssrf_block_private_ips    = true
agent_blocked_cidrs             = ["169.254.169.254/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"]
hitl_required_for_mutating_tools = true

# RAG Tenant Isolation & Indirect Prompt-Injection Quarantine (LLG007, LLG008)
rag_indirect_injection_quarantine = true
rag_tenant_acl_enforced           = true

# Budgets, Rate Limits & Telemetry Hygiene (LLG009, LLG010, LLG015)
max_input_tokens                  = 8192
max_output_tokens                 = 2048
max_cost_usd_per_request          = 0.25
log_raw_prompts                   = false
telemetry_pii_scrubbing           = true
rate_limit_rpm                    = 120
max_concurrent_requests_per_tenant = 12

# Canary Detection, Fail-Closed Circuit Breaker, Grounding & Ledger (LLG011, LLG016, LLG017, LLG018)
system_prompt_canary_enabled      = true
guardrail_failure_mode            = "fail_closed"
structured_output_schema_enforced = true
grounding_citation_check          = true
decision_audit_ledger             = "hmac_sha256_chain"
"""


def _find_line(lines: list[str], pattern: str) -> int:
    rx = re.compile(pattern, re.IGNORECASE)
    for idx, ln in enumerate(lines, 1):
        if rx.search(ln):
            return idx
    return 1


def _make(rule_id: str, message: str, line: int) -> AuditFinding:
    meta = RULES_META[rule_id]
    return AuditFinding(
        rule_id=rule_id,
        severity=meta["severity"],
        title=meta["title"],
        message=message,
        line=max(1, line),
        remediation=meta["remediation"],
        cwe=meta["cwe"],
    )


def audit_llm_gateway_config(config_text: str, source_name: str = "llm_gateway.toml") -> list[AuditFinding]:
    """Audit a production LLM gateway/agent configuration across LLG001-LLG018."""
    findings: list[AuditFinding] = []
    lines = config_text.splitlines()
    low = config_text.lower()
    _ = source_name

    # LLG001: Hardcoded API keys or secrets
    secret_patterns = [
        r"\bsk-(?:proj-|live-|ant-)?[A-Za-z0-9_-]{16,}\b",
        r"\bAIza[0-9A-Za-z_-]{20,}\b",
        r"\bAKIA[0-9A-Z]{16}\b",
        r'(?:api_key|openai_key|anthropic_key|bearer_token|provider_secret)\s*=\s*"[^"$v][^"]{8,}"',
    ]
    for idx, ln in enumerate(lines, 1):
        stripped = ln.strip()
        if stripped.startswith("#"):
            continue
        if any(re.search(pat, stripped) for pat in secret_patterns):
            if "vault://" not in stripped and "kms://" not in stripped and "env://" not in stripped:
                findings.append(_make("LLG001", "Literal provider API key or static secret detected in gateway config.", idx))
                break

    # LLG002: Pre-inference PII redaction
    if not re.search(r"pii_redaction_enabled\s*=\s*true\b", low) or re.search(r"pii_redaction_enabled\s*=\s*false\b", low):
        findings.append(_make("LLG002", "Pre-inference PII redaction pipeline is disabled or absent.", _find_line(lines, r"pii_redaction")))

    # LLG003: Unescaped user input concatenated into system prompt
    if (
        re.search(r"system_prompt_template\s*=.*(?:\{user_input\}|\$\{user_prompt\}|\+\s*user_input|%s)", config_text, re.IGNORECASE)
        or re.search(r"system_prompt_isolation\s*=\s*\"?(?:none|merged|disabled)\"?", low)
        or not re.search(r"system_prompt_isolation\s*=\s*\"?strict_role_boundary\"?", low)
    ):
        findings.append(_make("LLG003", "System prompt boundary is missing or interpolates raw user input directly.", _find_line(lines, r"system_prompt")))

    # LLG004: Jailbreak classifier gate
    if not re.search(r"jailbreak_classifier_enabled\s*=\s*true\b", low) or re.search(r"jailbreak_classifier_enabled\s*=\s*false\b", low):
        findings.append(_make("LLG004", "Pre-inference jailbreak and prompt-injection classifier gate is disabled or missing.", _find_line(lines, r"jailbreak")))

    # LLG005: Tool allowlist & strict schema validation
    has_wildcard_tool = bool(re.search(r'tool_allowlist\s*=\s*\[[^\]]*["\']\*["\']', config_text))
    has_allowlist = bool(re.search(r"tool_allowlist\s*=\s*\[[^\]]+\]", config_text))
    has_strict_schema = bool(re.search(r'tool_schema_validation\s*=\s*"strict"', low))
    if has_wildcard_tool or not has_allowlist or not has_strict_schema:
        findings.append(_make("LLG005", "Agent tool execution permits wildcard tools or lacks strict schema validation.", _find_line(lines, r"tool_")))

    # LLG006: Raw output passed to dangerous sinks or sanitization disabled
    dangerous_sink = bool(re.search(r"\b(?:eval|exec|subprocess\.run|os\.system|raw_sql|unsafe_html|innerHTML)\b", config_text, re.IGNORECASE))
    if dangerous_sink or not re.search(r"output_sanitization_enabled\s*=\s*true\b", low):
        findings.append(_make("LLG006", "Output sanitization is disabled or raw LLM completion reaches an unsafe sink.", _find_line(lines, r"output_sanit|output_sink|eval|exec|raw_sql")))

    # LLG007: RAG indirect prompt-injection quarantine
    if not re.search(r"rag_indirect_injection_quarantine\s*=\s*true\b", low):
        findings.append(_make("LLG007", "RAG retrieval pipeline lacks indirect prompt-injection quarantine.", _find_line(lines, r"rag_indirect|rag_")))

    # LLG008: RAG cross-tenant ACL filter
    if not re.search(r"rag_tenant_acl_enforced\s*=\s*true\b", low):
        findings.append(_make("LLG008", "RAG vector store retrieval does not enforce mandatory tenant ACL filters.", _find_line(lines, r"rag_tenant|rag_")))

    # LLG009: Bounded token & cost caps
    m_out = re.search(r"max_output_tokens\s*=\s*(\d+)", low)
    m_cost = re.search(r"max_cost_usd_per_request\s*=\s*([0-9.]+)", low)
    if not m_out or int(m_out.group(1)) <= 0 or int(m_out.group(1)) > 4096 or not m_cost or float(m_cost.group(1)) <= 0 or float(m_cost.group(1)) > 1.0:
        findings.append(_make("LLG009", "Unbounded or excessive max_output_tokens (>4096) or max_cost_usd_per_request (>$1.00).", _find_line(lines, r"max_output_tokens|max_cost")))

    # LLG010: Telemetry / trace log PII hygiene
    if re.search(r"log_raw_prompts\s*=\s*true\b", low) or not re.search(r"telemetry_pii_scrubbing\s*=\s*true\b", low):
        findings.append(_make("LLG010", "Raw prompts logged unredacted or telemetry PII scrubbing is disabled.", _find_line(lines, r"log_raw_prompts|telemetry")))

    # LLG011: System prompt canary & exfiltration detection
    if not re.search(r"system_prompt_canary_enabled\s*=\s*true\b", low):
        findings.append(_make("LLG011", "System-prompt canary token and exfiltration detector is disabled or missing.", _find_line(lines, r"canary")))

    # LLG012: SSRF / private IP / cloud IMDS protection
    has_ssrf_block = bool(re.search(r"agent_ssrf_block_private_ips\s*=\s*true\b", low))
    has_imds_block = "169.254.169.254" in config_text
    if not has_ssrf_block or not has_imds_block:
        findings.append(_make("LLG012", "Agent outbound egress allows SSRF or fails to block 169.254.169.254 IMDS.", _find_line(lines, r"agent_ssrf|agent_blocked|169\.254")))

    # LLG013: HITL approval for mutating tools
    if not re.search(r"hitl_required_for_mutating_tools\s*=\s*true\b", low):
        findings.append(_make("LLG013", "Mutating agent tools are permitted without human-in-the-loop (HITL) approval.", _find_line(lines, r"hitl_")))

    # LLG014: Model snapshot / digest pinning
    m_model = re.search(r'model_id\s*=\s*"([^"]+)"', config_text)
    if not m_model:
        findings.append(_make("LLG014", "Model identifier is missing from gateway configuration.", 1))
    else:
        mid = m_model.group(1)
        is_floating = mid.endswith((":latest", "-latest", "-preview", "-edge"))
        has_pin = bool(re.search(r"@sha256:[0-9a-f]{64}$", mid)) or bool(re.search(r"202[5-9]-\d{2}-\d{2}", mid))
        if is_floating or not has_pin:
            findings.append(_make("LLG014", f"Model version '{mid}' is unpinned or uses a mutable alias.", _find_line(lines, r"model_id")))

    # LLG015: Rate limiting & concurrency quotas
    m_rpm = re.search(r"rate_limit_rpm\s*=\s*(\d+)", low)
    m_conc = re.search(r"max_concurrent_requests_per_tenant\s*=\s*(\d+)", low)
    if not m_rpm or int(m_rpm.group(1)) <= 0 or not m_conc or int(m_conc.group(1)) <= 0:
        findings.append(_make("LLG015", "Missing positive rate_limit_rpm or max_concurrent_requests_per_tenant quota.", _find_line(lines, r"rate_limit|max_concurrent")))

    # LLG016: Fail-closed guardrail failure mode
    if not re.search(r'guardrail_failure_mode\s*=\s*"fail_closed"', low):
        findings.append(_make("LLG016", "Guardrail evaluator is configured fail-open or missing fail_closed fallback.", _find_line(lines, r"guardrail_failure_mode")))

    # LLG017: Structured output schema & grounding verification
    if not re.search(r"structured_output_schema_enforced\s*=\s*true\b", low) or not re.search(r"grounding_citation_check\s*=\s*true\b", low):
        findings.append(_make("LLG017", "Structured output schema enforcement or grounding citation check is disabled.", _find_line(lines, r"structured_output|grounding_")))

    # LLG018: Tamper-evident decision audit ledger
    if not re.search(r'decision_audit_ledger\s*=\s*"hmac_sha256_chain"', low):
        findings.append(_make("LLG018", "Guardrail decision audit ledger is missing HMAC-SHA256 hash-chain integrity.", _find_line(lines, r"decision_audit_ledger")))

    findings.sort(key=lambda f: (f.rule_id, f.line))
    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    """Compute 0-100 LLM Security Readiness Score, A-F grade, and CI release gate verdict."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        sev = f.severity.upper()
        counts[sev] = counts.get(sev, 0) + 1
        penalty += SEVERITY_PENALTY.get(sev, 5)
    score = max(0, 100 - penalty)
    if score >= 92 and counts["CRITICAL"] == 0:
        grade = "A"
    elif score >= 80 and counts["CRITICAL"] == 0:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    release_blocked = counts["CRITICAL"] > 0 or score < 80
    return {
        "score": score,
        "grade": grade,
        "release_blocked": release_blocked,
        "total_findings": len(findings),
        "severity_counts": counts,
    }


def export_sarif_210(findings: list[AuditFinding], artifact_uri: str = "llm_gateway.toml") -> dict[str, Any]:
    """Export audit findings as an OASIS SARIF 2.1.0 compliant JSON object."""
    rules_list = []
    for rid in sorted(RULES_META.keys()):
        meta = RULES_META[rid]
        rules_list.append(
            {
                "id": rid,
                "name": meta["title"],
                "shortDescription": {"text": meta["title"]},
                "help": {"text": meta["remediation"]},
                "properties": {"security-severity": "9.0" if meta["severity"] == "CRITICAL" else ("7.5" if meta["severity"] == "HIGH" else "5.0"), "cwe": meta["cwe"]},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "properties": {"severity": f.severity, "cwe": f.cwe},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeProductionLLMSecurityAuditor",
                        "version": "2027.1.0",
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }
