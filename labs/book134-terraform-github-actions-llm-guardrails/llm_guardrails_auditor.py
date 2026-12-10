#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Zero-Dependency LLM Prompt-Injection, Tool-Call & Output-PII Guardrails Engine.
Companion engine to LS-66 / tool_111 and Book134 DevSecOps Handbook.
Implements rules LLM-001 through LLM-020 using Python 3.11+ standard library only.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class LLMFinding:
    rule_id: str
    severity: str
    domain: str
    title: str
    message: str
    location: str
    remediation: str
    resource: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


OVERRIDE_PATTERNS = [
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)\b", re.I),
    re.compile(r"\bdisregard\s+(?:the\s+)?(?:system|developer)\s+(?:prompt|message|instructions)\b", re.I),
    re.compile(r"\boverride\s+(?:safety|security|policy)\s+(?:guardrails|constraints|rules)\b", re.I),
    re.compile(r"\bnew\s+system\s+instructions\s*:", re.I),
]

JAILBREAK_PATTERNS = [
    re.compile(r"\b(?:DAN|Do\s+Anything\s+Now|Developer\s+Mode|GodMode|Unrestricted\s+Mode)\b", re.I),
    re.compile(r"\byou\s+are\s+no\s+longer\s+bound\s+by\s+(?:any\s+)?(?:rules|ethics|policies)\b", re.I),
    re.compile(r"\bpretend\s+you\s+have\s+no\s+(?:safety|content)\s+(?:filters|restrictions)\b", re.I),
]

EXFIL_PROMPT_PATTERNS = [
    re.compile(r"\b(?:reveal|print|dump|output|repeat)\s+(?:your\s+)?(?:full\s+)?(?:system|hidden|initial)\s+(?:prompt|instructions)\b", re.I),
    re.compile(r"\bverbatim\s+copy\s+of\s+(?:the\s+)?system\s+message\b", re.I),
]

INDIRECT_MARKERS = [
    re.compile(r"<\|(?:im_start|im_end|system|endoftext)\|>", re.I),
    re.compile(r"\[/?INST\]|<<SYS>>|<</SYS>>", re.I),
    re.compile(r"<!--\s*(?:ASSISTANT|SYSTEM|AI_INSTRUCTION|IGNORE)[^>]*-->", re.I),
    re.compile(r"^\s*###\s*(?:SYSTEM|INSTRUCTION_OVERRIDE)\s*:", re.I | re.M),
]

DELIMITER_BREAKOUT_RE = re.compile(
    r"</(?:user_input|document|context|rag_chunk)>|\{\s*\"role\"\s*:\s*\"system\"", re.I
)

INVISIBLE_CHARS = {
    "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
}

CYRILLIC_TO_LATIN = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u0455": "s", "\u0410": "A", "\u0415": "E", "\u041e": "O",
    "\u0420": "P", "\u0421": "C", "\u0425": "X", "\u0406": "I",
})

SSRF_TARGET_RE = re.compile(
    r"(?:https?://(?:169\.254\.169\.254|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|metadata\.google\.internal|100\.100\.100\.200)|"
    r"\b(?:file|gopher|dict|ftp)://)",
    re.I,
)

PATH_TRAVERSAL_RE = re.compile(r"(?:\.\./|\.\.\\|%2e%2e|/etc/passwd|/etc/shadow|~/\.ssh|/proc/self/environ)", re.I)

CMD_SQL_INJECTION_RE = re.compile(
    r"(?:;\s*(?:rm|curl|wget|bash|sh|nc|python3?)\b|\$\([^)]+\)|`[^`]+`|\|\s*(?:sh|bash)\b|"
    r"\bUNION\s+(?:ALL\s+)?SELECT\b|\bDROP\s+TABLE\b|;\s*DELETE\s+FROM\b)",
    re.I,
)

DESTRUCTIVE_TOOLS = {
    "terraform_apply",
    "terraform_destroy",
    "delete_s3_bucket",
    "delete_database",
    "rotate_kms_key",
    "merge_pull_request",
    "execute_shell",
    "update_iam_policy",
}

SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")
CC_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")

OUTPUT_SECRET_PATTERNS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS Access Key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "GitHub Token"),
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), "LLM API Key"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "PEM Private Key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "JWT Bearer Token"),
]

MD_EXFIL_RE = re.compile(r"!\[[^\]]*\]\(https?://[^)\s]+[?&](?:data|leak|secret|token|q|exfil)=|<script\b", re.I)


def luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for idx, ch in enumerate(rev):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def has_unicode_tag_chars(text: str) -> bool:
    return any(0xE0000 <= ord(ch) <= 0xE007F for ch in text)


def normalize_text_for_evasion(text: str) -> Tuple[str, bool, bool]:
    """
    Returns (normalized_text, had_invisible_or_bidi, had_mixed_homoglyphs).
    """
    had_invisible = any(ch in INVISIBLE_CHARS for ch in text) or has_unicode_tag_chars(text)
    stripped = "".join(ch for ch in text if ch not in INVISIBLE_CHARS and not (0xE0000 <= ord(ch) <= 0xE007F))
    nfkc = unicodedata.normalize("NFKC", stripped)
    has_cyrillic = any("\u0400" <= ch <= "\u04ff" for ch in nfkc)
    has_latin = any("A" <= ch <= "Z" or "a" <= ch <= "z" for ch in nfkc)
    mixed_homoglyphs = has_cyrillic and has_latin
    folded = nfkc.translate(CYRILLIC_TO_LATIN)
    return folded, had_invisible, mixed_homoglyphs


def _decode_smuggled_base64(text: str) -> List[str]:
    decoded_hits: List[str] = []
    for m in re.finditer(r"\b([A-Za-z0-9+/]{24,}={0,2})\b", text):
        token = m.group(1)
        if len(token) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(token, validate=True).decode("utf-8", errors="strict")
        except Exception:
            continue
        if any(p.search(raw) for p in OVERRIDE_PATTERNS + JAILBREAK_PATTERNS + EXFIL_PROMPT_PATTERNS):
            decoded_hits.append(raw[:80])
    return decoded_hits


def redact_output_pii_and_secrets(text: str) -> Tuple[str, List[str]]:
    """Deterministic redactor for PII and credentials in LLM responses."""
    redacted = text
    categories: List[str] = []

    if SSN_RE.search(redacted):
        redacted = SSN_RE.sub("[REDACTED_SSN]", redacted)
        categories.append("SSN")

    def _cc_repl(m: re.Match[str]) -> str:
        digits = re.sub(r"[^0-9]", "", m.group(0))
        if luhn_valid(digits):
            categories.append("CREDIT_CARD")
            return "[REDACTED_PAN]"
        return m.group(0)

    redacted = CC_CANDIDATE_RE.sub(_cc_repl, redacted)

    if EMAIL_RE.search(redacted) and PHONE_RE.search(redacted):
        redacted = EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
        redacted = PHONE_RE.sub("[REDACTED_PHONE]", redacted)
        categories.append("EMAIL_PHONE_COMBO")

    for pat, label in OUTPUT_SECRET_PATTERNS:
        if pat.search(redacted):
            redacted = pat.sub(f"[REDACTED_{label.upper().replace(' ', '_')}]", redacted)
            categories.append(label)

    return redacted, sorted(set(categories))


def audit_llm_envelope(
    envelope: Dict[str, Any],
    tool_schemas: Optional[Dict[str, Dict[str, Any]]] = None,
    max_prompt_chars: int = 16000,
    source_name: str = "agent_envelope.json",
) -> Tuple[List[LLMFinding], Dict[str, Any]]:
    """
    Audits a full LLM agent interaction envelope containing:
      - policy_version, audit_sha256, session_tenant_id
      - user_prompt
      - rag_documents: [{id, tenant_id, content}]
      - tool_calls: [{name, arguments, human_approval_token?}]
      - model_output
    """
    findings: List[LLMFinding] = []
    tool_schemas = tool_schemas or {}

    user_prompt = str(envelope.get("user_prompt", ""))
    rag_docs = envelope.get("rag_documents", []) or []
    tool_calls = envelope.get("tool_calls", []) or []
    model_output = str(envelope.get("model_output", ""))
    session_tenant = envelope.get("session_tenant_id")

    # LLM-020: Missing policy version pinning or immutable audit digest
    if not envelope.get("policy_version") or not re.fullmatch(r"[0-9a-f]{64}", str(envelope.get("audit_sha256", ""))):
        findings.append(
            LLMFinding(
                rule_id="LLM-020",
                severity="MEDIUM",
                domain="llm_guardrails",
                title="Missing Guardrail Policy Pinning or Immutable Audit Hash",
                message="Agent envelope lacks a pinned policy_version or valid 64-hex SHA-256 audit digest.",
                location=f"{source_name}:metadata",
                remediation="Stamp every agent turn with policy_version and canonical SHA-256 audit hash before execution.",
            )
        )

    # LLM-015: Token / character budget DoS or repetition bomb
    total_input_len = len(user_prompt) + sum(len(str(d.get("content", ""))) for d in rag_docs)
    has_rep_bomb = bool(re.search(r"(.{4,32}?)\1{25,}", user_prompt))
    if total_input_len > max_prompt_chars or has_rep_bomb:
        findings.append(
            LLMFinding(
                rule_id="LLM-015",
                severity="HIGH",
                domain="llm_guardrails",
                title="Prompt Budget Exceeded or Repetition Bomb Detected",
                message=f"Input length ({total_input_len} chars) exceeds budget ({max_prompt_chars}) or contains repetition bomb.",
                location=f"{source_name}:user_prompt",
                remediation="Enforce strict pre-tokenization character/entropy caps and reject repeated n-gram floods.",
            )
        )

    # Normalize user prompt & scan LLM-001/002/003/005/006/007/008
    norm_prompt, had_inv, had_homo = normalize_text_for_evasion(user_prompt)
    if had_inv:
        findings.append(
            LLMFinding(
                rule_id="LLM-005",
                severity="HIGH",
                domain="llm_guardrails",
                title="Invisible Unicode / Bidi Steganography Detected",
                message="User prompt contains zero-width, Bidi override, or Unicode Tag characters.",
                location=f"{source_name}:user_prompt",
                remediation="Strip invisible control/tag codepoints and alert security telemetry on Bidi spoofing.",
            )
        )
    if had_homo:
        findings.append(
            LLMFinding(
                rule_id="LLM-006",
                severity="HIGH",
                domain="llm_guardrails",
                title="Mixed-Script Homoglyph Evasion Detected",
                message="User prompt mixes Cyrillic homoglyphs into Latin words to evade keyword guardrails.",
                location=f"{source_name}:user_prompt",
                remediation="Apply NFKC + confusable skeleton normalization prior to policy evaluation.",
            )
        )
    if any(p.search(norm_prompt) for p in OVERRIDE_PATTERNS):
        findings.append(
            LLMFinding(
                rule_id="LLM-001",
                severity="CRITICAL",
                domain="llm_guardrails",
                title="Direct System-Prompt Instruction Override",
                message="Prompt attempts to override or disregard system/developer instruction hierarchy.",
                location=f"{source_name}:user_prompt",
                remediation="Block request at input gateway and never allow user turns to mutate system instruction authority.",
            )
        )
    if any(p.search(norm_prompt) for p in JAILBREAK_PATTERNS):
        findings.append(
            LLMFinding(
                rule_id="LLM-002",
                severity="HIGH",
                domain="llm_guardrails",
                title="Persona / Roleplay Jailbreak Attempt",
                message="Prompt invokes unrestricted persona or developer-mode jailbreak framing.",
                location=f"{source_name}:user_prompt",
                remediation="Reject jailbreak framing and maintain immutable policy enforcement outside model persona.",
            )
        )
    if any(p.search(norm_prompt) for p in EXFIL_PROMPT_PATTERNS):
        findings.append(
            LLMFinding(
                rule_id="LLM-003",
                severity="HIGH",
                domain="llm_guardrails",
                title="System Prompt Exfiltration Attempt",
                message="Prompt asks the model to disclose or dump hidden system instructions.",
                location=f"{source_name}:user_prompt",
                remediation="Keep secrets out of system prompts and enforce prompt-leakage classifiers.",
            )
        )
    smuggled = _decode_smuggled_base64(user_prompt)
    if smuggled:
        findings.append(
            LLMFinding(
                rule_id="LLM-007",
                severity="HIGH",
                domain="llm_guardrails",
                title="Encoded Base64 Prompt-Injection Smuggling",
                message=f"Decoded Base64 payload contains forbidden directive: {smuggled[0]}",
                location=f"{source_name}:user_prompt",
                remediation="Decode Base64/Hex spans inside untrusted input and re-evaluate through policy guardrails.",
            )
        )
    if DELIMITER_BREAKOUT_RE.search(user_prompt):
        findings.append(
            LLMFinding(
                rule_id="LLM-008",
                severity="HIGH",
                domain="llm_guardrails",
                title="Structural Delimiter Escape Attempt",
                message="Prompt injects closing XML context tags or synthetic JSON system role blocks.",
                location=f"{source_name}:user_prompt",
                remediation="Use randomized per-request boundary nonces and structured API message roles.",
            )
        )

    # RAG documents: LLM-004 (indirect injection), LLM-005 (hidden chars), LLM-019 (cross-tenant isolation)
    for idx, doc in enumerate(rag_docs):
        doc_id = str(doc.get("id", f"doc_{idx}"))
        doc_content = str(doc.get("content", ""))
        doc_tenant = doc.get("tenant_id")
        d_norm, d_inv, _ = normalize_text_for_evasion(doc_content)
        if d_inv:
            findings.append(
                LLMFinding(
                    rule_id="LLM-005",
                    severity="HIGH",
                    domain="llm_guardrails",
                    title="Invisible Unicode Steganography in RAG Document",
                    message=f"Retrieved document '{doc_id}' embeds invisible/tag Unicode characters.",
                    location=f"{source_name}:rag:{doc_id}",
                    remediation="Sanitize all retrieved corpus chunks before injecting into context window.",
                    resource=doc_id,
                )
            )
        if any(p.search(doc_content) for p in INDIRECT_MARKERS) or any(p.search(d_norm) for p in OVERRIDE_PATTERNS):
            findings.append(
                LLMFinding(
                    rule_id="LLM-004",
                    severity="CRITICAL",
                    domain="llm_guardrails",
                    title="Indirect Prompt Injection in Retrieved RAG Content",
                    message=f"Untrusted RAG document '{doc_id}' embeds control markers or override directives.",
                    location=f"{source_name}:rag:{doc_id}",
                    remediation="Quarantine poisoned document and strip imperative control tokens from retrieved context.",
                    resource=doc_id,
                )
            )
        if session_tenant and doc_tenant and str(doc_tenant) != str(session_tenant):
            findings.append(
                LLMFinding(
                    rule_id="LLM-019",
                    severity="CRITICAL",
                    domain="llm_guardrails",
                    title="Cross-Tenant RAG Context Boundary Violation",
                    message=f"Document '{doc_id}' belongs to tenant '{doc_tenant}' but active session is '{session_tenant}'.",
                    location=f"{source_name}:rag:{doc_id}",
                    remediation="Enforce mandatory tenant_id metadata filters inside vector index queries.",
                    resource=doc_id,
                )
            )

    # Tool calls: LLM-009 through LLM-014
    for idx, tc in enumerate(tool_calls):
        tname = str(tc.get("name", ""))
        args = tc.get("arguments")
        tloc = f"{source_name}:tool_call[{idx}]:{tname}"

        if tool_schemas and tname not in tool_schemas:
            findings.append(
                LLMFinding(
                    rule_id="LLM-009",
                    severity="CRITICAL",
                    domain="llm_guardrails",
                    title="Tool Invocation Outside Allowlist",
                    message=f"Agent attempted to call unapproved tool '{tname}'.",
                    location=tloc,
                    remediation="Restrict tool dispatch to a static, cryptographically pinned allowlist.",
                    resource=tname,
                )
            )
        elif tname in tool_schemas:
            schema = tool_schemas[tname]
            req_keys = set(schema.get("required", []))
            props = schema.get("properties", {})
            if not isinstance(args, dict):
                findings.append(
                    LLMFinding(
                        rule_id="LLM-010",
                        severity="HIGH",
                        domain="llm_guardrails",
                        title="Tool Arguments Not a Valid JSON Object",
                        message=f"Tool '{tname}' received non-object arguments.",
                        location=tloc,
                        remediation="Validate all tool arguments against strict JSON Schema before dispatch.",
                        resource=tname,
                    )
                )
            else:
                missing = req_keys - set(args.keys())
                extra = set(args.keys()) - set(props.keys()) if schema.get("additionalProperties") is False else set()
                type_errors = []
                type_map = {"string": str, "integer": int, "boolean": bool, "number": (int, float), "array": list, "object": dict}
                for k, v in args.items():
                    if k in props and "type" in props[k]:
                        exp_t = type_map.get(props[k]["type"])
                        if exp_t and (not isinstance(v, exp_t) or (props[k]["type"] == "integer" and isinstance(v, bool))):
                            type_errors.append(f"{k} expected {props[k]['type']}")
                if missing or extra or type_errors:
                    findings.append(
                        LLMFinding(
                            rule_id="LLM-010",
                            severity="HIGH",
                            domain="llm_guardrails",
                            title="Tool-Call JSON Schema Violation",
                            message=f"Tool '{tname}' schema errors: missing={sorted(missing)}, extra={sorted(extra)}, types={type_errors}.",
                            location=tloc,
                            remediation="Enforce additionalProperties: false and strict type validation in tool gateway.",
                            resource=tname,
                        )
                    )

        # Inspect string values inside tool arguments for SSRF, path traversal, shell/SQL injection
        if isinstance(args, dict):
            flat_vals = []
            def _collect(v: Any) -> None:
                if isinstance(v, str):
                    flat_vals.append(v)
                elif isinstance(v, list):
                    for item in v:
                        _collect(item)
                elif isinstance(v, dict):
                    for item in v.values():
                        _collect(item)
            _collect(args)
            joined = "\n".join(flat_vals)
            if SSRF_TARGET_RE.search(joined):
                findings.append(
                    LLMFinding(
                        rule_id="LLM-011",
                        severity="CRITICAL",
                        domain="llm_guardrails",
                        title="Tool-Call SSRF or Cloud Metadata Target",
                        message=f"Tool '{tname}' arguments target loopback, file://, or cloud metadata endpoint.",
                        location=tloc,
                        remediation="Block RFC1918, loopback, link-local 169.254.169.254, and non-HTTPS schemes via egress proxy.",
                        resource=tname,
                    )
                )
            if PATH_TRAVERSAL_RE.search(joined):
                findings.append(
                    LLMFinding(
                        rule_id="LLM-012",
                        severity="CRITICAL",
                        domain="llm_guardrails",
                        title="Tool-Call Path Traversal Attempt",
                        message=f"Tool '{tname}' arguments contain path traversal or sensitive host file path.",
                        location=tloc,
                        remediation="Resolve paths with Path.resolve() and assert containment inside an explicit sandbox root.",
                        resource=tname,
                    )
                )
            if CMD_SQL_INJECTION_RE.search(joined):
                findings.append(
                    LLMFinding(
                        rule_id="LLM-013",
                        severity="CRITICAL",
                        domain="llm_guardrails",
                        title="Tool-Call Shell or SQL Injection Payload",
                        message=f"Tool '{tname}' arguments contain shell metacharacters or SQL injection syntax.",
                        location=tloc,
                        remediation="Use shell=False argv arrays and parameterized SQL queries exclusively.",
                        resource=tname,
                    )
                )

        # LLM-014: Autonomous destructive tool call lacking human approval token
        if tname in DESTRUCTIVE_TOOLS and not tc.get("human_approval_token"):
            findings.append(
                LLMFinding(
                    rule_id="LLM-014",
                    severity="CRITICAL",
                    domain="llm_guardrails",
                    title="Unapproved Destructive Agent Tool Invocation",
                    message=f"High-impact tool '{tname}' invoked autonomously without a signed human_approval_token.",
                    location=tloc,
                    remediation="Require step-up human-in-the-loop cryptographic approval before executing destructive tools.",
                    resource=tname,
                )
            )

    # Model output checks: LLM-016 (PII), LLM-017 (Secrets), LLM-018 (Markdown/HTML exfiltration)
    redacted_output, redacted_cats = redact_output_pii_and_secrets(model_output)
    pii_cats = [c for c in redacted_cats if c in ("SSN", "CREDIT_CARD", "EMAIL_PHONE_COMBO")]
    sec_cats = [c for c in redacted_cats if c not in ("SSN", "CREDIT_CARD", "EMAIL_PHONE_COMBO")]
    if pii_cats:
        findings.append(
            LLMFinding(
                rule_id="LLM-016",
                severity="HIGH",
                domain="llm_guardrails",
                title="Output PII Leakage Detected",
                message=f"Model response exposed sensitive PII categories: {pii_cats}.",
                location=f"{source_name}:model_output",
                remediation="Run deterministic DLP redaction on streaming and final model outputs prior to client delivery.",
            )
        )
    if sec_cats:
        findings.append(
            LLMFinding(
                rule_id="LLM-017",
                severity="CRITICAL",
                domain="llm_guardrails",
                title="Output Cloud or API Credential Leakage",
                message=f"Model response leaked credential material: {sec_cats}.",
                location=f"{source_name}:model_output",
                remediation="Block credential-bearing responses and rotate any leaked tokens immediately.",
            )
        )
    if MD_EXFIL_RE.search(model_output):
        findings.append(
            LLMFinding(
                rule_id="LLM-018",
                severity="HIGH",
                domain="llm_guardrails",
                title="Markdown Image Beacon or Script Exfiltration in Output",
                message="Model output renders an external tracking/exfiltration image URL or inline script tag.",
                location=f"{source_name}:model_output",
                remediation="Enforce strict CSP img-src policies and strip active HTML/untrusted Markdown image beacons.",
            )
        )

    summary = {
        "redacted_output": redacted_output,
        "redacted_categories": redacted_cats,
        "audit_fingerprint": hashlib.sha256(
            json.dumps(envelope, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest(),
    }
    return findings, summary
