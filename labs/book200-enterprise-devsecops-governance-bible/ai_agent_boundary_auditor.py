"""Domain 5: Enterprise AI Agent, LLM & MCP Security Boundary Auditor.

Evaluates rules ENT-AI-001 through ENT-AI-010 covering MCP Server tool
allowlists (no arbitrary shell/FS), outbound egress domain allowlists
(SSRF/exfiltration prevention), RAG Prompt-Injection firewalls, Human-in-the-Loop
(HITL) approval gates for write/destructive actions, short-lived least-privilege
tokens, output PII/Secret DLP redaction, pinned model versions & SHA-256
digests, immutable tool invocation audit logs, max token/loop circuit breakers,
and EU AI Act high-risk risk documentation & human override kill-switches.

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import re
import sys
from typing import Any, Dict, List, Sequence, Tuple

from core_engine import (
    DomainAuditResult,
    Finding,
    RuleSpec,
    extract_section,
    make_finding,
    run_domain_cli,
    summarize_domain,
)

DOMAIN_NAME = "ai_agent_boundary"
SHA256_RE = re.compile(r"^(sha256:)?[0-9a-fA-F]{64}$")
DANGEROUS_TOOLS = frozenset({"shell", "bash", "exec", "eval", "filesystem_write_any", "raw_sql_admin", "*"})

AI_RULES: Tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="ENT-AI-001",
        domain=DOMAIN_NAME,
        title="MCP Server Lacks Tool Allowlist Allowing Arbitrary Shell/Filesystem",
        severity="CRITICAL",
        description=(
            "Model Context Protocol (MCP) servers exposing unrestricted shell execution "
            "or wildcard filesystem tools turn prompt injection into instant RCE."
        ),
        remediation=(
            "Enforce an explicit static MCP tool allowlist, remove arbitrary shell/fs "
            "tools, and run every MCP server in a seccomp/read-only container sandbox."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.6"),
            "ISO_27001_2022": ("A.8.2", "A.8.9"),
            "HIPAA": ("164.312(a)(1)",),
            "PCI_DSS_4_0": ("6.2.4", "7.2.2"),
            "EU_AI_Act": ("Art.9", "Art.15"),
        },
        cwe="CWE-78",
        tool_ref="tool_249",
    ),
    RuleSpec(
        rule_id="ENT-AI-002",
        domain=DOMAIN_NAME,
        title="AI Agent Missing Outbound Egress Domain Allowlist (SSRF/Exfiltration)",
        severity="CRITICAL",
        description=(
            "Autonomous agents with unconstrained outbound HTTP/DNS egress can be "
            "coerced by indirect prompt injections to exfiltrate secrets or hit IMDS."
        ),
        remediation=(
            "Route all AI agent egress through an authenticating proxy enforcing an "
            "explicit domain allowlist and blocking RFC1918 / 169.254.169.254 metadata IPs."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.6",),
            "ISO_27001_2022": ("A.8.20", "A.8.22"),
            "HIPAA": ("164.312(e)(1)",),
            "PCI_DSS_4_0": ("1.3.2",),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-918",
        tool_ref="tool_249",
    ),
    RuleSpec(
        rule_id="ENT-AI-003",
        domain=DOMAIN_NAME,
        title="RAG Pipeline Missing Prompt-Injection Firewall and Sanitization",
        severity="CRITICAL",
        description=(
            "Ingesting untrusted documents, emails, or web pages into RAG context "
            "without structural delimiter isolation and injection classifiers allows hijack."
        ),
        remediation=(
            "Deploy a dual-stage Prompt-Injection Firewall scanning retrieved chunks "
            "and enforce strict system/data privilege separation in prompt templates."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.6", "CC7.1"),
            "ISO_27001_2022": ("A.8.26",),
            "HIPAA": ("164.312(c)(1)",),
            "PCI_DSS_4_0": ("6.2.4",),
            "EU_AI_Act": ("Art.9", "Art.15"),
        },
        cwe="CWE-77",
        tool_ref="tool_249",
    ),
    RuleSpec(
        rule_id="ENT-AI-004",
        domain=DOMAIN_NAME,
        title="Destructive or Write Tool Calls Missing Human-in-the-Loop (HITL) Gate",
        severity="CRITICAL",
        description=(
            "Autonomous execution of state-mutating, financial, IAM, or delete tool "
            "calls without cryptographic human approval creates irreversible blast radius."
        ),
        remediation=(
            "Require synchronous Human-in-the-Loop (HITL) approval tokens with diff "
            "previews for all write, delete, transfer, and privilege-change tools."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC8.1"),
            "ISO_27001_2022": ("A.8.32",),
            "HIPAA": ("164.308(a)(1)(ii)(D)",),
            "PCI_DSS_4_0": ("6.5.1", "7.2.2"),
            "EU_AI_Act": ("Art.14",),
        },
        cwe="CWE-862",
        tool_ref="tool_249",
    ),
    RuleSpec(
        rule_id="ENT-AI-005",
        domain=DOMAIN_NAME,
        title="Agent Holds Static Admin Credentials Instead of Ephemeral Least-Privilege Token",
        severity="CRITICAL",
        description=(
            "Injecting long-lived admin API keys into agent runtime environments lets "
            "any memory leak or prompt disclosure compromise entire enterprise clouds."
        ),
        remediation=(
            "Issue task-scoped ephemeral OAuth/STS tokens (TTL <= 900s) minted per "
            "invocation via a brokered credential proxy outside the LLM context."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.3"),
            "ISO_27001_2022": ("A.5.17", "A.8.2"),
            "HIPAA": ("164.312(a)(1)",),
            "PCI_DSS_4_0": ("7.2.2", "8.6.3"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-798",
        tool_ref="tool_249",
    ),
    RuleSpec(
        rule_id="ENT-AI-006",
        domain=DOMAIN_NAME,
        title="Missing Output PII and Secret DLP Redaction Filter",
        severity="HIGH",
        description=(
            "Agent responses and tool arguments returned without inline DLP scanning "
            "leak SSNs, PANs, private keys, and tenant PII into chat logs and browsers."
        ),
        remediation=(
            "Enforce deterministic regex + NER DLP output redaction blocking secret "
            "tokens, PII, PHI, and PAN patterns before rendering or logging."
        ),
        frameworks={
            "SOC2_Type_II": ("C1.1", "CC6.1"),
            "ISO_27001_2022": ("A.8.11", "A.8.12"),
            "HIPAA": ("164.514(b)",),
            "PCI_DSS_4_0": ("3.3.1", "3.4.1"),
            "EU_AI_Act": ("Art.10", "Art.15"),
        },
        cwe="CWE-200",
        tool_ref="tool_249",
    ),
    RuleSpec(
        rule_id="ENT-AI-007",
        domain=DOMAIN_NAME,
        title="Model Supply Chain Missing Pinned Version and SHA-256 Digest",
        severity="HIGH",
        description=(
            "Consuming floating model aliases (e.g., 'latest') or unverified weights "
            "without SHA-256 digests exposes inference pipelines to silent poisoning."
        ),
        remediation=(
            "Pin immutable model version IDs and verify SHA-256 weight/checkpoint "
            "checksums and Safetensors format (no pickle deserialization) before load."
        ),
        frameworks={
            "SOC2_Type_II": ("CC8.1",),
            "ISO_27001_2022": ("A.8.25", "A.8.32"),
            "HIPAA": ("164.312(c)(1)",),
            "PCI_DSS_4_0": ("6.3.2",),
            "EU_AI_Act": ("Art.11", "Art.15"),
        },
        cwe="CWE-494",
        tool_ref="tool_249",
    ),
    RuleSpec(
        rule_id="ENT-AI-008",
        domain=DOMAIN_NAME,
        title="Agent Tool Invocation Immutable Audit Logging Disabled",
        severity="HIGH",
        description=(
            "Without append-only logging of prompts, retrieved doc IDs, tool calls, "
            "and approvals, post-incident forensics and EU AI Act Art. 12 fail."
        ),
        remediation=(
            "Log every agent plan, tool call, argument hash, and HITL decision to an "
            "immutable WORM ledger linked to correlation trace IDs."
        ),
        frameworks={
            "SOC2_Type_II": ("CC7.2",),
            "ISO_27001_2022": ("A.8.15",),
            "HIPAA": ("164.312(b)",),
            "PCI_DSS_4_0": ("10.2.1", "10.3.2"),
            "EU_AI_Act": ("Art.12",),
        },
        cwe="CWE-778",
        tool_ref="tool_249",
    ),
    RuleSpec(
        rule_id="ENT-AI-009",
        domain=DOMAIN_NAME,
        title="Missing Max Token Budget and Recursive Loop Circuit Breaker",
        severity="MEDIUM",
        description=(
            "Unbounded agent execution loops allow denial-of-wallet attacks, runaway "
            "API spend, and cascading downstream service exhaustion."
        ),
        remediation=(
            "Enforce hard per-session max_tokens, max_tool_steps (<= 25), and spend "
            "circuit breakers at the orchestrator gateway."
        ),
        frameworks={
            "SOC2_Type_II": ("A1.1",),
            "ISO_27001_2022": ("A.8.6",),
            "HIPAA": ("164.308(a)(7)(i)",),
            "PCI_DSS_4_0": ("6.4.2",),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-400",
        tool_ref="tool_249",
    ),
    RuleSpec(
        rule_id="ENT-AI-010",
        domain=DOMAIN_NAME,
        title="EU AI Act High-Risk System Missing Risk Documentation and Human Override",
        severity="CRITICAL",
        description=(
            "High-risk AI systems operating in regulated domains without Art. 9 risk "
            "management dossiers and an instant Art. 14 human stop/override switch "
            "face statutory enforcement under the EU AI Act."
        ),
        remediation=(
            "Maintain signed EU AI Act Annex IV technical/risk documentation and "
            "wire a tested hardware/API human kill-switch to halt autonomous actions."
        ),
        frameworks={
            "SOC2_Type_II": ("CC3.2", "CC9.1"),
            "ISO_27001_2022": ("A.5.31", "A.5.36"),
            "HIPAA": ("164.308(a)(1)(ii)(A)",),
            "PCI_DSS_4_0": ("12.3.1",),
            "EU_AI_Act": ("Art.9", "Art.11", "Art.14"),
        },
        cwe="CWE-693",
        tool_ref="tool_249",
    ),
)

_RULE_BY_ID: Dict[str, RuleSpec] = {r.rule_id: r for r in AI_RULES}


def audit_ai_agent_boundary(config: Dict[str, Any], artifact_uri: str = "ai_agent.json") -> DomainAuditResult:
    """Run all 10 AI Agent, LLM & MCP Security Boundary rules."""
    data = extract_section(config, ("ai_agent_boundary", "ai_agent", "ai", "mcp", "domain5_ai"))
    findings: List[Finding] = []

    # ENT-AI-001: MCP Server tool allowlist
    mcp_servers = data.get("mcp_servers", [])
    if isinstance(mcp_servers, list):
        for srv in mcp_servers:
            if not isinstance(srv, dict):
                continue
            s_name = str(srv.get("name", "mcp-server"))
            allowlist_enforced = bool(srv.get("tool_allowlist_enforced", False))
            tools = srv.get("allowed_tools", [])
            unsafe = [str(t) for t in tools if str(t).lower() in DANGEROUS_TOOLS] if isinstance(tools, list) else []
            arb_shell = bool(srv.get("allows_arbitrary_shell", False))
            if (not allowlist_enforced) or arb_shell or unsafe:
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-AI-001"],
                        resource=f"ai:mcp/{s_name}",
                        message=(
                            f"MCP server '{s_name}' violates tool boundary "
                            f"(allowlist={allowlist_enforced}, shell={arb_shell}, unsafe_tools={unsafe})."
                        ),
                        artifact_uri=artifact_uri,
                        evidence={"server": s_name, "tool_allowlist_enforced": allowlist_enforced, "allows_arbitrary_shell": arb_shell, "unsafe_tools": unsafe},
                    )
                )

    # ENT-AI-002: Outbound egress domain allowlist
    egress = data.get("egress_control", {})
    if isinstance(egress, dict):
        enforced = bool(egress.get("domain_allowlist_enforced", False))
        imds_blocked = bool(egress.get("imds_metadata_blocked", False))
        domains = egress.get("allowed_domains", [])
        has_wildcard = isinstance(domains, list) and any(str(d).strip() in ("*", "*.*") for d in domains)
        if (not enforced) or (not imds_blocked) or has_wildcard or not domains:
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-AI-002"],
                    resource="ai:egress-proxy",
                    message=(
                        f"AI Agent egress control weak (enforced={enforced}, "
                        f"imds_blocked={imds_blocked}, wildcard={has_wildcard})."
                    ),
                    artifact_uri=artifact_uri,
                    evidence={"domain_allowlist_enforced": enforced, "imds_metadata_blocked": imds_blocked, "allowed_domains": domains},
                )
            )

    # ENT-AI-003: RAG Prompt-Injection Firewall
    rag = data.get("rag_pipeline", {})
    if isinstance(rag, dict):
        fw = bool(rag.get("prompt_injection_firewall", False))
        isolation = bool(rag.get("system_data_isolation", False))
        if not (fw and isolation):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-AI-003"],
                    resource="ai:rag-pipeline",
                    message=f"RAG pipeline lacks prompt-injection firewall ({fw}) or system/data isolation ({isolation}).",
                    artifact_uri=artifact_uri,
                    evidence={"prompt_injection_firewall": fw, "system_data_isolation": isolation},
                )
            )

    # ENT-AI-004: Human-in-the-Loop (HITL) approval gate
    hitl = data.get("hitl_governance", {})
    if isinstance(hitl, dict):
        req_writes = bool(hitl.get("require_approval_for_writes", False))
        req_deletes = bool(hitl.get("require_approval_for_deletes", False))
        if not (req_writes and req_deletes):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-AI-004"],
                    resource="ai:hitl-gate",
                    message=f"HITL approval gate incomplete (writes={req_writes}, deletes={req_deletes}).",
                    artifact_uri=artifact_uri,
                    evidence={"require_approval_for_writes": req_writes, "require_approval_for_deletes": req_deletes},
                )
            )

    # ENT-AI-005: Ephemeral least-privilege token vs static admin key
    creds = data.get("credentials", {})
    if isinstance(creds, dict):
        static_admin = bool(creds.get("uses_static_admin_key", False))
        ephemeral = bool(creds.get("ephemeral_least_privilege_tokens", False))
        ttl = creds.get("token_ttl_seconds", 86400)
        if static_admin or (not ephemeral) or (isinstance(ttl, (int, float)) and ttl > 900):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-AI-005"],
                    resource="ai:agent-credentials",
                    message=(
                        f"Agent credential posture non-compliant (static_admin={static_admin}, "
                        f"ephemeral={ephemeral}, ttl={ttl}s > 900s)."
                    ),
                    artifact_uri=artifact_uri,
                    evidence={"uses_static_admin_key": static_admin, "ephemeral_least_privilege_tokens": ephemeral, "token_ttl_seconds": ttl},
                )
            )

    # ENT-AI-006: Output PII / Secret DLP Redaction
    dlp = data.get("output_dlp", {})
    if isinstance(dlp, dict):
        pii_red = bool(dlp.get("pii_redaction_enabled", False))
        sec_red = bool(dlp.get("secret_redaction_enabled", False))
        if not (pii_red and sec_red):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-AI-006"],
                    resource="ai:output-dlp",
                    message=f"Output DLP filter incomplete (pii_redaction={pii_red}, secret_redaction={sec_red}).",
                    artifact_uri=artifact_uri,
                    evidence={"pii_redaction_enabled": pii_red, "secret_redaction_enabled": sec_red},
                )
            )

    # ENT-AI-007: Model supply chain pinned version & SHA-256
    models = data.get("models", [])
    if isinstance(models, list):
        for mdl in models:
            if not isinstance(mdl, dict):
                continue
            m_name = str(mdl.get("name", "llm-model"))
            version = str(mdl.get("version", "")).strip().lower()
            digest = str(mdl.get("sha256_digest", "")).strip()
            pickle_allowed = bool(mdl.get("allow_pickle_weights", False))
            valid_digest = bool(SHA256_RE.match(digest))
            if (not version) or version == "latest" or (not valid_digest) or pickle_allowed:
                findings.append(
                    make_finding(
                        _RULE_BY_ID["ENT-AI-007"],
                        resource=f"ai:model/{m_name}",
                        message=(
                            f"Model '{m_name}' lacks pinned version ('{version}'), valid SHA-256 "
                            f"digest ({valid_digest}), or permits pickle weights ({pickle_allowed})."
                        ),
                        artifact_uri=artifact_uri,
                        evidence={"model": m_name, "version": version, "valid_digest": valid_digest, "allow_pickle_weights": pickle_allowed},
                    )
                )

    # ENT-AI-008: Immutable tool invocation audit log
    audit_log = data.get("tool_audit_logging", {})
    if isinstance(audit_log, dict):
        enabled = bool(audit_log.get("enabled", False))
        immutable = bool(audit_log.get("immutable_worm", False))
        if not (enabled and immutable):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-AI-008"],
                    resource="ai:tool-audit-log",
                    message=f"Agent tool invocation audit logging disabled ({enabled}) or mutable ({immutable}).",
                    artifact_uri=artifact_uri,
                    evidence={"enabled": enabled, "immutable_worm": immutable},
                )
            )

    # ENT-AI-009: Max token budget & recursive loop circuit breaker
    limits = data.get("execution_limits", {})
    if isinstance(limits, dict):
        max_tokens = limits.get("max_tokens_per_session", 0)
        max_steps = limits.get("max_recursive_steps", 999)
        cb_enabled = bool(limits.get("circuit_breaker_enabled", False))
        if (
            (not cb_enabled)
            or (not isinstance(max_tokens, (int, float)))
            or max_tokens <= 0
            or (not isinstance(max_steps, (int, float)))
            or max_steps <= 0
            or max_steps > 25
        ):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-AI-009"],
                    resource="ai:circuit-breaker",
                    message=(
                        f"Execution budget / loop circuit breaker non-compliant "
                        f"(enabled={cb_enabled}, max_tokens={max_tokens}, max_steps={max_steps})."
                    ),
                    artifact_uri=artifact_uri,
                    evidence={"circuit_breaker_enabled": cb_enabled, "max_tokens_per_session": max_tokens, "max_recursive_steps": max_steps},
                )
            )

    # ENT-AI-010: EU AI Act high-risk risk docs & human override
    eu_act = data.get("eu_ai_act", {})
    if isinstance(eu_act, dict):
        is_high_risk = bool(eu_act.get("high_risk_system", True))
        risk_doc = bool(eu_act.get("risk_management_doc_signed", False))
        human_override = bool(eu_act.get("human_override_kill_switch", False))
        if is_high_risk and not (risk_doc and human_override):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-AI-010"],
                    resource="ai:eu-ai-act-controls",
                    message=(
                        f"EU AI Act high-risk system missing signed risk documentation "
                        f"({risk_doc}) or human override kill-switch ({human_override})."
                    ),
                    artifact_uri=artifact_uri,
                    evidence={"high_risk_system": is_high_risk, "risk_management_doc_signed": risk_doc, "human_override_kill_switch": human_override},
                )
            )

    return summarize_domain(DOMAIN_NAME, AI_RULES, findings)


def get_rules() -> Sequence[RuleSpec]:
    return AI_RULES


if __name__ == "__main__":
    sys.exit(
        run_domain_cli(
            audit_ai_agent_boundary,
            "Domain 5: AI Agent, LLM & MCP Security Boundary Auditor (ENT-AI-001..010)",
        )
    )
