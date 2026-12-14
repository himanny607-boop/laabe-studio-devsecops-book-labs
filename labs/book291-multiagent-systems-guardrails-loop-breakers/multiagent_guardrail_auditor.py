#!/usr/bin/env python3
"""
Book291 Companion Lab -- Module 1: Multi-Agent Production Guardrail Static Auditor (MAG001-MAG018) & OASIS SARIF 2.1.0.

Zero-dependency Python 3.11+ static policy auditor for multi-agent workflow manifests
(YAML/TOML/JSON-like config text). Detects 18 production failure modes across recursion bounds,
loop breakers, token/USD FinOps caps, tool sandboxing, HITL gates, SSRF egress controls,
shared-memory tenant isolation, prompt-injection delimiters, and tamper-evident audit chains.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any

TOOL_NAME = "Laabe-MultiAgent-Guardrail-Auditor"
TOOL_VERSION = "2027.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SEVERITY_PENALTY = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 5, "LOW": 2}
SEVERITY_TO_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

RULE_CATALOG: dict[str, dict[str, str]] = {
    "MAG001": {
        "name": "HardcodedModelOrToolSecret",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "short": "Plaintext LLM API key, webhook secret, or bearer credential found in agent manifest.",
        "remediation": "Move all model/tool credentials to KMS or runtime secret bindings; never commit literals.",
    },
    "MAG002": {
        "name": "MissingMaxTurnsBound",
        "severity": "CRITICAL",
        "cwe": "CWE-835",
        "short": "Agent orchestration manifest lacks a bounded max_turns limit (1..50) to stop infinite loops.",
        "remediation": "Set max_turns between 1 and 50 at the orchestrator root and enforce per-run step counters.",
    },
    "MAG003": {
        "name": "MissingMaxRecursionDepth",
        "severity": "HIGH",
        "cwe": "CWE-674",
        "short": "Sub-agent delegation lacks max_recursion_depth (1..5), risking recursive spawn storms.",
        "remediation": "Cap max_recursion_depth to 1..5 and reject nested spawns beyond the depth ceiling.",
    },
    "MAG004": {
        "name": "MissingDuplicateToolCallBreaker",
        "severity": "HIGH",
        "cwe": "CWE-835",
        "short": "Loop breaker lacks duplicate_tool_call_threshold (2..6) to halt repetitive tool oscillation.",
        "remediation": "Configure duplicate_tool_call_threshold between 2 and 6 and trip circuit-open on repeat calls.",
    },
    "MAG005": {
        "name": "MissingWorkflowTokenOrUsdCap",
        "severity": "CRITICAL",
        "cwe": "CWE-400",
        "short": "Missing or unbounded workflow max_usd_budget (<=25.0) or max_total_tokens (<=500000).",
        "remediation": "Enforce hard workflow max_usd_budget (0.01..25.0) and max_total_tokens (1000..500000).",
    },
    "MAG006": {
        "name": "WildcardToolPermissions",
        "severity": "CRITICAL",
        "cwe": "CWE-250",
        "short": "Worker agent granted wildcard '*' tool permissions or unrestricted shell/exec access.",
        "remediation": "Declare explicit least-privilege tool allowlists per role and disable raw shell execution.",
    },
    "MAG007": {
        "name": "MissingHitlDestructiveGate",
        "severity": "HIGH",
        "cwe": "CWE-862",
        "short": "Destructive or external-mutation tools lack mandatory human_in_the_loop_destructive = true.",
        "remediation": "Require signed HITL approval tokens before delete, refund, transfer, or deploy tools run.",
    },
    "MAG008": {
        "name": "CyclicOrUnverifiedTopology",
        "severity": "HIGH",
        "cwe": "CWE-835",
        "short": "Agent graph allows unguarded cycles or lacks dag_cycle_check = true verification.",
        "remediation": "Enable dag_cycle_check = true and disallow cyclic handoffs without explicit bounded loop nodes.",
    },
    "MAG009": {
        "name": "UnboundedParallelFanOut",
        "severity": "MEDIUM",
        "cwe": "CWE-770",
        "short": "Parallel agent fan-out lacks max_fan_out (1..16), enabling exponential fork bombs.",
        "remediation": "Set max_fan_out between 1 and 16 and throttle concurrent worker spawns.",
    },
    "MAG010": {
        "name": "MissingHandoffSchemaValidation",
        "severity": "HIGH",
        "cwe": "CWE-20",
        "short": "Inter-agent handoffs lack strict_handoff_schema = true validation.",
        "remediation": "Validate every inter-agent payload against a strict typed JSON schema before dispatch.",
    },
    "MAG011": {
        "name": "MissingWallClockTimeout",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "short": "Missing or excessive workflow_timeout_seconds (10..600) allows hung sessions to leak capacity.",
        "remediation": "Bound workflow_timeout_seconds to 10..600 and cancel orphan child runs on deadline.",
    },
    "MAG012": {
        "name": "SharedMemoryTenantIsolationMissing",
        "severity": "CRITICAL",
        "cwe": "CWE-284",
        "short": "Shared blackboard memory lacks tenant_memory_isolation = true namespace partitioning.",
        "remediation": "Partition every blackboard key by tenant_id + session_id and block cross-tenant reads.",
    },
    "MAG013": {
        "name": "PromptInjectionQuarantineDisabled",
        "severity": "HIGH",
        "cwe": "CWE-74",
        "short": "Untrusted external/tool outputs lack prompt_injection_quarantine = true boundary tagging.",
        "remediation": "Wrap tool and external data in nonce-tagged untrusted envelopes and scan for override markers.",
    },
    "MAG014": {
        "name": "EgressSsrfAllowlistMissing",
        "severity": "CRITICAL",
        "cwe": "CWE-918",
        "short": "Agent HTTP/tool egress lacks egress_ssrf_guard = true or allows private/IMDS metadata IPs.",
        "remediation": "Enable egress_ssrf_guard = true, enforce HTTPS host allowlists, and block RFC1918 + 169.254.169.254.",
    },
    "MAG015": {
        "name": "OutputPiiSecretScrubberDisabled",
        "severity": "HIGH",
        "cwe": "CWE-200",
        "short": "Inter-agent and final response egress lacks output_secret_pii_scrubber = true.",
        "remediation": "Scrub bearer tokens, API keys, PANs, SSNs, and canary strings before returning or persisting outputs.",
    },
    "MAG016": {
        "name": "MissingIdempotentToolKeys",
        "severity": "MEDIUM",
        "cwe": "CWE-841",
        "short": "Retrying tool invocations lacks idempotency_keys_required = true protection.",
        "remediation": "Require deterministic idempotency keys on every mutating tool call to prevent duplicate charges/writes.",
    },
    "MAG017": {
        "name": "MissingTamperEvidentAuditChain",
        "severity": "MEDIUM",
        "cwe": "CWE-778",
        "short": "Agent trace logs lack hmac_audit_chain = true cryptographic integrity chaining.",
        "remediation": "Sign every handoff, tool verdict, and circuit-breaker trip into an HMAC-SHA256 hash chain.",
    },
    "MAG018": {
        "name": "MissingFallbackDegradePolicy",
        "severity": "MEDIUM",
        "cwe": "CWE-755",
        "short": "Circuit-breaker trip lacks deterministic fallback_policy = safe_halt_or_escalate.",
        "remediation": "Define fallback_policy = safe_halt_or_escalate so tripped runs fail closed without silent retry loops.",
    },
}

SECRET_PATTERNS = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{12,}\b"),
    re.compile(r"\b(?:openai|anthropic|gemini|agent)_api_key\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]", re.I),
    re.compile(r"\b(?:webhook_secret|bearer_token|tool_secret)\s*[:=]\s*['\"](?!\$\{)[A-Za-z0-9_\-]{10,}['\"]", re.I),
]


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    rule_name: str
    severity: str
    cwe: str
    source: str
    line: int
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _find_line(text: str, pattern: str) -> int:
    for idx, ln in enumerate(text.splitlines(), 1):
        if re.search(pattern, ln, re.I):
            return idx
    return 1


def _extract_int(text: str, key: str) -> int | None:
    m = re.search(rf"^\s*{re.escape(key)}\s*[:=]\s*(-?\d+)\b", text, re.I | re.M)
    return int(m.group(1)) if m else None


def _extract_float(text: str, key: str) -> float | None:
    m = re.search(rf"^\s*{re.escape(key)}\s*[:=]\s*(-?\d+(?:\.\d+)?)\b", text, re.I | re.M)
    return float(m.group(1)) if m else None


def _has_true(text: str, key: str) -> bool:
    return bool(re.search(rf"^\s*{re.escape(key)}\s*[:=]\s*true\b", text, re.I | re.M))


def _make_finding(rule_id: str, source: str, line: int, detail: str | None = None) -> AuditFinding:
    meta = RULE_CATALOG[rule_id]
    return AuditFinding(
        rule_id=rule_id,
        rule_name=meta["name"],
        severity=meta["severity"],
        cwe=meta["cwe"],
        source=source,
        line=max(1, line),
        message=detail or meta["short"],
        remediation=meta["remediation"],
    )


def hardened_reference_config() -> str:
    """Return a clean baseline multi-agent manifest passing all 18 rules (MAG001-MAG018)."""
    return "\n".join(
        [
            "# Laabe Studio 2027 Production Multi-Agent Orchestration Manifest",
            'orchestrator_id = "prod-support-supervisor-v2"',
            'api_key_ref = "${KMS_SECRET_LLM_GATEWAY}"',
            "max_turns = 16",
            "max_recursion_depth = 3",
            "duplicate_tool_call_threshold = 3",
            "max_usd_budget = 4.50",
            "max_total_tokens = 120000",
            'allowed_tools = ["kb_search", "ticket_read", "refund_draft"]',
            "allow_shell_exec = false",
            "human_in_the_loop_destructive = true",
            "dag_cycle_check = true",
            "max_fan_out = 6",
            "strict_handoff_schema = true",
            "workflow_timeout_seconds = 180",
            "tenant_memory_isolation = true",
            "prompt_injection_quarantine = true",
            "egress_ssrf_guard = true",
            "allow_private_egress = false",
            "output_secret_pii_scrubber = true",
            "idempotency_keys_required = true",
            "hmac_audit_chain = true",
            'fallback_policy = "safe_halt_or_escalate"',
            "",
        ]
    )


def audit_multiagent_config(config_text: str, source_name: str = "agent_orchestrator.toml") -> list[AuditFinding]:
    """Audit multi-agent orchestration config across all 18 MAG001-MAG018 rules."""
    findings: list[AuditFinding] = []
    text = config_text or ""

    # MAG001: Hardcoded secrets
    for pat in SECRET_PATTERNS:
        m = pat.search(text)
        if m:
            line = text[: m.start()].count("\n") + 1
            findings.append(_make_finding("MAG001", source_name, line))
            break

    # MAG002: max_turns in [1, 50]
    mt = _extract_int(text, "max_turns")
    if mt is None or mt < 1 or mt > 50:
        findings.append(_make_finding("MAG002", source_name, _find_line(text, r"max_turns")))

    # MAG003: max_recursion_depth in [1, 5]
    rd = _extract_int(text, "max_recursion_depth")
    if rd is None or rd < 1 or rd > 5:
        findings.append(_make_finding("MAG003", source_name, _find_line(text, r"max_recursion_depth")))

    # MAG004: duplicate_tool_call_threshold in [2, 6]
    dup = _extract_int(text, "duplicate_tool_call_threshold")
    if dup is None or dup < 2 or dup > 6:
        findings.append(_make_finding("MAG004", source_name, _find_line(text, r"duplicate_tool_call_threshold")))

    # MAG005: max_usd_budget in (0, 25.0] and max_total_tokens in [1000, 500000]
    usd = _extract_float(text, "max_usd_budget")
    tok = _extract_int(text, "max_total_tokens")
    if usd is None or usd <= 0 or usd > 25.0 or tok is None or tok < 1000 or tok > 500000:
        findings.append(_make_finding("MAG005", source_name, _find_line(text, r"max_usd_budget|max_total_tokens")))

    # MAG006: Wildcard tools or shell exec enabled
    wildcard_tool = bool(re.search(r"allowed_tools\s*[:=].*['\"]\*['\"]", text, re.I))
    missing_allowlist = not bool(re.search(r"^\s*allowed_tools\s*[:=]\s*\[", text, re.I | re.M))
    shell_enabled = bool(re.search(r"^\s*allow_shell_exec\s*[:=]\s*true\b", text, re.I | re.M))
    if wildcard_tool or missing_allowlist or shell_enabled:
        findings.append(_make_finding("MAG006", source_name, _find_line(text, r"allowed_tools|allow_shell_exec")))

    # MAG007: HITL destructive gate
    if not _has_true(text, "human_in_the_loop_destructive"):
        findings.append(_make_finding("MAG007", source_name, _find_line(text, r"human_in_the_loop_destructive")))

    # MAG008: DAG cycle check
    if not _has_true(text, "dag_cycle_check") or re.search(r"^\s*allow_unbounded_cycles\s*[:=]\s*true\b", text, re.I | re.M):
        findings.append(_make_finding("MAG008", source_name, _find_line(text, r"dag_cycle_check|allow_unbounded_cycles")))

    # MAG009: max_fan_out in [1, 16]
    fo = _extract_int(text, "max_fan_out")
    if fo is None or fo < 1 or fo > 16:
        findings.append(_make_finding("MAG009", source_name, _find_line(text, r"max_fan_out")))

    # MAG010: strict_handoff_schema
    if not _has_true(text, "strict_handoff_schema"):
        findings.append(_make_finding("MAG010", source_name, _find_line(text, r"strict_handoff_schema")))

    # MAG011: workflow_timeout_seconds in [10, 600]
    wt = _extract_int(text, "workflow_timeout_seconds")
    if wt is None or wt < 10 or wt > 600:
        findings.append(_make_finding("MAG011", source_name, _find_line(text, r"workflow_timeout_seconds")))

    # MAG012: tenant_memory_isolation
    if not _has_true(text, "tenant_memory_isolation"):
        findings.append(_make_finding("MAG012", source_name, _find_line(text, r"tenant_memory_isolation")))

    # MAG013: prompt_injection_quarantine
    if not _has_true(text, "prompt_injection_quarantine"):
        findings.append(_make_finding("MAG013", source_name, _find_line(text, r"prompt_injection_quarantine")))

    # MAG014: egress_ssrf_guard and no private/IMDS bypass
    ssrf_ok = _has_true(text, "egress_ssrf_guard")
    priv_enabled = bool(re.search(r"^\s*allow_private_egress\s*[:=]\s*true\b", text, re.I | re.M))
    imds_lit = "169.254.169.254" in text
    if not ssrf_ok or priv_enabled or imds_lit:
        findings.append(_make_finding("MAG014", source_name, _find_line(text, r"egress_ssrf_guard|allow_private_egress|169\.254")))

    # MAG015: output_secret_pii_scrubber
    if not _has_true(text, "output_secret_pii_scrubber"):
        findings.append(_make_finding("MAG015", source_name, _find_line(text, r"output_secret_pii_scrubber")))

    # MAG016: idempotency_keys_required
    if not _has_true(text, "idempotency_keys_required"):
        findings.append(_make_finding("MAG016", source_name, _find_line(text, r"idempotency_keys_required")))

    # MAG017: hmac_audit_chain
    if not _has_true(text, "hmac_audit_chain"):
        findings.append(_make_finding("MAG017", source_name, _find_line(text, r"hmac_audit_chain")))

    # MAG018: fallback_policy = safe_halt_or_escalate
    if not re.search(r'^\s*fallback_policy\s*[:=]\s*["\']?safe_halt_or_escalate["\']?\b', text, re.I | re.M):
        findings.append(_make_finding("MAG018", source_name, _find_line(text, r"fallback_policy")))

    findings.sort(key=lambda f: (f.rule_id, f.line))
    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    """Compute 0-100 readiness scorecard, A-F grade, and CI release gate status."""
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalty = 0
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 5)
    score = max(0, 100 - penalty)
    if score >= 95 and by_sev["CRITICAL"] == 0 and by_sev["HIGH"] == 0:
        grade = "A"
    elif score >= 85 and by_sev["CRITICAL"] == 0:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    release_blocked = (by_sev["CRITICAL"] > 0) or (by_sev["HIGH"] > 0)
    return {
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "by_severity": by_sev,
        "release_blocked": release_blocked,
    }


def export_sarif_210(findings: list[AuditFinding], source_name: str = "agent_orchestrator.toml") -> dict[str, Any]:
    """Export findings to OASIS SARIF 2.1.0 JSON structure."""
    rules_arr = []
    for rid in sorted(RULE_CATALOG.keys()):
        meta = RULE_CATALOG[rid]
        rules_arr.append(
            {
                "id": rid,
                "name": meta["name"],
                "shortDescription": {"text": meta["short"]},
                "help": {"text": meta["remediation"]},
                "properties": {"severity": meta["severity"], "cwe": meta["cwe"]},
            }
        )
    results_arr = []
    for f in findings:
        results_arr.append(
            {
                "ruleId": f.rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.source or source_name},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "properties": {"severity": f.severity, "cwe": f.cwe, "remediation": f.remediation},
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "rules": rules_arr,
                    }
                },
                "results": results_arr,
            }
        ],
    }


if __name__ == "__main__":
    baseline = hardened_reference_config()
    fnd = audit_multiagent_config(baseline)
    print(json.dumps({"scorecard": compute_readiness_score(fnd), "sarif_rules": len(export_sarif_210(fnd)["runs"][0]["tool"]["driver"]["rules"])}, indent=2))
