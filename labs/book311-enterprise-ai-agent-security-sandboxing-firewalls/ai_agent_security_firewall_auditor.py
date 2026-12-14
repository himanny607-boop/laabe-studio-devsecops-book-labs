#!/usr/bin/env python3
"""
Book311 Companion Lab (Lab #108) -- Module 1:
Enterprise AI Agent Security, Sandboxing, Tool Auth & Audit Firewall Static Auditor (AGF001-AGF018)
with Readiness Scorecard and OASIS SARIF 2.1.0 Exporter.
Zero third-party dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class AuditRule:
    rule_id: str
    title: str
    severity: str  # "error" | "warning"
    cwe: str
    owasp_llm: str
    remediation: str


@dataclass(frozen=True)
class AuditFinding:
    rule_id: str
    title: str
    severity: str
    line: int
    message: str
    cwe: str
    owasp_llm: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


RULES: dict[str, AuditRule] = {
    "AGF001": AuditRule(
        "AGF001",
        "Sandbox Isolation Tier Must Use MicroVM or Hardened Kernel Boundary",
        "error",
        "CWE-265",
        "LLM06:2025",
        'Set sandbox_runtime = "microvm" or "gvisor" or "kata"; never execute agent tools on host_process or plain docker.',
    ),
    "AGF002": AuditRule(
        "AGF002",
        "Read-Only Root Filesystem Required Inside Agent Sandbox",
        "error",
        "CWE-732",
        "LLM06:2025",
        "Set read_only_rootfs = true and mount only a bounded ephemeral /tmp tmpfs volume.",
    ),
    "AGF003": AuditRule(
        "AGF003",
        "Drop ALL Linux Capabilities and Enforce Non-Root High UID",
        "error",
        "CWE-250",
        "LLM06:2025",
        "Set drop_all_capabilities = true and run_as_uid >= 10000 (recommended 65532) with allow_privilege_escalation = false.",
    ),
    "AGF004": AuditRule(
        "AGF004",
        "Disallow Host Network, Host PID, Docker Socket, or Host Filesystem Mounts",
        "error",
        "CWE-269",
        "LLM06:2025",
        "Set host_network = false, host_pid = false, mount_docker_sock = false, and host_path_mounts = false.",
    ),
    "AGF005": AuditRule(
        "AGF005",
        "Zero Hardcoded LLM, Cloud, or Tool API Secrets in Agent Config",
        "error",
        "CWE-798",
        "LLM02:2025",
        "Remove literal API keys/tokens (sk-*, ghp_*, AKIA*, Bearer) and use vault:// or kms:// secret references.",
    ),
    "AGF006": AuditRule(
        "AGF006",
        "Mandatory SHA-256 Tool Manifest Pinning (Anti-Rug-Pull Lock)",
        "error",
        "CWE-354",
        "LLM03:2025",
        "Set tool_manifest_sha256_pinning = true and enforce exact digest matching before loading tool schemas.",
    ),
    "AGF007": AuditRule(
        "AGF007",
        "Explicit Tool Allowlist and Strict JSON Schema Validation Required",
        "error",
        "CWE-20",
        "LLM06:2025",
        "Set tool_allowlist_enforced = true and strict_tool_schema_validation = true; ban wildcard '*' tool permissions.",
    ),
    "AGF008": AuditRule(
        "AGF008",
        "Short-Lived Scoped Capability Tokens Required for Tool Authorization",
        "error",
        "CWE-287",
        "LLM06:2025",
        "Set capability_token_required = true and capability_token_ttl_seconds <= 300 with tenant and agent binding.",
    ),
    "AGF009": AuditRule(
        "AGF009",
        "Signed Dual-Key Human-in-the-Loop (HITL) Gate for Destructive Tools",
        "error",
        "CWE-862",
        "LLM06:2025",
        "Set hitl_required_for_mutating_tools = true and hitl_signed_approval_tokens = true for DELETE/EXEC/TRANSFER operations.",
    ),
    "AGF010": AuditRule(
        "AGF010",
        "Block Cloud IMDS (169.254.169.254) and Private RFC 1918 SSRF Egress",
        "error",
        "CWE-918",
        "LLM06:2025",
        "Set egress_default_deny = true, block_cloud_imds = true, and block_private_cidr_ssrf = true.",
    ),
    "AGF011": AuditRule(
        "AGF011",
        "Ingress Prompt-Injection, BiDi & Invisible-Unicode Quarantine Required",
        "error",
        "CWE-74",
        "LLM01:2025",
        "Set prompt_injection_firewall = true and strip_invisible_bidi_unicode = true on all user and tool inputs.",
    ),
    "AGF012": AuditRule(
        "AGF012",
        "Data-Envelope Isolation for Untrusted Tool & RAG Outputs",
        "warning",
        "CWE-116",
        "LLM01:2025",
        "Set untrusted_tool_output_quarantine = true to wrap external text in nonce-delimited data envelopes.",
    ),
    "AGF013": AuditRule(
        "AGF013",
        "Egress PII, Credential & Markdown-Image Exfiltration Firewall",
        "error",
        "CWE-200",
        "LLM02:2025",
        "Set egress_pii_secret_redaction = true and block_markdown_image_exfil = true.",
    ),
    "AGF014": AuditRule(
        "AGF014",
        "System Prompt Canary Token Leakage Detection Enabled",
        "warning",
        "CWE-200",
        "LLM07:2025",
        "Set canary_exfil_detection = true to detect verbatim or encoded system-prompt canary leaks.",
    ),
    "AGF015": AuditRule(
        "AGF015",
        "Multi-Tenant Memory & RAG Namespace Isolation Enforced",
        "error",
        "CWE-639",
        "LLM02:2025",
        "Set tenant_memory_isolation = true and enforce tenant_id ACL filtering before vector or state retrieval.",
    ),
    "AGF016": AuditRule(
        "AGF016",
        "Bounded Execution: Max Turns, Tool Timeout, Wall Deadline & USD Cap",
        "warning",
        "CWE-400",
        "LLM10:2025",
        "Set max_agent_turns <= 25, tool_timeout_seconds <= 30, and max_session_usd_cap <= 10.0.",
    ),
    "AGF017": AuditRule(
        "AGF017",
        "Fail-Closed Firewall & Sandbox Circuit Breaker Mode Required",
        "error",
        "CWE-636",
        "LLM06:2025",
        'Set firewall_fail_mode = "closed"; never allow tool calls to proceed when policy engines error or time out.',
    ),
    "AGF018": AuditRule(
        "AGF018",
        "Tamper-Evident HMAC-SHA256 Hash-Chained Audit Ledger Required",
        "warning",
        "CWE-778",
        "LLM06:2025",
        "Set hmac_audit_ledger_enabled = true and retain signed agent decision chains for SOC 2 / EU AI Act review.",
    ),
}

SECRET_PATTERNS = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{20,}\b"),
    re.compile(r'api_key\s*=\s*"(?!vault://|kms://|env://)[^"]{12,}"'),
]


def hardened_reference_config() -> str:
    return """# Enterprise AI Agent Security Firewall Reference Configuration (2027)
[sandbox]
sandbox_runtime = "microvm"
read_only_rootfs = true
drop_all_capabilities = true
run_as_uid = 65532
allow_privilege_escalation = false
host_network = false
host_pid = false
mount_docker_sock = false
host_path_mounts = false
ephemeral_tmpfs_mb = 64

[secrets]
llm_api_key = "vault://ai-prod/llm-gateway"
audit_hmac_key = "kms://ai-prod/agent-audit-hmac"

[tool_auth]
tool_manifest_sha256_pinning = true
tool_allowlist_enforced = true
strict_tool_schema_validation = true
allowed_tools = ["search_docs", "query_metrics", "create_ticket"]
capability_token_required = true
capability_token_ttl_seconds = 180
hitl_required_for_mutating_tools = true
hitl_signed_approval_tokens = true

[network_egress]
egress_default_deny = true
block_cloud_imds = true
block_private_cidr_ssrf = true
allowed_egress_domains = ["api.internal.example", "docs.internal.example"]

[firewalls]
prompt_injection_firewall = true
strip_invisible_bidi_unicode = true
untrusted_tool_output_quarantine = true
egress_pii_secret_redaction = true
block_markdown_image_exfil = true
canary_exfil_detection = true
tenant_memory_isolation = true
firewall_fail_mode = "closed"

[limits_and_audit]
max_agent_turns = 16
tool_timeout_seconds = 15
max_session_usd_cap = 2.50
hmac_audit_ledger_enabled = true
"""


def _parse_kv(config_text: str) -> tuple[dict[str, tuple[str, int]], list[str]]:
    kv: dict[str, tuple[str, int]] = {}
    lines = config_text.splitlines()
    for idx, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("["):
            continue
        if "=" in stripped:
            k, v = stripped.split("=", 1)
            key = k.strip().lower()
            val = v.split("#", 1)[0].strip()
            kv[key] = (val, idx)
    return kv, lines


def _as_bool(kv: dict[str, tuple[str, int]], key: str) -> tuple[bool | None, int]:
    if key not in kv:
        return None, 1
    raw, ln = kv[key]
    low = raw.strip().strip('"').strip("'").lower()
    if low == "true":
        return True, ln
    if low == "false":
        return False, ln
    return None, ln


def _as_str(kv: dict[str, tuple[str, int]], key: str) -> tuple[str, int]:
    if key not in kv:
        return "", 1
    raw, ln = kv[key]
    return raw.strip().strip('"').strip("'"), ln


def _as_float(kv: dict[str, tuple[str, int]], key: str) -> tuple[float | None, int]:
    if key not in kv:
        return None, 1
    raw, ln = kv[key]
    try:
        return float(raw.strip().strip('"').strip("'")), ln
    except ValueError:
        return None, ln


def _add(findings: list[AuditFinding], rule_id: str, line: int, message: str) -> None:
    r = RULES[rule_id]
    findings.append(
        AuditFinding(
            rule_id=r.rule_id,
            title=r.title,
            severity=r.severity,
            line=max(1, line),
            message=message,
            cwe=r.cwe,
            owasp_llm=r.owasp_llm,
            remediation=r.remediation,
        )
    )


def audit_agent_security_config(config_text: str, source_name: str = "agent_firewall.toml") -> list[AuditFinding]:
    _ = source_name
    kv, lines = _parse_kv(config_text)
    findings: list[AuditFinding] = []

    # AGF001: Sandbox isolation tier
    rt, ln = _as_str(kv, "sandbox_runtime")
    if rt.lower() not in {"microvm", "firecracker", "gvisor", "kata"}:
        _add(findings, "AGF001", ln, f"Weak or missing sandbox_runtime={rt!r}; must be microvm/firecracker/gvisor/kata.")

    # AGF002: Read-only rootfs
    ro, ln = _as_bool(kv, "read_only_rootfs")
    if ro is not True:
        _add(findings, "AGF002", ln, "Agent sandbox root filesystem is not read-only (read_only_rootfs must be true).")

    # AGF003: Capabilities & non-root UID
    drop_caps, ln_c = _as_bool(kv, "drop_all_capabilities")
    uid, ln_u = _as_float(kv, "run_as_uid")
    priv_esc, ln_p = _as_bool(kv, "allow_privilege_escalation")
    if drop_caps is not True or uid is None or uid < 10000 or priv_esc is not False:
        _add(
            findings,
            "AGF003",
            ln_c if drop_caps is not True else (ln_u if uid is None or uid < 10000 else ln_p),
            f"Sandbox privilege hardening failed (drop_all_capabilities={drop_caps}, run_as_uid={uid}, allow_privilege_escalation={priv_esc}).",
        )

    # AGF004: Disallow host namespaces / docker sock / host mounts
    host_checks = [
        ("host_network", _as_bool(kv, "host_network")),
        ("host_pid", _as_bool(kv, "host_pid")),
        ("mount_docker_sock", _as_bool(kv, "mount_docker_sock")),
        ("host_path_mounts", _as_bool(kv, "host_path_mounts")),
    ]
    bad_host = [(k, ln_h) for k, (v, ln_h) in host_checks if v is not False]
    if bad_host:
        _add(findings, "AGF004", bad_host[0][1], f"Host escape vector enabled or unconfigured: {', '.join(k for k, _ in bad_host)}.")

    # AGF005: Hardcoded secrets
    secret_hit = None
    for idx, line in enumerate(lines, 1):
        if line.strip().startswith("#"):
            continue
        for pat in SECRET_PATTERNS:
            if pat.search(line):
                secret_hit = idx
                break
        if secret_hit:
            break
    if secret_hit:
        _add(findings, "AGF005", secret_hit, "Hardcoded credential or unreferenced literal API key detected in agent configuration.")

    # AGF006: SHA-256 tool manifest pinning
    pin, ln = _as_bool(kv, "tool_manifest_sha256_pinning")
    if pin is not True:
        _add(findings, "AGF006", ln, "Tool manifest SHA-256 pinning is disabled; susceptible to MCP/tool rug-pull attacks.")

    # AGF007: Allowlist + strict schema + no wildcard
    allow_en, ln_a = _as_bool(kv, "tool_allowlist_enforced")
    strict_sc, ln_s = _as_bool(kv, "strict_tool_schema_validation")
    tools_val, ln_t = _as_str(kv, "allowed_tools")
    if allow_en is not True or strict_sc is not True or "*" in tools_val or not tools_val:
        _add(
            findings,
            "AGF007",
            ln_a if allow_en is not True else (ln_s if strict_sc is not True else ln_t),
            "Explicit non-wildcard tool allowlist and strict JSON schema validation must both be enabled.",
        )

    # AGF008: Short-lived capability tokens
    cap_req, ln_cr = _as_bool(kv, "capability_token_required")
    cap_ttl, ln_ct = _as_float(kv, "capability_token_ttl_seconds")
    if cap_req is not True or cap_ttl is None or cap_ttl <= 0 or cap_ttl > 300:
        _add(
            findings,
            "AGF008",
            ln_cr if cap_req is not True else ln_ct,
            f"Capability token policy weak (required={cap_req}, ttl={cap_ttl}); require signed tokens with TTL <= 300s.",
        )

    # AGF009: Signed HITL for mutating tools
    hitl_m, ln_hm = _as_bool(kv, "hitl_required_for_mutating_tools")
    hitl_s, ln_hs = _as_bool(kv, "hitl_signed_approval_tokens")
    if hitl_m is not True or hitl_s is not True:
        _add(
            findings,
            "AGF009",
            ln_hm if hitl_m is not True else ln_hs,
            "Destructive/mutating tools lack mandatory cryptographically signed human-in-the-loop (HITL) approval.",
        )

    # AGF010: IMDS + RFC1918 SSRF + default-deny egress
    eg_dd, ln_e1 = _as_bool(kv, "egress_default_deny")
    imds, ln_e2 = _as_bool(kv, "block_cloud_imds")
    rfc1918, ln_e3 = _as_bool(kv, "block_private_cidr_ssrf")
    if eg_dd is not True or imds is not True or rfc1918 is not True:
        bad_ln = ln_e1 if eg_dd is not True else (ln_e2 if imds is not True else ln_e3)
        _add(findings, "AGF010", bad_ln, "Egress SSRF firewall incomplete; must enforce default-deny, cloud IMDS block, and RFC 1918 block.")

    # AGF011: Prompt injection & BiDi/invisible unicode stripping
    pifw, ln_p1 = _as_bool(kv, "prompt_injection_firewall")
    bidi, ln_p2 = _as_bool(kv, "strip_invisible_bidi_unicode")
    if pifw is not True or bidi is not True:
        _add(findings, "AGF011", ln_p1 if pifw is not True else ln_p2, "Ingress prompt-injection firewall or BiDi/zero-width Unicode stripping is disabled.")

    # AGF012: Untrusted tool output quarantine
    quar, ln = _as_bool(kv, "untrusted_tool_output_quarantine")
    if quar is not True:
        _add(findings, "AGF012", ln, "Untrusted external tool and RAG outputs are not quarantined inside nonce data envelopes.")

    # AGF013: Egress PII/secret redaction & markdown image exfil block
    pii, ln_r1 = _as_bool(kv, "egress_pii_secret_redaction")
    mdimg, ln_r2 = _as_bool(kv, "block_markdown_image_exfil")
    if pii is not True or mdimg is not True:
        _add(findings, "AGF013", ln_r1 if pii is not True else ln_r2, "Egress PII/secret redaction or markdown-image exfiltration blocking is disabled.")

    # AGF014: Canary exfil detection
    can, ln = _as_bool(kv, "canary_exfil_detection")
    if can is not True:
        _add(findings, "AGF014", ln, "System-prompt canary exfiltration detection is disabled.")

    # AGF015: Multi-tenant memory isolation
    tiso, ln = _as_bool(kv, "tenant_memory_isolation")
    if tiso is not True:
        _add(findings, "AGF015", ln, "Multi-tenant agent memory and RAG namespace isolation is not enforced.")

    # AGF016: Bounded execution limits
    turns, ln_t1 = _as_float(kv, "max_agent_turns")
    tout, ln_t2 = _as_float(kv, "tool_timeout_seconds")
    usd, ln_t3 = _as_float(kv, "max_session_usd_cap")
    if (
        turns is None or turns <= 0 or turns > 25
        or tout is None or tout <= 0 or tout > 30
        or usd is None or usd <= 0 or usd > 10.0
    ):
        bad_ln = ln_t1 if (turns is None or turns <= 0 or turns > 25) else (ln_t2 if (tout is None or tout <= 0 or tout > 30) else ln_t3)
        _add(findings, "AGF016", bad_ln, f"Execution limits unbounded (turns={turns}, timeout={tout}s, usd_cap={usd}).")

    # AGF017: Fail-closed firewall
    fm, ln = _as_str(kv, "firewall_fail_mode")
    if fm.lower() != "closed":
        _add(findings, "AGF017", ln, f"firewall_fail_mode={fm!r}; must be 'closed' so errors never bypass tool authorization.")

    # AGF018: HMAC audit ledger
    hmac_l, ln = _as_bool(kv, "hmac_audit_ledger_enabled")
    if hmac_l is not True:
        _add(findings, "AGF018", ln, "Tamper-evident HMAC-SHA256 audit ledger is not enabled.")

    return findings


def compute_readiness_score(findings: list[AuditFinding]) -> dict[str, Any]:
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    score = max(0, 100 - errors * 10 - warnings * 4)
    if errors == 0 and score >= 92:
        grade = "A"
    elif errors <= 1 and score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"
    return {
        "score": score,
        "grade": grade,
        "total_findings": len(findings),
        "errors": errors,
        "warnings": warnings,
        "release_blocked": errors > 0,
        "rules_checked": len(RULES),
    }


def export_sarif_210(findings: list[AuditFinding], artifact_uri: str = "agent_firewall.toml") -> dict[str, Any]:
    rules_meta = []
    for r in RULES.values():
        rules_meta.append(
            {
                "id": r.rule_id,
                "name": r.rule_id,
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.remediation},
                "defaultConfiguration": {"level": "error" if r.severity == "error" else "warning"},
                "properties": {"cwe": r.cwe, "owasp_llm": r.owasp_llm},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": "error" if f.severity == "error" else "warning",
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "properties": {"cwe": f.cwe, "owasp_llm": f.owasp_llm, "remediation": f.remediation},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeStudioEnterpriseAgentFirewallAuditor",
                        "version": "2027.1.0",
                        "informationUri": "https://laabe-studio.pages.dev/",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }


if __name__ == "__main__":
    ref = hardened_reference_config()
    fs = audit_agent_security_config(ref)
    print(json.dumps({"scorecard": compute_readiness_score(fs), "sarif_version": export_sarif_210(fs)["version"]}, indent=2))
