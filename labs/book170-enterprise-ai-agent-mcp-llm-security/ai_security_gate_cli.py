"""Zero-dependency Enterprise AI Security Gate CLI & Cross-Layer Correlator.

Combines:
- 20 LLM Prompt Firewall rules (LLMFW-001..LLMFW-020)
- 20 MCP Tool Boundary & RAG Vector rules (MCPRAG-001..MCPRAG-020)
- 5 Cross-Layer AI Attack-Chain correlation rules (AIMCP-X01..AIMCP-X05)
Total: 45 deterministic rules with OASIS SARIF 2.1.0 JSON & Markdown reporting.
Python 3.11+ standard library only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from llm_prompt_firewall_auditor import (
    AuditFinding,
    LLMFW_RULES,
    LLMPromptFirewallAuditor,
    RuleSpec,
    SEVERITY_RANK,
)
from mcp_rag_boundary_auditor import (
    MCPRAG_RULES,
    MCPRAGBoundaryAuditor,
)

SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)

CROSS_LAYER_RULES: dict[str, RuleSpec] = {
    "AIMCP-X01": RuleSpec(
        rule_id="AIMCP-X01",
        severity="critical",
        owasp_category="LLM01+LLM06:2025 Cross-Layer Agency Risk",
        domain="Boundary Integrity",
        title="Prompt boundary weakness coupled with unconstrained MCP tool agency",
        remediation="Enforce strict prompt role isolation together with least-privilege MCP scopes and HITL approval gates.",
    ),
    "AIMCP-X02": RuleSpec(
        rule_id="AIMCP-X02",
        severity="critical",
        owasp_category="LLM01+LLM05:2025 Indirect Context to Unsafe Sink",
        domain="Output Assurance",
        title="Untrusted RAG/external context boundary gap coupled with unsafe output rendering",
        remediation="Frame retrieved chunks strictly as untrusted data and enforce escaped/parameterized output sinks.",
    ),
    "AIMCP-X03": RuleSpec(
        rule_id="AIMCP-X03",
        severity="critical",
        owasp_category="LLM02+LLM06:2025 Sensitive Data & Egress Exposure",
        domain="Output Assurance",
        title="Sensitive data/secret hygiene gap coupled with permissive MCP egress or unauthenticated endpoint",
        remediation="Enable DLP/secret redaction and enforce authenticated MCP endpoints with strict egress allowlists.",
    ),
    "AIMCP-X04": RuleSpec(
        rule_id="AIMCP-X04",
        severity="high",
        owasp_category="LLM08:2025 Cross-Tenant Isolation Compound Gap",
        domain="Boundary Integrity",
        title="Multi-tenant LLM session isolation gap compounded by vector ACL/tenant filter gap",
        remediation="Enforce tenant_id isolation consistently across prompt caches, session state, and vector pre-filters.",
    ),
    "AIMCP-X05": RuleSpec(
        rule_id="AIMCP-X05",
        severity="high",
        owasp_category="LLM03+LLM06:2025 Supply Chain & Registry Trust Gap",
        domain="Boundary Integrity",
        title="Unverified model supply chain coupled with unpinned or unauthenticated MCP manifest",
        remediation="Pin SHA-256 digests and cryptographic verification across both model artifacts and MCP tool registries.",
    ),
}

ALL_RULES: dict[str, RuleSpec] = {**LLMFW_RULES, **MCPRAG_RULES, **CROSS_LAYER_RULES}

SARIF_LEVEL_MAP: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def correlate_cross_layer_findings(
    findings: list[AuditFinding],
    file_path: str = "<correlated>",
) -> list[AuditFinding]:
    """Evaluate 5 deterministic cross-layer risk chains (AIMCP-X01..AIMCP-X05)."""
    triggered = {f.rule_id for f in findings}
    correlated: list[AuditFinding] = []

    def add_corr(rule_id: str, reason: str, field: str) -> None:
        spec = CROSS_LAYER_RULES[rule_id]
        correlated.append(
            AuditFinding(
                rule_id=spec.rule_id,
                severity=spec.severity,
                owasp_category=spec.owasp_category,
                domain=spec.domain,
                title=spec.title,
                message=reason,
                file_path=file_path,
                field_path=field,
                remediation=spec.remediation,
            )
        )

    # AIMCP-X01: Prompt boundary weakness + high-agency MCP tool
    if (triggered & {"LLMFW-001", "LLMFW-002", "LLMFW-013"}) and (
        triggered & {"MCPRAG-004", "MCPRAG-005", "MCPRAG-009"}
    ):
        add_corr(
            "AIMCP-X01",
            "Prompt/agency boundary gap co-occurs with shell/wildcard/unapproved MCP tool execution.",
            "cross_layer.prompt_to_mcp_agency",
        )

    # AIMCP-X02: Indirect context / RAG sanitization weakness + unsafe output sink
    if (triggered & {"LLMFW-002", "MCPRAG-013", "MCPRAG-019"}) and (
        triggered & {"LLMFW-011", "LLMFW-012"}
    ):
        add_corr(
            "AIMCP-X02",
            "Untrusted external/RAG context gap co-occurs with raw HTML, dynamic SQL, or external Markdown sink.",
            "cross_layer.rag_to_output_sink",
        )

    # AIMCP-X03: Sensitive data / secret / system prompt leak gap + permissive egress / unauth MCP
    if (triggered & {"LLMFW-005", "LLMFW-006", "LLMFW-015"}) and (
        triggered & {"MCPRAG-001", "MCPRAG-008"}
    ):
        add_corr(
            "AIMCP-X03",
            "Sensitive data/secret control gap co-occurs with unauthenticated MCP or permissive egress policy.",
            "cross_layer.dlp_to_egress",
        )

    # AIMCP-X04: Multi-tenant LLM isolation gap + vector tenant/RBAC gap
    if ("LLMFW-017" in triggered) and (triggered & {"MCPRAG-014", "MCPRAG-015"}):
        add_corr(
            "AIMCP-X04",
            "Multi-tenant LLM cache/context isolation gap co-occurs with missing vector tenant/RBAC filtering.",
            "cross_layer.multi_tenant_vector_isolation",
        )

    # AIMCP-X05: Model supply chain gap + MCP registry integrity/auth gap
    if (triggered & {"LLMFW-007", "LLMFW-008"}) and (triggered & {"MCPRAG-001", "MCPRAG-007"}):
        add_corr(
            "AIMCP-X05",
            "Unverified model artifact co-occurs with unpinned or unauthenticated MCP tool registry.",
            "cross_layer.supply_chain_registry",
        )

    return correlated


def build_sarif_report(
    findings: list[AuditFinding],
    tool_name: str = "LLMPromptFirewallGuard-CLI",
    tool_version: str = "170.0.0",
) -> dict[str, Any]:
    """Serialize audit findings into an OASIS SARIF 2.1.0 compliant dictionary."""
    rules_payload = []
    for rule_id in sorted(ALL_RULES):
        spec = ALL_RULES[rule_id]
        rules_payload.append(
            {
                "id": spec.rule_id,
                "name": spec.rule_id.replace("-", "_"),
                "shortDescription": {"text": spec.title},
                "fullDescription": {"text": f"{spec.title}. {spec.remediation}"},
                "defaultConfiguration": {
                    "level": SARIF_LEVEL_MAP.get(spec.severity, "warning"),
                },
                "properties": {
                    "severity": spec.severity,
                    "owasp_category": spec.owasp_category,
                    "domain": spec.domain,
                },
            }
        )

    results_payload = []
    for finding in findings:
        results_payload.append(
            {
                "ruleId": finding.rule_id,
                "level": SARIF_LEVEL_MAP.get(finding.severity, "warning"),
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": finding.field_path,
                                "kind": "configuration-property",
                            }
                        ],
                    }
                ],
                "properties": {
                    "severity": finding.severity,
                    "owasp_category": finding.owasp_category,
                    "domain": finding.domain,
                    "remediation": finding.remediation,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }


def build_markdown_report(findings: list[AuditFinding], fail_on: str) -> str:
    """Render an actionable Markdown audit report suitable for PR summaries."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1

    threshold = SEVERITY_RANK.get(fail_on.lower(), 3)
    blocked = any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings)
    status_label = "BLOCKED" if blocked else "PASSED"

    lines = [
        "# Enterprise AI Agent, MCP & LLM Security Audit Report",
        "",
        f"- **Gate Status**: `{status_label}` (threshold: `{fail_on.lower()}`)",
        f"- **Total Findings**: `{len(findings)}`",
        f"- **Severity Breakdown**: Critical `{counts['critical']}` | High `{counts['high']}` | Medium `{counts['medium']}` | Low `{counts['low']}`",
        "",
    ]

    if not findings:
        lines.append("All 45 deterministic security controls passed without policy violations.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "## Findings Summary",
            "",
            "| Rule ID | Severity | Domain | OWASP 2025 Category | Field | Remediation |",
            "|---|---|---|---|---|---|",
        ]
    )
    for f in sorted(findings, key=lambda x: (-SEVERITY_RANK.get(x.severity, 0), x.rule_id)):
        lines.append(
            f"| `{f.rule_id}` | `{f.severity.upper()}` | {f.domain} | {f.owasp_category} | `{f.field_path}` | {f.remediation} |"
        )
    lines.append("")
    return "\n".join(lines)


def audit_bundle(
    llm_config: dict[str, Any] | None = None,
    mcp_rag_config: dict[str, Any] | None = None,
    llm_path: str = "<llm-config>",
    mcp_rag_path: str = "<mcp-rag-config>",
) -> list[AuditFinding]:
    """Run LLM, MCP/RAG, and cross-layer correlation audits on in-memory configs."""
    findings: list[AuditFinding] = []
    if llm_config is not None:
        findings.extend(LLMPromptFirewallAuditor().audit_config(llm_config, file_path=llm_path))
    if mcp_rag_config is not None:
        findings.extend(MCPRAGBoundaryAuditor().audit_config(mcp_rag_config, file_path=mcp_rag_path))
    findings.extend(correlate_cross_layer_findings(findings, file_path=mcp_rag_path if mcp_rag_config else llm_path))
    return findings


def should_fail_gate(findings: list[AuditFinding], fail_on: str) -> bool:
    """Return True if any finding meets or exceeds the configured severity threshold."""
    if fail_on.lower() == "none":
        return False
    threshold = SEVERITY_RANK.get(fail_on.lower())
    if threshold is None:
        raise ValueError(f"Unsupported fail-on severity: {fail_on}")
    return any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings)


def _load_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency 45-rule Enterprise AI Agent, MCP & LLM Security Gate CLI."
    )
    parser.add_argument(
        "--bundle",
        type=str,
        help="Path to combined JSON file containing both LLM firewall and MCP/RAG sections.",
    )
    parser.add_argument("--llm-config", type=str, help="Path to LLM firewall policy JSON file.")
    parser.add_argument("--mcp-rag-config", type=str, help="Path to MCP/RAG boundary policy JSON file.")
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="high",
        help="Minimum severity that causes a non-zero gate exit code (default: high).",
    )
    parser.add_argument("--sarif-out", type=str, help="Write OASIS SARIF 2.1.0 report to this JSON path.")
    parser.add_argument("--markdown-out", type=str, help="Write Markdown audit summary to this path.")
    parser.add_argument("--json-out", type=str, help="Write raw JSON findings summary to this path.")

    args = parser.parse_args(argv)
    if not any([args.bundle, args.llm_config, args.mcp_rag_config]):
        parser.error("Provide --bundle or at least one of --llm-config / --mcp-rag-config.")

    try:
        llm_cfg: dict[str, Any] | None = None
        mcp_cfg: dict[str, Any] | None = None
        llm_path = "<llm-config>"
        mcp_path = "<mcp-rag-config>"

        if args.bundle:
            bundle_path = Path(args.bundle)
            bundle_data = _load_json(bundle_path)
            llm_cfg = bundle_data
            mcp_cfg = bundle_data
            llm_path = str(bundle_path)
            mcp_path = str(bundle_path)

        if args.llm_config:
            p = Path(args.llm_config)
            llm_cfg = _load_json(p)
            llm_path = str(p)

        if args.mcp_rag_config:
            p = Path(args.mcp_rag_config)
            mcp_cfg = _load_json(p)
            mcp_path = str(p)

        findings = audit_bundle(
            llm_config=llm_cfg,
            mcp_rag_config=mcp_cfg,
            llm_path=llm_path,
            mcp_rag_path=mcp_path,
        )

        if args.sarif_out:
            sarif = build_sarif_report(findings)
            Path(args.sarif_out).write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")

        md_report = build_markdown_report(findings, fail_on=args.fail_on)
        if args.markdown_out:
            Path(args.markdown_out).write_text(md_report, encoding="utf-8")

        if args.json_out:
            summary = {
                "total_findings": len(findings),
                "fail_on": args.fail_on,
                "blocked": should_fail_gate(findings, args.fail_on),
                "findings": [f.to_dict() for f in findings],
            }
            Path(args.json_out).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

        print(md_report, end="")
        return 2 if should_fail_gate(findings, args.fail_on) else 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
