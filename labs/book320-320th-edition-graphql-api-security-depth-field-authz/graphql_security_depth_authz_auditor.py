#!/usr/bin/env python3
"""
GraphQL API Security, Depth Limits & Field-Level AuthZ Auditor
Book 320 (320th Milestone Edition / Lab #113) — Laabe Studio Python 3.11+ Security Lab
18 Deterministic Audit Rules (GQL001-GQL018) + Native OASIS SARIF 2.1.0 Export.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple

RULE_CATALOG: Dict[str, Dict[str, Any]] = {
    "GQL001": {
        "title": "Disable GraphQL Introspection (__schema / __type) in Production",
        "severity": "high",
        "weight": 8,
        "cwe": "CWE-200",
        "frameworks": ["OWASP-API9", "SOC2-CC6.6", "ISO27001-A.8.26"],
        "remediation": "Set introspection_enabled=False in production environments.",
    },
    "GQL002": {
        "title": "Enforce Strict Query Depth Limit (max_depth <= 8)",
        "severity": "critical",
        "weight": 10,
        "cwe": "CWE-400",
        "frameworks": ["OWASP-API4", "SOC2-A1.2", "NIST-SC-5"],
        "remediation": "Configure parser/validation max_depth between 1 and 8.",
    },
    "GQL003": {
        "title": "Enforce Weighted Query Complexity Cost Budget (max_complexity <= 1000)",
        "severity": "critical",
        "weight": 10,
        "cwe": "CWE-400",
        "frameworks": ["OWASP-API4", "SOC2-A1.2", "ISO27001-A.8.6"],
        "remediation": "Enable static cost analysis with max_complexity <= 1000 and pagination multipliers.",
    },
    "GQL004": {
        "title": "Cap GraphQL Field Alias Amplification (max_aliases <= 15)",
        "severity": "high",
        "weight": 7,
        "cwe": "CWE-770",
        "frameworks": ["OWASP-API4", "NIST-SC-5"],
        "remediation": "Enforce max_aliases <= 15 to block brute-force login and resolver amplification via aliases.",
    },
    "GQL005": {
        "title": "Disable or Strictly Bound HTTP Query Batching (max_batch_size <= 5)",
        "severity": "high",
        "weight": 7,
        "cwe": "CWE-770",
        "frameworks": ["OWASP-API4", "SOC2-CC6.6"],
        "remediation": "Disable array query batching or enforce max_batch_size <= 5 with shared cost budget.",
    },
    "GQL006": {
        "title": "Require Allowlisted Persisted Queries (APQ/Strict SHA-256 Allowlist)",
        "severity": "high",
        "weight": 7,
        "cwe": "CWE-284",
        "frameworks": ["OWASP-API8", "SOC2-CC6.1", "NIST-CM-7"],
        "remediation": "Require persisted_queries_required=True with build-time SHA-256 operation allowlist.",
    },
    "GQL007": {
        "title": "Enforce Default-Deny Field-Level Authorization Directives",
        "severity": "critical",
        "weight": 12,
        "cwe": "CWE-862",
        "frameworks": ["OWASP-API5", "SOC2-CC6.3", "ISO27001-A.5.15"],
        "remediation": "Enable default_deny_field_authz=True and annotate sensitive types/fields with @auth/@requiresScope.",
    },
    "GQL008": {
        "title": "Enforce BOLA/IDOR Object-Level Tenant Ownership Validation",
        "severity": "critical",
        "weight": 12,
        "cwe": "CWE-639",
        "frameworks": ["OWASP-API1", "SOC2-CC6.3", "PCI-DSS-7.2"],
        "remediation": "Enforce object_ownership_check_enabled=True and tenant-scoped global ID resolution on every node.",
    },
    "GQL009": {
        "title": "Disable Schema Field Suggestions in Production Error Payloads",
        "severity": "medium",
        "weight": 4,
        "cwe": "CWE-209",
        "frameworks": ["OWASP-API9", "CIS-API-3.2"],
        "remediation": "Set field_suggestions_enabled=False so attackers cannot enumerate hidden fields via typos.",
    },
    "GQL010": {
        "title": "Mask Internal Stack Traces & Database Errors in GraphQL Responses",
        "severity": "high",
        "weight": 6,
        "cwe": "CWE-209",
        "frameworks": ["OWASP-API8", "SOC2-CC6.6", "PCI-DSS-6.5"],
        "remediation": "Set mask_internal_errors=True and strip extensions.exception.stacktrace before response serialization.",
    },
    "GQL011": {
        "title": "Enforce Directive Count, Token Count & Circular Fragment Limits",
        "severity": "high",
        "weight": 7,
        "cwe": "CWE-674",
        "frameworks": ["OWASP-API4", "NIST-SI-10"],
        "remediation": "Enforce max_directives <= 10, max_tokens <= 2000, and reject circular fragment spreads.",
    },
    "GQL012": {
        "title": "Enforce GraphQL CSRF Protections (No GET Mutations, JSON Content-Type)",
        "severity": "critical",
        "weight": 9,
        "cwe": "CWE-352",
        "frameworks": ["OWASP-API8", "SOC2-CC6.6"],
        "remediation": "Require disallow_mutations_over_get=True, require_content_type_json=True, and csrf_preflight_header=True.",
    },
    "GQL013": {
        "title": "Bound Relay/Offset Pagination Arguments (max_page_size <= 100)",
        "severity": "high",
        "weight": 6,
        "cwe": "CWE-770",
        "frameworks": ["OWASP-API4", "SOC2-A1.2"],
        "remediation": "Enforce max_page_size <= 100 and require explicit first/last limits on all list/connection fields.",
    },
    "GQL014": {
        "title": "Harden GraphQL WebSocket Subscriptions (Auth, Idle Timeout & Cap)",
        "severity": "high",
        "weight": 6,
        "cwe": "CWE-400",
        "frameworks": ["OWASP-API2", "OWASP-API4", "SOC2-CC6.1"],
        "remediation": "Authenticate connection_init, cap max_subscriptions_per_client <= 10, and enforce idle_timeout_seconds <= 300.",
    },
    "GQL015": {
        "title": "Bound GraphQL Upload Payloads & Block Unvalidated SSRF URL Fetch",
        "severity": "high",
        "weight": 6,
        "cwe": "CWE-918",
        "frameworks": ["OWASP-API7", "SOC2-CC6.6"],
        "remediation": "Cap max_upload_bytes <= 10485760 and require allowlisted egress for any URL-fetching resolver.",
    },
    "GQL016": {
        "title": "Zero Hardcoded JWT Signing Secrets or Bypass Tokens in Gateway Config",
        "severity": "critical",
        "weight": 10,
        "cwe": "CWE-798",
        "frameworks": ["SOC2-CC6.1", "PCI-DSS-3.5", "OWASP-API2"],
        "remediation": "Remove hardcoded JWT/API secrets and reference KMS/Vault secret paths exclusively.",
    },
    "GQL017": {
        "title": "Enforce Resolver Execution Timeout & DataLoader N+1 Protection",
        "severity": "medium",
        "weight": 4,
        "cwe": "CWE-400",
        "frameworks": ["OWASP-API4", "SOC2-A1.2"],
        "remediation": "Set resolver_timeout_ms <= 5000 and enable DataLoader batching across nested object resolvers.",
    },
    "GQL018": {
        "title": "Enforce Fail-Closed Gateway Mode & HMAC-SHA256 Audit Ledger",
        "severity": "high",
        "weight": 6,
        "cwe": "CWE-636",
        "frameworks": ["SOC2-CC7.2", "NIST-AU-9", "ISO27001-A.8.15"],
        "remediation": "Set fail_closed=True and enable tamper-evident HMAC-SHA256 GraphQL audit logging.",
    },
}

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("hardcoded_secret", re.compile(r"(?i)(jwt_secret|api_secret|signing_key|introspection_token)\s*[:=]\s*['\"]?[A-Za-z0-9/+=_-]{16,}['\"]?")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]


@dataclass(frozen=True)
class GraphQLAuditFinding:
    rule_id: str
    title: str
    severity: str
    message: str
    location: str
    cwe: str
    remediation: str
    frameworks: List[str]


@dataclass(frozen=True)
class GraphQLAuditReport:
    target: str
    score: int
    passed: bool
    fail_closed_triggered: bool
    rules_evaluated: int
    findings: List[GraphQLAuditFinding]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "score": self.score,
            "passed": self.passed,
            "fail_closed_triggered": self.fail_closed_triggered,
            "rules_evaluated": self.rules_evaluated,
            "finding_count": len(self.findings),
            "findings": [asdict(f) for f in self.findings],
        }


def _add(findings: List[GraphQLAuditFinding], rule_id: str, message: str, location: str) -> None:
    meta = RULE_CATALOG[rule_id]
    findings.append(
        GraphQLAuditFinding(
            rule_id=rule_id,
            title=meta["title"],
            severity=meta["severity"],
            message=message,
            location=location,
            cwe=meta["cwe"],
            remediation=meta["remediation"],
            frameworks=list(meta["frameworks"]),
        )
    )


def audit_graphql_gateway_config(
    config: Dict[str, Any],
    target: str = "graphql-gateway.json",
    min_score: int = 80,
) -> GraphQLAuditReport:
    findings: List[GraphQLAuditFinding] = []
    limits = config.get("query_limits", {})
    authz = config.get("authorization", {})
    errors = config.get("error_handling", {})
    http_sec = config.get("http_security", {})
    pagination = config.get("pagination", {})
    subs = config.get("subscriptions", {})
    uploads = config.get("uploads_and_ssrf", {})
    perf = config.get("execution", {})
    gov = config.get("governance", {})

    # GQL001
    if bool(config.get("introspection_enabled", True)):
        _add(findings, "GQL001", "Production GraphQL introspection is enabled.", "introspection_enabled")

    # GQL002
    max_depth = int(limits.get("max_depth", 0))
    if max_depth <= 0 or max_depth > 8:
        _add(findings, "GQL002", f"max_depth={max_depth} must be between 1 and 8.", "query_limits.max_depth")

    # GQL003
    max_complexity = int(limits.get("max_complexity", 0))
    if max_complexity <= 0 or max_complexity > 1000:
        _add(findings, "GQL003", f"max_complexity={max_complexity} must be between 1 and 1000.", "query_limits.max_complexity")

    # GQL004
    max_aliases = int(limits.get("max_aliases", 0))
    if max_aliases <= 0 or max_aliases > 15:
        _add(findings, "GQL004", f"max_aliases={max_aliases} must be between 1 and 15.", "query_limits.max_aliases")

    # GQL005
    batch_enabled = bool(limits.get("batching_enabled", True))
    max_batch = int(limits.get("max_batch_size", 100))
    if batch_enabled and (max_batch <= 0 or max_batch > 5):
        _add(findings, "GQL005", f"Batching enabled with unsafe max_batch_size={max_batch} (>5).", "query_limits.max_batch_size")

    # GQL006
    if not (bool(limits.get("persisted_queries_required", False)) and bool(limits.get("allowlist_sha256_enforced", False))):
        _add(findings, "GQL006", "Strict SHA-256 persisted query allowlist not enforced.", "query_limits.persisted_queries_required")

    # GQL007
    if not (bool(authz.get("default_deny_field_authz", False)) and bool(authz.get("schema_directives_validated", False))):
        _add(findings, "GQL007", "Default-deny field-level authorization directives not enforced.", "authorization")

    # GQL008
    if not (bool(authz.get("object_ownership_check_enabled", False)) and bool(authz.get("tenant_scoped_node_ids", False))):
        _add(findings, "GQL008", "BOLA/IDOR object ownership check or tenant-scoped node IDs disabled.", "authorization")

    # GQL009
    if bool(errors.get("field_suggestions_enabled", True)):
        _add(findings, "GQL009", "GraphQL field suggestions ('Did you mean...') enabled in production.", "error_handling.field_suggestions_enabled")

    # GQL010
    if not (bool(errors.get("mask_internal_errors", False)) and bool(errors.get("strip_stack_traces", False))):
        _add(findings, "GQL010", "Internal error masking or stack trace stripping disabled.", "error_handling")

    # GQL011
    max_dirs = int(limits.get("max_directives", 0))
    max_toks = int(limits.get("max_tokens", 0))
    reject_cyc = bool(limits.get("reject_circular_fragments", False))
    if not (1 <= max_dirs <= 10 and 1 <= max_toks <= 2000 and reject_cyc):
        _add(
            findings,
            "GQL011",
            f"Directive/token/fragment guards unsafe (max_directives={max_dirs}, max_tokens={max_toks}, reject_circular={reject_cyc}).",
            "query_limits",
        )

    # GQL012
    if not (
        bool(http_sec.get("disallow_mutations_over_get", False))
        and bool(http_sec.get("require_content_type_json", False))
        and bool(http_sec.get("csrf_preflight_header", False))
    ):
        _add(findings, "GQL012", "GraphQL CSRF controls incomplete (require no GET mutations, JSON content-type, CSRF header).", "http_security")

    # GQL013
    max_page = int(pagination.get("max_page_size", 0))
    req_limit = bool(pagination.get("require_explicit_limit", False))
    if max_page <= 0 or max_page > 100 or not req_limit:
        _add(findings, "GQL013", f"Pagination guard unsafe (max_page_size={max_page}, require_explicit_limit={req_limit}).", "pagination")

    # GQL014
    sub_auth = bool(subs.get("authenticate_connection_init", False))
    sub_cap = int(subs.get("max_subscriptions_per_client", 0))
    sub_idle = int(subs.get("idle_timeout_seconds", 9999))
    if not (sub_auth and 1 <= sub_cap <= 10 and 1 <= sub_idle <= 300):
        _add(
            findings,
            "GQL014",
            f"WebSocket subscription hardening incomplete (auth={sub_auth}, cap={sub_cap}, idle={sub_idle}s).",
            "subscriptions",
        )

    # GQL015
    max_up = int(uploads.get("max_upload_bytes", 999999999))
    ssrf_block = bool(uploads.get("block_private_ip_ssrf", False))
    if max_up <= 0 or max_up > 10_485_760 or not ssrf_block:
        _add(findings, "GQL015", f"Upload limit ({max_up} bytes) exceeds 10 MiB or SSRF private IP block disabled.", "uploads_and_ssrf")

    # GQL016
    raw_cfg = json.dumps(config, sort_keys=True)
    for pat_name, pat in SECRET_PATTERNS:
        if pat.search(raw_cfg):
            _add(findings, "GQL016", f"Hardcoded credential pattern '{pat_name}' found in gateway configuration.", "config")
            break

    # GQL017
    res_to = int(perf.get("resolver_timeout_ms", 0))
    dl_en = bool(perf.get("dataloader_batching_enabled", False))
    if not (1 <= res_to <= 5000 and dl_en):
        _add(findings, "GQL017", f"Resolver timeout ({res_to}ms) > 5000ms or DataLoader batching disabled.", "execution")

    # GQL018
    if not (bool(gov.get("fail_closed", False)) and bool(gov.get("hmac_audit_ledger_enabled", False))):
        _add(findings, "GQL018", "Gateway governance must enable fail_closed=True and hmac_audit_ledger_enabled=True.", "governance")

    triggered = {f.rule_id for f in findings}
    penalty = sum(RULE_CATALOG[r]["weight"] for r in triggered)
    score = max(0, 100 - penalty)
    has_crit = any(f.severity == "critical" for f in findings)
    fail_closed = has_crit or score < min_score

    return GraphQLAuditReport(
        target=target,
        score=score,
        passed=not fail_closed,
        fail_closed_triggered=fail_closed,
        rules_evaluated=len(RULE_CATALOG),
        findings=findings,
    )


def export_sarif_2_1_0(report: GraphQLAuditReport) -> Dict[str, Any]:
    lvl = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules = [
        {
            "id": rid,
            "name": rid,
            "shortDescription": {"text": m["title"]},
            "help": {"text": m["remediation"]},
            "defaultConfiguration": {"level": lvl.get(m["severity"], "warning")},
            "properties": {"cwe": m["cwe"], "severity": m["severity"], "frameworks": m["frameworks"]},
        }
        for rid, m in sorted(RULE_CATALOG.items())
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": lvl.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {"artifactLocation": {"uri": report.target}, "region": {"startLine": 1}},
                    "logicalLocations": [{"fullyQualifiedName": f.location}],
                }
            ],
            "properties": {"cwe": f.cwe, "remediation": f.remediation},
        }
        for f in report.findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaabeStudioGraphQLSecurityAuditor",
                        "version": "2027.1.0",
                        "informationUri": "https://github.com/himanny607-boop/laabe-studio-devsecops-book-labs",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "score": report.score,
                    "passed": report.passed,
                    "failClosedTriggered": report.fail_closed_triggered,
                    "rulesEvaluated": report.rules_evaluated,
                },
            }
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="GraphQL API Security, Depth Limits & Field-Level AuthZ Auditor (GQL001-GQL018)")
    parser.add_argument("config_file", help="Path to GraphQL gateway config JSON")
    parser.add_argument("--sarif", help="Optional SARIF 2.1.0 output file")
    parser.add_argument("--min-score", type=int, default=80)
    args = parser.parse_args(argv)
    with open(args.config_file, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    rep = audit_graphql_gateway_config(cfg, target=args.config_file, min_score=args.min_score)
    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as out:
            json.dump(export_sarif_2_1_0(rep), out, indent=2)
    print(json.dumps(rep.to_dict(), indent=2))
    return 0 if rep.passed else 1


if __name__ == "__main__":
    sys.exit(main())
