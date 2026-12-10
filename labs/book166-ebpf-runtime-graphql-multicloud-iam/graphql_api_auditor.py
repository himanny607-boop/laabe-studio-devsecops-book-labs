#!/usr/bin/env python3
"""
Book166 Pillar 2 Auditor — GraphQL API Security, Federation v2 & Query Cost Governance.
Companion Tool: LS-89 (GraphQLAPIGuard Pro) / tool_174.
Rules: GQL-001 through GQL-020 (20 deterministic zero-dependency security rules).
Python 3.11+ standard library only. Never emits bytecode when run with python3 -B.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

TOOL_ID = "tool_174"
SKU_ID = "LS-89"
PRODUCT_NAME = "GraphQLAPIGuard Pro"
PILLAR = "GraphQL API Security & Federation v2"
VERSION = "1.0.0"

RULE_METADATA: dict[str, dict[str, str]] = {
    "GQL-001": {
        "title": "GraphQL Introspection Enabled in Production",
        "severity": "CRITICAL",
        "cwe": "CWE-200",
        "remediation": "Set introspection: false in production gateways and distribute schemas out-of-band via a schema registry.",
    },
    "GQL-002": {
        "title": "Missing or Excessive Query Depth Limit (maxDepth > 10)",
        "severity": "CRITICAL",
        "cwe": "CWE-400",
        "remediation": "Enforce deterministic query depth limiting with maxDepth <= 10 at the GraphQL router/gateway.",
    },
    "GQL-003": {
        "title": "Missing or Excessive Query Complexity / Cost Budget (maxComplexity > 1000)",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "remediation": "Enable static query cost analysis with maxComplexity <= 1000 and annotate expensive list/resolver fields with @cost.",
    },
    "GQL-004": {
        "title": "Unbounded Field Alias Overloading (maxAliases Missing or > 15)",
        "severity": "HIGH",
        "cwe": "CWE-770",
        "remediation": "Cap aliases per operation (maxAliases <= 15) to block single-request OTP brute forcing and resolver amplification.",
    },
    "GQL-005": {
        "title": "Unbounded Query Batching Permitted",
        "severity": "HIGH",
        "cwe": "CWE-770",
        "remediation": "Disable array batching (allowBatching: false) or strictly enforce maxBatchSize <= 10 with per-operation rate counting.",
    },
    "GQL-006": {
        "title": "Privileged Mutation or Sensitive Field Missing @auth / @requiresScopes Directive",
        "severity": "CRITICAL",
        "cwe": "CWE-862",
        "remediation": "Protect all privileged mutations and sensitive fields with declarative @auth, @authenticated, @requiresScopes, or @policy directives.",
    },
    "GQL-007": {
        "title": "Direct Object Reference (IDOR) Field Lacking Ownership Authorization",
        "severity": "HIGH",
        "cwe": "CWE-639",
        "remediation": "Attach object-level @auth / @owner / @policy guards to all ID-keyed object queries and verify tenant/subject ownership in resolvers.",
    },
    "GQL-008": {
        "title": "Persisted Queries / Trusted Document Safelist Not Enforced",
        "severity": "HIGH",
        "cwe": "CWE-284",
        "remediation": "Enforce persistedQueries.safelistOnly: true (Trusted Documents) in production so arbitrary ad-hoc GraphQL operations are rejected.",
    },
    "GQL-009": {
        "title": "Mutations Allowed Over HTTP GET or CSRF Prevention Disabled",
        "severity": "HIGH",
        "cwe": "CWE-352",
        "remediation": "Set allowGetMutations: false and csrfPrevention: true (requiring non-simple Content-Type or Apollo-Require-Preflight header).",
    },
    "GQL-010": {
        "title": "Stack Traces, Debug Mode, or Field Suggestions Exposed",
        "severity": "HIGH",
        "cwe": "CWE-209",
        "remediation": "Disable debug mode, mask internal resolver errors, set includeStacktraceInErrorResponses: false, and disable fieldSuggestions.",
    },
    "GQL-011": {
        "title": "Federation v2 Unsafe @shareable / @override or Unauthenticated Subgraph Transport",
        "severity": "HIGH",
        "cwe": "CWE-863",
        "remediation": "Avoid @shareable on sensitive fields, guard @override transitions, enforce mTLS/HTTPS subgraph URLs, and enable subgraphAuth.",
    },
    "GQL-012": {
        "title": "GraphQL Subscriptions Over Cleartext ws:// or Unauthenticated connection_init",
        "severity": "CRITICAL",
        "cwe": "CWE-319",
        "remediation": "Require wss:// TLS transport for subscriptions and authenticate tokens during connection_init with periodic re-validation.",
    },
    "GQL-013": {
        "title": "Unbounded List Field Without Pagination Limit Arguments",
        "severity": "MEDIUM",
        "cwe": "CWE-770",
        "remediation": "Require first/limit/after pagination arguments or Relay Connection wrappers on every list-returning query field.",
    },
    "GQL-014": {
        "title": "Cyclic Object Graph in Schema Without Cycle/Depth Guard",
        "severity": "HIGH",
        "cwe": "CWE-674",
        "remediation": "Break unnecessary bidirectional references or enforce strict cycle/depth guards (@maxDepth / router depth limits) on cyclic types.",
    },
    "GQL-015": {
        "title": "Wildcard CORS Origin (*) Configured on GraphQL Endpoint",
        "severity": "HIGH",
        "cwe": "CWE-942",
        "remediation": "Replace wildcard '*' CORS origins with an explicit HTTPS allowlist and never combine wildcard origin with credentials: true.",
    },
    "GQL-016": {
        "title": "Missing Directive or Parser Token Limits (maxDirectives / maxTokens)",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "remediation": "Configure maxDirectives <= 50 and maxTokens <= 2000 to defend against directive-overloading and AST parser exhaustion.",
    },
    "GQL-017": {
        "title": "Unrestricted Custom JSON / Any / Upload Scalar Without Validation Policy",
        "severity": "HIGH",
        "cwe": "CWE-20",
        "remediation": "Replace untyped JSON/Any scalars with strict input types and apply explicit size/MIME validation policies if Upload is required.",
    },
    "GQL-018": {
        "title": "GraphQL Cost-Aware Rate Limiting Disabled or Missing",
        "severity": "MEDIUM",
        "cwe": "CWE-770",
        "remediation": "Enable cost-based and per-operation rate limiting at the GraphQL gateway (rateLimit.enabled: true).",
    },
    "GQL-019": {
        "title": "GraphQL Playground / GraphiQL / Sandbox Exposed in Production",
        "severity": "HIGH",
        "cwe": "CWE-489",
        "remediation": "Disable interactive Playground, GraphiQL, and Sandbox landing pages in production deployments.",
    },
    "GQL-020": {
        "title": "Missing or Excessive GraphQL Request Execution Timeout (> 30000ms)",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "remediation": "Set requestTimeoutMs <= 30000 (recommended 5000–15000ms) to bound resolver execution and prevent worker pool exhaustion.",
    },
}

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

SENSITIVE_MUTATION_RE = re.compile(
    r"^\s*(?:delete|remove|update|grant|revoke|transfer|admin|reset|rotate|createApiKey|impersonate|promote)[A-Za-z0-9_]*\s*(?:\([^)]*\))?\s*:",
    re.I,
)
SENSITIVE_FIELD_RE = re.compile(
    r"^\s*(?:ssn|passwordHash|secretKey|apiKey|privateKey|creditCard|billingSecret|auditLogs|internalNotes)\s*(?:\([^)]*\))?\s*:",
    re.I,
)
IDOR_FIELD_RE = re.compile(
    r"^\s*(?:user|account|order|invoice|payment|document|profile|tenant|node)\s*\(\s*id\s*:\s*ID!?\s*\)\s*:",
    re.I,
)
AUTH_DIRECTIVE_RE = re.compile(r"@(?:auth|authenticated|requiresScopes|policy|owner|hasRole|authorize)\b", re.I)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    pillar: str
    tool_id: str
    sku_id: str
    severity: str
    title: str
    message: str
    file_path: str
    line: int
    cwe: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _find_line(text: str, pattern: str, flags: int = re.IGNORECASE) -> int:
    for idx, line in enumerate(text.splitlines(), start=1):
        if re.search(pattern, line, flags):
            return idx
    return 1


def _make_finding(rule_id: str, message: str, file_path: str, line: int, evidence: str = "") -> Finding:
    meta = RULE_METADATA[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR,
        tool_id=TOOL_ID,
        sku_id=SKU_ID,
        severity=meta["severity"],
        title=meta["title"],
        message=message,
        file_path=file_path,
        line=max(1, line),
        cwe=meta["cwe"],
        remediation=meta["remediation"],
        evidence=evidence[:240],
    )


def _audit_gateway_json(cfg: dict[str, Any], raw: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()

    def add(rule_id: str, msg: str, pat: str, ev: str = "") -> None:
        if rule_id not in seen:
            seen.add(rule_id)
            findings.append(_make_finding(rule_id, msg, file_path, _find_line(raw, pat), ev))

    env = str(cfg.get("environment", "production")).lower()
    is_prod = env in {"prod", "production", "staging", ""}

    # GQL-001: Introspection
    if is_prod and cfg.get("introspection") is True:
        add("GQL-001", "Production GraphQL gateway enables introspection.", r"introspection", "introspection=true")

    # GQL-002: Query depth
    limits = cfg.get("limits", cfg)
    max_depth = limits.get("maxDepth", cfg.get("maxDepth"))
    if max_depth is None or (isinstance(max_depth, (int, float)) and (max_depth <= 0 or max_depth > 10)):
        add("GQL-002", f"Query depth limit missing or excessive (maxDepth={max_depth}, required <= 10).", r"maxDepth|limits", f"maxDepth={max_depth}")

    # GQL-003: Complexity
    max_comp = limits.get("maxComplexity", cfg.get("maxComplexity", cfg.get("maxCost")))
    if max_comp is None or (isinstance(max_comp, (int, float)) and (max_comp <= 0 or max_comp > 1000)):
        add("GQL-003", f"Query complexity budget missing or excessive (maxComplexity={max_comp}, required <= 1000).", r"maxComplexity|maxCost|limits", f"maxComplexity={max_comp}")

    # GQL-004: Aliases
    max_aliases = limits.get("maxAliases", cfg.get("maxAliases"))
    if max_aliases is None or (isinstance(max_aliases, (int, float)) and (max_aliases <= 0 or max_aliases > 15)):
        add("GQL-004", f"Alias limit missing or excessive (maxAliases={max_aliases}, required <= 15).", r"maxAliases|limits", f"maxAliases={max_aliases}")

    # GQL-005: Batching
    if cfg.get("allowBatching") is True:
        max_batch = cfg.get("maxBatchSize", limits.get("maxBatchSize"))
        if max_batch is None or (isinstance(max_batch, (int, float)) and (max_batch <= 0 or max_batch > 10)):
            add("GQL-005", f"Query batching enabled without safe maxBatchSize <= 10 (got {max_batch}).", r"allowBatching|maxBatchSize", f"maxBatchSize={max_batch}")

    # GQL-008: Persisted queries
    pq = cfg.get("persistedQueries", {})
    if isinstance(pq, dict):
        if pq.get("safelistOnly") is not True and pq.get("trustedDocumentsOnly") is not True:
            add("GQL-008", "Persisted queries / Trusted Documents safelistOnly is not enforced.", r"persistedQueries|safelistOnly", str(pq))
    elif pq is not True:
        add("GQL-008", "Persisted query safelist configuration missing.", r"persistedQueries|limits", "missing persistedQueries")

    # GQL-009: GET mutations & CSRF
    if cfg.get("allowGetMutations") is True or cfg.get("csrfPrevention") is False:
        add("GQL-009", "Mutations allowed via GET or csrfPrevention explicitly disabled.", r"allowGetMutations|csrfPrevention", "GET mutations / no CSRF")

    # GQL-010: Error masking / stacktraces / field suggestions
    if (
        cfg.get("debug") is True
        or cfg.get("includeStacktraceInErrorResponses") is True
        or cfg.get("fieldSuggestions") is True
        or cfg.get("maskErrors") is False
    ):
        add("GQL-010", "Debug mode, stack traces, unmasked errors, or field suggestions enabled.", r"debug|includeStacktrace|fieldSuggestions|maskErrors", "error info leak")

    # GQL-011: Federation v2 subgraphs
    fed = cfg.get("federation", {})
    if isinstance(fed, dict) and fed:
        if fed.get("subgraphAuth") is False or fed.get("requireSubgraphMtls") is False:
            add("GQL-011", "Federation v2 subgraph authentication or mTLS disabled.", r"subgraphAuth|requireSubgraphMtls|federation", str(fed))
        subgraphs = fed.get("subgraphs", [])
        if isinstance(subgraphs, list):
            for sg in subgraphs:
                url = str(sg.get("url", "")) if isinstance(sg, dict) else str(sg)
                if url.startswith("http://"):
                    add("GQL-011", f"Federation v2 subgraph uses cleartext HTTP transport: {url}.", r"http://", url)
                    break

    # GQL-012: Subscriptions
    subs = cfg.get("subscriptions", {})
    if isinstance(subs, dict) and subs:
        url = str(subs.get("endpoint", subs.get("url", "")))
        if url.startswith("ws://") or subs.get("connectionInitAuth") is False or subs.get("requireTls") is False:
            add("GQL-012", "GraphQL subscriptions use ws:// cleartext or skip connection_init authentication.", r"subscriptions|ws://|connectionInitAuth", str(subs))

    # GQL-015: CORS
    cors = cfg.get("cors", {})
    if isinstance(cors, dict):
        origins = cors.get("origins", cors.get("origin", []))
        origin_list = origins if isinstance(origins, list) else [origins]
        if any(str(o).strip() == "*" for o in origin_list):
            add("GQL-015", "Wildcard CORS origin '*' configured on GraphQL endpoint.", r"cors|origin", str(cors))

    # GQL-016: Directives / tokens
    max_dir = limits.get("maxDirectives", cfg.get("maxDirectives"))
    max_tok = limits.get("maxTokens", cfg.get("maxTokens"))
    if (max_dir is None or (isinstance(max_dir, (int, float)) and max_dir > 50)) or (
        max_tok is None or (isinstance(max_tok, (int, float)) and max_tok > 2000)
    ):
        add("GQL-016", f"Directive or token parser limits missing/excessive (maxDirectives={max_dir}, maxTokens={max_tok}).", r"maxDirectives|maxTokens|limits", f"dir={max_dir},tok={max_tok}")

    # GQL-017: Upload scalar policy in config
    uploads = cfg.get("uploads", {})
    if isinstance(uploads, dict) and uploads.get("enabled") is True and not uploads.get("maxFileSizeBytes"):
        add("GQL-017", "GraphQL multipart uploads enabled without maxFileSizeBytes validation policy.", r"uploads", str(uploads))

    # GQL-018: Rate limiting
    rl = cfg.get("rateLimit", {})
    if not isinstance(rl, dict) or rl.get("enabled") is not True:
        add("GQL-018", "GraphQL cost/operation rate limiting is missing or disabled.", r"rateLimit|limits", str(rl))

    # GQL-019: Playground / GraphiQL / Sandbox
    if is_prod and (
        cfg.get("playground") is True
        or cfg.get("graphiql") is True
        or str(cfg.get("landingPage", "")).lower() in {"sandbox", "playground", "graphiql"}
    ):
        add("GQL-019", "Interactive GraphQL Playground, GraphiQL, or Sandbox exposed in production.", r"playground|graphiql|landingPage", "interactive IDE enabled")

    # GQL-020: Request timeout
    timeout = cfg.get("requestTimeoutMs", limits.get("requestTimeoutMs"))
    if timeout is None or (isinstance(timeout, (int, float)) and (timeout <= 0 or timeout > 30000)):
        add("GQL-020", f"GraphQL requestTimeoutMs missing or exceeds 30000ms (got {timeout}).", r"requestTimeoutMs|limits", f"timeout={timeout}")

    return findings


def _audit_sdl(sdl: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()

    def add(rule_id: str, msg: str, line: int, ev: str = "") -> None:
        if rule_id not in seen:
            seen.add(rule_id)
            findings.append(_make_finding(rule_id, msg, file_path, line, ev))

    lines = sdl.splitlines()
    current_type: str | None = None
    type_refs: dict[str, set[str]] = {}
    type_lines: dict[str, int] = {}

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        # Scalar check (GQL-017)
        m_scalar = re.match(r"^scalar\s+(JSON|Any|Upload)\b", line)
        if m_scalar and not re.search(r"@(?:validated|constraint|maxBytes|specifiedBy)\b", line):
            add("GQL-017", f"Unrestricted custom scalar '{m_scalar.group(1)}' declared without validation directive.", idx, line)

        # Type block entry
        m_type = re.match(r"^(?:extend\s+)?type\s+([A-Za-z_][A-Za-z0-9_]*)\b", line)
        if m_type:
            current_type = m_type.group(1)
            type_refs.setdefault(current_type, set())
            type_lines.setdefault(current_type, idx)
            # Check Federation v2 @shareable on sensitive types (GQL-011)
            if "@shareable" in line and re.search(r"Admin|Secret|Credential|Billing|Payment|Auth|User", current_type, re.I):
                add("GQL-011", f"Sensitive federated type '{current_type}' marked @shareable across subgraphs.", idx, line)
            continue

        if line.startswith("}"):
            current_type = None
            continue

        if current_type:
            # GQL-006: Sensitive mutations / sensitive fields missing auth directive
            if current_type == "Mutation" and SENSITIVE_MUTATION_RE.match(line) and not AUTH_DIRECTIVE_RE.search(line):
                add("GQL-006", f"Privileged mutation lacks @auth/@requiresScopes directive: {line}", idx, line)
            elif SENSITIVE_FIELD_RE.match(line) and not AUTH_DIRECTIVE_RE.search(line):
                add("GQL-006", f"Sensitive field on type '{current_type}' lacks @auth/@requiresScopes directive: {line}", idx, line)

            # GQL-007: IDOR direct ID lookup without auth/ownership directive
            if current_type in {"Query", "Mutation"} and IDOR_FIELD_RE.match(line) and not AUTH_DIRECTIVE_RE.search(line):
                add("GQL-007", f"ID-keyed {current_type} field lacks object-level @auth/@owner guard: {line}", idx, line)

            # GQL-011: Field-level @shareable or unguarded @override on sensitive field
            if ("@shareable" in line and SENSITIVE_FIELD_RE.match(line)) or ("@override(" in line and not AUTH_DIRECTIVE_RE.search(line)):
                add("GQL-011", f"Federation v2 field uses @shareable/@override without authorization guard: {line}", idx, line)

            # GQL-013: Unbounded list return on Query
            if current_type == "Query" and re.search(r":\s*\[[A-Za-z0-9_!]+\]", line):
                if not re.search(r"\b(?:first|limit|take|pageSize|maxItems)\s*:", line):
                    add("GQL-013", f"Query field returns unbounded list without pagination limit argument: {line}", idx, line)

            # Collect type graph references for GQL-014 cycle detection
            m_ret = re.search(r":\s*\[?\s*([A-Z][A-Za-z0-9_]*)", line)
            if m_ret:
                target_type = m_ret.group(1)
                if target_type not in {"ID", "String", "Int", "Float", "Boolean"}:
                    type_refs.setdefault(current_type, set()).add(target_type)

    # GQL-014: Detect 2-node or self cycles in SDL without @maxDepth / @cycleGuard directive
    has_cycle_guard = bool(re.search(r"@(?:maxDepth|depthLimit|cycleGuard)\b", sdl))
    if not has_cycle_guard:
        for src, targets in type_refs.items():
            if src in {"Query", "Mutation", "Subscription"}:
                continue
            for dst in targets:
                if dst == src or (dst in type_refs and src in type_refs[dst]):
                    add(
                        "GQL-014",
                        f"Cyclic GraphQL object relationship detected ({src} <-> {dst}) without @maxDepth/@cycleGuard annotation.",
                        type_lines.get(src, 1),
                        f"{src} <-> {dst}",
                    )
                    break

    return findings


def _audit_yaml_config(content: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()

    def add(rule_id: str, msg: str, pat: str, ev: str = "") -> None:
        if rule_id not in seen:
            seen.add(rule_id)
            findings.append(_make_finding(rule_id, msg, file_path, _find_line(content, pat), ev))

    if re.search(r"introspection\s*:\s*true\b", content, re.I):
        add("GQL-001", "YAML router config enables introspection: true.", r"introspection", "introspection: true")
    m_depth = re.search(r"max_?depth\s*:\s*(\d+)", content, re.I)
    if m_depth and int(m_depth.group(1)) > 10:
        add("GQL-002", f"Router max_depth={m_depth.group(1)} exceeds 10.", r"max_?depth", m_depth.group(0))
    m_comp = re.search(r"max_?(?:complexity|cost)\s*:\s*(\d+)", content, re.I)
    if m_comp and int(m_comp.group(1)) > 1000:
        add("GQL-003", f"Router max_complexity={m_comp.group(1)} exceeds 1000.", r"max_?(?:complexity|cost)", m_comp.group(0))
    if re.search(r"allow_?get_?mutations\s*:\s*true\b|csrf_?prevention\s*:\s*false\b", content, re.I):
        add("GQL-009", "YAML router allows GET mutations or disables CSRF prevention.", r"get_?mutations|csrf", "CSRF/GET mutation")
    if re.search(r"http://[a-z0-9._-]+(?::\d+)?/(?:graphql|subgraph)", content, re.I):
        add("GQL-011", "Federation subgraph uses cleartext HTTP endpoint.", r"http://", "cleartext subgraph")
    if re.search(r"ws://", content, re.I):
        add("GQL-012", "Subscription endpoint uses cleartext ws:// transport.", r"ws://", "ws://")
    if re.search(r"playground\s*:\s*true\b|sandbox\s*:\s*true\b", content, re.I):
        add("GQL-019", "Playground or Sandbox enabled in YAML router config.", r"playground|sandbox", "playground/sandbox")
    return findings


def audit_content(content: str, file_path: str = "<memory>") -> list[Finding]:
    stripped = content.strip()
    if not stripped:
        return []
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                return _audit_gateway_json(parsed, content, file_path)
        except json.JSONDecodeError:
            pass
    if file_path.endswith((".graphql", ".gql")) or re.search(r"^\s*(?:type|extend\s+type|scalar|schema|directive)\s+", content, re.M):
        return _audit_sdl(content, file_path)
    return _audit_yaml_config(content, file_path)


def audit_file(path: Path) -> list[Finding]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return audit_content(text, str(path))


def audit_path(target: Path) -> list[Finding]:
    if target.is_file():
        return audit_file(target)
    findings: list[Finding] = []
    exts = {".graphql", ".gql", ".json", ".yaml", ".yml"}
    for file_path in sorted(target.rglob("*")):
        if file_path.is_file() and file_path.suffix.lower() in exts:
            findings.extend(audit_file(file_path))
    return findings


def build_report(target: str, findings: list[Finding]) -> dict[str, Any]:
    counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    payload = {
        "tool": {"id": TOOL_ID, "sku": SKU_ID, "name": PRODUCT_NAME, "version": VERSION, "pillar": PILLAR},
        "target": target,
        "summary": {"total_findings": len(findings), "by_severity": counts, "rules_evaluated": len(RULE_METADATA)},
        "findings": [f.to_dict() for f in findings],
    }
    payload["sha256"] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{PRODUCT_NAME} ({SKU_ID}/{TOOL_ID}) — GraphQL API Security Auditor")
    parser.add_argument("target", help="File or directory to audit (.graphql, .gql, .json, .yaml)")
    parser.add_argument("--fail-on", default="HIGH", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
    parser.add_argument("--json-out", help="Optional path to write JSON report")
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    if not target_path.exists():
        print(f"[ERROR] Target not found: {target_path}", file=sys.stderr)
        return 2

    findings = audit_path(target_path)
    report = build_report(str(target_path), findings)
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.json_out:
        Path(args.json_out).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on == "NONE":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    return 1 if any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
