#!/usr/bin/env python3
"""Pillar II: GraphQL Federation v2 & Apollo Router Security Auditor.

Zero-dependency Python 3 standard library static auditor, GraphQL SDL/Supergraph
parser, and deterministic Query Depth/Alias/Complexity cost estimator aligned with
LS-136 and tool_302 for Book230_EN:
  SPIFFE/SPIRE, GraphQL Federation & FluxCD GitOps Security.

Rules implemented: GQL-001 through GQL-015 (15 deterministic rules).
Runtime purity: 100% Python 3 stdlib, safe for PYTHONDONTWRITEBYTECODE=1 python3 -B.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import sys
from typing import Any


PILLAR_NAME = "graphql-federation-apollo-router"
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
ALLOWED_EXTENSIONS = {
    ".graphql",
    ".gql",
    ".yaml",
    ".yml",
    ".json",
    ".ts",
    ".js",
    ".mjs",
    ".cjs",
    ".py",
    ".toml",
    ".conf",
}

SENSITIVE_ENTITY_NAMES = {
    "User",
    "Account",
    "Payment",
    "Admin",
    "Secret",
    "Order",
    "Billing",
    "Invoice",
    "Credential",
    "Wallet",
    "Payout",
    "Tenant",
}

PRIVILEGED_FIELD_NAMES = {
    "role",
    "roles",
    "permissions",
    "isAdmin",
    "tier",
    "subscriptionTier",
    "balance",
    "ownerId",
    "tenantId",
    "scopes",
    "entitlements",
}

PII_INTERNAL_FIELD_NAMES = {
    "passwordHash",
    "ssn",
    "taxId",
    "stripeCustomerId",
    "internalNotes",
    "secretKey",
    "apiToken",
    "refreshToken",
    "mfaSecret",
    "bankAccountNumber",
}

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "GQL-001": {
        "rule_id": "GQL-001",
        "name": "ProductionIntrospectionEnabled",
        "severity": "HIGH",
        "cwe": "CWE-200",
        "frameworks": ["OWASP API9", "OWASP API8", "SOC 2 CC6.1"],
        "short_description": "GraphQL schema introspection is enabled in production Apollo Router or subgraph configuration.",
        "remediation": "Set introspection: false in production supergraph routers and expose schemas only through authenticated schema registries.",
    },
    "GQL-002": {
        "rule_id": "GQL-002",
        "name": "MissingOrExcessiveQueryDepthLimit",
        "severity": "HIGH",
        "cwe": "CWE-674",
        "frameworks": ["OWASP API4", "DORA Art.11", "SOC 2 A1.2"],
        "short_description": "Apollo Router query depth limit is disabled, unset, or exceeds the safe maximum of 10 levels.",
        "remediation": "Configure limits.max_depth <= 10 (recommended 7-8) at the Apollo Router ingress plane.",
    },
    "GQL-003": {
        "rule_id": "GQL-003",
        "name": "UncappedComplexityAliasesOrBatching",
        "severity": "HIGH",
        "cwe": "CWE-770",
        "frameworks": ["OWASP API4", "DORA Art.11"],
        "short_description": "Missing complexity budget, excessive alias cap (max_aliases > 15), or uncapped query batching amplification.",
        "remediation": "Enforce limits.max_aliases <= 15, deterministic query cost budgets, and cap or disable HTTP query batching.",
    },
    "GQL-004": {
        "rule_id": "GQL-004",
        "name": "UnauthenticatedDirectSubgraphBypass",
        "severity": "CRITICAL",
        "cwe": "CWE-306",
        "frameworks": ["NIST SP 800-207", "OWASP API2", "OWASP API8"],
        "short_description": "Subgraph endpoint disables Router mTLS client authentication or lacks Router-to-Subgraph HMAC/SPIFFE verification.",
        "remediation": "Enforce SPIFFE X.509-SVID mTLS between Apollo Router and every subgraph plus network-policy isolation.",
    },
    "GQL-005": {
        "rule_id": "GQL-005",
        "name": "SensitiveFederatedEntityMissingAuthDirective",
        "severity": "CRITICAL",
        "cwe": "CWE-862",
        "frameworks": ["OWASP API1", "OWASP API5", "SOC 2 CC6.1"],
        "short_description": "Sensitive federated entity lacks @authenticated, @requiresScopes, or @policy authorization directives.",
        "remediation": "Annotate sensitive federated types and fields with @authenticated and least-privilege @requiresScopes or @policy rules.",
    },
    "GQL-006": {
        "rule_id": "GQL-006",
        "name": "UnsafeShareableOrOverridePrivilegeShadowing",
        "severity": "HIGH",
        "cwe": "CWE-863",
        "frameworks": ["OWASP API5", "OWASP API3", "SOC 2 CC6.3"],
        "short_description": "Privileged authorization or billing field uses @shareable or @override, risking cross-subgraph privilege shadowing.",
        "remediation": "Maintain single-subgraph authoritative ownership for role, permissions, tenantId, and balance fields without @shareable.",
    },
    "GQL-007": {
        "rule_id": "GQL-007",
        "name": "UnrestrictedEntitiesRepresentationIdor",
        "severity": "CRITICAL",
        "cwe": "CWE-639",
        "frameworks": ["OWASP API1", "OWASP API5", "SOC 2 CC6.1"],
        "short_description": "Federated __resolveReference / _entities resolver fetches records directly by representation key without caller authorization.",
        "remediation": "Verify authenticated subject, tenantId, and object ownership inside every __resolveReference resolver before returning entities.",
    },
    "GQL-008": {
        "rule_id": "GQL-008",
        "name": "BlindSensitiveHeaderPropagation",
        "severity": "CRITICAL",
        "cwe": "CWE-200",
        "frameworks": ["NIST SP 800-207", "OWASP API2", "OWASP API8"],
        "short_description": "Router blindly propagates all request headers (matching: '.*') or forwards raw Authorization/Cookie tokens to all subgraphs.",
        "remediation": "Allowlist specific headers per trusted subgraph and mint short-lived audience-scoped JWT-SVIDs per downstream hop.",
    },
    "GQL-009": {
        "rule_id": "GQL-009",
        "name": "DisabledPersistedQueriesSafelist",
        "severity": "MEDIUM",
        "cwe": "CWE-284",
        "frameworks": ["OWASP API4", "OWASP API8", "SOC 2 CC6.6"],
        "short_description": "Persisted Queries (PQ) safelist is disabled or allows arbitrary ad-hoc operations in hardened production routers.",
        "remediation": "Enable persisted_queries.safelist.enabled = true with require_id = true to restrict production traffic to reviewed operations.",
    },
    "GQL-010": {
        "rule_id": "GQL-010",
        "name": "VerboseSubgraphErrorPropagation",
        "severity": "MEDIUM",
        "cwe": "CWE-209",
        "frameworks": ["OWASP API8", "SOC 2 CC6.1"],
        "short_description": "Router propagates raw subgraph errors or stacktraces (include_subgraph_errors.all: true / debug: true) to clients.",
        "remediation": "Disable include_subgraph_errors.all and stacktraces in production; return sanitized error codes with trace correlation IDs.",
    },
    "GQL-011": {
        "rule_id": "GQL-011",
        "name": "PlaintextSubgraphRoutingUrl",
        "severity": "HIGH",
        "cwe": "CWE-319",
        "frameworks": ["NIST SP 800-207", "OWASP API8", "DORA Art.9"],
        "short_description": "Supergraph routing_url or @join__graph URL uses unencrypted http:// transport.",
        "remediation": "Upgrade all subgraph routing URLs to https:// backed by SPIFFE X.509-SVID mTLS.",
    },
    "GQL-012": {
        "rule_id": "GQL-012",
        "name": "ExposedInternalPiiFieldWithoutInaccessible",
        "severity": "MEDIUM",
        "cwe": "CWE-200",
        "frameworks": ["OWASP API3", "SOC 2 CC6.7"],
        "short_description": "Sensitive internal foreign key or PII field is exposed in federated GraphQL schema without @inaccessible.",
        "remediation": "Mark internal join keys and secret/PII fields with @inaccessible or remove them from the public supergraph contract.",
    },
    "GQL-013": {
        "rule_id": "GQL-013",
        "name": "CircularFederatedEntityReferenceCycle",
        "severity": "HIGH",
        "cwe": "CWE-835",
        "frameworks": ["OWASP API4", "DORA Art.11"],
        "short_description": "Federated SDL contains bidirectional entity list reference cycles enabling exponential query-plan amplification.",
        "remediation": "Break unbounded entity cycles with Relay-style cursor pagination caps, depth budgets, and explicit @cost directives.",
    },
    "GQL-014": {
        "rule_id": "GQL-014",
        "name": "WildcardCorsWithCredentials",
        "severity": "HIGH",
        "cwe": "CWE-942",
        "frameworks": ["OWASP API8", "SOC 2 CC6.6"],
        "short_description": "Apollo Router CORS allows any origin (allow_any_origin: true or '*') alongside allow_credentials: true.",
        "remediation": "Specify an explicit HTTPS origin allowlist and never combine wildcard origins with allow_credentials: true.",
    },
    "GQL-015": {
        "rule_id": "GQL-015",
        "name": "UnhardenedGraphQLWebSocketSubscriptions",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "frameworks": ["OWASP API4", "OWASP API2"],
        "short_description": "GraphQL WebSocket subscriptions omit connection_init_timeout or disable authentication during handshake.",
        "remediation": "Set strict connection_init_timeout (<= 10s), require authenticated tokens on connection_init, and cap concurrent subscriptions.",
    },
}


@dataclass(frozen=True)
class Finding:
    """Normalized deterministic finding emitted by Pillar II."""

    rule_id: str
    pillar: str
    severity: str
    cwe: str
    title: str
    file_path: str
    line: int
    message: str
    remediation: str
    evidence: str = ""
    frameworks: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class GraphQLQueryMetrics:
    """Deterministic complexity and safety analysis of a GraphQL query document."""

    max_depth: int
    alias_count: int
    field_count: int
    estimated_complexity: int
    has_introspection: bool
    has_entities_call: bool
    exceeds_budget: bool
    violations: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class SdlTypeInfo:
    """Parsed GraphQL object type or extension from SDL."""

    name: str
    line: int
    is_extension: bool
    directives: list[str]
    fields: list[tuple[str, str, int, list[str]]]  # (field_name, return_type, line, field_directives)


@dataclass(frozen=True)
class SupergraphSummary:
    """Summary of parsed GraphQL Federation v2 SDL."""

    types: list[SdlTypeInfo]
    subgraph_urls: list[tuple[str, str, int]]
    reference_cycles: list[tuple[str, str]]


_GQL_TOKEN_RE = re.compile(
    r"""
    (?P<comment>\#[^\n]*)
    | (?P<blockstr>\"\"\"[\s\S]*?\"\"\")
    | (?P<str>\"(?:\\.|[^\"\\])*\")
    | (?P<spread>\.\.\.)
    | (?P<punct>[{}\(\)\[\]:@!=&|])
    | (?P<name>[_A-Za-z][_0-9A-Za-z]*)
    | (?P<num>-?\d+(?:\.\d+)?)
    """,
    re.VERBOSE,
)

_LIST_HINT_FIELDS = {
    "users",
    "accounts",
    "orders",
    "payments",
    "items",
    "nodes",
    "edges",
    "posts",
    "comments",
    "members",
    "invoices",
    "transactions",
    "events",
    "subgraphs",
    "entities",
    "_entities",
}


def analyze_graphql_query(
    query: str,
    max_depth: int = 8,
    max_aliases: int = 10,
    max_complexity: int = 200,
    list_multiplier: int = 10,
) -> GraphQLQueryMetrics:
    """Zero-dependency GraphQL query depth, alias, introspection, and complexity estimator."""
    tokens: list[tuple[str, str]] = []
    for m in _GQL_TOKEN_RE.finditer(query):
        kind = m.lastgroup
        if kind in {"comment", None}:
            continue
        tokens.append((kind, m.group(0)))

    depth = 0
    peak_depth = 0
    alias_count = 0
    field_count = 0
    complexity = 0
    has_introspection = False
    has_entities_call = False

    paren_depth = 0
    multiplier_stack: list[int] = [1]
    pending_field_mult = 1

    i = 0
    n = len(tokens)
    while i < n:
        kind, val = tokens[i]
        if kind == "punct":
            if val == "(":
                paren_depth += 1
            elif val == ")":
                paren_depth = max(0, paren_depth - 1)
            elif val == "{":
                depth += 1
                if depth > peak_depth:
                    peak_depth = depth
                current_mult = multiplier_stack[-1] * pending_field_mult
                multiplier_stack.append(min(current_mult, 100000))
                pending_field_mult = 1
            elif val == "}":
                depth = max(0, depth - 1)
                if len(multiplier_stack) > 1:
                    multiplier_stack.pop()
                pending_field_mult = 1
        elif kind == "name" and paren_depth == 0:
            # Skip top-level operation/fragment keywords before first selection set
            if depth == 0 and val in {"query", "mutation", "subscription", "fragment", "on"}:
                i += 1
                continue
            if i > 0 and tokens[i - 1] == ("punct", "@"):
                i += 1
                continue
            if i > 0 and tokens[i - 1] == ("name", "on"):
                i += 1
                continue
            if i > 0 and tokens[i - 1] == ("spread", "..."):
                i += 1
                continue

            if depth > 0:
                # Check if alias: field
                if i + 2 < n and tokens[i + 1] == ("punct", ":") and tokens[i + 2][0] == "name":
                    alias_count += 1
                    field_name = tokens[i + 2][1]
                    i += 2
                else:
                    field_name = val

                field_count += 1
                if field_name in {"__schema", "__type"}:
                    has_introspection = True
                if field_name == "_entities":
                    has_entities_call = True

                # Estimate whether field opens a list-like sub-selection
                is_list_field = field_name in _LIST_HINT_FIELDS or (
                    field_name.endswith("s") and len(field_name) > 4 and not field_name.endswith("ss")
                )
                step_cost = multiplier_stack[-1] * (list_multiplier if is_list_field else 1)
                complexity += step_cost
                pending_field_mult = list_multiplier if is_list_field else 1
        i += 1

    violations: list[str] = []
    if peak_depth > max_depth:
        violations.append(f"Query depth {peak_depth} exceeds max_depth {max_depth}")
    if alias_count > max_aliases:
        violations.append(f"Alias count {alias_count} exceeds max_aliases {max_aliases}")
    if complexity > max_complexity:
        violations.append(f"Estimated complexity {complexity} exceeds max_complexity {max_complexity}")
    if has_introspection:
        violations.append("Introspection field (__schema/__type) detected")

    return GraphQLQueryMetrics(
        max_depth=peak_depth,
        alias_count=alias_count,
        field_count=field_count,
        estimated_complexity=complexity,
        has_introspection=has_introspection,
        has_entities_call=has_entities_call,
        exceeds_budget=len(violations) > 0,
        violations=violations,
    )


def parse_graphql_sdl(sdl: str) -> SupergraphSummary:
    """Zero-dependency parser for GraphQL Federation v2 SDL types, directives, URLs, and entity cycles."""
    lines = sdl.splitlines()
    types: list[SdlTypeInfo] = []
    subgraph_urls: list[tuple[str, str, int]] = []

    join_graph_re = re.compile(r"""name\s*:\s*"([^"]+)"[^)]*url\s*:\s*"([^"]+)\"""")
    type_header_re = re.compile(r"""^\s*(extend\s+)?type\s+([A-Za-z_][A-Za-z0-9_]*)(.*)$""")
    field_re = re.compile(
        r"""^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*:\s*([\[\]A-Za-z0-9_!]+)(.*)$"""
    )

    for idx, line in enumerate(lines, start=1):
        m_jg = join_graph_re.search(line)
        if m_jg:
            subgraph_urls.append((m_jg.group(1), m_jg.group(2), idx))

    idx = 0
    while idx < len(lines):
        raw_line = lines[idx]
        stripped = raw_line.strip()
        if stripped.startswith("#"):
            idx += 1
            continue
        m_th = type_header_re.match(raw_line)
        if m_th and "{" in raw_line:
            is_ext = bool(m_th.group(1))
            type_name = m_th.group(2)
            header_tail = m_th.group(3)
            type_directives = re.findall(r"@[A-Za-z_][A-Za-z0-9_]*", header_tail)
            start_line = idx + 1
            fields_list: list[tuple[str, str, int, list[str]]] = []

            brace_depth = raw_line.count("{") - raw_line.count("}")
            idx += 1
            while idx < len(lines) and brace_depth > 0:
                f_line = lines[idx]
                brace_depth += f_line.count("{") - f_line.count("}")
                f_stripped = f_line.strip()
                if f_stripped and not f_stripped.startswith("#") and f_stripped != "}":
                    m_f = field_re.match(f_line)
                    if m_f:
                        f_name = m_f.group(1)
                        f_ret = m_f.group(2)
                        f_dirs = re.findall(r"@[A-Za-z_][A-Za-z0-9_]*", m_f.group(3))
                        fields_list.append((f_name, f_ret, idx + 1, f_dirs))
                idx += 1

            types.append(
                SdlTypeInfo(
                    name=type_name,
                    line=start_line,
                    is_extension=is_ext,
                    directives=type_directives,
                    fields=fields_list,
                )
            )
            continue
        idx += 1

    # Detect mutual entity reference cycles (e.g. User -> [Order!]! and Order -> User!)
    defined_types = {t.name for t in types if t.name not in {"Query", "Mutation", "Subscription"}}
    adj: dict[str, set[str]] = {name: set() for name in defined_types}
    list_edge: set[tuple[str, str]] = set()
    for t in types:
        if t.name not in defined_types:
            continue
        for _fname, ret_type, _fline, _fdirs in t.fields:
            base_type = re.sub(r"[\[\]!]", "", ret_type)
            if base_type in defined_types and base_type != t.name:
                adj[t.name].add(base_type)
                if "[" in ret_type:
                    list_edge.add((t.name, base_type))

    cycles: list[tuple[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for a, targets in adj.items():
        for b in targets:
            if a in adj.get(b, set()):
                pair = tuple(sorted((a, b)))
                if pair not in seen_pairs and ((a, b) in list_edge or (b, a) in list_edge):
                    seen_pairs.add(pair)
                    cycles.append(pair)

    return SupergraphSummary(types=types, subgraph_urls=subgraph_urls, reference_cycles=cycles)


def _make_finding(rule_id: str, file_path: str, line: int, message: str, evidence: str = "") -> Finding:
    meta = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR_NAME,
        severity=meta["severity"],
        cwe=meta["cwe"],
        title=meta["name"],
        file_path=file_path,
        line=line,
        message=message,
        remediation=meta["remediation"],
        evidence=evidence.strip()[:220],
        frameworks=list(meta["frameworks"]),
    )


def _strip_comments(text: str) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        s = line.lstrip()
        if s.startswith("#") or s.startswith("//"):
            out.append("")
        else:
            out.append(line)
    return out


def _find_line(lines: list[str], pattern: re.Pattern[str]) -> tuple[int, str] | None:
    for idx, line in enumerate(lines, start=1):
        if line and pattern.search(line):
            return idx, line.strip()
    return None


def audit_text(text: str, file_path: str = "<memory>") -> list[Finding]:
    """Audit Apollo Router YAML, GraphQL Federation v2 SDL, or Subgraph resolver code."""
    findings: list[Finding] = []
    code_lines = _strip_comments(text)
    code_text = "\n".join(code_lines)

    # GQL-001: Introspection enabled
    intro_re = re.compile(
        r"""\bintrospection\s*[:=]\s*true\b|\bintrospection\s*:\s*\{[^}]*enabled\s*:\s*true""",
        re.IGNORECASE,
    )
    m_in = _find_line(code_lines, intro_re)
    if m_in:
        findings.append(
            _make_finding(
                "GQL-001",
                file_path,
                m_in[0],
                "Production GraphQL introspection is enabled, exposing complete supergraph schema internals.",
                m_in[1],
            )
        )
    elif re.search(r"""supergraph\s*:[\s\S]{0,200}introspection\s*:\s*true""", code_text, re.IGNORECASE):
        loc = _find_line(code_lines, re.compile(r"""introspection\s*:""", re.IGNORECASE))
        findings.append(
            _make_finding(
                "GQL-001",
                file_path,
                loc[0] if loc else 1,
                "Apollo Router supergraph enables introspection.",
                loc[1] if loc else "introspection: true",
            )
        )

    # GQL-002: Missing or excessive max_depth (> 10 or 0)
    depth_re = re.compile(r"""\bmax_depth\s*[:=]\s*(\d+)""")
    m_d = _find_line(code_lines, depth_re)
    if m_d:
        d_val = int(depth_re.search(m_d[1]).group(1))  # type: ignore[union-attr]
        if d_val == 0 or d_val > 10:
            findings.append(
                _make_finding(
                    "GQL-002",
                    file_path,
                    m_d[0],
                    f"GraphQL limits.max_depth is {d_val}, violating the safe maximum depth limit (<= 10).",
                    m_d[1],
                )
            )
    elif re.search(r"""\blimits\s*:""", code_text) and not re.search(r"""\bmax_depth\s*:""", code_text):
        loc = _find_line(code_lines, re.compile(r"""\blimits\s*:"""))
        findings.append(
            _make_finding(
                "GQL-002",
                file_path,
                loc[0] if loc else 1,
                "Apollo Router limits block does not enforce max_depth.",
                loc[1] if loc else "limits:",
            )
        )

    # GQL-003: Missing complexity budget / excessive max_aliases / uncapped batching
    alias_re = re.compile(r"""\bmax_aliases\s*[:=]\s*(\d+)""")
    m_al = _find_line(code_lines, alias_re)
    if m_al:
        a_val = int(alias_re.search(m_al[1]).group(1))  # type: ignore[union-attr]
        if a_val == 0 or a_val > 15:
            findings.append(
                _make_finding(
                    "GQL-003",
                    file_path,
                    m_al[0],
                    f"GraphQL max_aliases is {a_val}, permitting alias amplification DoS (> 15).",
                    m_al[1],
                )
            )
    if re.search(r"""\bbatching\s*:[\s\S]{0,120}\benabled\s*:\s*true""", code_text, re.IGNORECASE):
        if not re.search(r"""\bmax_batch_size\s*:\s*(?:[1-9]|10)\b""", code_text):
            loc = _find_line(code_lines, re.compile(r"""\bbatching\s*:"""))
            findings.append(
                _make_finding(
                    "GQL-003",
                    file_path,
                    loc[0] if loc else 1,
                    "GraphQL query batching is enabled without a strict max_batch_size (<= 10).",
                    loc[1] if loc else "batching:",
                )
            )
    if re.search(r"""\b(?:max_complexity|max_cost)\s*[:=]\s*(?:0|null|false)\b""", code_text, re.IGNORECASE):
        loc = _find_line(code_lines, re.compile(r"""\b(?:max_complexity|max_cost)\s*[:=]""", re.IGNORECASE))
        findings.append(
            _make_finding(
                "GQL-003",
                file_path,
                loc[0] if loc else 1,
                "GraphQL query complexity/cost budget is explicitly disabled.",
                loc[1] if loc else "max_cost",
            )
        )

    # GQL-004: Unauthenticated direct subgraph endpoint / disabled Router mTLS
    mtls_off_re = re.compile(
        r"""\bclient_authentication\s*[:=]\s*(?:false|none|disabled)\b|\bsubgraph_tls\s*[:=]\s*(?:false|disabled)\b|\bverify_router_secret\s*[:=]\s*false\b|\brequire_mtls\s*[:=]\s*false\b""",
        re.IGNORECASE,
    )
    m_mtls = _find_line(code_lines, mtls_off_re)
    if m_mtls:
        findings.append(
            _make_finding(
                "GQL-004",
                file_path,
                m_mtls[0],
                "Subgraph disables Router mTLS or router-secret verification, enabling direct subgraph bypass.",
                m_mtls[1],
            )
        )

    # Parse SDL once for GQL-005, GQL-006, GQL-011, GQL-012, GQL-013
    summary = parse_graphql_sdl(text)

    # GQL-005: Sensitive federated entities missing @authenticated / @requiresScopes / @policy
    auth_dirs = {"@authenticated", "@requiresScopes", "@policy"}
    for t in summary.types:
        if t.name in SENSITIVE_ENTITY_NAMES:
            type_has_auth = bool(set(t.directives) & auth_dirs)
            all_fields_protected = bool(t.fields) and all(bool(set(fd) & auth_dirs) for _, _, _, fd in t.fields)
            if not type_has_auth and not all_fields_protected:
                findings.append(
                    _make_finding(
                        "GQL-005",
                        file_path,
                        t.line,
                        f"Sensitive federated entity '{t.name}' lacks @authenticated, @requiresScopes, or @policy.",
                        f"type {t.name} {' '.join(t.directives)}",
                    )
                )

    # GQL-006: Unsafe @shareable or @override on privileged fields
    for t in summary.types:
        for fname, _ret, fline, fdirs in t.fields:
            if fname in PRIVILEGED_FIELD_NAMES and ({"@shareable", "@override"} & set(fdirs)):
                findings.append(
                    _make_finding(
                        "GQL-006",
                        file_path,
                        fline,
                        f"Privileged field '{t.name}.{fname}' uses {'/'.join(fdirs)}, risking cross-subgraph privilege shadowing.",
                        f"{fname} {' '.join(fdirs)}",
                    )
                )

    # GQL-007: Unrestricted __resolveReference / _entities IDOR without authorization check
    res_ref_re = re.compile(r"""\b(?:__resolveReference|resolve_reference)\b""")
    m_rr = _find_line(code_lines, res_ref_re)
    if m_rr:
        window = "\n".join(code_lines[max(0, m_rr[0] - 1) : min(len(code_lines), m_rr[0] + 15)])
        has_authz = bool(
            re.search(
                r"""\b(?:context\.user|ctx\.user|tenantId|tenant_id|ownerId|owner_id|authorize|checkPermission|hasScope|forbidden|Unauthorized|ForbiddenError|spiffe_id)\b""",
                window,
            )
        )
        if not has_authz:
            findings.append(
                _make_finding(
                    "GQL-007",
                    file_path,
                    m_rr[0],
                    "Federated __resolveReference resolver returns entity without verifying caller identity or tenant ownership (IDOR).",
                    m_rr[1],
                )
            )

    # GQL-008: Blind sensitive header propagation
    blind_hdr_re = re.compile(
        r"""matching\s*:\s*["']\.\*["']|propagate\s*:\s*\{[^}]*matching\s*:\s*["']\.\*["']|\bforward_all_headers\s*[:=]\s*true""",
        re.IGNORECASE,
    )
    m_bh = _find_line(code_lines, blind_hdr_re)
    if m_bh:
        findings.append(
            _make_finding(
                "GQL-008",
                file_path,
                m_bh[0],
                "Apollo Router blindly propagates all request headers (matching: '.*') to every subgraph.",
                m_bh[1],
            )
        )
    elif re.search(
        r"""headers\s*:[\s\S]{0,160}\ball\s*:[\s\S]{0,160}named\s*:\s*["']?(?:Authorization|Cookie|X-Api-Key)["']?""",
        code_text,
        re.IGNORECASE,
    ):
        loc = _find_line(code_lines, re.compile(r"""named\s*:\s*["']?(?:Authorization|Cookie|X-Api-Key)""", re.IGNORECASE))
        findings.append(
            _make_finding(
                "GQL-008",
                file_path,
                loc[0] if loc else 1,
                "Raw Authorization/Cookie header propagated globally under headers.all instead of per-subgraph scoped tokens.",
                loc[1] if loc else "headers.all",
            )
        )

    # GQL-009: Disabled Persisted Queries / APQ safelist
    pq_off_re = re.compile(
        r"""\brequire_id\s*[:=]\s*false\b|\ballow_arbitrary_queries\s*[:=]\s*true\b""",
        re.IGNORECASE,
    )
    m_pq = _find_line(code_lines, pq_off_re)
    if m_pq:
        findings.append(
            _make_finding(
                "GQL-009",
                file_path,
                m_pq[0],
                "Persisted Queries safelist enforcement disabled (require_id: false or allow_arbitrary_queries: true).",
                m_pq[1],
            )
        )
    elif re.search(r"""persisted_queries\s*:[\s\S]{0,100}\benabled\s*:\s*false""", code_text, re.IGNORECASE):
        loc = _find_line(code_lines, re.compile(r"""persisted_queries\s*:"""))
        findings.append(
            _make_finding(
                "GQL-009",
                file_path,
                loc[0] if loc else 1,
                "Apollo Router persisted_queries safelist is explicitly disabled.",
                loc[1] if loc else "persisted_queries:",
            )
        )

    # GQL-010: Verbose subgraph errors / stacktrace propagation
    err_re = re.compile(
        r"""\bincludeStacktraceInErrorResponses\s*[:=]\s*true\b|\binclude_subgraph_errors\s*:\s*\{\s*all\s*:\s*true\s*\}""",
        re.IGNORECASE,
    )
    m_err = _find_line(code_lines, err_re)
    if m_err:
        findings.append(
            _make_finding(
                "GQL-010",
                file_path,
                m_err[0],
                "Verbose subgraph errors or stacktraces are propagated to external GraphQL clients.",
                m_err[1],
            )
        )
    elif re.search(r"""include_subgraph_errors\s*:[\s\S]{0,60}\ball\s*:\s*true""", code_text, re.IGNORECASE):
        loc = _find_line(code_lines, re.compile(r"""include_subgraph_errors\s*:"""))
        findings.append(
            _make_finding(
                "GQL-010",
                file_path,
                loc[0] if loc else 1,
                "include_subgraph_errors.all: true leaks internal subgraph stacktraces and database errors.",
                loc[1] if loc else "include_subgraph_errors:",
            )
        )

    # GQL-011: Plaintext http:// subgraph routing_url or @join__graph URL
    http_url_re = re.compile(
        r"""(?:routing_url|subgraph_url|url)\s*[:=]\s*["']?(http://(?!localhost\b|127\.0\.0\.1\b)[^\s"']+)["']?""",
        re.IGNORECASE,
    )
    m_http = _find_line(code_lines, http_url_re)
    if m_http:
        findings.append(
            _make_finding(
                "GQL-011",
                file_path,
                m_http[0],
                "Plaintext http:// subgraph routing URL exposes federated traffic to eavesdropping and MitM tampering.",
                m_http[1],
            )
        )
    else:
        for sg_name, sg_url, sg_line in summary.subgraph_urls:
            if sg_url.lower().startswith("http://") and not sg_url.lower().startswith(
                ("http://localhost", "http://127.0.0.1")
            ):
                findings.append(
                    _make_finding(
                        "GQL-011",
                        file_path,
                        sg_line,
                        f"Federated subgraph '{sg_name}' uses unencrypted @join__graph URL '{sg_url}'.",
                        sg_url,
                    )
                )

    # GQL-012: Internal PII/secret fields missing @inaccessible
    for t in summary.types:
        for fname, _ret, fline, fdirs in t.fields:
            if fname in PII_INTERNAL_FIELD_NAMES and "@inaccessible" not in fdirs:
                findings.append(
                    _make_finding(
                        "GQL-012",
                        file_path,
                        fline,
                        f"Internal/PII field '{t.name}.{fname}' is exposed in supergraph schema without @inaccessible.",
                        f"{fname} ({t.name})",
                    )
                )

    # GQL-013: Circular federated entity reference cycle
    for a, b in summary.reference_cycles:
        type_line = next((t.line for t in summary.types if t.name == a), 1)
        findings.append(
            _make_finding(
                "GQL-013",
                file_path,
                type_line,
                f"Circular federated entity reference cycle detected between '{a}' and '{b}' (query-plan amplification risk).",
                f"{a} <-> {b}",
            )
        )

    # GQL-014: Wildcard CORS with credentials
    has_any_origin = bool(
        re.search(r"""\ballow_any_origin\s*[:=]\s*true\b|\borigins\s*[:=]\s*\[[^\]]*["']\*["']""", code_text, re.IGNORECASE)
    )
    has_creds = bool(re.search(r"""\ballow_credentials\s*[:=]\s*true\b""", code_text, re.IGNORECASE))
    if has_any_origin and has_creds:
        loc = _find_line(code_lines, re.compile(r"""allow_any_origin|origins\s*[:=]|allow_credentials""", re.IGNORECASE))
        findings.append(
            _make_finding(
                "GQL-014",
                file_path,
                loc[0] if loc else 1,
                "CORS combines wildcard origin (allow_any_origin / '*') with allow_credentials: true.",
                loc[1] if loc else "cors",
            )
        )

    # GQL-015: Unhardened GraphQL WebSocket subscriptions
    if re.search(r"""\bsubscriptions\s*:""", code_text):
        sub_disabled_auth = bool(re.search(r"""\brequire_auth\s*[:=]\s*false\b|\bauthenticate_websocket\s*[:=]\s*false\b""", code_text, re.IGNORECASE))
        sub_enabled = bool(re.search(r"""\bsubscriptions\s*:[\s\S]{0,160}\benabled\s*:\s*true""", code_text, re.IGNORECASE))
        has_init_timeout = bool(re.search(r"""\bconnection_init_timeout\s*:""", code_text))
        if sub_disabled_auth or (sub_enabled and not has_init_timeout):
            loc = _find_line(code_lines, re.compile(r"""\bsubscriptions\s*:|\brequire_auth\s*:"""))
            findings.append(
                _make_finding(
                    "GQL-015",
                    file_path,
                    loc[0] if loc else 1,
                    "GraphQL WebSocket subscriptions disable authentication or omit connection_init_timeout.",
                    loc[1] if loc else "subscriptions:",
                )
            )

    return findings


def audit_file(path: Path) -> list[Finding]:
    """Audit a single GraphQL/Router file on disk."""
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    return audit_text(text, file_path=str(path))


def audit_path(target: str | Path) -> list[Finding]:
    """Recursively audit a file or directory for GraphQL Federation security issues."""
    root = Path(target)
    if root.is_file():
        return audit_file(root)
    if not root.is_dir():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    findings: list[Finding] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if any(part in {".git", "__pycache__", "node_modules", ".venv"} for part in p.parts):
            continue
        if p.suffix.lower() not in ALLOWED_EXTENSIONS:
            continue
        findings.extend(audit_file(p))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar II GraphQL Federation & Apollo Router Auditor (GQL-001..GQL-015 | LS-136 / tool_302)"
    )
    parser.add_argument("target", help="File or directory to audit")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="HIGH",
        help="Minimum severity threshold to fail with exit code 2 (default: HIGH)",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    args = parser.parse_args(argv)

    try:
        findings = audit_path(args.target)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    threshold = SEVERITY_RANK[args.fail_on]
    blocking = [f for f in findings if SEVERITY_RANK[f.severity] >= threshold]

    if args.json:
        payload = {
            "pillar": PILLAR_NAME,
            "target": str(args.target),
            "total_findings": len(findings),
            "blocking_findings": len(blocking),
            "fail_on": args.fail_on,
            "status": "BLOCKED" if blocking else "PASSED",
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} ({f.cwe}) {f.file_path}:{f.line} - {f.message}")
        print(
            f"Summary: {len(findings)} findings ({len(blocking)} >= {args.fail_on}) -> "
            f"{'BLOCKED' if blocking else 'PASSED'}"
        )

    return 2 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
