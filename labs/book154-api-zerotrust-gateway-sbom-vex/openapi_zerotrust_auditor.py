#!/usr/bin/env python3
"""Zero-dependency OpenAPI 3.0 / 3.1 Zero-Trust Security Auditor.

Aligned with OWASP API Security Top 10 (2023) and Book154
(API Zero-Trust Gateway & SBOM/VEX Supply-Chain Handbook, LS-80 / tool_150).

Requires only Python 3.11+ standard library. Supports JSON as well as a
built-in indentation-aware YAML subset parser for OpenAPI specifications.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

SEVERITY_PENALTY: dict[str, int] = {
    "CRITICAL": 18,
    "HIGH": 10,
    "MEDIUM": 5,
    "LOW": 2,
    "INFO": 0,
}

HTTP_METHODS: tuple[str, ...] = (
    "get",
    "put",
    "post",
    "delete",
    "options",
    "head",
    "patch",
    "trace",
)

WRITE_METHODS: frozenset[str] = frozenset({"post", "put", "patch"})

HEALTH_EXEMPT_PATHS: frozenset[str] = frozenset(
    {"/health", "/healthz", "/livez", "/readyz", "/ping", "/status"}
)

BOLA_PARAM_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|_)(?:id|uid|uuid)$", re.IGNORECASE),
    re.compile(
        r"(?:user|account|order|invoice|customer|tenant|org|organization|project|"
        r"profile|document|record|payment|card|wallet|ticket|session|member)id$",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:user|account|order|invoice|customer|tenant|org|project|profile|payment)_id$",
        re.IGNORECASE,
    ),
)

PRIVILEGED_FIELD_NAMES: frozenset[str] = frozenset(
    {
        "role",
        "roles",
        "isadmin",
        "is_admin",
        "admin",
        "issuperuser",
        "is_superuser",
        "permissions",
        "privilege",
        "privileges",
        "scopes",
        "accountbalance",
        "account_balance",
        "balance",
        "tier",
        "plan",
        "verified",
        "isverified",
        "is_verified",
        "emailverified",
        "email_verified",
        "tenantid",
        "tenant_id",
        "orgid",
        "org_id",
        "ownerid",
        "owner_id",
        "approved",
        "status_override",
    }
)

SENSITIVE_RESPONSE_FIELDS: frozenset[str] = frozenset(
    {
        "password",
        "passwordhash",
        "password_hash",
        "passwd",
        "secret",
        "clientsecret",
        "client_secret",
        "apisecret",
        "api_secret",
        "privatekey",
        "private_key",
        "ssn",
        "socialsecuritynumber",
        "social_security_number",
        "taxid",
        "tax_id",
        "creditcard",
        "credit_card",
        "cardnumber",
        "card_number",
        "cvv",
        "cvc",
        "refreshtoken",
        "refresh_token",
        "accesstoken",
        "access_token",
        "sessiontoken",
        "session_token",
        "mfa_secret",
        "mfasecret",
        "totp_secret",
        "salt",
    }
)

PAGINATION_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "limit",
        "pagesize",
        "page_size",
        "perpage",
        "per_page",
        "count",
        "top",
        "maxresults",
        "max_results",
        "size",
        "take",
    }
)

SSRF_PARAM_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:callback|webhook|redirect|return|target|fetch|proxy|forward|"
        r"avatar|image|logo|feed|import|endpoint|dest|destination|next)(?:_?url|_?uri)?$",
        re.IGNORECASE,
    ),
    re.compile(r"^(?:url|uri|href|link)$", re.IGNORECASE),
)

ADMIN_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"/(?:admin|administrator|superuser|sudo|manage|management|internal|system|roles|permissions)(?:/|$)", re.IGNORECASE),
)

SHADOW_DEBUG_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"/(?:debug|test|testing|dev|swagger|api-docs|graphiql|playground|phpinfo|"
        r"actuator|metrics|pprof|_internal|_debug|dump|heapdump|trace|env|config-dump)(?:/|$)",
        re.IGNORECASE,
    ),
)

LEGACY_VERSION_PATTERN: re.Pattern[str] = re.compile(
    r"/(?:v0|beta|alpha|legacy|old|deprecated)(?:/|$)", re.IGNORECASE
)

WEBHOOK_SIG_HEADERS: frozenset[str] = frozenset(
    {
        "x-signature",
        "x-signature-256",
        "x-hub-signature",
        "x-hub-signature-256",
        "x-webhook-signature",
        "webhook-signature",
        "stripe-signature",
        "svix-signature",
    }
)


@dataclass(slots=True)
class Finding:
    """Single security audit finding."""

    rule_id: str
    title: str
    severity: str
    owasp_category: str
    path: str
    method: str
    message: str
    remediation: str
    evidence: dict[str, Any] = field(default_factory=dict)
    source: str = "openapi"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "owasp_category": self.owasp_category,
            "path": self.path,
            "method": self.method,
            "message": self.message,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "source": self.source,
        }


@dataclass(slots=True)
class OpenAPIAuditReport:
    """Aggregated OpenAPI zero-trust audit report."""

    spec_title: str
    spec_version: str
    openapi_version: str
    endpoints_scanned: int
    score: int
    grade: str
    findings: list[Finding]
    owasp_summary: dict[str, int]
    severity_counts: dict[str, int]
    source_file: str = "<memory>"

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine": "openapi_zerotrust_auditor",
            "source_file": self.source_file,
            "spec_title": self.spec_title,
            "spec_version": self.spec_version,
            "openapi_version": self.openapi_version,
            "endpoints_scanned": self.endpoints_scanned,
            "score": self.score,
            "grade": self.grade,
            "severity_counts": self.severity_counts,
            "owasp_summary": self.owasp_summary,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            f"# OpenAPI Zero-Trust Audit Report: {self.spec_title}",
            "",
            f"- **Source**: `{self.source_file}`",
            f"- **OpenAPI Version**: `{self.openapi_version}` | **API Version**: `{self.spec_version}`",
            f"- **Endpoints Scanned**: `{self.endpoints_scanned}`",
            f"- **Zero-Trust Score**: **{self.score}/100** (Grade **{self.grade}**)",
            f"- **Findings**: CRITICAL={self.severity_counts.get('CRITICAL', 0)}, "
            f"HIGH={self.severity_counts.get('HIGH', 0)}, "
            f"MEDIUM={self.severity_counts.get('MEDIUM', 0)}, "
            f"LOW={self.severity_counts.get('LOW', 0)}",
            "",
        ]
        if not self.findings:
            lines.append("No security findings detected. Contract satisfies all zero-trust checks.")
            return "\n".join(lines)
        lines.extend(
            [
                "| Rule | Severity | OWASP | Location | Message |",
                "|---|---|---|---|---|",
            ]
        )
        for item in self.findings:
            loc = f"`{item.method.upper()} {item.path}`" if item.method else f"`{item.path}`"
            msg = item.message.replace("|", "\\|")
            lines.append(
                f"| `{item.rule_id}` | **{item.severity}** | `{item.owasp_category}` | {loc} | {msg} |"
            )
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Built-in Zero-Dependency Indentation-Aware YAML Subset Parser
# ---------------------------------------------------------------------------


def _strip_yaml_comment(line: str) -> str:
    """Remove unquoted trailing YAML comments starting with '#'."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_flow_items(inner: str) -> list[str]:
    """Split comma-separated YAML flow items while respecting quotes and nested brackets."""
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
                buf.append(ch)
            elif ch in "]}":
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "," and depth == 0:
                token = "".join(buf).strip()
                if token:
                    items.append(token)
                buf = []
            else:
                buf.append(ch)
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _find_colon_split(text: str) -> int:
    """Find key: value separator outside quotes and flow brackets."""
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0:
                if idx + 1 == len(text) or text[idx + 1].isspace():
                    return idx
    return -1


def _parse_yaml_scalar(value: str) -> Any:
    """Parse a YAML scalar or inline flow collection."""
    raw = value.strip()
    if raw == "" or raw in {"null", "Null", "NULL", "~"}:
        return None
    if raw in {"true", "True", "TRUE"}:
        return True
    if raw in {"false", "False", "FALSE"}:
        return False
    if raw == "[]":
        return []
    if raw == "{}":
        return {}
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(item) for item in _split_flow_items(inner)]
    if raw.startswith("{") and raw.endswith("}"):
        inner = raw[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for pair in _split_flow_items(inner):
            cidx = _find_colon_split(pair)
            if cidx == -1:
                raise ValueError(f"Invalid flow mapping entry: {pair!r}")
            k = str(_parse_yaml_scalar(pair[:cidx]))
            v = _parse_yaml_scalar(pair[cidx + 1 :])
            result[k] = v
        return result
    if (raw.startswith('"') and raw.endswith('"')) or (
        raw.startswith("'") and raw.endswith("'")
    ):
        if raw.startswith('"'):
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return raw[1:-1]
        return raw[1:-1].replace("''", "'")
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)", raw):
        return int(raw)
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)\.[0-9]+", raw):
        return float(raw)
    return raw


def parse_yaml_subset(text: str) -> Any:
    """Parse a deterministic indentation-based YAML subset without external libraries."""
    raw_lines = text.splitlines()
    tokens: list[tuple[int, str, int]] = []
    for lineno, raw_line in enumerate(raw_lines, start=1):
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise ValueError(f"YAML indentation error at line {lineno}: tabs are not permitted")
        stripped_comment = _strip_yaml_comment(raw_line)
        if not stripped_comment.strip():
            continue
        if stripped_comment.strip() in {"---", "..."}:
            continue
        indent = len(stripped_comment) - len(stripped_comment.lstrip(" "))
        tokens.append((indent, stripped_comment.lstrip(" "), lineno))

    if not tokens:
        return {}

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        indent, content, _ = tokens[idx]
        if content.startswith("- ") or content == "-":
            return parse_list(idx, indent)
        if _find_colon_split(content) != -1:
            return parse_mapping(idx, indent)
        return _parse_yaml_scalar(content), idx + 1

    def parse_block_scalar(idx: int, parent_indent: int, style: str) -> tuple[str, int]:
        collected: list[str] = []
        base_indent: int | None = None
        while idx < len(tokens):
            ind, text_part, _ = tokens[idx]
            if ind <= parent_indent:
                break
            if base_indent is None:
                base_indent = ind
            prefix = " " * max(0, ind - base_indent)
            collected.append(prefix + text_part)
            idx += 1
        joiner = "\n" if style.startswith("|") else " "
        return joiner.join(collected), idx

    def parse_list(idx: int, list_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while idx < len(tokens):
            ind, content, _ = tokens[idx]
            if ind < list_indent:
                break
            if ind > list_indent:
                break
            if not (content.startswith("- ") or content == "-"):
                break
            rest = content[1:].lstrip(" ")
            if not rest:
                idx += 1
                if idx < len(tokens) and tokens[idx][0] > list_indent:
                    val, idx = parse_block(idx, tokens[idx][0])
                    items.append(val)
                else:
                    items.append(None)
                continue

            colon_pos = _find_colon_split(rest)
            if colon_pos != -1 and not rest.startswith("{") and not rest.startswith("["):
                # Inline dict item inside sequence: `- key: value`
                item_indent = list_indent + 2
                item_dict: dict[str, Any] = {}
                key = str(_parse_yaml_scalar(rest[:colon_pos]))
                val_str = rest[colon_pos + 1 :].strip()
                idx += 1
                if val_str in {"|", ">", "|-", ">-"}:
                    val, idx = parse_block_scalar(idx, list_indent, val_str)
                    item_dict[key] = val
                elif val_str:
                    item_dict[key] = _parse_yaml_scalar(val_str)
                else:
                    if idx < len(tokens) and tokens[idx][0] > item_indent:
                        val, idx = parse_block(idx, tokens[idx][0])
                        item_dict[key] = val
                    elif idx < len(tokens) and tokens[idx][0] == item_indent and (
                        tokens[idx][1].startswith("- ") or tokens[idx][1] == "-"
                    ):
                        val, idx = parse_list(idx, item_indent)
                        item_dict[key] = val
                    else:
                        item_dict[key] = None
                # Consume additional keys belonging to this sequence dict item
                while idx < len(tokens):
                    next_ind, next_content, _ = tokens[idx]
                    if next_ind < item_indent:
                        break
                    if next_ind == item_indent and (
                        next_content.startswith("- ") or next_content == "-"
                    ):
                        break
                    if next_ind > item_indent:
                        break
                    cpos = _find_colon_split(next_content)
                    if cpos == -1:
                        break
                    k2 = str(_parse_yaml_scalar(next_content[:cpos]))
                    v2_str = next_content[cpos + 1 :].strip()
                    idx += 1
                    if v2_str in {"|", ">", "|-", ">-"}:
                        v2, idx = parse_block_scalar(idx, next_ind, v2_str)
                        item_dict[k2] = v2
                    elif v2_str:
                        item_dict[k2] = _parse_yaml_scalar(v2_str)
                    else:
                        if idx < len(tokens) and tokens[idx][0] > next_ind:
                            v2, idx = parse_block(idx, tokens[idx][0])
                            item_dict[k2] = v2
                        elif idx < len(tokens) and tokens[idx][0] == next_ind and (
                            tokens[idx][1].startswith("- ") or tokens[idx][1] == "-"
                        ):
                            v2, idx = parse_list(idx, next_ind)
                            item_dict[k2] = v2
                        else:
                            item_dict[k2] = None
                items.append(item_dict)
            else:
                items.append(_parse_yaml_scalar(rest))
                idx += 1
        return items, idx

    def parse_mapping(idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while idx < len(tokens):
            ind, content, lineno = tokens[idx]
            if ind < map_indent:
                break
            if ind > map_indent:
                break
            if content.startswith("- ") or content == "-":
                break
            cpos = _find_colon_split(content)
            if cpos == -1:
                raise ValueError(f"Invalid YAML mapping at line {lineno}: {content!r}")
            key = str(_parse_yaml_scalar(content[:cpos]))
            val_str = content[cpos + 1 :].strip()
            idx += 1
            if val_str in {"|", ">", "|-", ">-"}:
                val, idx = parse_block_scalar(idx, map_indent, val_str)
                mapping[key] = val
            elif val_str:
                mapping[key] = _parse_yaml_scalar(val_str)
            else:
                if idx < len(tokens) and tokens[idx][0] > map_indent:
                    val, idx = parse_block(idx, tokens[idx][0])
                    mapping[key] = val
                elif idx < len(tokens) and tokens[idx][0] == map_indent and (
                    tokens[idx][1].startswith("- ") or tokens[idx][1] == "-"
                ):
                    val, idx = parse_list(idx, map_indent)
                    mapping[key] = val
                else:
                    mapping[key] = None
        return mapping, idx

    parsed, _ = parse_block(0, tokens[0][0])
    return parsed


def load_openapi_document(raw_text: str) -> dict[str, Any]:
    """Load an OpenAPI 3.0/3.1 document from JSON or YAML text."""
    stripped = raw_text.lstrip()
    if not stripped:
        raise ValueError("Empty OpenAPI document")
    if stripped.startswith("{"):
        doc = json.loads(raw_text)
    else:
        try:
            doc = json.loads(raw_text)
        except json.JSONDecodeError:
            doc = parse_yaml_subset(raw_text)
    if not isinstance(doc, dict):
        raise ValueError("OpenAPI root document must be a JSON/YAML object")
    if "openapi" not in doc and "paths" not in doc:
        raise ValueError("Document does not appear to be a valid OpenAPI 3.x specification")
    return doc


def load_openapi_file(path: str | Path) -> dict[str, Any]:
    """Read and parse an OpenAPI JSON/YAML file from disk."""
    raw = Path(path).read_text(encoding="utf-8")
    return load_openapi_document(raw)


# ---------------------------------------------------------------------------
# OpenAPI Zero-Trust Auditor Engine
# ---------------------------------------------------------------------------


class OpenAPIZeroTrustAuditor:
    """Audits OpenAPI 3.0/3.1 specifications against 18 zero-trust rules."""

    def __init__(
        self,
        *,
        max_pagination_limit: int = 500,
        allow_localhost_http: bool = False,
    ) -> None:
        self.max_pagination_limit = max_pagination_limit
        self.allow_localhost_http = allow_localhost_http

    def audit(
        self,
        spec: dict[str, Any],
        *,
        source_file: str = "<memory>",
    ) -> OpenAPIAuditReport:
        findings: list[Finding] = []
        info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
        spec_title = str(info.get("title", "Untitled API"))
        spec_version = str(info.get("version", "0.0.0"))
        openapi_version = str(spec.get("openapi", "unknown"))

        components = spec.get("components") if isinstance(spec.get("components"), dict) else {}
        security_schemes = (
            components.get("securitySchemes")
            if isinstance(components.get("securitySchemes"), dict)
            else {}
        )
        global_security = spec.get("security")

        # 1. Server transport & security scheme global checks
        self._check_servers(spec, findings)
        self._check_security_schemes(security_schemes, findings)
        self._check_webhooks(spec, findings)

        # 2. Path & operation-level checks
        paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
        endpoints_scanned = 0
        for path_str, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            path_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []

            self._check_shadow_or_debug_path(path_str, findings)
            self._check_legacy_version_path(path_str, findings)

            for method in HTTP_METHODS:
                operation = path_item.get(method)
                if not isinstance(operation, dict):
                    continue
                endpoints_scanned += 1
                self._audit_operation(
                    spec=spec,
                    path_str=path_str,
                    method=method,
                    operation=operation,
                    path_params=path_params,
                    global_security=global_security,
                    security_schemes=security_schemes,
                    findings=findings,
                )

        score, grade = self._compute_score(findings, endpoints_scanned)
        owasp_summary: dict[str, int] = {}
        severity_counts: dict[str, int] = {k: 0 for k in SEVERITY_ORDER}
        for finding in findings:
            owasp_summary[finding.owasp_category] = (
                owasp_summary.get(finding.owasp_category, 0) + 1
            )
            severity_counts[finding.severity] = (
                severity_counts.get(finding.severity, 0) + 1
            )

        findings.sort(
            key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.path, f.method)
        )

        return OpenAPIAuditReport(
            spec_title=spec_title,
            spec_version=spec_version,
            openapi_version=openapi_version,
            endpoints_scanned=endpoints_scanned,
            score=score,
            grade=grade,
            findings=findings,
            owasp_summary=owasp_summary,
            severity_counts=severity_counts,
            source_file=source_file,
        )

    def _resolve_ref(
        self,
        spec: dict[str, Any],
        obj: Any,
        seen: frozenset[str] = frozenset(),
    ) -> Any:
        if not isinstance(obj, dict) or "$ref" not in obj:
            return obj
        ref = obj["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/") or ref in seen:
            return obj
        current: Any = spec
        for part in ref[2:].split("/"):
            key = part.replace("~1", "/").replace("~0", "~")
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return obj
        return self._resolve_ref(spec, current, seen | {ref})

    def _check_servers(self, spec: dict[str, Any], findings: list[Finding]) -> None:
        servers = spec.get("servers")
        if not isinstance(servers, list) or not servers:
            findings.append(
                Finding(
                    rule_id="OAPI-001",
                    title="Missing HTTPS Server Declaration",
                    severity="MEDIUM",
                    owasp_category="API8:2023",
                    path="servers",
                    method="",
                    message="OpenAPI specification defines no explicit HTTPS servers; clients may default to insecure transport.",
                    remediation="Declare explicit https:// production server URLs under top-level 'servers'.",
                    evidence={"servers": servers},
                )
            )
            return

        for srv in servers:
            if not isinstance(srv, dict):
                continue
            url = str(srv.get("url", "")).strip()
            if not url:
                continue
            parsed = urlparse(url)
            if parsed.scheme.lower() == "http":
                host = (parsed.hostname or "").lower()
                if self.allow_localhost_http and host in {"localhost", "127.0.0.1", "::1"}:
                    continue
                findings.append(
                    Finding(
                        rule_id="OAPI-001",
                        title="Insecure Cleartext HTTP Server URL",
                        severity="HIGH",
                        owasp_category="API8:2023",
                        path="servers",
                        method="",
                        message=f"Server URL '{url}' uses cleartext HTTP instead of TLS-protected HTTPS.",
                        remediation="Migrate all API server entries to 'https://' with TLS 1.2+ / 1.3 and HSTS.",
                        evidence={"url": url},
                    )
                )

    def _check_security_schemes(
        self, security_schemes: dict[str, Any], findings: list[Finding]
    ) -> None:
        for name, scheme in security_schemes.items():
            if not isinstance(scheme, dict):
                continue
            stype = str(scheme.get("type", "")).lower()
            http_scheme = str(scheme.get("scheme", "")).lower()
            location = str(scheme.get("in", "")).lower()

            if stype == "http" and http_scheme == "basic":
                findings.append(
                    Finding(
                        rule_id="OAPI-004",
                        title="Weak HTTP Basic Authentication Scheme",
                        severity="HIGH",
                        owasp_category="API2:2023",
                        path=f"components.securitySchemes.{name}",
                        method="",
                        message=f"Security scheme '{name}' relies on static HTTP Basic credentials.",
                        remediation="Replace HTTP Basic with OAuth2/OIDC short-lived JWTs or mutual TLS (mTLS).",
                        evidence={"scheme": name, "type": stype, "http_scheme": http_scheme},
                    )
                )
            elif stype == "apikey" and location in {"query", "cookie"}:
                findings.append(
                    Finding(
                        rule_id="OAPI-004",
                        title="Insecure API Key Transport Location",
                        severity="HIGH",
                        owasp_category="API2:2023",
                        path=f"components.securitySchemes.{name}",
                        method="",
                        message=f"API key scheme '{name}' is transmitted via '{location}', exposing credentials in logs/referrers/CSRF.",
                        remediation="Transmit credentials via Authorization header with OAuth2/OIDC or mTLS rather than query/cookie API keys.",
                        evidence={"scheme": name, "in": location},
                    )
                )
            elif stype == "oauth2":
                flows = scheme.get("flows") if isinstance(scheme.get("flows"), dict) else {}
                for legacy_flow in ("implicit", "password"):
                    if legacy_flow in flows:
                        findings.append(
                            Finding(
                                rule_id="OAPI-005",
                                title="Deprecated OAuth2 Grant Flow",
                                severity="HIGH",
                                owasp_category="API2:2023",
                                path=f"components.securitySchemes.{name}.flows.{legacy_flow}",
                                method="",
                                message=f"OAuth2 scheme '{name}' enables deprecated '{legacy_flow}' flow forbidden by OAuth 2.1.",
                                remediation="Use 'authorizationCode' with PKCE or 'clientCredentials' with sender-constrained tokens (mTLS/DPoP).",
                                evidence={"scheme": name, "flow": legacy_flow},
                            )
                        )
                all_scopes: dict[str, Any] = {}
                for flow_cfg in flows.values():
                    if isinstance(flow_cfg, dict) and isinstance(flow_cfg.get("scopes"), dict):
                        all_scopes.update(flow_cfg["scopes"])
                if not all_scopes:
                    findings.append(
                        Finding(
                            rule_id="OAPI-005",
                            title="OAuth2 Security Scheme Without Scopes",
                            severity="MEDIUM",
                            owasp_category="API2:2023",
                            path=f"components.securitySchemes.{name}",
                            method="",
                            message=f"OAuth2 scheme '{name}' defines zero granular authorization scopes.",
                            remediation="Define least-privilege resource/action scopes (e.g., 'orders:read', 'orders:write').",
                            evidence={"scheme": name},
                        )
                    )

    def _check_webhooks(self, spec: dict[str, Any], findings: list[Finding]) -> None:
        webhooks = spec.get("webhooks")
        if not isinstance(webhooks, dict):
            return
        for wh_name, wh_item in webhooks.items():
            if not isinstance(wh_item, dict):
                continue
            for method in HTTP_METHODS:
                op = wh_item.get(method)
                if not isinstance(op, dict):
                    continue
                params = op.get("parameters") if isinstance(op.get("parameters"), list) else []
                header_names = set()
                for raw_p in params:
                    p = self._resolve_ref(spec, raw_p)
                    if isinstance(p, dict) and str(p.get("in", "")).lower() == "header":
                        header_names.add(str(p.get("name", "")).lower())
                has_sig = bool(header_names & WEBHOOK_SIG_HEADERS)
                has_sec = bool(op.get("security"))
                if not has_sig and not has_sec:
                    findings.append(
                        Finding(
                            rule_id="OAPI-018",
                            title="Unsigned Webhook Callback Definition",
                            severity="LOW",
                            owasp_category="API10:2023",
                            path=f"webhooks.{wh_name}",
                            method=method,
                            message=f"Webhook '{wh_name}' declares neither HMAC signature header nor security scheme.",
                            remediation="Require HMAC-SHA256 signature verification header (e.g., X-Signature-256) and replay timestamp.",
                            evidence={"webhook": wh_name, "headers": sorted(header_names)},
                        )
                    )

    def _check_shadow_or_debug_path(self, path_str: str, findings: list[Finding]) -> None:
        for pat in SHADOW_DEBUG_PATH_PATTERNS:
            if pat.search(path_str):
                findings.append(
                    Finding(
                        rule_id="OAPI-016",
                        title="Shadow or Debug Endpoint Exposed in API Contract",
                        severity="CRITICAL",
                        owasp_category="API9:2023",
                        path=path_str,
                        method="",
                        message=f"Diagnostic/debug path '{path_str}' is exposed in the API specification.",
                        remediation="Remove debug/internal/actuator endpoints from external contracts and block them at the API gateway.",
                        evidence={"path": path_str},
                    )
                )
                return

    def _check_legacy_version_path(self, path_str: str, findings: list[Finding]) -> None:
        if LEGACY_VERSION_PATTERN.search(path_str):
            findings.append(
                Finding(
                    rule_id="OAPI-015",
                    title="Legacy or Pre-Release API Version Path Active",
                    severity="MEDIUM",
                    owasp_category="API9:2023",
                    path=path_str,
                    method="",
                    message=f"Path '{path_str}' exposes a legacy/pre-release API version segment.",
                    remediation="Decommission legacy API versions or enforce RFC 8594 Sunset headers with gateway retirement policies.",
                    evidence={"path": path_str},
                )
            )

    def _audit_operation(
        self,
        *,
        spec: dict[str, Any],
        path_str: str,
        method: str,
        operation: dict[str, Any],
        path_params: list[Any],
        global_security: Any,
        security_schemes: dict[str, Any],
        findings: list[Finding],
    ) -> None:
        # Resolve effective security requirements
        if "security" in operation:
            effective_security = operation.get("security")
            explicitly_empty = effective_security == []
        else:
            effective_security = global_security
            explicitly_empty = effective_security == []

        is_health = path_str.rstrip("/").lower() in HEALTH_EXEMPT_PATHS

        # OAPI-002: Missing or explicitly disabled security
        if not is_health and (not effective_security or explicitly_empty):
            findings.append(
                Finding(
                    rule_id="OAPI-002",
                    title="Unauthenticated / Anonymous API Endpoint",
                    severity="CRITICAL",
                    owasp_category="API2:2023",
                    path=path_str,
                    method=method,
                    message=(
                        f"Endpoint '{method.upper()} {path_str}' explicitly disables auth via 'security: []'."
                        if explicitly_empty
                        else f"Endpoint '{method.upper()} {path_str}' has no global or operation-level 'security' requirement."
                    ),
                    remediation="Enforce OAuth2/OIDC or mTLS authentication in 'security' unless explicitly documented as a public endpoint.",
                    evidence={"explicit_empty": explicitly_empty},
                )
            )

        # Collect active scopes across effective security requirements
        active_scopes: list[str] = []
        if isinstance(effective_security, list):
            for req in effective_security:
                if not isinstance(req, dict):
                    continue
                for scheme_name, scopes in req.items():
                    if isinstance(scopes, list):
                        active_scopes.extend(str(s) for s in scopes)
                    scheme_def = security_schemes.get(scheme_name, {})
                    if (
                        isinstance(scheme_def, dict)
                        and str(scheme_def.get("type", "")).lower() in {"oauth2", "openidconnect"}
                        and not scopes
                    ):
                        findings.append(
                            Finding(
                                rule_id="OAPI-005",
                                title="OAuth2/OIDC Endpoint Missing Required Scopes",
                                severity="MEDIUM",
                                owasp_category="API5:2023",
                                path=path_str,
                                method=method,
                                message=f"Endpoint '{method.upper()} {path_str}' invokes '{scheme_name}' with an empty scope list.",
                                remediation="Bind explicit least-privilege scopes (e.g., ['orders:read']) on every protected operation.",
                                evidence={"scheme": scheme_name},
                            )
                        )

        # OAPI-003: BOLA risk on object-identifier path parameters
        path_template_vars = re.findall(r"\{([^}]+)\}", path_str)
        bola_vars = [
            var
            for var in path_template_vars
            if any(pat.search(var) for pat in BOLA_PARAM_PATTERNS)
        ]
        has_bola_guard = bool(
            operation.get("x-ownership-check")
            or operation.get("x-bola-guard")
            or operation.get("x-tenant-isolation")
            or any(":" in s or "." in s for s in active_scopes)
        )
        if bola_vars and not has_bola_guard:
            findings.append(
                Finding(
                    rule_id="OAPI-003",
                    title="Potential BOLA / IDOR on Object-Identifier Path Parameter",
                    severity="HIGH",
                    owasp_category="API1:2023",
                    path=path_str,
                    method=method,
                    message=(
                        f"Endpoint '{method.upper()} {path_str}' exposes object identifier(s) {bola_vars} "
                        "without declared ownership check ('x-ownership-check') or fine-grained scopes."
                    ),
                    remediation="Enforce subject-to-object ownership verification at the policy/service layer and annotate 'x-ownership-check: true' with scoped authorization.",
                    evidence={"parameters": bola_vars},
                )
            )

        # OAPI-014: BFLA administrative path guard
        if any(pat.search(path_str) for pat in ADMIN_PATH_PATTERNS):
            has_admin_scope = any(
                any(k in s.lower() for k in ("admin", "manage", "write:system", "ops", "super"))
                for s in active_scopes
            ) or bool(operation.get("x-rbac-roles"))
            if not has_admin_scope:
                findings.append(
                    Finding(
                        rule_id="OAPI-014",
                        title="Broken Function Level Authorization (BFLA) Risk on Admin Route",
                        severity="HIGH",
                        owasp_category="API5:2023",
                        path=path_str,
                        method=method,
                        message=f"Privileged route '{method.upper()} {path_str}' lacks dedicated administrative scopes or 'x-rbac-roles'.",
                        remediation="Enforce distinct admin-tier OAuth2 scopes/RBAC claims and isolate admin routes behind a separate gateway listener.",
                        evidence={"active_scopes": active_scopes},
                    )
                )

        # OAPI-015: Deprecated operation without sunset policy
        if operation.get("deprecated") is True and not operation.get("x-sunset"):
            findings.append(
                Finding(
                    rule_id="OAPI-015",
                    title="Deprecated Operation Missing Sunset Metadata",
                    severity="MEDIUM",
                    owasp_category="API9:2023",
                    path=path_str,
                    method=method,
                    message=f"Deprecated operation '{method.upper()} {path_str}' lacks 'x-sunset' retirement date.",
                    remediation="Attach 'x-sunset' ISO-8601 date and emit RFC 8594 Sunset response headers prior to removal.",
                    evidence={"deprecated": True},
                )
            )

        # Combine path-level and operation-level parameters
        op_params = operation.get("parameters") if isinstance(operation.get("parameters"), list) else []
        merged_params = [self._resolve_ref(spec, p) for p in (*path_params, *op_params)]
        for param in merged_params:
            if not isinstance(param, dict):
                continue
            pname = str(param.get("name", ""))
            pin = str(param.get("in", "")).lower()
            pschema = self._resolve_ref(spec, param.get("schema") or {})
            if not isinstance(pschema, dict):
                pschema = {}

            # OAPI-010: Pagination upper bound check
            if pin == "query" and pname.lower() in PAGINATION_PARAM_NAMES:
                max_val = pschema.get("maximum")
                if max_val is None:
                    findings.append(
                        Finding(
                            rule_id="OAPI-010",
                            title="Unbounded Pagination Parameter (Resource Exhaustion)",
                            severity="HIGH",
                            owasp_category="API4:2023",
                            path=path_str,
                            method=method,
                            message=f"Pagination query parameter '{pname}' has no 'maximum' bound, enabling unbounded memory/DB dumps.",
                            remediation=f"Set 'minimum: 1' and 'maximum: <= {self.max_pagination_limit}' on '{pname}'.",
                            evidence={"parameter": pname},
                        )
                    )
                elif isinstance(max_val, (int, float)) and max_val > self.max_pagination_limit:
                    findings.append(
                        Finding(
                            rule_id="OAPI-010",
                            title="Excessive Pagination Upper Bound",
                            severity="MEDIUM",
                            owasp_category="API4:2023",
                            path=path_str,
                            method=method,
                            message=f"Pagination parameter '{pname}' allows maximum={max_val} (> {self.max_pagination_limit}).",
                            remediation=f"Cap '{pname}.maximum' to <= {self.max_pagination_limit} and enforce cursor pagination.",
                            evidence={"parameter": pname, "maximum": max_val},
                        )
                    )

            # OAPI-013: SSRF parameter risk
            if any(pat.search(pname) for pat in SSRF_PARAM_PATTERNS):
                has_constraint = bool(
                    pschema.get("pattern")
                    or pschema.get("enum")
                    or pschema.get("x-ssrf-allowlist")
                    or param.get("x-ssrf-allowlist")
                )
                if not has_constraint:
                    findings.append(
                        Finding(
                            rule_id="OAPI-013",
                            title="Unconstrained URL Parameter (SSRF Risk)",
                            severity="HIGH",
                            owasp_category="API7:2023",
                            path=path_str,
                            method=method,
                            message=f"Parameter '{pname}' accepts arbitrary URLs without regex allowlist, enum, or 'x-ssrf-allowlist'.",
                            remediation="Restrict outbound URL inputs to HTTPS allowlisted domains via regex/enum and block RFC1918/metadata IPs at egress.",
                            evidence={"parameter": pname, "in": pin},
                        )
                    )

        # Request body checks (Mass Assignment, Unbounded Inputs, Permissive Content-Type, SSRF fields)
        req_body = self._resolve_ref(spec, operation.get("requestBody"))
        if isinstance(req_body, dict):
            content = req_body.get("content") if isinstance(req_body.get("content"), dict) else {}
            for media_type, media_obj in content.items():
                if method in WRITE_METHODS and (
                    media_type.strip() in {"*/*", "text/plain"}
                ):
                    findings.append(
                        Finding(
                            rule_id="OAPI-017",
                            title="Permissive Request Content-Type on State-Changing Operation",
                            severity="MEDIUM",
                            owasp_category="API8:2023",
                            path=path_str,
                            method=method,
                            message=f"Write endpoint '{method.upper()} {path_str}' accepts permissive content-type '{media_type}'.",
                            remediation="Restrict requestBody content types to strict structured types such as 'application/json'.",
                            evidence={"media_type": media_type},
                        )
                    )
                if isinstance(media_obj, dict) and "schema" in media_obj:
                    self._inspect_request_schema(
                        spec=spec,
                        schema=media_obj["schema"],
                        path_str=path_str,
                        method=method,
                        findings=findings,
                    )

        # Response checks (Missing schema, Sensitive field leakage, Rate-limit headers)
        responses = operation.get("responses") if isinstance(operation.get("responses"), dict) else {}
        self._inspect_responses(
            spec=spec,
            responses=responses,
            path_str=path_str,
            method=method,
            is_health=is_health,
            findings=findings,
        )

    def _inspect_request_schema(
        self,
        *,
        spec: dict[str, Any],
        schema: Any,
        path_str: str,
        method: str,
        findings: list[Finding],
        depth: int = 0,
        field_prefix: str = "",
    ) -> None:
        if depth > 6:
            return
        resolved = self._resolve_ref(spec, schema)
        if not isinstance(resolved, dict):
            return

        for combinator in ("allOf", "oneOf", "anyOf"):
            if isinstance(resolved.get(combinator), list):
                for sub in resolved[combinator]:
                    self._inspect_request_schema(
                        spec=spec,
                        schema=sub,
                        path_str=path_str,
                        method=method,
                        findings=findings,
                        depth=depth + 1,
                        field_prefix=field_prefix,
                    )

        stype = resolved.get("type")
        props = resolved.get("properties") if isinstance(resolved.get("properties"), dict) else {}

        if (stype == "object" or props) and method in WRITE_METHODS:
            if resolved.get("additionalProperties") is not False and depth == 0:
                findings.append(
                    Finding(
                        rule_id="OAPI-006",
                        title="Mass Assignment Risk: Missing 'additionalProperties: false'",
                        severity="HIGH",
                        owasp_category="API3:2023",
                        path=path_str,
                        method=method,
                        message=f"Request schema on '{method.upper()} {path_str}' does not forbid undeclared fields ('additionalProperties: false').",
                        remediation="Set 'additionalProperties: false' on all write DTO schemas and validate payloads at the gateway.",
                        evidence={"additionalProperties": resolved.get("additionalProperties")},
                    )
                )

            unbounded_fields: list[str] = []
            for prop_name, raw_prop in props.items():
                prop = self._resolve_ref(spec, raw_prop)
                if not isinstance(prop, dict):
                    continue
                full_name = f"{field_prefix}.{prop_name}" if field_prefix else prop_name

                # OAPI-007: Privileged writable field exposed
                if prop_name.lower() in PRIVILEGED_FIELD_NAMES and not prop.get("readOnly"):
                    findings.append(
                        Finding(
                            rule_id="OAPI-007",
                            title="Mass Assignment Risk: Privileged Field Writable in Request Body",
                            severity="CRITICAL",
                            owasp_category="API3:2023",
                            path=path_str,
                            method=method,
                            message=f"Privileged property '{full_name}' is accepted in '{method.upper()} {path_str}' without 'readOnly: true'.",
                            remediation="Remove privileged attributes from write DTOs or enforce server-side allowlisted field binding.",
                            evidence={"field": full_name},
                        )
                    )

                # OAPI-013: SSRF field in request body
                if any(pat.search(prop_name) for pat in SSRF_PARAM_PATTERNS):
                    if not (prop.get("pattern") or prop.get("enum") or prop.get("x-ssrf-allowlist")):
                        findings.append(
                            Finding(
                                rule_id="OAPI-013",
                                title="Unconstrained URL Field in Request Body (SSRF Risk)",
                                severity="HIGH",
                                owasp_category="API7:2023",
                                path=path_str,
                                method=method,
                                message=f"Request field '{full_name}' accepts arbitrary URLs without allowlist pattern/enum.",
                                remediation="Validate outbound webhook/callback URLs with strict HTTPS host allowlists and egress proxy isolation.",
                                evidence={"field": full_name},
                            )
                        )

                # OAPI-012: Unbounded string/array check
                ptype = prop.get("type")
                if ptype == "string" and not (
                    prop.get("maxLength") or prop.get("enum") or prop.get("format") in {"uuid", "date", "date-time", "email"}
                ):
                    unbounded_fields.append(full_name)
                elif ptype == "array" and prop.get("maxItems") is None:
                    unbounded_fields.append(full_name)

                if prop.get("type") == "object" or isinstance(prop.get("properties"), dict):
                    self._inspect_request_schema(
                        spec=spec,
                        schema=prop,
                        path_str=path_str,
                        method=method,
                        findings=findings,
                        depth=depth + 1,
                        field_prefix=full_name,
                    )

            if unbounded_fields and depth == 0:
                findings.append(
                    Finding(
                        rule_id="OAPI-012",
                        title="Unbounded String or Array Input in Request Schema",
                        severity="MEDIUM",
                        owasp_category="API4:2023",
                        path=path_str,
                        method=method,
                        message=f"Request fields {unbounded_fields[:5]} lack 'maxLength' or 'maxItems' bounds.",
                        remediation="Constrain string fields with 'maxLength' and arrays with 'maxItems' to mitigate payload-amplification DoS.",
                        evidence={"fields": unbounded_fields},
                    )
                )

    def _inspect_responses(
        self,
        *,
        spec: dict[str, Any],
        responses: dict[str, Any],
        path_str: str,
        method: str,
        is_health: bool,
        findings: list[Finding],
    ) -> None:
        has_429 = "429" in responses
        has_ratelimit_header = False

        for status_code, raw_resp in responses.items():
            resp = self._resolve_ref(spec, raw_resp)
            if not isinstance(resp, dict):
                continue
            headers = resp.get("headers") if isinstance(resp.get("headers"), dict) else {}
            lower_headers = {h.lower() for h in headers}
            if lower_headers & {
                "x-ratelimit-limit",
                "ratelimit-limit",
                "x-rate-limit-limit",
                "retry-after",
            }:
                has_ratelimit_header = True

            if str(status_code) in {"200", "201"}:
                content = resp.get("content") if isinstance(resp.get("content"), dict) else {}
                if not content:
                    findings.append(
                        Finding(
                            rule_id="OAPI-008",
                            title="Missing Success Response Schema",
                            severity="MEDIUM",
                            owasp_category="API3:2023",
                            path=path_str,
                            method=method,
                            message=f"HTTP {status_code} response on '{method.upper()} {path_str}' lacks content schema definition.",
                            remediation="Define explicit response schemas to prevent unintended internal model serialization (BOPLA).",
                            evidence={"status_code": str(status_code)},
                        )
                    )
                    continue
                for media_obj in content.values():
                    if not isinstance(media_obj, dict):
                        continue
                    if "schema" not in media_obj:
                        findings.append(
                            Finding(
                                rule_id="OAPI-008",
                                title="Missing Response Media Schema",
                                severity="MEDIUM",
                                owasp_category="API3:2023",
                                path=path_str,
                                method=method,
                                message=f"HTTP {status_code} media entry on '{method.upper()} {path_str}' omits 'schema'.",
                                remediation="Provide a strict response schema for every media type.",
                                evidence={"status_code": str(status_code)},
                            )
                        )
                    else:
                        self._scan_response_schema_leaks(
                            spec=spec,
                            schema=media_obj["schema"],
                            path_str=path_str,
                            method=method,
                            status_code=str(status_code),
                            findings=findings,
                        )

        if not is_health and not (has_429 or has_ratelimit_header):
            findings.append(
                Finding(
                    rule_id="OAPI-011",
                    title="Missing Rate-Limit Contract (429 / RateLimit Headers)",
                    severity="MEDIUM",
                    owasp_category="API4:2023",
                    path=path_str,
                    method=method,
                    message=f"Endpoint '{method.upper()} {path_str}' declares neither HTTP 429 response nor RateLimit headers.",
                    remediation="Document HTTP 429 Too Many Requests and standard RateLimit-Limit / Retry-After headers backed by gateway enforcement.",
                    evidence={"has_429": has_429, "has_ratelimit_header": has_ratelimit_header},
                )
            )

    def _scan_response_schema_leaks(
        self,
        *,
        spec: dict[str, Any],
        schema: Any,
        path_str: str,
        method: str,
        status_code: str,
        findings: list[Finding],
        depth: int = 0,
        prefix: str = "",
    ) -> None:
        if depth > 6:
            return
        resolved = self._resolve_ref(spec, schema)
        if not isinstance(resolved, dict):
            return

        for combinator in ("allOf", "oneOf", "anyOf"):
            if isinstance(resolved.get(combinator), list):
                for sub in resolved[combinator]:
                    self._scan_response_schema_leaks(
                        spec=spec,
                        schema=sub,
                        path_str=path_str,
                        method=method,
                        status_code=status_code,
                        findings=findings,
                        depth=depth + 1,
                        prefix=prefix,
                    )

        if resolved.get("type") == "array" and "items" in resolved:
            self._scan_response_schema_leaks(
                spec=spec,
                schema=resolved["items"],
                path_str=path_str,
                method=method,
                status_code=status_code,
                findings=findings,
                depth=depth + 1,
                prefix=f"{prefix}[]" if prefix else "[]",
            )

        props = resolved.get("properties") if isinstance(resolved.get("properties"), dict) else {}
        for prop_name, raw_prop in props.items():
            prop = self._resolve_ref(spec, raw_prop)
            if not isinstance(prop, dict):
                continue
            full_name = f"{prefix}.{prop_name}" if prefix else prop_name
            if prop_name.lower() in SENSITIVE_RESPONSE_FIELDS and not prop.get("writeOnly"):
                findings.append(
                    Finding(
                        rule_id="OAPI-009",
                        title="Sensitive Field Exposed in Response Schema",
                        severity="CRITICAL",
                        owasp_category="API3:2023",
                        path=path_str,
                        method=method,
                        message=f"Sensitive attribute '{full_name}' is serialized in HTTP {status_code} response without 'writeOnly: true'.",
                        remediation="Exclude secrets, password hashes, PII/SSN, and raw tokens from response DTOs.",
                        evidence={"field": full_name, "status_code": status_code},
                    )
                )
            if (
                prop.get("type") in {"object", "array"}
                or isinstance(prop.get("properties"), dict)
                or "items" in prop
            ):
                self._scan_response_schema_leaks(
                    spec=spec,
                    schema=prop,
                    path_str=path_str,
                    method=method,
                    status_code=status_code,
                    findings=findings,
                    depth=depth + 1,
                    prefix=full_name,
                )

    @staticmethod
    def _compute_score(findings: list[Finding], endpoints_scanned: int) -> tuple[int, str]:
        if endpoints_scanned == 0 and not findings:
            return 100, "A"
        penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
        score = max(0, 100 - penalty)
        if score >= 90:
            grade = "A"
        elif score >= 80:
            grade = "B"
        elif score >= 70:
            grade = "C"
        elif score >= 55:
            grade = "D"
        else:
            grade = "F"
        return score, grade


def audit_openapi_file(path: str | Path, **kwargs: Any) -> OpenAPIAuditReport:
    """Convenience helper to load and audit an OpenAPI JSON/YAML file."""
    spec = load_openapi_file(path)
    return OpenAPIZeroTrustAuditor(**kwargs).audit(spec, source_file=str(path))
