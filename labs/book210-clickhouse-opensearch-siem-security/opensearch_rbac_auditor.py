#!/usr/bin/env python3
"""
OpenSearch Security & Elasticsearch X-Pack RBAC Auditor (Pillar II)
====================================================================
Zero-dependency Python 3.11+ static auditor for Book210_EN:
  Book210_EN_ClickHouse_OpenSearch_And_HighVolume_SIEM_Security_9_99USD

Product Alignment: LS-123 | tool_263 (OpenSearch & Elasticsearch Security Pack)

Implements 15 deterministic rules (OSES-001 through OSES-015) across:
  - OpenSearch / Elasticsearch node configs (opensearch.yml, elasticsearch.yml)
  - Security plugin configs (config.yml, roles.yml, roles_mapping.yml, audit.yml, internal_users.yml)
  - Dashboards / Kibana configs (opensearch_dashboards.yml, kibana.yml)
  - ISM / ILM policy JSON, Snapshot Repository JSON, Index Template JSON, and normalized inventory JSON

Zero third-party dependencies. Always run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B opensearch_rbac_auditor.py --target <path>
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "OpenSearchElasticsearchRBACAuditor"
TOOL_VERSION = "1.0.0"
PRODUCT_PACK = "LS-123 / tool_263"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: str
    pillar: str
    pack: str
    cwe: str
    compliance: tuple[str, ...]
    remediation: str


RULES: dict[str, RuleMeta] = {
    "OSES-001": RuleMeta(
        rule_id="OSES-001",
        title="Disabled Transport-Layer TLS or Plaintext HTTP Security Layer",
        severity="CRITICAL",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-319",
        compliance=("SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2", "HIPAA 164.312(e)", "EU NIS2 Art 21"),
        remediation=(
            "Enable plugins.security.ssl.transport.enabled=true and plugins.security.ssl.http.enabled=true "
            "(or xpack.security.transport/http.ssl.enabled=true); never set plugins.security.disabled=true."
        ),
    ),
    "OSES-002": RuleMeta(
        rule_id="OSES-002",
        title="Anonymous Access Enabled or Unsafe Demo Certificates Permitted",
        severity="CRITICAL",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-306",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 8.2", "NIST SP 800-92"),
        remediation=(
            "Disable http.anonymous_auth_enabled and xpack.security.authc.anonymous; set "
            "plugins.security.allow_unsafe_democertificates=false and deploy CA-signed mTLS certificates."
        ),
    ),
    "OSES-003": RuleMeta(
        rule_id="OSES-003",
        title="Over-Privileged Superadmin Wildcard Cluster or Index Role (* / all_access)",
        severity="CRITICAL",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-269",
        compliance=("SOC 2 CC6.2", "ISO 27001:2022 A.8.2", "PCI-DSS 4.0 Req 7.2", "HIPAA 164.312(a)(1)"),
        remediation=(
            "Replace wildcard cluster_permissions/index_patterns/allowed_actions ('*' or 'unlimited') with "
            "least-privilege action groups, and restrict all_access/superuser bindings to break-glass groups."
        ),
    ),
    "OSES-004": RuleMeta(
        rule_id="OSES-004",
        title="Missing Document-Level Security (DLS) on Multi-Tenant SIEM Indices",
        severity="HIGH",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-284",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.3", "PCI-DSS 4.0 Req 7.2", "HIPAA 164.312(a)(1)"),
        remediation=(
            "Attach explicit Document-Level Security (dls) query filters binding tenant_id/org_id "
            "(e.g., {\"term\": {\"tenant_id\": \"${attr.jwt.tenant_id}\"}}) on all multi-tenant SIEM index roles."
        ),
    ),
    "OSES-005": RuleMeta(
        rule_id="OSES-005",
        title="Missing Field-Level Security (FLS) and PII Field Anonymization",
        severity="HIGH",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-359",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.11", "PCI-DSS 4.0 Req 3.4", "HIPAA 164.312(a)(2)(iv)"),
        remediation=(
            "Define fls exclusion patterns (~ssn, ~credit_card, ~pan, ~auth_token) and masked_fields "
            "BLAKE2b/SHA-256 anonymization rules for analyst and non-privileged SIEM roles."
        ),
    ),
    "OSES-006": RuleMeta(
        rule_id="OSES-006",
        title="Missing ISM/ILM Hot-Warm-Cold-Frozen WORM Retention Controls",
        severity="HIGH",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-779",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 10.5", "NIST SP 800-92"),
        remediation=(
            "Configure ISM/ILM lifecycle policies with warm/cold read_only WORM transitions, snapshot "
            "archival, and retention windows >= 90 days (>= 365 days for PCI-DSS 4.0 regulated logs)."
        ),
    ),
    "OSES-007": RuleMeta(
        rule_id="OSES-007",
        title="Unencrypted or Mutable S3/GCS Snapshot Repository Lacking Object Lock WORM",
        severity="CRITICAL",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-311",
        compliance=("SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 3.5", "HIPAA 164.312(a)(2)(iv)"),
        remediation=(
            "Enforce server_side_encryption=true with KMS CMEK, S3 Object Lock / GCS Bucket Lock WORM "
            "retention, and IAM workload identity (no static access_key/secret_key) on all snapshot repositories."
        ),
    ),
    "OSES-008": RuleMeta(
        rule_id="OSES-008",
        title="Unrestricted Cross-Cluster Search (CCS) or Wildcard Remote Cluster Permissions",
        severity="HIGH",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-285",
        compliance=("SOC 2 CC6.2", "ISO 27001:2022 A.8.22", "PCI-DSS 4.0 Req 7.2"),
        remediation=(
            "Scope Cross-Cluster Search remote cluster permissions to explicit cluster aliases and tenant "
            "index patterns instead of '*:*', and enforce mTLS between remote seed clusters."
        ),
    ),
    "OSES-009": RuleMeta(
        rule_id="OSES-009",
        title="Disabled or Incomplete Security Compliance Audit Logging",
        severity="HIGH",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-778",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 10.2", "HIPAA 164.312(b)", "NIST SP 800-92"),
        remediation=(
            "Enable security audit logging (audit.type != noop), capture FAILED_LOGIN, MISSING_PRIVILEGES, "
            "SSL_EXCEPTION, and COMPLIANCE_DOC_WRITE events, and ship audit logs to an isolated index/sink."
        ),
    ),
    "OSES-010": RuleMeta(
        rule_id="OSES-010",
        title="Dashboards/Kibana Missing OIDC/SAML SSO, Multi-Tenancy, or Secure TLS Cookies",
        severity="HIGH",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-614",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 8.4", "EU NIS2 Art 21"),
        remediation=(
            "Configure OIDC/SAML SSO authentication on Dashboards/Kibana, enable server.ssl.enabled=true, "
            "set opensearch_security.cookie.secure=true, and enforce multi-tenancy isolation."
        ),
    ),
    "OSES-011": RuleMeta(
        rule_id="OSES-011",
        title="Unsafe Script / Painless Sandbox, ReDoS Regex, or Wildcard Remote Reindex",
        severity="CRITICAL",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-94",
        compliance=("SOC 2 CC6.6", "ISO 27001:2022 A.8.9", "PCI-DSS 4.0 Req 2.2"),
        remediation=(
            "Restrict script.allowed_types to stored scripts, disable script.painless.regex.enabled (or set "
            "regex.limit-factor), disable dynamic scripting, and remove wildcard reindex.remote.whitelist."
        ),
    ),
    "OSES-012": RuleMeta(
        rule_id="OSES-012",
        title="Weak TLS Protocols, Disabled Hostname Verification, or Prod Default Security Init",
        severity="HIGH",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-295",
        compliance=("SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2"),
        remediation=(
            "Set enforce_hostname_verification=true, verification_mode=full, restrict enabled_protocols to "
            "TLSv1.2/TLSv1.3 only, and set allow_default_init_securityindex=false in production."
        ),
    ),
    "OSES-013": RuleMeta(
        rule_id="OSES-013",
        title="Missing Memory Circuit-Breakers, Field Limits, or Disk Watermark Guardrails",
        severity="MEDIUM",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-400",
        compliance=("SOC 2 A1.2", "ISO 27001:2022 A.8.6", "EU NIS2 Art 21"),
        remediation=(
            "Enforce indices.breaker.total.limit <= 95%, index.mapping.total_fields.limit <= 2000, bounded "
            "search.max_buckets, and cluster.routing.allocation.disk.threshold_enabled=true."
        ),
    ),
    "OSES-014": RuleMeta(
        rule_id="OSES-014",
        title="Over-Exposed Security REST API or Default Demo Internal User Hashes",
        severity="MEDIUM",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-798",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 2.2"),
        remediation=(
            "Limit plugins.security.restapi.roles_enabled strictly to dedicated security_admin roles and "
            "purge/rotate all default demo bcrypt hashes (admin/kibanaserver/logstash) in internal_users.yml."
        ),
    ),
    "OSES-015": RuleMeta(
        rule_id="OSES-015",
        title="Uncontrolled Index Auto-Creation or Permissive Dynamic Mapping on Security Indices",
        severity="MEDIUM",
        pillar="OpenSearch & Elasticsearch",
        pack=PRODUCT_PACK,
        cwe="CWE-20",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.9", "NIST SP 800-92"),
        remediation=(
            "Set action.auto_create_index to an explicit allowlist (or false) and configure security index "
            "templates with dynamic='strict' or 'false' to prevent mapping-type poisoning and shard explosion."
        ),
    ),
}

KNOWN_DEMO_HASHES = {
    "$2y$12$VcCDgh2NDk07JGN0rjGbM.Ad41qVR/YFJcgHp0UGns5JDymv..TOG",  # OpenSearch default 'admin'
    "$2a$12$4AcgAt3xwOWadA5s5blL6ev39OXDNhmOesEoo33eZtrq2N0YrU3H.",  # OpenSearch default 'kibanaserver'
    "$2a$12$u1ShR4l4uBS3Wz59PaE0M.dx6F15S48zY98F8qE8X7lM/99gL8z7e",  # OpenSearch demo hash
}

SIEM_INDEX_PATTERNS = ("siem", "security", "audit", "logs", "edr", "cloudtrail", "alerts", "events")
SUPERADMIN_ROLES = {"all_access", "superuser", "cluster_admin", "security_manager"}
BROAD_PRINCIPALS = {"*", "all_users", "everyone", "authenticated", "developers", "analysts", "readonly"}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    file_path: str
    resource: str
    evidence: str
    remediation: str
    pillar: str = "OpenSearch & Elasticsearch"
    pack: str = PRODUCT_PACK
    cwe: str = ""
    compliance: list[str] = field(default_factory=list)
    line: int = 1


def _make_finding(rule_id: str, file_path: str, resource: str, evidence: str, line: int = 1) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=meta.rule_id,
        title=meta.title,
        severity=meta.severity,
        file_path=str(file_path),
        resource=resource,
        evidence=evidence,
        remediation=meta.remediation,
        pillar=meta.pillar,
        pack=meta.pack,
        cwe=meta.cwe,
        compliance=list(meta.compliance),
        line=line,
    )


def _line_of(text: str, needle: str) -> int:
    idx = text.lower().find(needle.lower())
    return text[:idx].count("\n") + 1 if idx >= 0 else 1


def _coerce_yaml_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return ""
    # Strip inline comments when unquoted
    if s[0] not in ('"', "'") and " #" in s:
        s = s.split(" #", 1)[0].strip()
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_coerce_yaml_scalar(p) for p in inner.split(",")]
    if s.startswith("{") and s.endswith("}"):
        try:
            return json.loads(s)
        except json.JSONDecodeError:
            return s
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none", "~"):
        return None
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if re.fullmatch(r"-?\d+\.\d+", s):
        return float(s)
    return s


def parse_yaml_stdlib(text: str) -> dict[str, Any]:
    """Indentation-aware stdlib YAML parser supporting nested mappings and lists of scalars/dicts."""
    lines = text.splitlines()
    root: dict[str, Any] = {}
    # Stack entries: (indent, container, parent_dict, parent_key)
    stack: list[tuple[int, Any, dict[str, Any] | None, str | None]] = [(-1, root, None, None)]

    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        i += 1
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue

        indent = len(raw) - len(raw.lstrip(" "))

        # Handle list item `- ...`
        if stripped.startswith("- ") or stripped == "-":
            while len(stack) > 1 and indent < stack[-1][0]:
                stack.pop()
            top_indent, top_container, p_dict, p_key = stack[-1]
            # If top container is an empty dict created as placeholder for a key at lower indent, convert to list
            if isinstance(top_container, dict) and not top_container and p_dict is not None and p_key is not None and indent >= top_indent:
                new_list: list[Any] = []
                p_dict[p_key] = new_list
                stack[-1] = (top_indent, new_list, p_dict, p_key)
                top_container = new_list
            elif isinstance(top_container, dict) and indent == top_indent and len(stack) > 1:
                # Sibling list item after previous dict item in a list
                stack.pop()
                top_indent, top_container, p_dict, p_key = stack[-1]

            if not isinstance(top_container, list):
                continue

            item_body = stripped[2:].strip() if stripped.startswith("- ") else ""
            if ":" in item_body and not item_body.startswith(("{", '"', "'")):
                k, v = item_body.split(":", 1)
                item_dict: dict[str, Any] = {}
                top_container.append(item_dict)
                k = k.strip().strip('"').strip("'")
                v_str = v.strip()
                if v_str == "":
                    child: dict[str, Any] = {}
                    item_dict[k] = child
                    stack.append((indent + 2, item_dict, None, None))
                    stack.append((indent + 2, child, item_dict, k))
                else:
                    item_dict[k] = _coerce_yaml_scalar(v_str)
                    stack.append((indent + 2, item_dict, None, None))
            else:
                top_container.append(_coerce_yaml_scalar(item_body))
            continue

        # Normal key: value line
        while len(stack) > 1 and indent <= stack[-1][0]:
            # Careful: if indent == item_dict indent inside list, keep item_dict
            if indent == stack[-1][0] and isinstance(stack[-1][1], dict) and stack[-1][2] is None:
                break
            stack.pop()

        container = stack[-1][1]
        if not isinstance(container, dict):
            # Pop list to get back to mapping if dedented
            while len(stack) > 1 and not isinstance(stack[-1][1], dict):
                stack.pop()
            container = stack[-1][1]
        if not isinstance(container, dict) or ":" not in stripped:
            continue

        key, val_part = stripped.split(":", 1)
        key = key.strip().strip('"').strip("'")
        val = val_part.strip()

        if val == "":
            placeholder: dict[str, Any] = {}
            container[key] = placeholder
            stack.append((indent, placeholder, container, key))
        else:
            container[key] = _coerce_yaml_scalar(val)

    return root


def _flatten_config(d: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in d.items():
        full = f"{prefix}.{k}" if prefix else str(k)
        out[full] = v
        if isinstance(v, dict):
            out.update(_flatten_config(v, full))
    return out


def _parse_duration_days(val: Any) -> float | None:
    if isinstance(val, (int, float)):
        return float(val)
    if not isinstance(val, str):
        return None
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([dhmswMy])\s*", val)
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2)
    factors = {"s": 1 / 86400, "m": 1 / 1440, "h": 1 / 24, "d": 1.0, "w": 7.0, "M": 30.0, "y": 365.0}
    return num * factors[unit]


def audit_node_and_dashboard_yaml(cfg: dict[str, Any], raw_text: str, file_path: str) -> list[Finding]:
    """Audit opensearch.yml, elasticsearch.yml, audit.yml, config.yml, opensearch_dashboards.yml, kibana.yml."""
    findings: list[Finding] = []
    flat = _flatten_config(cfg)

    # --- OSES-001: Transport & HTTP TLS / Security disabled ---
    if flat.get("plugins.security.disabled") is True or flat.get("xpack.security.enabled") is False:
        findings.append(_make_finding(
            "OSES-001", file_path, "security.plugin",
            "Security plugin is explicitly disabled (plugins.security.disabled=true or xpack.security.enabled=false).",
            _line_of(raw_text, "security"),
        ))

    for key in (
        "plugins.security.ssl.transport.enabled",
        "xpack.security.transport.ssl.enabled",
        "plugins.security.ssl.http.enabled",
        "xpack.security.http.ssl.enabled",
    ):
        if flat.get(key) is False:
            findings.append(_make_finding(
                "OSES-001", file_path, key,
                f"TLS encryption disabled via {key}: false.",
                _line_of(raw_text, key.split(".")[-2]),
            ))

    # --- OSES-002: Anonymous auth & unsafe demo certificates ---
    if flat.get("plugins.security.allow_unsafe_democertificates") is True:
        findings.append(_make_finding(
            "OSES-002", file_path, "plugins.security.allow_unsafe_democertificates",
            "Unsafe demo certificates permitted (plugins.security.allow_unsafe_democertificates=true).",
            _line_of(raw_text, "allow_unsafe_democertificates"),
        ))
    if flat.get("http.anonymous_auth_enabled") is True or flat.get("config.dynamic.http.anonymous_auth_enabled") is True:
        findings.append(_make_finding(
            "OSES-002", file_path, "http.anonymous_auth_enabled",
            "Anonymous HTTP authentication is enabled (http.anonymous_auth_enabled=true).",
            _line_of(raw_text, "anonymous_auth_enabled"),
        ))
    anon_roles = flat.get("xpack.security.authc.anonymous.roles")
    if isinstance(anon_roles, list) and len(anon_roles) > 0:
        findings.append(_make_finding(
            "OSES-002", file_path, "xpack.security.authc.anonymous.roles",
            f"Elasticsearch anonymous authentication grants roles: {anon_roles}.",
            _line_of(raw_text, "anonymous"),
        ))

    # --- OSES-008: Cross-Cluster Search wildcards ---
    for k, v in flat.items():
        if k.startswith("cluster.remote.") and k.endswith(".seeds"):
            cluster_alias = k.split(".")[2] if len(k.split(".")) > 2 else "remote"
            skip_key = f"cluster.remote.{cluster_alias}.skip_unavailable"
            if flat.get(skip_key) is True and flat.get(f"cluster.remote.{cluster_alias}.mode") != "proxy":
                # Check if TLS/mTLS enforcement on remote is absent when transport ssl disabled or wildcard
                pass
        if isinstance(v, str) and v.strip() == "*:*":
            if "remote" in k or "ccs" in k or "cluster" in k:
                findings.append(_make_finding(
                    "OSES-008", file_path, k,
                    f"Wildcard remote cluster pattern '*:*' configured in {k}.",
                    _line_of(raw_text, "*:*"),
                ))

    # --- OSES-009: Security Compliance Audit Logging ---
    audit_type = str(flat.get("plugins.security.audit.type", "")).lower()
    if audit_type == "noop":
        findings.append(_make_finding(
            "OSES-009", file_path, "plugins.security.audit.type",
            "OpenSearch audit logging is disabled via plugins.security.audit.type: noop.",
            _line_of(raw_text, "audit"),
        ))
    if flat.get("xpack.security.audit.enabled") is False or flat.get("config.enable_rest") is False:
        findings.append(_make_finding(
            "OSES-009", file_path, "security.audit.enabled",
            "Security audit logging or REST audit capture is explicitly disabled.",
            _line_of(raw_text, "audit"),
        ))
    disabled_cats = flat.get("config.disabled_rest_categories") or flat.get("config.disabled_transport_categories") or []
    if isinstance(disabled_cats, list):
        critical_cats = {"FAILED_LOGIN", "MISSING_PRIVILEGES", "SSL_EXCEPTION", "BAD_HEADERS"}
        overlap = critical_cats.intersection({str(c).upper() for c in disabled_cats})
        if overlap:
            findings.append(_make_finding(
                "OSES-009", file_path, "audit.disabled_categories",
                f"Critical audit categories suppressed: {sorted(overlap)}.",
                _line_of(raw_text, "disabled_"),
            ))

    # --- OSES-010: Dashboards / Kibana SSO, SSL, Multi-tenancy, Secure Cookies ---
    is_dashboards = any(
        k.startswith(("opensearch_security.", "server.", "xpack.security.authc.providers"))
        for k in flat
    )
    if is_dashboards:
        if flat.get("server.ssl.enabled") is False:
            findings.append(_make_finding(
                "OSES-010", file_path, "dashboards.server.ssl.enabled",
                "Dashboards/Kibana TLS disabled (server.ssl.enabled=false).",
                _line_of(raw_text, "ssl"),
            ))
        if flat.get("opensearch_security.cookie.secure") is False or flat.get("xpack.security.secureCookies") is False:
            findings.append(_make_finding(
                "OSES-010", file_path, "dashboards.cookie.secure",
                "Dashboards/Kibana disables Secure cookie flag.",
                _line_of(raw_text, "cookie"),
            ))
        if flat.get("opensearch_security.multitenancy.enabled") is False:
            findings.append(_make_finding(
                "OSES-010", file_path, "dashboards.multitenancy",
                "OpenSearch Dashboards multi-tenancy isolation is disabled.",
                _line_of(raw_text, "multitenancy"),
            ))
        auth_type = str(flat.get("opensearch_security.auth.type", "")).lower()
        if auth_type == "basicauth":
            findings.append(_make_finding(
                "OSES-010", file_path, "dashboards.auth.type",
                "Dashboards relies exclusively on basicauth instead of OIDC/SAML SSO.",
                _line_of(raw_text, "basicauth"),
            ))

    # --- OSES-011: Painless / Script sandbox & remote reindex ---
    allowed_script_types = flat.get("script.allowed_types")
    if isinstance(allowed_script_types, str) and "inline" in allowed_script_types.lower():
        findings.append(_make_finding(
            "OSES-011", file_path, "script.allowed_types",
            f"Dynamic inline scripts permitted globally (script.allowed_types={allowed_script_types}).",
            _line_of(raw_text, "allowed_types"),
        ))
    elif isinstance(allowed_script_types, list) and any(str(x).lower() == "inline" for x in allowed_script_types):
        findings.append(_make_finding(
            "OSES-011", file_path, "script.allowed_types",
            f"Dynamic inline scripts permitted globally (script.allowed_types={allowed_script_types}).",
            _line_of(raw_text, "allowed_types"),
        ))
    if flat.get("script.painless.regex.enabled") is True:
        findings.append(_make_finding(
            "OSES-011", file_path, "script.painless.regex.enabled",
            "Painless regex execution enabled (script.painless.regex.enabled=true) — ReDoS cluster freeze risk.",
            _line_of(raw_text, "regex.enabled"),
        ))
    if flat.get("script.disable_dynamic") is False:
        findings.append(_make_finding(
            "OSES-011", file_path, "script.disable_dynamic",
            "Dynamic scripting explicitly enabled (script.disable_dynamic=false).",
            _line_of(raw_text, "disable_dynamic"),
        ))
    reindex_wl = flat.get("reindex.remote.whitelist")
    if reindex_wl is not None:
        wl_str = str(reindex_wl)
        if "*:*" in wl_str or "0.0.0.0" in wl_str:
            findings.append(_make_finding(
                "OSES-011", file_path, "reindex.remote.whitelist",
                f"Wildcard reindex.remote.whitelist ('{wl_str}') enables cluster-side SSRF.",
                _line_of(raw_text, "reindex.remote.whitelist"),
            ))

    # --- OSES-012: TLS protocol hygiene & hostname verification ---
    if flat.get("plugins.security.ssl.transport.enforce_hostname_verification") is False:
        findings.append(_make_finding(
            "OSES-012", file_path, "plugins.security.ssl.transport.enforce_hostname_verification",
            "Transport TLS hostname verification is disabled.",
            _line_of(raw_text, "enforce_hostname_verification"),
        ))
    for vkey in ("xpack.security.transport.ssl.verification_mode", "xpack.security.http.ssl.verification_mode"):
        if str(flat.get(vkey, "")).lower() == "none":
            findings.append(_make_finding(
                "OSES-012", file_path, vkey,
                f"TLS verification_mode set to 'none' on {vkey}.",
                _line_of(raw_text, "verification_mode"),
            ))
    if flat.get("plugins.security.allow_default_init_securityindex") is True:
        findings.append(_make_finding(
            "OSES-012", file_path, "plugins.security.allow_default_init_securityindex",
            "Default security index auto-initialization is enabled in production config.",
            _line_of(raw_text, "allow_default_init_securityindex"),
        ))
    for pkey in ("plugins.security.ssl.http.enabled_protocols", "plugins.security.ssl.transport.enabled_protocols"):
        protos = flat.get(pkey)
        if isinstance(protos, list):
            weak = [p for p in protos if str(p).lower() in ("tlsv1", "tlsv1.0", "tlsv1.1", "sslv3")]
            if weak:
                findings.append(_make_finding(
                    "OSES-012", file_path, pkey,
                    f"Legacy TLS protocols enabled on {pkey}: {weak}.",
                    _line_of(raw_text, "enabled_protocols"),
                ))

    # --- OSES-013: Circuit breakers, field limits & disk watermarks ---
    total_breaker = flat.get("indices.breaker.total.limit")
    if isinstance(total_breaker, str) and total_breaker.endswith("%"):
        try:
            pct = float(total_breaker.rstrip("%"))
            if pct > 95:
                findings.append(_make_finding(
                    "OSES-013", file_path, "indices.breaker.total.limit",
                    f"Memory circuit breaker limit '{total_breaker}' exceeds safe 95% ceiling.",
                    _line_of(raw_text, "indices.breaker.total.limit"),
                ))
        except ValueError:
            pass
    field_limit = flat.get("index.mapping.total_fields.limit")
    if isinstance(field_limit, (int, float)) and field_limit > 2000:
        findings.append(_make_finding(
            "OSES-013", file_path, "index.mapping.total_fields.limit",
            f"Field mapping limit ({field_limit}) exceeds 2000-field explosion guardrail.",
            _line_of(raw_text, "total_fields.limit"),
        ))
    if flat.get("cluster.routing.allocation.disk.threshold_enabled") is False:
        findings.append(_make_finding(
            "OSES-013", file_path, "cluster.routing.allocation.disk.threshold_enabled",
            "Disk allocation watermark circuit breaker is disabled.",
            _line_of(raw_text, "threshold_enabled"),
        ))

    # --- OSES-014: Security REST API roles & default demo hashes ---
    rest_roles = flat.get("plugins.security.restapi.roles_enabled")
    if isinstance(rest_roles, list):
        risky = [r for r in rest_roles if str(r).lower() in ("*", "own_index", "kibana_user", "readall", "analyst")]
        if risky:
            findings.append(_make_finding(
                "OSES-014", file_path, "plugins.security.restapi.roles_enabled",
                f"Security REST API exposed to non-admin roles: {risky}.",
                _line_of(raw_text, "restapi.roles_enabled"),
            ))

    # Internal users check (internal_users.yml)
    for uname, uval in cfg.items():
        if isinstance(uval, dict) and "hash" in uval:
            hval = str(uval.get("hash", "")).strip()
            if hval in KNOWN_DEMO_HASHES or hval == "":
                findings.append(_make_finding(
                    "OSES-014", file_path, f"internal_users.{uname}",
                    f"Internal user '{uname}' retains a known default demo bcrypt hash or empty hash.",
                    _line_of(raw_text, uname),
                ))

    # --- OSES-015: Auto-create index wildcard ---
    auto_create = flat.get("action.auto_create_index")
    if auto_create is True or str(auto_create).strip() in ("*", "+*"):
        findings.append(_make_finding(
            "OSES-015", file_path, "action.auto_create_index",
            f"Unrestricted action.auto_create_index={auto_create} permits arbitrary index creation and shard explosion.",
            _line_of(raw_text, "auto_create_index"),
        ))

    return findings


def audit_roles_and_mappings(cfg: dict[str, Any], raw_text: str, file_path: str) -> list[Finding]:
    """Audit OpenSearch/Elasticsearch roles.yml and roles_mapping.yml."""
    findings: list[Finding] = []
    for rname, rdef in cfg.items():
        if rname == "_meta" or not isinstance(rdef, dict):
            continue

        # roles_mapping.yml structure: has backend_roles / users / hosts
        if any(k in rdef for k in ("backend_roles", "users", "hosts")) and "cluster_permissions" not in rdef and "index_permissions" not in rdef:
            if rname.lower() in SUPERADMIN_ROLES:
                b_roles = rdef.get("backend_roles") or []
                users = rdef.get("users") or []
                for br in (b_roles if isinstance(b_roles, list) else [b_roles]):
                    if str(br).lower() in BROAD_PRINCIPALS:
                        findings.append(_make_finding(
                            "OSES-003", file_path, f"roles_mapping.{rname}",
                            f"Superadmin role '{rname}' mapped to broad backend_role '{br}'.",
                            _line_of(raw_text, rname),
                        ))
                for u in (users if isinstance(users, list) else [users]):
                    if str(u).lower() in ("*", "anonymous"):
                        findings.append(_make_finding(
                            "OSES-003", file_path, f"roles_mapping.{rname}",
                            f"Superadmin role '{rname}' mapped to wildcard/anonymous user '{u}'.",
                            _line_of(raw_text, rname),
                        ))
            continue

        # roles.yml structure
        c_perms = rdef.get("cluster_permissions") or []
        if isinstance(c_perms, list):
            if any(str(p).strip() in ("*", "cluster:*", "unlimited") for p in c_perms):
                if rname.lower() not in ("breakglass_superadmin", "sec_breakglass"):
                    findings.append(_make_finding(
                        "OSES-003", file_path, f"role.{rname}.cluster_permissions",
                        f"Role '{rname}' grants wildcard cluster permissions: {c_perms}.",
                        _line_of(raw_text, rname),
                    ))

        idx_perms = rdef.get("index_permissions") or []
        if isinstance(idx_perms, list):
            for perm in idx_perms:
                if not isinstance(perm, dict):
                    continue
                patterns = perm.get("index_patterns") or []
                if isinstance(patterns, str):
                    patterns = [patterns]
                actions = perm.get("allowed_actions") or []
                if isinstance(actions, str):
                    actions = [actions]

                has_star_idx = any(str(p).strip() in ("*", "*:*") for p in patterns)
                has_star_act = any(str(a).strip() in ("*", "unlimited", "indices:*") for a in actions)

                if has_star_idx and has_star_act:
                    findings.append(_make_finding(
                        "OSES-003", file_path, f"role.{rname}.index_permissions",
                        f"Role '{rname}' combines wildcard index_patterns={patterns} with wildcard allowed_actions={actions}.",
                        _line_of(raw_text, rname),
                    ))

                # OSES-008: Wildcard remote CCS pattern "*:*"
                if any(":" in str(p) and ("*:*" in str(p) or str(p).startswith("*:")) for p in patterns):
                    findings.append(_make_finding(
                        "OSES-008", file_path, f"role.{rname}.ccs",
                        f"Role '{rname}' grants wildcard Cross-Cluster Search pattern {patterns}.",
                        _line_of(raw_text, rname),
                    ))

                # OSES-004 & OSES-005: Multi-tenant SIEM index DLS / FLS / PII masking
                targets_siem = any(
                    any(m in str(p).lower() for m in SIEM_INDEX_PATTERNS) for p in patterns
                )
                is_tenant_or_analyst = any(
                    k in rname.lower() for k in ("tenant", "analyst", "soc", "reader", "search", "siem")
                )
                if targets_siem and is_tenant_or_analyst:
                    dls = perm.get("dls")
                    if not dls or str(dls).strip() in ("", "{}"):
                        findings.append(_make_finding(
                            "OSES-004", file_path, f"role.{rname}.dls",
                            f"SIEM/tenant role '{rname}' accesses {patterns} without Document-Level Security (dls) predicate.",
                            _line_of(raw_text, rname),
                        ))
                    fls = perm.get("fls")
                    masked = perm.get("masked_fields")
                    if not fls and not masked:
                        findings.append(_make_finding(
                            "OSES-005", file_path, f"role.{rname}.fls",
                            f"SIEM/analyst role '{rname}' accesses {patterns} without Field-Level Security (fls) or masked_fields PII anonymization.",
                            _line_of(raw_text, rname),
                        ))

    return findings


def audit_opensearch_json(data: dict[str, Any], file_path: str) -> list[Finding]:
    """Audit ISM/ILM policy JSON, Snapshot Repo JSON, Index Template JSON, or normalized OpenSearch inventory."""
    findings: list[Finding] = []
    if not isinstance(data, dict):
        return findings

    # 1. ISM Policy (OpenSearch) or ILM Policy (Elasticsearch)
    policy = data.get("policy") if isinstance(data.get("policy"), dict) else None
    if policy is not None and ("states" in policy or "phases" in policy):
        # OpenSearch ISM
        if "states" in policy and isinstance(policy["states"], list):
            states = policy["states"]
            has_read_only = False
            has_snapshot = False
            delete_days: float | None = None
            for st in states:
                if not isinstance(st, dict):
                    continue
                for act in st.get("actions", []):
                    if isinstance(act, dict):
                        if "read_only" in act:
                            has_read_only = True
                        if "snapshot" in act:
                            has_snapshot = True
                for tr in st.get("transitions", []):
                    if isinstance(tr, dict):
                        target_st = str(tr.get("state_name", "")).lower()
                        cond = tr.get("conditions") or {}
                        min_age = cond.get("min_index_age")
                        if "delete" in target_st and min_age is not None:
                            delete_days = _parse_duration_days(min_age)
            if not has_read_only:
                findings.append(_make_finding(
                    "OSES-006", file_path, "ism.policy.read_only",
                    "ISM lifecycle policy lacks a read_only WORM state transition for warm/cold audit indices.",
                ))
            if delete_days is not None and delete_days < 90:
                findings.append(_make_finding(
                    "OSES-006", file_path, "ism.policy.retention",
                    f"ISM lifecycle policy deletes indices after {delete_days:.1f} days (< 90-day security baseline).",
                ))
            if not has_snapshot and delete_days is not None:
                findings.append(_make_finding(
                    "OSES-006", file_path, "ism.policy.snapshot",
                    "ISM lifecycle policy deletes indices without prior immutable snapshot archival action.",
                ))

        # Elasticsearch ILM
        if "phases" in policy and isinstance(policy["phases"], dict):
            phases = policy["phases"]
            has_ro = False
            for pname in ("warm", "cold", "frozen"):
                pdef = phases.get(pname)
                if isinstance(pdef, dict):
                    acts = pdef.get("actions") or {}
                    if "readonly" in acts or "searchable_snapshot" in acts:
                        has_ro = True
            if not has_ro:
                findings.append(_make_finding(
                    "OSES-006", file_path, "ilm.policy.readonly",
                    "ILM policy lacks readonly / searchable_snapshot WORM action in warm/cold/frozen phases.",
                ))
            del_phase = phases.get("delete")
            if isinstance(del_phase, dict):
                ddays = _parse_duration_days(del_phase.get("min_age"))
                if ddays is not None and ddays < 90:
                    findings.append(_make_finding(
                        "OSES-006", file_path, "ilm.policy.delete",
                        f"ILM delete phase purges security logs after {ddays:.1f} days (< 90-day minimum).",
                    ))

    # 2. Snapshot Repository JSON
    if data.get("type") in ("s3", "gcs", "azure") and isinstance(data.get("settings"), dict):
        settings = data["settings"]
        repo_name = str(data.get("name", settings.get("bucket", "snapshot_repo")))
        if settings.get("server_side_encryption") is not True and not settings.get("kms_key_id"):
            findings.append(_make_finding(
                "OSES-007", file_path, f"snapshot_repo.{repo_name}",
                f"Snapshot repository '{repo_name}' ({data['type']}) does not enforce server_side_encryption / kms_key_id.",
            ))
        if settings.get("object_lock_enabled") is not True and settings.get("worm_immutable") is not True:
            findings.append(_make_finding(
                "OSES-007", file_path, f"snapshot_repo.{repo_name}",
                f"Snapshot repository '{repo_name}' lacks Object Lock / WORM immutability verification.",
            ))
        if settings.get("access_key") or settings.get("secret_key"):
            findings.append(_make_finding(
                "OSES-007", file_path, f"snapshot_repo.{repo_name}",
                f"Snapshot repository '{repo_name}' embeds static access_key/secret_key instead of IAM role.",
            ))

    # 3. Index Template JSON (OSES-015 & OSES-013)
    tpl = data.get("template") if isinstance(data.get("template"), dict) else None
    if tpl is not None and ("mappings" in tpl or "settings" in tpl):
        mappings = tpl.get("mappings") or {}
        if isinstance(mappings, dict):
            dyn = mappings.get("dynamic")
            if dyn is True or dyn is None or str(dyn).lower() == "true":
                findings.append(_make_finding(
                    "OSES-015", file_path, "index_template.mappings.dynamic",
                    f"Security index template uses dynamic='{dyn}' instead of 'strict' or 'false' (mapping poisoning risk).",
                ))
        t_settings = tpl.get("settings") or {}
        if isinstance(t_settings, dict):
            flat_ts = _flatten_config(t_settings)
            fl = flat_ts.get("index.mapping.total_fields.limit") or flat_ts.get("mapping.total_fields.limit")
            if isinstance(fl, (int, float)) and fl > 2000:
                findings.append(_make_finding(
                    "OSES-013", file_path, "index_template.total_fields.limit",
                    f"Index template sets total_fields.limit={fl} (> 2000 guardrail).",
                ))

    # 4. Normalized OpenSearch / Elasticsearch Inventory JSON
    os_inv = data.get("opensearch") or data.get("elasticsearch")
    if isinstance(os_inv, dict):
        if os_inv.get("transport_tls_enabled") is False or os_inv.get("http_tls_enabled") is False:
            findings.append(_make_finding(
                "OSES-001", file_path, "opensearch.tls",
                "Cluster inventory reports transport_tls_enabled=false or http_tls_enabled=false.",
            ))
        if os_inv.get("anonymous_access_enabled") is True or os_inv.get("demo_certificates_in_use") is True:
            findings.append(_make_finding(
                "OSES-002", file_path, "opensearch.auth",
                "Cluster inventory reports anonymous access or demo certificates active.",
            ))
        if os_inv.get("audit_logging_enabled") is False:
            findings.append(_make_finding(
                "OSES-009", file_path, "opensearch.audit",
                "Cluster inventory reports security compliance audit logging disabled.",
            ))
        if os_inv.get("painless_regex_enabled") is True or os_inv.get("inline_scripts_unrestricted") is True:
            findings.append(_make_finding(
                "OSES-011", file_path, "opensearch.scripts",
                "Cluster inventory permits unrestricted inline scripts or Painless regex.",
            ))
        if os_inv.get("hostname_verification_enabled") is False:
            findings.append(_make_finding(
                "OSES-012", file_path, "opensearch.tls.hostname_verification",
                "Cluster inventory disables TLS hostname verification.",
            ))
        if os_inv.get("auto_create_index_wildcard") is True:
            findings.append(_make_finding(
                "OSES-015", file_path, "opensearch.auto_create_index",
                "Cluster inventory allows wildcard index auto-creation.",
            ))
        if isinstance(os_inv.get("roles"), dict):
            findings.extend(audit_roles_and_mappings(os_inv["roles"], json.dumps(os_inv["roles"]), file_path))
        for repo in os_inv.get("snapshot_repositories", []):
            if isinstance(repo, dict):
                findings.extend(audit_opensearch_json(repo, file_path))
        for pol in os_inv.get("ism_policies", []):
            if isinstance(pol, dict):
                findings.extend(audit_opensearch_json(pol, file_path))
        dash = os_inv.get("dashboards")
        if isinstance(dash, dict):
            if dash.get("sso_enabled") is False or dash.get("cookie_secure") is False or dash.get("multitenancy_enabled") is False:
                findings.append(_make_finding(
                    "OSES-010", file_path, "opensearch.dashboards",
                    "Dashboards inventory lacks OIDC/SAML SSO, secure cookies, or multi-tenancy isolation.",
                ))

    return findings


def audit_file(path: Path) -> list[Finding]:
    suffix = path.suffix.lower()
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []

    if suffix in (".yml", ".yaml"):
        parsed = parse_yaml_stdlib(text)
        if not parsed:
            return []
        findings: list[Finding] = []
        # Skip pure Sigma rules or Vector configs to avoid false triggers
        if "detection" in parsed and "logsource" in parsed:
            return []
        if set(parsed.keys()).issubset({"sources", "transforms", "sinks", "api", "data_dir"}):
            return []
        findings.extend(audit_node_and_dashboard_yaml(parsed, text, str(path)))
        findings.extend(audit_roles_and_mappings(parsed, text, str(path)))
        return findings

    if suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return []
        if isinstance(data, dict):
            return audit_opensearch_json(data, str(path))
    return []


def audit_target(target: Path) -> list[Finding]:
    findings: list[Finding] = []
    if target.is_file():
        return audit_file(target)
    if not target.is_dir():
        return findings

    supported = {".yml", ".yaml", ".json"}
    for fpath in sorted(target.rglob("*")):
        if fpath.is_file() and fpath.suffix.lower() in supported:
            findings.extend(audit_file(fpath))
    return findings


def build_report(target: Path, findings: list[Finding]) -> dict[str, Any]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "pack": PRODUCT_PACK,
        "target": str(target),
        "rules_total": len(RULES),
        "findings_total": len(findings),
        "severity_counts": counts,
        "findings": [asdict(f) for f in findings],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="OpenSearch & Elasticsearch RBAC Security Auditor (OSES-001..015 | LS-123 / tool_263)"
    )
    parser.add_argument("--target", required=True, help="File or directory to audit")
    parser.add_argument("--json", dest="json_out", help="Write JSON report to path")
    parser.add_argument("--fail-on", default="HIGH", choices=list(SEVERITY_ORDER.keys()))
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"[ERROR] Target path does not exist: {target}", file=sys.stderr)
        return 2

    findings = audit_target(target)
    report = build_report(target, findings)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
