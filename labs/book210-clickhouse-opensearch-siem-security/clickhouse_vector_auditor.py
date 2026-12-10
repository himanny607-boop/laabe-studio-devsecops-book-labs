#!/usr/bin/env python3
"""
ClickHouse & Vector High-Volume Telemetry Security Auditor (Pillar I)
=====================================================================
Zero-dependency Python 3.11+ static auditor for Book210_EN:
  Book210_EN_ClickHouse_OpenSearch_And_HighVolume_SIEM_Security_9_99USD

Product Alignment: LS-121 | tool_261 (ClickHouse & Vector Security Pack)

Implements 15 deterministic security and high-volume governance rules
(CHVC-001 through CHVC-015) across:
  - ClickHouse XML configs (config.xml, users.xml, keeper_config.xml)
  - ClickHouse SQL DDL/DCL/RBAC/Row Policies/Quotas (.sql)
  - Vector pipeline configs (.toml, .yaml, .yml)
  - Normalized JSON inventory snapshots (.json)

Zero third-party dependencies. Always run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B clickhouse_vector_auditor.py --target <path>
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "ClickHouseVectorSecurityAuditor"
TOOL_VERSION = "1.0.0"
PRODUCT_PACK = "LS-121 / tool_261"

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
    "CHVC-001": RuleMeta(
        rule_id="CHVC-001",
        title="Default Passwordless or Weakly Authenticated ClickHouse User",
        severity="CRITICAL",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-287",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 8.2", "NIST SP 800-92", "EU NIS2 Art 21"),
        remediation=(
            "Remove or lock the default ClickHouse user, forbid empty/no_password authentication, "
            "and enforce password_sha256_hex or bcrypt_password / mTLS certificate auth for all principals."
        ),
    ),
    "CHVC-002": RuleMeta(
        rule_id="CHVC-002",
        title="Unrestricted 0.0.0.0/:: Listener Binding on HTTP 8123 or Native 9000",
        severity="CRITICAL",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-668",
        compliance=("SOC 2 CC6.6", "ISO 27001:2022 A.8.20", "PCI-DSS 4.0 Req 1.3", "HIPAA 164.312(e)"),
        remediation=(
            "Bind ClickHouse listen_host exclusively to private RFC1918 interface IPs, disable plaintext "
            "http_port 8123 and tcp_port 9000 in favor of https_port 8443 and tcp_port_secure 9440, and restrict <networks> CIDRs."
        ),
    ),
    "CHVC-003": RuleMeta(
        rule_id="CHVC-003",
        title="Missing TLS 1.3 & mTLS Enforcement on Client, Inter-Server, or Keeper Ports",
        severity="CRITICAL",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-319",
        compliance=("SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2", "HIPAA 164.312(e)(1)", "EU NIS2 Art 21"),
        remediation=(
            "Enable https_port, tcp_port_secure, interserver_https_port, and Keeper secure Raft TLS; "
            "set verificationMode=strict and disableProtocols=sslv2,sslv3,tlsv1,tlsv1_1."
        ),
    ),
    "CHVC-004": RuleMeta(
        rule_id="CHVC-004",
        title="Excessive ClickHouse SQL RBAC Privileges or Unrestricted access_management",
        severity="HIGH",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-269",
        compliance=("SOC 2 CC6.2", "ISO 27001:2022 A.8.2", "PCI-DSS 4.0 Req 7.2", "HIPAA 164.312(a)(1)"),
        remediation=(
            "Revoke GRANT ALL ON *.* and WITH GRANT OPTION from non-breakglass service roles, set "
            "<access_management>0</access_management> on default/ingest profiles, and isolate SQL RBAC roles."
        ),
    ),
    "CHVC-005": RuleMeta(
        rule_id="CHVC-005",
        title="Missing or Permissive Row Policies on Multi-Tenant SIEM Tables",
        severity="HIGH",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-284",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.3", "PCI-DSS 4.0 Req 7.2", "HIPAA 164.312(a)(1)"),
        remediation=(
            "Define RESTRICTIVE ClickHouse CREATE ROW POLICY predicates binding tenant_id/org_id "
            "to authenticated tenant roles on every multi-tenant MergeTree SIEM table."
        ),
    ),
    "CHVC-006": RuleMeta(
        rule_id="CHVC-006",
        title="Missing MergeTree Retention TTL, Columnar ZSTD Compression, or Mutation Lock",
        severity="HIGH",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-779",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 10.5", "NIST SP 800-92"),
        remediation=(
            "Enforce explicit MergeTree TTL tiering/retention policies (>= 90d hot/warm or archival move), "
            "apply ZSTD/Delta/LowCardinality codecs, and restrict ALTER DELETE/TRUNCATE mutations."
        ),
    ),
    "CHVC-007": RuleMeta(
        rule_id="CHVC-007",
        title="Missing ClickHouse Query Complexity, Memory, and Row-Read Resource Quotas",
        severity="HIGH",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-770",
        compliance=("SOC 2 A1.2", "ISO 27001:2022 A.8.6", "EU NIS2 Art 21"),
        remediation=(
            "Configure bounded max_memory_usage, max_rows_to_read, max_execution_time, and SQL CREATE QUOTA "
            "ceilings per analyst/API profile to neutralize full-table scan DoS and EDoS."
        ),
    ),
    "CHVC-008": RuleMeta(
        rule_id="CHVC-008",
        title="Vector VRL Pipeline Missing PII and Secret Redaction Transforms",
        severity="CRITICAL",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-532",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.11", "PCI-DSS 4.0 Req 3.4", "HIPAA 164.312(a)(2)(iv)"),
        remediation=(
            "Add Vector remap (VRL) transforms using redact() / replace() / del() to scrub PAN, SSN, "
            "Bearer/JWT tokens, API keys, and passwords before shipping events to SIEM storage."
        ),
    ),
    "CHVC-009": RuleMeta(
        rule_id="CHVC-009",
        title="Vector Security Sinks Missing Disk-Buffer Backpressure Protection",
        severity="HIGH",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-778",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 10.2", "NIST SP 800-92"),
        remediation=(
            "Configure buffer.type = 'disk', buffer.when_full = 'block', and explicit buffer.max_size >= 268435456 "
            "on all security telemetry Vector sinks to prevent silent drops during traffic spikes."
        ),
    ),
    "CHVC-010": RuleMeta(
        rule_id="CHVC-010",
        title="Unencrypted Vector Sources/Sinks or Disabled TLS Certificate Verification",
        severity="CRITICAL",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-295",
        compliance=("SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 4.2", "HIPAA 164.312(e)"),
        remediation=(
            "Enforce HTTPS/TLS endpoints across all Vector sources and sinks with tls.enabled = true, "
            "tls.verify_certificate = true, and tls.verify_hostname = true."
        ),
    ),
    "CHVC-011": RuleMeta(
        rule_id="CHVC-011",
        title="Missing Dead-Letter Queue (DLQ) Isolation for Dropped or Malformed Telemetry",
        severity="HIGH",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-755",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "NIST SP 800-92"),
        remediation=(
            "Set reroute_dropped = true on Vector remap transforms and wire the .dropped output into a "
            "dedicated encrypted Dead-Letter Queue (DLQ) sink rather than silently discarding parse errors."
        ),
    ),
    "CHVC-012": RuleMeta(
        rule_id="CHVC-012",
        title="Disabled or Volatile ClickHouse System Audit and Query Logging",
        severity="HIGH",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-778",
        compliance=("SOC 2 CC7.2", "ISO 27001:2022 A.8.15", "PCI-DSS 4.0 Req 10.2", "HIPAA 164.312(b)", "NIST SP 800-92"),
        remediation=(
            "Enable system.query_log and system.session_log with log_queries=1, bounded flush intervals, "
            "and explicit retention TTL >= 90 days shipped to immutable audit archives."
        ),
    ),
    "CHVC-013": RuleMeta(
        rule_id="CHVC-013",
        title="Unrestricted ClickHouse External Table Functions (SSRF & Host-File Read Risk)",
        severity="HIGH",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-918",
        compliance=("SOC 2 CC6.6", "ISO 27001:2022 A.8.22", "PCI-DSS 4.0 Req 1.3"),
        remediation=(
            "Disable allow_introspection_functions, deny url()/s3()/hdfs()/file()/executable() table functions "
            "on analyst roles, and enforce remote_url_allow_hosts allowlists."
        ),
    ),
    "CHVC-014": RuleMeta(
        rule_id="CHVC-014",
        title="Weak Inter-Server Secret or Unauthenticated ClickHouse Keeper Quorum",
        severity="MEDIUM",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-798",
        compliance=("SOC 2 CC6.1", "ISO 27001:2022 A.8.5", "PCI-DSS 4.0 Req 2.2"),
        remediation=(
            "Configure high-entropy (>= 32 char) secret-manager-injected <secret> for inter-server replication "
            "and enable authentication/mTLS across all ClickHouse Keeper quorum peers."
        ),
    ),
    "CHVC-015": RuleMeta(
        rule_id="CHVC-015",
        title="ClickHouse S3/Object-Storage Cold Disk Missing Encryption or Hardcoding Static Keys",
        severity="MEDIUM",
        pillar="ClickHouse & Vector",
        pack=PRODUCT_PACK,
        cwe="CWE-312",
        compliance=("SOC 2 CC6.7", "ISO 27001:2022 A.8.24", "PCI-DSS 4.0 Req 3.5", "HIPAA 164.312(a)(2)(iv)"),
        remediation=(
            "Use IAM Instance Profile / IRSA (use_environment_credentials=true) on S3 tiered disks, remove "
            "hardcoded secret_access_key values, and enforce SSE-KMS / server-side encryption headers."
        ),
    ),
}

WEAK_SECRETS = {
    "", "changeme", "password", "secret", "clickhouse", "default", "admin",
    "123456", "test", "root", "qwerty", "interserver_secret",
}

PII_VRL_MARKERS = (
    "redact(",
    "replace(",
    "parse_regex",
    "del(.password",
    "del(.ssn",
    "del(.credit_card",
    "del(.pan",
    "del(.authorization",
    "del(.token",
    "del(.secret",
    "sha2(",
    "hmac(",
)

MULTI_TENANT_COLUMN_MARKERS = ("tenant_id", "org_id", "customer_id", "account_id", "workspace_id")
SIEM_TABLE_MARKERS = ("siem", "security", "audit", "logs", "events", "alerts", "telemetry", "edr", "cloudtrail")


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    file_path: str
    resource: str
    evidence: str
    remediation: str
    pillar: str = "ClickHouse & Vector"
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


def _line_of(text: str, pattern: str) -> int:
    idx = text.lower().find(pattern.lower())
    if idx < 0:
        return 1
    return text[:idx].count("\n") + 1


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal deterministic indentation-aware YAML subset parser (stdlib only) for Vector YAML."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, root)]
    current_list_key: tuple[dict[str, Any], str, int] | None = None
    multiline_ctx: tuple[dict[str, Any], str, int, list[str]] | None = None

    for raw_line in text.splitlines():
        if multiline_ctx is not None:
            parent_dict, mkey, m_indent, buf = multiline_ctx
            stripped_r = raw_line.rstrip()
            if stripped_r == "":
                buf.append("")
                continue
            cur_indent = len(raw_line) - len(raw_line.lstrip(" "))
            if cur_indent > m_indent:
                buf.append(raw_line[m_indent + 2 :] if len(raw_line) > m_indent + 2 else raw_line.lstrip())
                continue
            parent_dict[mkey] = "\n".join(buf)
            multiline_ctx = None

        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if stripped.startswith("- "):
            item_val = _coerce_scalar(stripped[2:].strip())
            if current_list_key is not None and indent >= current_list_key[2]:
                target_dict, lkey, _ = current_list_key
                if isinstance(target_dict.get(lkey), list):
                    target_dict[lkey].append(item_val)
            continue

        current_list_key = None
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if ":" not in stripped:
            continue
        key, val_part = stripped.split(":", 1)
        key = key.strip().strip('"').strip("'")
        val = val_part.strip()

        if val in ("|", ">", "|-", ">-"):
            multiline_ctx = (parent, key, indent, [])
            continue
        if val == "":
            # Might be nested dict or list; peek later when items arrive
            new_node: dict[str, Any] = {}
            parent[key] = new_node
            stack.append((indent, new_node))
            # Allow conversion to list if next non-empty line is `- `
            current_list_key = (parent, key, indent)
            continue

        if val.startswith("[") and val.endswith("]"):
            inner = val[1:-1].strip()
            if not inner:
                parent[key] = []
            else:
                parent[key] = [_coerce_scalar(x.strip()) for x in inner.split(",")]
            continue

        parent[key] = _coerce_scalar(val)

    if multiline_ctx is not None:
        parent_dict, mkey, _, buf = multiline_ctx
        parent_dict[mkey] = "\n".join(buf)

    # Convert empty dict placeholders that received list items properly (already handled if needed)
    return root


def _coerce_scalar(val: str) -> Any:
    if "#" in val and not (val.startswith('"') or val.startswith("'")):
        val = val.split("#", 1)[0].strip()
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none", "~"):
        return None
    if re.fullmatch(r"-?\d+", val):
        try:
            return int(val)
        except ValueError:
            return val
    if re.fullmatch(r"-?\d+\.\d+", val):
        try:
            return float(val)
        except ValueError:
            return val
    return val


def audit_clickhouse_xml(text: str, file_path: str) -> list[Finding]:
    """Audit ClickHouse XML configuration files (config.xml, users.xml, keeper_config.xml)."""
    findings: list[Finding] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return findings

    tag_lower = root.tag.lower()
    if tag_lower not in ("clickhouse", "yandex"):
        return findings

    # --- CHVC-001 & CHVC-004 & CHVC-007 & CHVC-013 in users.xml ---
    users_el = root.find("users")
    if users_el is not None:
        for user_el in list(users_el):
            uname = user_el.tag
            pw_el = user_el.find("password")
            pw_sha = user_el.find("password_sha256_hex")
            pw_dsha = user_el.find("password_double_sha1_hex")
            pw_bcrypt = user_el.find("password_bcrypt_hash")
            no_pw = user_el.find("no_password")
            ssl_cert = user_el.find("ssl_certificates")

            if no_pw is not None:
                findings.append(_make_finding(
                    "CHVC-001", file_path, f"clickhouse.user.{uname}",
                    f"User '{uname}' explicitly configured with <no_password/>.",
                    _line_of(text, "<no_password"),
                ))
            elif pw_el is not None:
                pw_val = (pw_el.text or "").strip()
                if pw_val == "":
                    findings.append(_make_finding(
                        "CHVC-001", file_path, f"clickhouse.user.{uname}",
                        f"User '{uname}' has an empty <password></password> element.",
                        _line_of(text, f"<{uname}>"),
                    ))
                else:
                    findings.append(_make_finding(
                        "CHVC-001", file_path, f"clickhouse.user.{uname}",
                        f"User '{uname}' stores plaintext <password> in XML instead of password_sha256_hex or bcrypt.",
                        _line_of(text, "<password>"),
                    ))
            elif pw_sha is None and pw_dsha is None and pw_bcrypt is None and ssl_cert is None:
                findings.append(_make_finding(
                    "CHVC-001", file_path, f"clickhouse.user.{uname}",
                    f"User '{uname}' defines no cryptographic password hash or mTLS ssl_certificates.",
                    _line_of(text, f"<{uname}>"),
                ))

            # CHVC-002: <networks><ip>::/0</ip> or 0.0.0.0/0
            nets_el = user_el.find("networks")
            if nets_el is not None:
                for ip_el in nets_el.findall("ip"):
                    cidr = (ip_el.text or "").strip()
                    if cidr in ("::/0", "0.0.0.0/0", "::", "0.0.0.0"):
                        findings.append(_make_finding(
                            "CHVC-002", file_path, f"clickhouse.user.{uname}.networks",
                            f"User '{uname}' permits unrestricted network CIDR '{cidr}'.",
                            _line_of(text, cidr),
                        ))

            # CHVC-004: access_management=1 on default or non-admin user
            am_el = user_el.find("access_management")
            if am_el is not None and (am_el.text or "").strip() in ("1", "true"):
                if uname in ("default", "ingest", "vector", "readonly", "analyst", "siem_reader"):
                    findings.append(_make_finding(
                        "CHVC-004", file_path, f"clickhouse.user.{uname}.access_management",
                        f"Non-admin or default user '{uname}' has <access_management>1</access_management> enabled.",
                        _line_of(text, "<access_management>"),
                    ))

    # Profiles in users.xml (CHVC-007, CHVC-012, CHVC-013)
    profiles_el = root.find("profiles")
    if profiles_el is not None:
        for prof_el in list(profiles_el):
            pname = prof_el.tag
            mem_el = prof_el.find("max_memory_usage")
            rows_el = prof_el.find("max_rows_to_read")
            exec_el = prof_el.find("max_execution_time")

            mem_val = int((mem_el.text or "0").strip()) if mem_el is not None and (mem_el.text or "").strip().isdigit() else 0
            rows_val = int((rows_el.text or "0").strip()) if rows_el is not None and (rows_el.text or "").strip().isdigit() else 0
            exec_val = int((exec_el.text or "0").strip()) if exec_el is not None and (exec_el.text or "").strip().isdigit() else 0

            if mem_val == 0 or rows_val == 0 or exec_val == 0:
                missing_parts = []
                if mem_val == 0:
                    missing_parts.append("max_memory_usage")
                if rows_val == 0:
                    missing_parts.append("max_rows_to_read")
                if exec_val == 0:
                    missing_parts.append("max_execution_time")
                findings.append(_make_finding(
                    "CHVC-007", file_path, f"clickhouse.profile.{pname}",
                    f"Profile '{pname}' leaves query resource guardrails uncapped/zero: {', '.join(missing_parts)}.",
                    _line_of(text, f"<{pname}>"),
                ))

            log_q = prof_el.find("log_queries")
            if log_q is not None and (log_q.text or "").strip() in ("0", "false"):
                findings.append(_make_finding(
                    "CHVC-012", file_path, f"clickhouse.profile.{pname}.log_queries",
                    f"Profile '{pname}' disables audit query logging (<log_queries>0</log_queries>).",
                    _line_of(text, "<log_queries>"),
                ))

            intro_el = prof_el.find("allow_introspection_functions")
            if intro_el is not None and (intro_el.text or "").strip() in ("1", "true"):
                findings.append(_make_finding(
                    "CHVC-013", file_path, f"clickhouse.profile.{pname}.allow_introspection_functions",
                    f"Profile '{pname}' enables allow_introspection_functions=1.",
                    _line_of(text, "<allow_introspection_functions>"),
                ))

    # Quotas check if users.xml defines users but empty/no quotas
    quotas_el = root.find("quotas")
    if users_el is not None and quotas_el is not None:
        for q_el in list(quotas_el):
            qname = q_el.tag
            intervals = q_el.findall("interval")
            if not intervals:
                findings.append(_make_finding(
                    "CHVC-007", file_path, f"clickhouse.quota.{qname}",
                    f"Quota '{qname}' defines zero enforcement <interval> blocks.",
                    _line_of(text, f"<{qname}>"),
                ))
            else:
                for iv in intervals:
                    q_val = (iv.findtext("queries") or "0").strip()
                    r_val = (iv.findtext("read_rows") or "0").strip()
                    if q_val == "0" and r_val == "0":
                        findings.append(_make_finding(
                            "CHVC-007", file_path, f"clickhouse.quota.{qname}",
                            f"Quota '{qname}' interval sets both queries=0 and read_rows=0 (unlimited).",
                            _line_of(text, f"<{qname}>"),
                        ))

    # --- CHVC-002: config.xml listen_host & plaintext ports ---
    for lh in root.findall("listen_host"):
        val = (lh.text or "").strip()
        if val in ("0.0.0.0", "::", "*"):
            findings.append(_make_finding(
                "CHVC-002", file_path, "clickhouse.config.listen_host",
                f"ClickHouse binds wildcard <listen_host>{val}</listen_host> across all interfaces.",
                _line_of(text, "<listen_host>"),
            ))

    http_port = root.find("http_port")
    tcp_port = root.find("tcp_port")
    https_port = root.find("https_port")
    tcp_secure = root.find("tcp_port_secure")
    if http_port is not None and https_port is None:
        findings.append(_make_finding(
            "CHVC-002", file_path, "clickhouse.config.http_port",
            f"Plaintext <http_port>{(http_port.text or '').strip()}</http_port> enabled without <https_port>.",
            _line_of(text, "<http_port>"),
        ))
    if tcp_port is not None and tcp_secure is None:
        findings.append(_make_finding(
            "CHVC-002", file_path, "clickhouse.config.tcp_port",
            f"Plaintext native <tcp_port>{(tcp_port.text or '').strip()}</tcp_port> enabled without <tcp_port_secure>.",
            _line_of(text, "<tcp_port>"),
        ))

    # --- CHVC-003: TLS 1.3 / mTLS & Keeper TLS ---
    is_server_cfg = any(
        root.find(tag) is not None
        for tag in ("http_port", "https_port", "tcp_port", "tcp_port_secure", "openSSL", "keeper_server", "interserver_http_port")
    )
    if is_server_cfg:
        openssl_el = root.find("openSSL")
        if openssl_el is None:
            findings.append(_make_finding(
                "CHVC-003", file_path, "clickhouse.config.openSSL",
                "Server config defines network ports without an <openSSL> TLS/mTLS configuration block.",
                1,
            ))
        else:
            server_ssl = openssl_el.find("server")
            if server_ssl is not None:
                vmode = (server_ssl.findtext("verificationMode") or "").strip().lower()
                if vmode in ("none", ""):
                    findings.append(_make_finding(
                        "CHVC-003", file_path, "clickhouse.openSSL.server.verificationMode",
                        f"openSSL server verificationMode is '{vmode or 'unset'}' instead of 'strict'/'relaxed' mTLS.",
                        _line_of(text, "<verificationMode>"),
                    ))
                disabled_protos = (server_ssl.findtext("disableProtocols") or "").lower()
                if "tlsv1_1" not in disabled_protos and "tlsv1.1" not in disabled_protos:
                    findings.append(_make_finding(
                        "CHVC-003", file_path, "clickhouse.openSSL.server.disableProtocols",
                        f"openSSL disableProtocols ('{disabled_protos or 'unset'}') does not disable legacy TLSv1.0/TLSv1.1.",
                        _line_of(text, "<openSSL>"),
                    ))

        if root.find("interserver_http_port") is not None and root.find("interserver_https_port") is None:
            findings.append(_make_finding(
                "CHVC-003", file_path, "clickhouse.config.interserver_http_port",
                "Plaintext <interserver_http_port> enabled without <interserver_https_port> for replica sync.",
                _line_of(text, "<interserver_http_port>"),
            ))

        keeper_el = root.find("keeper_server")
        if keeper_el is not None:
            if keeper_el.find("tcp_port") is not None and keeper_el.find("tcp_port_secure") is None:
                findings.append(_make_finding(
                    "CHVC-003", file_path, "clickhouse.keeper_server.tcp_port",
                    "ClickHouse Keeper exposes plaintext <tcp_port> without <tcp_port_secure>.",
                    _line_of(text, "<keeper_server>"),
                ))
            raft_el = keeper_el.find("raft_configuration")
            if raft_el is not None:
                secure_flag = (raft_el.findtext("secure") or "false").strip().lower()
                if secure_flag not in ("true", "1"):
                    findings.append(_make_finding(
                        "CHVC-003", file_path, "clickhouse.keeper_server.raft_configuration",
                        "ClickHouse Keeper Raft replication lacks <secure>true</secure> TLS encryption.",
                        _line_of(text, "<raft_configuration>"),
                    ))
            coord_el = keeper_el.find("coordination_settings")
            if coord_el is not None:
                auth_en = (coord_el.findtext("auth_enabled") or "").strip().lower()
                if auth_en in ("false", "0"):
                    findings.append(_make_finding(
                        "CHVC-014", file_path, "clickhouse.keeper_server.coordination_settings",
                        "ClickHouse Keeper disables quorum client authentication (<auth_enabled>false</auth_enabled>).",
                        _line_of(text, "<coordination_settings>"),
                    ))

    # --- CHVC-012: System audit logs in config.xml ---
    for log_tag in ("query_log", "session_log"):
        log_el = root.find(log_tag)
        if log_el is not None:
            if log_el.attrib.get("remove") in ("1", "true"):
                findings.append(_make_finding(
                    "CHVC-012", file_path, f"clickhouse.config.{log_tag}",
                    f"System audit table <{log_tag} remove='1'> is explicitly disabled.",
                    _line_of(text, f"<{log_tag}"),
                ))
            else:
                ttl_text = (log_el.findtext("ttl") or "").strip()
                if not ttl_text:
                    findings.append(_make_finding(
                        "CHVC-012", file_path, f"clickhouse.config.{log_tag}.ttl",
                        f"System audit table <{log_tag}> lacks an explicit persistent <ttl> retention clause.",
                        _line_of(text, f"<{log_tag}>"),
                    ))

    # --- CHVC-013: remote_url_allow_hosts ---
    rem_url = root.find("remote_url_allow_hosts")
    if rem_url is not None:
        for host_el in list(rem_url):
            htext = (host_el.text or "").strip()
            if htext in ("*", ".*", "0.0.0.0", "http://*"):
                findings.append(_make_finding(
                    "CHVC-013", file_path, "clickhouse.config.remote_url_allow_hosts",
                    f"Wildcard remote_url_allow_hosts entry '{htext}' permits unrestricted SSRF via url() table function.",
                    _line_of(text, "<remote_url_allow_hosts>"),
                ))

    # --- CHVC-014: interserver_http_credentials / remote_servers secret ---
    inter_creds = root.find("interserver_http_credentials")
    if inter_creds is not None:
        sec = (inter_creds.findtext("password") or "").strip()
        if sec.lower() in WEAK_SECRETS or len(sec) < 16:
            findings.append(_make_finding(
                "CHVC-014", file_path, "clickhouse.config.interserver_http_credentials",
                "Inter-server replication password is empty, weak, or shorter than 16 characters.",
                _line_of(text, "<interserver_http_credentials>"),
            ))
    rem_servers = root.find("remote_servers")
    if rem_servers is not None:
        for cluster_el in list(rem_servers):
            sec_el = cluster_el.find("secret")
            if sec_el is None:
                findings.append(_make_finding(
                    "CHVC-014", file_path, f"clickhouse.remote_servers.{cluster_el.tag}",
                    f"Distributed cluster '{cluster_el.tag}' lacks an inter-node <secret> authentication token.",
                    _line_of(text, f"<{cluster_el.tag}>"),
                ))
            else:
                sval = (sec_el.text or "").strip()
                if sval.lower() in WEAK_SECRETS or len(sval) < 16:
                    findings.append(_make_finding(
                        "CHVC-014", file_path, f"clickhouse.remote_servers.{cluster_el.tag}.secret",
                        f"Distributed cluster '{cluster_el.tag}' uses a weak or short inter-node <secret>.",
                        _line_of(text, "<secret>"),
                    ))

    # --- CHVC-015: S3 storage_configuration encryption & static keys ---
    storage_el = root.find("storage_configuration")
    if storage_el is not None:
        disks_el = storage_el.find("disks")
        if disks_el is not None:
            for disk_el in list(disks_el):
                dtype = (disk_el.findtext("type") or "").strip().lower()
                if dtype == "s3":
                    dname = disk_el.tag
                    if disk_el.find("secret_access_key") is not None and (disk_el.findtext("secret_access_key") or "").strip():
                        findings.append(_make_finding(
                            "CHVC-015", file_path, f"clickhouse.storage.disk.{dname}",
                            f"S3 disk '{dname}' embeds a hardcoded <secret_access_key> instead of IAM/IRSA use_environment_credentials.",
                            _line_of(text, f"<{dname}>"),
                        ))
                    has_sse = any(
                        disk_el.find(k) is not None
                        for k in ("server_side_encryption_customer_key_base64", "sse_kms_key_id", "server_side_encryption")
                    )
                    header_text = ET.tostring(disk_el, encoding="unicode").lower()
                    if not has_sse and "x-amz-server-side-encryption" not in header_text:
                        findings.append(_make_finding(
                            "CHVC-015", file_path, f"clickhouse.storage.disk.{dname}",
                            f"S3 cold-tier disk '{dname}' does not enforce SSE-KMS / x-amz-server-side-encryption.",
                            _line_of(text, f"<{dname}>"),
                        ))

    return findings


def audit_clickhouse_sql(text: str, file_path: str) -> list[Finding]:
    """Audit ClickHouse SQL DDL/DCL/RBAC/Row Policy/Quota statements."""
    findings: list[Finding] = []
    statements = [s.strip() for s in re.split(r";\s*(?:\n|$)", text) if s.strip()]

    multi_tenant_tables: list[tuple[str, int]] = []
    row_policy_tables: set[str] = set()

    for stmt in statements:
        low = stmt.lower()
        line_no = _line_of(text, stmt[:48])

        # CHVC-001: CREATE USER ... IDENTIFIED WITH no_password / plaintext_password
        if re.search(r"\bcreate\s+user\b|\balter\s+user\b", low):
            m_user = re.search(r"(?:create|alter)\s+user\s+(?:if\s+not\s+exists\s+)?([a-zA-Z0-9_`'\"]+)", low)
            uname = m_user.group(1).strip("`'\"") if m_user else "unknown"
            if re.search(r"identified\s+with\s+no_password|not\s+identified", low):
                findings.append(_make_finding(
                    "CHVC-001", file_path, f"clickhouse.sql.user.{uname}",
                    f"SQL user '{uname}' created/altered with no_password / NOT IDENTIFIED.",
                    line_no,
                ))
            elif re.search(r"identified\s+with\s+plaintext_password", low):
                findings.append(_make_finding(
                    "CHVC-001", file_path, f"clickhouse.sql.user.{uname}",
                    f"SQL user '{uname}' uses insecure plaintext_password authentication.",
                    line_no,
                ))
            if re.search(r"\bhost\s+any\b", low):
                findings.append(_make_finding(
                    "CHVC-002", file_path, f"clickhouse.sql.user.{uname}",
                    f"SQL user '{uname}' allows HOST ANY without subnet IP restriction.",
                    line_no,
                ))

        # CHVC-004: GRANT ALL ON *.* or WITH GRANT OPTION
        if re.search(r"\bgrant\b", low):
            if re.search(r"\bgrant\s+all\b.*\bon\s+\*\.\*", low):
                findings.append(_make_finding(
                    "CHVC-004", file_path, "clickhouse.sql.grant",
                    "Over-privileged SQL statement grants ALL ON *.*.",
                    line_no,
                ))
            if re.search(r"\bwith\s+grant\s+option\b", low) and not re.search(r"\bto\s+(?:breakglass|sec_admin|dba_admin)\b", low):
                findings.append(_make_finding(
                    "CHVC-004", file_path, "clickhouse.sql.grant",
                    "SQL GRANT includes WITH GRANT OPTION for non-breakglass principal.",
                    line_no,
                ))
            # CHVC-013: GRANT URL / S3 / FILE / REMOTE / HDFS / SOURCES
            if re.search(r"\bgrant\b.*\b(url|file|hdfs|remote|sources|executable)\b", low):
                findings.append(_make_finding(
                    "CHVC-013", file_path, "clickhouse.sql.grant.sources",
                    "SQL GRANT delegates external table function privileges (URL/FILE/HDFS/REMOTE/SOURCES).",
                    line_no,
                ))

        # CHVC-005 & CHVC-006: CREATE TABLE MergeTree
        if re.search(r"\bcreate\s+table\b", low) and "mergetree" in low:
            m_tbl = re.search(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([a-zA-Z0-9_.\"`]+)", low)
            tname = m_tbl.group(1).strip('"`') if m_tbl else "unknown_table"

            if any(col in low for col in MULTI_TENANT_COLUMN_MARKERS):
                multi_tenant_tables.append((tname, line_no))

            is_siem_tbl = any(mk in tname for mk in SIEM_TABLE_MARKERS) or any(
                col in low for col in ("event_time", "ingest_timestamp", "severity", "raw_log")
            )
            if is_siem_tbl:
                if "ttl " not in low and "\nttl " not in low:
                    findings.append(_make_finding(
                        "CHVC-006", file_path, f"clickhouse.table.{tname}",
                        f"SIEM MergeTree table '{tname}' omits a retention/tiering TTL clause.",
                        line_no,
                    ))
                if "codec(" not in low:
                    findings.append(_make_finding(
                        "CHVC-006", file_path, f"clickhouse.table.{tname}",
                        f"SIEM MergeTree table '{tname}' omits explicit columnar compression CODEC(ZSTD/Delta).",
                        line_no,
                    ))

        # CHVC-005: CREATE ROW POLICY
        if re.search(r"\bcreate\s+row\s+policy\b", low):
            m_rp = re.search(r"\bon\s+([a-zA-Z0-9_.\"`]+)", low)
            if m_rp:
                target_tbl = m_rp.group(1).strip('"`')
                row_policy_tables.add(target_tbl)
                if re.search(r"\busing\s+(?:1|true)\b", low):
                    findings.append(_make_finding(
                        "CHVC-005", file_path, f"clickhouse.row_policy.{target_tbl}",
                        f"Row Policy on '{target_tbl}' uses wildcard predicate USING 1/true (disables tenant isolation).",
                        line_no,
                    ))

        # CHVC-007: CREATE QUOTA with NOT KEYED / UNLIMITED
        if re.search(r"\bcreate\s+quota\b", low):
            if "no limits" in low or re.search(r"max_memory_usage\s*=\s*0", low):
                findings.append(_make_finding(
                    "CHVC-007", file_path, "clickhouse.sql.quota",
                    "SQL CREATE QUOTA specifies NO LIMITS or zero cap.",
                    line_no,
                ))

    # Verify every multi-tenant table defined in the file has a row policy
    for tname, line_no in multi_tenant_tables:
        short_name = tname.split(".")[-1]
        if tname not in row_policy_tables and short_name not in row_policy_tables:
            findings.append(_make_finding(
                "CHVC-005", file_path, f"clickhouse.table.{tname}",
                f"Multi-tenant MergeTree table '{tname}' has tenant column(s) but no matching CREATE ROW POLICY.",
                line_no,
            ))

    return findings


def _audit_vector_dict(cfg: dict[str, Any], raw_text: str, file_path: str) -> list[Finding]:
    """Audit parsed Vector configuration dictionary (from TOML, YAML, or JSON)."""
    findings: list[Finding] = []
    sources = cfg.get("sources") or {}
    transforms = cfg.get("transforms") or {}
    sinks = cfg.get("sinks") or {}

    if not isinstance(sources, dict) and not isinstance(sinks, dict) and not isinstance(transforms, dict):
        return findings

    # Check CHVC-008: PII / secret redaction across VRL remap transforms
    vrl_sources_text = []
    has_reroute_dropped = False
    has_dlq_sink = any(
        "dlq" in str(sname).lower() or "dead_letter" in str(sname).lower() or "dropped" in str(sname).lower()
        for sname in (sinks.keys() if isinstance(sinks, dict) else [])
    )

    if isinstance(transforms, dict):
        for tname, tcfg in transforms.items():
            if not isinstance(tcfg, dict):
                continue
            ttype = str(tcfg.get("type", "")).lower()
            if ttype == "remap":
                src_code = str(tcfg.get("source", ""))
                vrl_sources_text.append(src_code.lower())
                if tcfg.get("drop_on_error") is True and tcfg.get("reroute_dropped") is not True:
                    findings.append(_make_finding(
                        "CHVC-011", file_path, f"vector.transform.{tname}",
                        f"Vector remap transform '{tname}' sets drop_on_error=true without reroute_dropped=true (silent log loss).",
                        _line_of(raw_text, tname),
                    ))
                if tcfg.get("reroute_dropped") is True:
                    has_reroute_dropped = True

    combined_vrl = "\n".join(vrl_sources_text)
    if (sources or sinks) and not any(marker in combined_vrl for marker in PII_VRL_MARKERS):
        findings.append(_make_finding(
            "CHVC-008", file_path, "vector.transforms.pii_redaction",
            "Vector pipeline contains no VRL PII/secret redaction transform (redact/replace/del/sha2/hmac).",
            1,
        ))

    if isinstance(transforms, dict) and any(
        isinstance(v, dict) and str(v.get("type", "")).lower() == "remap" for v in transforms.values()
    ):
        if not has_reroute_dropped and not has_dlq_sink:
            findings.append(_make_finding(
                "CHVC-011", file_path, "vector.dlq",
                "Vector remap pipeline lacks both reroute_dropped=true and a dedicated Dead-Letter Queue (DLQ) sink.",
                1,
            ))

    # Check CHVC-010 on Vector sources
    if isinstance(sources, dict):
        for sname, scfg in sources.items():
            if not isinstance(scfg, dict):
                continue
            stype = str(scfg.get("type", "")).lower()
            tls = scfg.get("tls")
            if stype in ("syslog", "http_server", "opentelemetry", "socket", "vector"):
                if isinstance(tls, dict):
                    if tls.get("enabled") is False:
                        findings.append(_make_finding(
                            "CHVC-010", file_path, f"vector.source.{sname}.tls",
                            f"Vector source '{sname}' ({stype}) explicitly disables TLS (tls.enabled=false).",
                            _line_of(raw_text, sname),
                        ))
                    if tls.get("verify_certificate") is False:
                        findings.append(_make_finding(
                            "CHVC-010", file_path, f"vector.source.{sname}.tls",
                            f"Vector source '{sname}' disables TLS client certificate verification.",
                            _line_of(raw_text, sname),
                        ))
                elif tls is None and stype in ("http_server", "syslog", "socket", "vector"):
                    findings.append(_make_finding(
                        "CHVC-010", file_path, f"vector.source.{sname}",
                        f"Vector network source '{sname}' ({stype}) defines no [tls] block (plaintext ingestion).",
                        _line_of(raw_text, sname),
                    ))

    # Check CHVC-009 & CHVC-010 on Vector sinks
    if isinstance(sinks, dict):
        for sname, scfg in sinks.items():
            if not isinstance(scfg, dict):
                continue
            stype = str(scfg.get("type", "")).lower()
            is_dlq = any(k in sname.lower() for k in ("dlq", "dead_letter", "dropped"))

            # CHVC-009: disk buffer backpressure
            if stype in ("clickhouse", "elasticsearch", "opensearch", "aws_s3", "kafka", "http", "vector") and not is_dlq:
                buf = scfg.get("buffer")
                if not isinstance(buf, dict):
                    findings.append(_make_finding(
                        "CHVC-009", file_path, f"vector.sink.{sname}.buffer",
                        f"Vector sink '{sname}' ({stype}) omits disk buffer configuration (defaults to volatile memory).",
                        _line_of(raw_text, sname),
                    ))
                else:
                    btype = str(buf.get("type", "memory")).lower()
                    wfull = str(buf.get("when_full", "block")).lower()
                    if btype != "disk":
                        findings.append(_make_finding(
                            "CHVC-009", file_path, f"vector.sink.{sname}.buffer",
                            f"Vector sink '{sname}' uses volatile buffer.type='{btype}' instead of 'disk'.",
                            _line_of(raw_text, sname),
                        ))
                    if wfull == "drop_newest":
                        findings.append(_make_finding(
                            "CHVC-009", file_path, f"vector.sink.{sname}.buffer",
                            f"Vector sink '{sname}' sets buffer.when_full='drop_newest' (silent telemetry loss under burst).",
                            _line_of(raw_text, sname),
                        ))

            # CHVC-010: TLS verification & HTTPS endpoints
            endpoints = []
            if isinstance(scfg.get("endpoint"), str):
                endpoints.append(scfg["endpoint"])
            if isinstance(scfg.get("endpoints"), list):
                endpoints.extend(str(e) for e in scfg["endpoints"])
            if isinstance(scfg.get("uri"), str):
                endpoints.append(scfg["uri"])

            for ep in endpoints:
                if ep.lower().startswith("http://"):
                    findings.append(_make_finding(
                        "CHVC-010", file_path, f"vector.sink.{sname}.endpoint",
                        f"Vector sink '{sname}' transmits telemetry over plaintext endpoint '{ep}'.",
                        _line_of(raw_text, ep),
                    ))

            tls = scfg.get("tls")
            if isinstance(tls, dict):
                if tls.get("enabled") is False:
                    findings.append(_make_finding(
                        "CHVC-010", file_path, f"vector.sink.{sname}.tls",
                        f"Vector sink '{sname}' sets tls.enabled=false.",
                        _line_of(raw_text, sname),
                    ))
                if tls.get("verify_certificate") is False or tls.get("verify_hostname") is False:
                    findings.append(_make_finding(
                        "CHVC-010", file_path, f"vector.sink.{sname}.tls",
                        f"Vector sink '{sname}' disables TLS verify_certificate or verify_hostname.",
                        _line_of(raw_text, sname),
                    ))

    return findings


def audit_vector_toml(text: str, file_path: str) -> list[Finding]:
    try:
        parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    if not any(k in parsed for k in ("sources", "transforms", "sinks")):
        return []
    return _audit_vector_dict(parsed, text, file_path)


def audit_vector_yaml(text: str, file_path: str) -> list[Finding]:
    parsed = _parse_simple_yaml(text)
    if not any(k in parsed for k in ("sources", "transforms", "sinks")):
        return []
    return _audit_vector_dict(parsed, text, file_path)


def audit_clickhouse_vector_json(data: dict[str, Any], file_path: str) -> list[Finding]:
    """Audit normalized ClickHouse & Vector JSON inventory snapshots."""
    findings: list[Finding] = []
    if not isinstance(data, dict):
        return findings

    # Vector section inside JSON
    if any(k in data for k in ("sources", "transforms", "sinks")):
        findings.extend(_audit_vector_dict(data, json.dumps(data), file_path))
    if isinstance(data.get("vector"), dict):
        findings.extend(_audit_vector_dict(data["vector"], json.dumps(data["vector"]), file_path))

    ch = data.get("clickhouse") if isinstance(data.get("clickhouse"), dict) else data
    if not isinstance(ch, dict):
        return findings

    # CHVC-001: Users
    for user in ch.get("users", []):
        if not isinstance(user, dict):
            continue
        uname = str(user.get("name", "unknown"))
        auth_type = str(user.get("auth_type", "")).lower()
        has_pw = user.get("password_set", True)
        if auth_type in ("no_password", "plaintext_password", "none") or has_pw is False:
            findings.append(_make_finding(
                "CHVC-001", file_path, f"clickhouse.user.{uname}",
                f"ClickHouse user '{uname}' uses weak/absent authentication (auth_type={auth_type or 'none'}, password_set={has_pw}).",
            ))
        if user.get("access_management") is True and uname in ("default", "ingest", "vector", "analyst", "readonly"):
            findings.append(_make_finding(
                "CHVC-004", file_path, f"clickhouse.user.{uname}",
                f"User '{uname}' has access_management enabled.",
            ))
        for grant in user.get("grants", []):
            gstr = str(grant).upper()
            if "ALL ON *.*" in gstr or "WITH GRANT OPTION" in gstr:
                findings.append(_make_finding(
                    "CHVC-004", file_path, f"clickhouse.user.{uname}.grants",
                    f"User '{uname}' holds excessive privilege grant '{grant}'.",
                ))
            if any(fn in gstr for fn in ("URL", "FILE", "HDFS", "REMOTE", "EXECUTABLE", "SOURCES")):
                findings.append(_make_finding(
                    "CHVC-013", file_path, f"clickhouse.user.{uname}.grants",
                    f"User '{uname}' holds dangerous external table function grant '{grant}'.",
                ))

    # CHVC-002 & CHVC-003: Network & TLS
    net = ch.get("network")
    if isinstance(net, dict):
        for host in net.get("listen_hosts", []):
            if str(host) in ("0.0.0.0", "::", "*"):
                findings.append(_make_finding(
                    "CHVC-002", file_path, "clickhouse.network.listen_hosts",
                    f"ClickHouse binds wildcard listener '{host}'.",
                ))
        if net.get("http_port_enabled") is True and not net.get("https_port_enabled"):
            findings.append(_make_finding(
                "CHVC-002", file_path, "clickhouse.network.http_port",
                "Plaintext HTTP 8123 enabled without HTTPS 8443.",
            ))
        if net.get("tls_enabled") is False or net.get("mtls_verification_mode", "strict").lower() == "none":
            findings.append(_make_finding(
                "CHVC-003", file_path, "clickhouse.network.tls",
                "ClickHouse TLS disabled or mTLS verificationMode set to none.",
            ))
        if net.get("interserver_tls_enabled") is False or net.get("keeper_raft_tls_enabled") is False:
            findings.append(_make_finding(
                "CHVC-003", file_path, "clickhouse.network.interserver_keeper_tls",
                "Inter-server replication or ClickHouse Keeper Raft TLS is disabled.",
            ))
        if net.get("keeper_auth_enabled") is False or str(net.get("interserver_secret", "a" * 32)).lower() in WEAK_SECRETS:
            findings.append(_make_finding(
                "CHVC-014", file_path, "clickhouse.network.keeper_auth",
                "Weak inter-server secret or unauthenticated ClickHouse Keeper quorum.",
            ))

    # CHVC-005 & CHVC-006: Tables
    for tbl in ch.get("tables", []):
        if not isinstance(tbl, dict):
            continue
        tname = str(tbl.get("name", "unknown"))
        if tbl.get("multi_tenant") is True and not tbl.get("row_policy_enabled", False):
            findings.append(_make_finding(
                "CHVC-005", file_path, f"clickhouse.table.{tname}",
                f"Multi-tenant table '{tname}' lacks an enforced ClickHouse Row Policy.",
            ))
        if tbl.get("ttl_days") is None or (isinstance(tbl.get("ttl_days"), (int, float)) and tbl["ttl_days"] <= 0):
            findings.append(_make_finding(
                "CHVC-006", file_path, f"clickhouse.table.{tname}",
                f"MergeTree table '{tname}' has no valid TTL retention policy.",
            ))
        codec = str(tbl.get("compression_codec", "")).upper()
        if not codec or codec == "NONE":
            findings.append(_make_finding(
                "CHVC-006", file_path, f"clickhouse.table.{tname}",
                f"MergeTree table '{tname}' lacks ZSTD/Delta columnar compression codec.",
            ))
        if tbl.get("allow_unrestricted_mutations") is True:
            findings.append(_make_finding(
                "CHVC-006", file_path, f"clickhouse.table.{tname}",
                f"MergeTree table '{tname}' allows unrestricted ALTER DELETE/TRUNCATE mutations.",
            ))

    # CHVC-007: Quotas
    quotas = ch.get("quotas")
    if isinstance(quotas, dict):
        if (
            quotas.get("max_memory_usage", 0) == 0
            or quotas.get("max_rows_to_read", 0) == 0
            or quotas.get("max_execution_time", 0) == 0
        ):
            findings.append(_make_finding(
                "CHVC-007", file_path, "clickhouse.quotas",
                "ClickHouse query complexity/memory/row-read quotas have uncapped (0) values.",
            ))

    # CHVC-012: System Audit Logging
    audit_logs = ch.get("audit_logs")
    if isinstance(audit_logs, dict):
        if not audit_logs.get("query_log_enabled", True) or not audit_logs.get("session_log_enabled", True):
            findings.append(_make_finding(
                "CHVC-012", file_path, "clickhouse.audit_logs",
                "ClickHouse system.query_log or system.session_log is disabled.",
            ))
        elif int(audit_logs.get("retention_days", 0)) < 90:
            findings.append(_make_finding(
                "CHVC-012", file_path, "clickhouse.audit_logs",
                f"ClickHouse audit log retention ({audit_logs.get('retention_days', 0)}d) is below 90-day baseline.",
            ))

    # CHVC-015: Cold S3 disks
    for disk in ch.get("s3_disks", []):
        if not isinstance(disk, dict):
            continue
        dname = str(disk.get("name", "s3_cold"))
        if disk.get("static_credentials_embedded") is True or not disk.get("sse_kms_enabled", False):
            findings.append(_make_finding(
                "CHVC-015", file_path, f"clickhouse.s3_disk.{dname}",
                f"S3 disk '{dname}' embeds static keys or disables SSE-KMS encryption.",
            ))

    return findings


def audit_file(path: Path) -> list[Finding]:
    """Dispatch single file by suffix to deterministic ClickHouse/Vector parser."""
    suffix = path.suffix.lower()
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []

    if suffix == ".xml":
        return audit_clickhouse_xml(text, str(path))
    if suffix == ".sql":
        return audit_clickhouse_sql(text, str(path))
    if suffix == ".toml":
        return audit_vector_toml(text, str(path))
    if suffix in (".yaml", ".yml"):
        return audit_vector_yaml(text, str(path))
    if suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return []
        if isinstance(data, dict):
            return audit_clickhouse_vector_json(data, str(path))
    return []


def audit_target(target: Path) -> list[Finding]:
    """Recursively scan target file or directory."""
    findings: list[Finding] = []
    if target.is_file():
        return audit_file(target)
    if not target.is_dir():
        return findings

    supported = {".xml", ".sql", ".toml", ".yaml", ".yml", ".json"}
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
        description="ClickHouse & Vector High-Volume SIEM Security Auditor (CHVC-001..015 | LS-121 / tool_261)"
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
