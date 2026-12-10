#!/usr/bin/env python3
"""
envoy_edge_auditor.py - Zero-Dependency Envoy Proxy & xDS Edge Security Auditor
Part of Book145: Helm, Envoy & Cloud-Native Edge Security Playbook
Aligned with Laabe Studio LS-74 (EnvoyEdgeZeroTrust Pro)

Pure Python 3.11+ standard library implementation.
Audits Envoy YAML and JSON bootstrap/listener/cluster/xDS configurations
against 20 deterministic governance rules (ENVOY-001 through ENVOY-020).
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any


RULE_CATALOG: dict[str, dict[str, str]] = {
    "ENVOY-001": {
        "title": "Plaintext HTTP Listener Missing Downstream TLS",
        "severity": "CRITICAL",
        "domain": "Transport Security",
        "remediation": "Attach a DownstreamTlsContext transport_socket to all non-loopback Envoy listeners.",
    },
    "ENVOY-002": {
        "title": "Weak Minimum TLS Protocol Version Configured",
        "severity": "HIGH",
        "domain": "Transport Security",
        "remediation": "Set tls_params.tls_minimum_protocol_version to TLSv1_2 or TLSv1_3.",
    },
    "ENVOY-003": {
        "title": "Weak or Deprecated TLS Cipher Suites Enabled",
        "severity": "HIGH",
        "domain": "Transport Security",
        "remediation": "Restrict cipher_suites to AEAD ciphers (ECDHE-ECDSA/RSA with AES-GCM or CHACHA20-POLY1305).",
    },
    "ENVOY-004": {
        "title": "Missing Downstream Mutual TLS Client Certificate Enforcement",
        "severity": "HIGH",
        "domain": "Zero-Trust Identity",
        "remediation": "Set require_client_certificate: true and configure validation_context.trusted_ca for mTLS listeners.",
    },
    "ENVOY-005": {
        "title": "Missing Upstream TLS or Certificate Validation",
        "severity": "HIGH",
        "domain": "Transport Security",
        "remediation": "Configure UpstreamTlsContext with validation_context.trusted_ca on upstream clusters.",
    },
    "ENVOY-006": {
        "title": "Envoy Admin Interface Exposed on Non-Loopback Address",
        "severity": "CRITICAL",
        "domain": "Control Plane Hardening",
        "remediation": "Bind admin.address.socket_address.address strictly to 127.0.0.1 or ::1.",
    },
    "ENVOY-007": {
        "title": "Missing or Overly Permissive HTTP RBAC Filter",
        "severity": "HIGH",
        "domain": "Access Control",
        "remediation": "Enforce envoy.filters.http.rbac with explicit principal and path rules; avoid allow-all policies.",
    },
    "ENVOY-008": {
        "title": "Missing HTTP Rate Limiting Filter",
        "severity": "MEDIUM",
        "domain": "Availability & DoS Defense",
        "remediation": "Enable envoy.filters.http.local_ratelimit or envoy.filters.http.ratelimit in the HTTP filter chain.",
    },
    "ENVOY-009": {
        "title": "Unsafe Client IP and X-Forwarded-For Trust Configuration",
        "severity": "HIGH",
        "domain": "Identity & Routing Integrity",
        "remediation": "Set use_remote_address: true and bound xff_num_trusted_hops strictly to verified proxy hops (<= 3).",
    },
    "ENVOY-010": {
        "title": "HTTP Path Normalization Disabled or Unsafe",
        "severity": "HIGH",
        "domain": "Routing & Authorization Integrity",
        "remediation": "Enable normalize_path: true, merge_slashes: true, and reject or unescape encoded slashes safely.",
    },
    "ENVOY-011": {
        "title": "Overly Permissive CORS Policy with Credentials",
        "severity": "HIGH",
        "domain": "Edge Web Security",
        "remediation": "Never combine wildcard '*' origins with allow_credentials: true in Envoy CORS policies.",
    },
    "ENVOY-012": {
        "title": "Unverified Lua or WebAssembly Extension or Fail-Open Mode",
        "severity": "CRITICAL",
        "domain": "Extensibility & Supply Chain",
        "remediation": "Pin Wasm remote sources with sha256 verification, set fail_open: false, and avoid inline arbitrary Lua.",
    },
    "ENVOY-013": {
        "title": "Missing Upstream Cluster Circuit Breakers",
        "severity": "MEDIUM",
        "domain": "Availability & Resilience",
        "remediation": "Configure circuit_breakers.thresholds (max_connections, max_pending_requests, max_requests).",
    },
    "ENVOY-014": {
        "title": "Missing Anti-Slowloris HTTP Idle or Header Timeouts",
        "severity": "HIGH",
        "domain": "Availability & DoS Defense",
        "remediation": "Set stream_idle_timeout and request_headers_timeout to bounded durations (<= 60s).",
    },
    "ENVOY-015": {
        "title": "Weak JWT Authentication Filter Configuration",
        "severity": "HIGH",
        "domain": "Authentication Governance",
        "remediation": "Require explicit issuer and audiences in envoy.filters.http.jwt_authn and disable allow_missing.",
    },
    "ENVOY-016": {
        "title": "Unrestricted ORIGINAL_DST or Dynamic Forward Proxy SSRF Risk",
        "severity": "CRITICAL",
        "domain": "Egress & SSRF Control",
        "remediation": "Avoid unauthenticated ORIGINAL_DST clusters and enforce strict domain allowlists on dynamic_forward_proxy.",
    },
    "ENVOY-017": {
        "title": "External Authorization Configured Fail-Open",
        "severity": "MEDIUM",
        "domain": "Access Control",
        "remediation": "Set failure_mode_allow: false on envoy.filters.http.ext_authz so outages fail closed.",
    },
    "ENVOY-018": {
        "title": "Missing Access Logging or Sensitive Header Exposure in Logs",
        "severity": "MEDIUM",
        "domain": "Audit Telemetry",
        "remediation": "Enable structured access_log on HTTP connection managers and redact Authorization/Cookie headers.",
    },
    "ENVOY-019": {
        "title": "Missing Upstream Outlier Detection or Health Checks",
        "severity": "MEDIUM",
        "domain": "Availability & Resilience",
        "remediation": "Configure outlier_detection and/or active health_checks on upstream clusters.",
    },
    "ENVOY-020": {
        "title": "Missing Header Size Bounds or HTTP/2 Stream Caps or Server Fingerprinting",
        "severity": "MEDIUM",
        "domain": "Protocol Hardening",
        "remediation": "Set max_request_headers_kb <= 64, bound HTTP/2 max_concurrent_streams, and suppress default envoy server header.",
    },
}

WEAK_TLS_VERSIONS = {"TLS_AUTO", "TLSv1_0", "TLSv1_1", "TLS1_0", "TLS1_1"}
WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES", "CBC", "NULL", "EXPORT", "MD5", "ADH", "AECDH", "SHA1")
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
SENSITIVE_LOG_HEADERS = ("AUTHORIZATION", "COOKIE", "SET-COOKIE", "X-API-KEY", "PROXY-AUTHORIZATION")


@dataclasses.dataclass(frozen=True)
class Finding:
    """Deterministic static audit finding."""

    rule_id: str
    severity: str
    title: str
    domain: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    layer: str = "envoy"

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _split_flow_items(text: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    for ch in text:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                items.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    if buf:
        items.append("".join(buf).strip())
    return items


def _parse_scalar(raw: str) -> Any:
    text = raw.strip()
    if not text or text in ("null", "Null", "NULL", "~"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if (text.startswith('"') and text.endswith('"')) or (text.startswith("'") and text.endswith("'")):
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        return [] if not inner else [_parse_scalar(p) for p in _split_flow_items(inner)]
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_flow_items(inner):
            if ":" in part:
                k, v = part.split(":", 1)
                out[str(_parse_scalar(k)).strip()] = _parse_scalar(v)
        return out
    if re.fullmatch(r"-?\d+", text):
        try:
            return int(text)
        except ValueError:
            return text
    if re.fullmatch(r"-?\d+\.\d+", text):
        try:
            return float(text)
        except ValueError:
            return text
    return text


def _split_key_value(content: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    for i, ch in enumerate(content):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if i + 1 == len(content) or content[i + 1].isspace():
                return content[:i].strip().strip("\"'"), content[i + 1 :].strip()
    return None


def parse_envoy_config(text: str) -> list[dict[str, Any]]:
    """Zero-dependency parser for Envoy JSON or YAML configs."""
    stripped_all = text.strip()
    if not stripped_all:
        return []
    if stripped_all.startswith("{"):
        try:
            obj = json.loads(stripped_all)
            return [obj] if isinstance(obj, dict) else []
        except json.JSONDecodeError:
            pass

    raw_lines = text.splitlines()
    doc_chunks: list[list[tuple[int, int, str]]] = []
    current: list[tuple[int, int, str]] = []
    idx = 0
    while idx < len(raw_lines):
        raw_line = raw_lines[idx]
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        stripped = cleaned.strip()
        if stripped == "---":
            if current:
                doc_chunks.append(current)
                current = []
            idx += 1
            continue
        if stripped in ("", "..."):
            idx += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if stripped.endswith((": |", ": >", ": |-", ": >-")):
            key_part = stripped.rsplit(":", 1)[0]
            block: list[str] = []
            idx += 1
            while idx < len(raw_lines):
                nxt = raw_lines[idx]
                if not nxt.strip():
                    idx += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent > indent:
                    block.append(nxt.strip())
                    idx += 1
                else:
                    break
            joined = " ".join(block).replace('"', "'")
            current.append((idx, indent, f'{key_part}: "{joined}"'))
            continue
        current.append((idx + 1, indent, stripped))
        idx += 1
    if current:
        doc_chunks.append(current)

    docs: list[dict[str, Any]] = []
    for chunk in doc_chunks:
        obj, _ = _parse_block(chunk, 0)
        if isinstance(obj, dict):
            docs.append(obj)
    return docs


def _parse_block(lines: list[tuple[int, int, str]], pos: int) -> tuple[Any, int]:
    if pos >= len(lines):
        return None, pos
    _, indent, content = lines[pos]
    if content.startswith("- ") or content == "-":
        return _parse_list(lines, pos, indent)
    return _parse_dict(lines, pos, indent)


def _parse_list(lines: list[tuple[int, int, str]], pos: int, list_indent: int) -> tuple[list[Any], int]:
    items: list[Any] = []
    while pos < len(lines):
        _, indent, content = lines[pos]
        if indent < list_indent:
            break
        if indent > list_indent:
            pos += 1
            continue
        if not (content.startswith("- ") or content == "-"):
            break
        rest = content[1:].strip()
        pos += 1
        if not rest:
            if pos < len(lines) and lines[pos][1] > list_indent:
                child, pos = _parse_block(lines, pos)
                items.append(child)
            else:
                items.append(None)
            continue
        kv = _split_key_value(rest)
        if kv is not None and not rest.startswith(("{", "[")):
            key, val_str = kv
            entry: dict[str, Any] = {}
            if val_str:
                entry[key] = _parse_scalar(val_str)
            else:
                if pos < len(lines) and lines[pos][1] > list_indent + 1:
                    child, pos = _parse_block(lines, pos)
                    entry[key] = child
                else:
                    entry[key] = None
            if pos < len(lines) and lines[pos][1] > list_indent:
                extra, pos = _parse_dict(lines, pos, lines[pos][1])
                if isinstance(extra, dict):
                    entry.update(extra)
            items.append(entry)
        else:
            items.append(_parse_scalar(rest))
    return items, pos


def _parse_dict(lines: list[tuple[int, int, str]], pos: int, dict_indent: int) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    while pos < len(lines):
        _, indent, content = lines[pos]
        if indent < dict_indent:
            break
        if indent > dict_indent:
            pos += 1
            continue
        if content.startswith("- ") or content == "-":
            break
        kv = _split_key_value(content)
        pos += 1
        if kv is None:
            continue
        key, val_str = kv
        if val_str:
            mapping[key] = _parse_scalar(val_str)
        else:
            if pos < len(lines) and lines[pos][1] > dict_indent:
                child, pos = _parse_block(lines, pos)
                mapping[key] = child
            elif pos < len(lines) and lines[pos][1] == dict_indent and (
                lines[pos][2].startswith("- ") or lines[pos][2] == "-"
            ):
                child, pos = _parse_list(lines, pos, dict_indent)
                mapping[key] = child
            else:
                mapping[key] = None
    return mapping, pos


def _make_finding(rule_id: str, file_path: str, line: int, evidence: str) -> Finding:
    meta = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=meta["severity"],
        title=meta["title"],
        domain=meta["domain"],
        file_path=file_path,
        line=line,
        evidence=evidence,
        remediation=meta["remediation"],
        layer="envoy",
    )


def _find_line(raw_text: str, needle: str, default: int = 1) -> int:
    if not needle:
        return default
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        if needle in line:
            return idx
    return default


def _parse_duration_seconds(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().lower()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|m|h)", text)
    if not m:
        return None
    amount = float(m.group(1))
    unit = m.group(2)
    if unit == "ms":
        return amount / 1000.0
    if unit == "s":
        return amount
    if unit == "m":
        return amount * 60.0
    if unit == "h":
        return amount * 3600.0
    return None


def _audit_tls_common(
    common_tls: dict[str, Any],
    context_label: str,
    file_path: str,
    raw_text: str,
    findings: list[Finding],
) -> None:
    tls_params = common_tls.get("tls_params")
    if not isinstance(tls_params, dict):
        findings.append(
            _make_finding(
                "ENVOY-002",
                file_path,
                _find_line(raw_text, "common_tls_context"),
                f"{context_label} omits tls_params.tls_minimum_protocol_version",
            )
        )
        return

    min_ver = str(tls_params.get("tls_minimum_protocol_version", "")).strip()
    if not min_ver or min_ver in WEAK_TLS_VERSIONS:
        findings.append(
            _make_finding(
                "ENVOY-002",
                file_path,
                _find_line(raw_text, min_ver or "tls_params"),
                f"{context_label} uses weak/missing tls_minimum_protocol_version='{min_ver or '<unset>'}'",
            )
        )

    ciphers = tls_params.get("cipher_suites")
    if isinstance(ciphers, list):
        weak_found = [
            str(c)
            for c in ciphers
            if any(tok in str(c).upper() for tok in WEAK_CIPHER_TOKENS)
        ]
        if weak_found:
            findings.append(
                _make_finding(
                    "ENVOY-003",
                    file_path,
                    _find_line(raw_text, weak_found[0]),
                    f"{context_label} enables weak TLS cipher suites: {', '.join(weak_found)}",
                )
            )


def _audit_cors_recursive(obj: Any, file_path: str, raw_text: str, findings: list[Finding]) -> None:
    if isinstance(obj, dict):
        if "cors" in obj and isinstance(obj["cors"], dict):
            cors = obj["cors"]
            allow_creds = cors.get("allow_credentials")
            allow_creds_true = allow_creds is True or (
                isinstance(allow_creds, dict) and allow_creds.get("value") is True
            )
            origins = cors.get("allow_origin_string_match") or []
            has_wildcard = False
            if isinstance(origins, list):
                for o in origins:
                    if isinstance(o, dict):
                        for val in o.values():
                            if str(val).strip() in ("*", ".*", "https://*"):
                                has_wildcard = True
                    elif str(o).strip() in ("*", ".*"):
                        has_wildcard = True
            if has_wildcard and allow_creds_true:
                findings.append(
                    _make_finding(
                        "ENVOY-011",
                        file_path,
                        _find_line(raw_text, "allow_credentials"),
                        "CORS policy combines wildcard origin match with allow_credentials: true",
                    )
                )
        for v in obj.values():
            _audit_cors_recursive(v, file_path, raw_text, findings)
    elif isinstance(obj, list):
        for item in obj:
            _audit_cors_recursive(item, file_path, raw_text, findings)


def _audit_http_connection_manager(
    hcm: dict[str, Any], listener_name: str, file_path: str, raw_text: str, findings: list[Finding]
) -> None:
    # ENVOY-009: XFF / use_remote_address
    use_remote = hcm.get("use_remote_address")
    xff_hops = hcm.get("xff_num_trusted_hops")
    if use_remote is False:
        findings.append(
            _make_finding(
                "ENVOY-009",
                file_path,
                _find_line(raw_text, "use_remote_address"),
                f"Listener '{listener_name}' sets use_remote_address: false",
            )
        )
    elif isinstance(xff_hops, int) and xff_hops > 3:
        findings.append(
            _make_finding(
                "ENVOY-009",
                file_path,
                _find_line(raw_text, "xff_num_trusted_hops"),
                f"Listener '{listener_name}' sets excessive xff_num_trusted_hops={xff_hops}",
            )
        )

    # ENVOY-010: Path normalization
    norm_path = hcm.get("normalize_path")
    merge_slashes = hcm.get("merge_slashes")
    escaped_action = str(hcm.get("path_with_escaped_slashes_action", "")).strip()
    if norm_path is False or merge_slashes is False or escaped_action == "KEEP_UNCHANGED":
        findings.append(
            _make_finding(
                "ENVOY-010",
                file_path,
                _find_line(raw_text, "normalize_path"),
                f"Listener '{listener_name}' weakens path normalization (normalize_path={norm_path!r}, merge_slashes={merge_slashes!r}, escaped_slashes={escaped_action!r})",
            )
        )

    # ENVOY-014: Slowloris timeouts
    stream_idle = _parse_duration_seconds(hcm.get("stream_idle_timeout"))
    req_headers_timeout = _parse_duration_seconds(hcm.get("request_headers_timeout"))
    if stream_idle is None or stream_idle > 60.0 or req_headers_timeout is None or req_headers_timeout > 60.0:
        findings.append(
            _make_finding(
                "ENVOY-014",
                file_path,
                _find_line(raw_text, listener_name),
                f"Listener '{listener_name}' missing or excessive anti-Slowloris timeouts (stream_idle_timeout={hcm.get('stream_idle_timeout')!r}, request_headers_timeout={hcm.get('request_headers_timeout')!r})",
            )
        )

    # ENVOY-018: Access logging & sensitive header leakage
    access_logs = hcm.get("access_log")
    if not isinstance(access_logs, list) or len(access_logs) == 0:
        findings.append(
            _make_finding(
                "ENVOY-018",
                file_path,
                _find_line(raw_text, listener_name),
                f"Listener '{listener_name}' has no structured access_log configured",
            )
        )
    else:
        log_blob = json.dumps(access_logs).upper()
        leaked = [hdr for hdr in SENSITIVE_LOG_HEADERS if f"%REQ({hdr})%" in log_blob]
        if leaked:
            findings.append(
                _make_finding(
                    "ENVOY-018",
                    file_path,
                    _find_line(raw_text, leaked[0]),
                    f"Listener '{listener_name}' access_log prints sensitive headers: {', '.join(leaked)}",
                )
            )

    # ENVOY-020: Header limits, HTTP/2 stream cap, server header fingerprinting
    max_hdr_kb = hcm.get("max_request_headers_kb")
    http2_opts = hcm.get("http2_protocol_options")
    server_xform = str(hcm.get("server_header_transformation", "")).strip()
    server_name = str(hcm.get("server_name", "envoy")).strip()
    missing_proto_guards: list[str] = []
    if max_hdr_kb is None or (isinstance(max_hdr_kb, int) and max_hdr_kb > 64):
        missing_proto_guards.append("max_request_headers_kb<=64")
    if isinstance(http2_opts, dict):
        max_streams = http2_opts.get("max_concurrent_streams")
        if max_streams is None or (isinstance(max_streams, int) and max_streams > 256):
            missing_proto_guards.append("http2.max_concurrent_streams<=256")
    if server_name.lower() == "envoy" and server_xform != "PASS_THROUGH":
        missing_proto_guards.append("server_header_hardening")
    if missing_proto_guards:
        findings.append(
            _make_finding(
                "ENVOY-020",
                file_path,
                _find_line(raw_text, listener_name),
                f"Listener '{listener_name}' lacks protocol hardening: {', '.join(missing_proto_guards)}",
            )
        )

    # ENVOY-011: CORS check on route_config
    _audit_cors_recursive(hcm.get("route_config", {}), file_path, raw_text, findings)

    # Inspect http_filters
    http_filters = hcm.get("http_filters")
    if not isinstance(http_filters, list):
        http_filters = []

    has_rbac = False
    has_ratelimit = False

    for hf in http_filters:
        if not isinstance(hf, dict):
            continue
        fname = str(hf.get("name", ""))
        tcfg = hf.get("typed_config")
        if not isinstance(tcfg, dict):
            tcfg = {}

        # ENVOY-007: HTTP RBAC
        if "rbac" in fname:
            has_rbac = True
            rules = tcfg.get("rules")
            if isinstance(rules, dict):
                action = str(rules.get("action", "ALLOW")).upper()
                policies = rules.get("policies")
                if action == "ALLOW" and isinstance(policies, dict):
                    for pname, pol in policies.items():
                        if not isinstance(pol, dict):
                            continue
                        perms = pol.get("permissions") or []
                        princs = pol.get("principals") or []
                        perm_any = any(isinstance(p, dict) and p.get("any") is True for p in perms)
                        princ_any = any(isinstance(p, dict) and p.get("any") is True for p in princs)
                        if perm_any and princ_any:
                            findings.append(
                                _make_finding(
                                    "ENVOY-007",
                                    file_path,
                                    _find_line(raw_text, str(pname)),
                                    f"HTTP RBAC policy '{pname}' permits any principal to access any permission",
                                )
                            )

        # ENVOY-008: Rate limiting
        if "ratelimit" in fname:
            has_ratelimit = True

        # ENVOY-012: Lua or Wasm extensions
        if "lua" in fname:
            findings.append(
                _make_finding(
                    "ENVOY-012",
                    file_path,
                    _find_line(raw_text, fname),
                    f"Listener '{listener_name}' executes unverified Lua HTTP filter '{fname}'",
                )
            )
        if "wasm" in fname:
            wasm_cfg = tcfg.get("config") if isinstance(tcfg.get("config"), dict) else {}
            fail_open = wasm_cfg.get("fail_open")
            vm_cfg = wasm_cfg.get("vm_config") if isinstance(wasm_cfg.get("vm_config"), dict) else {}
            code_cfg = vm_cfg.get("code") if isinstance(vm_cfg.get("code"), dict) else {}
            remote_cfg = code_cfg.get("remote") if isinstance(code_cfg.get("remote"), dict) else {}
            sha256_val = str(remote_cfg.get("sha256", "")).strip()
            if fail_open is True or (remote_cfg and len(sha256_val) != 64):
                findings.append(
                    _make_finding(
                        "ENVOY-012",
                        file_path,
                        _find_line(raw_text, fname),
                        f"Wasm filter '{fname}' has fail_open={fail_open!r} or missing 64-char sha256 digest",
                    )
                )

        # ENVOY-015: JWT authentication
        if "jwt_authn" in fname:
            providers = tcfg.get("providers")
            if isinstance(providers, dict):
                for prov_name, prov in providers.items():
                    if not isinstance(prov, dict):
                        continue
                    if not prov.get("issuer") or not prov.get("audiences"):
                        findings.append(
                            _make_finding(
                                "ENVOY-015",
                                file_path,
                                _find_line(raw_text, str(prov_name)),
                                f"JWT provider '{prov_name}' missing issuer and/or audiences validation",
                            )
                        )
            tcfg_dump = json.dumps(tcfg)
            if '"allow_missing"' in tcfg_dump or '"allow_missing_or_failed"' in tcfg_dump:
                findings.append(
                    _make_finding(
                        "ENVOY-015",
                        file_path,
                        _find_line(raw_text, "allow_missing"),
                        f"JWT filter '{fname}' enables allow_missing / allow_missing_or_failed bypass",
                    )
                )

        # ENVOY-016: Dynamic forward proxy SSRF
        if "dynamic_forward_proxy" in fname:
            dns_cfg = tcfg.get("dns_cache_config")
            allowlist = tcfg.get("sub_cluster_config") or tcfg.get("allowed_domains")
            if not allowlist:
                findings.append(
                    _make_finding(
                        "ENVOY-016",
                        file_path,
                        _find_line(raw_text, fname),
                        f"Filter '{fname}' enables dynamic_forward_proxy without explicit domain allowlist (dns_cache={bool(dns_cfg)})",
                    )
                )

        # ENVOY-017: External authorization fail-open
        if "ext_authz" in fname:
            if tcfg.get("failure_mode_allow") is True:
                findings.append(
                    _make_finding(
                        "ENVOY-017",
                        file_path,
                        _find_line(raw_text, "failure_mode_allow"),
                        f"External authz filter '{fname}' configured with failure_mode_allow: true",
                    )
                )

    if not has_rbac:
        findings.append(
            _make_finding(
                "ENVOY-007",
                file_path,
                _find_line(raw_text, listener_name),
                f"Listener '{listener_name}' does not enforce envoy.filters.http.rbac",
            )
        )
    if not has_ratelimit:
        findings.append(
            _make_finding(
                "ENVOY-008",
                file_path,
                _find_line(raw_text, listener_name),
                f"Listener '{listener_name}' lacks local_ratelimit or global ratelimit filter",
            )
        )


def _audit_envoy_doc(doc: dict[str, Any], file_path: str, raw_text: str) -> list[Finding]:
    findings: list[Finding] = []

    # ENVOY-006: Admin interface binding
    admin = doc.get("admin")
    if isinstance(admin, dict):
        addr = admin.get("address")
        sock = addr.get("socket_address") if isinstance(addr, dict) else None
        host = str(sock.get("address", "")).strip() if isinstance(sock, dict) else ""
        if host and host not in LOOPBACK_HOSTS:
            findings.append(
                _make_finding(
                    "ENVOY-006",
                    file_path,
                    _find_line(raw_text, host),
                    f"Envoy admin interface bound to non-loopback address '{host}'",
                )
            )

    static_res = doc.get("static_resources")
    if not isinstance(static_res, dict):
        static_res = doc

    listeners = static_res.get("listeners")
    if isinstance(listeners, list):
        for listener in listeners:
            if not isinstance(listener, dict):
                continue
            lname = str(listener.get("name", "unnamed_listener"))
            laddr = listener.get("address")
            lsock = laddr.get("socket_address") if isinstance(laddr, dict) else None
            lhost = str(lsock.get("address", "0.0.0.0")).strip() if isinstance(lsock, dict) else "0.0.0.0"

            filter_chains = listener.get("filter_chains")
            if not isinstance(filter_chains, list):
                continue
            for fc in filter_chains:
                if not isinstance(fc, dict):
                    continue
                ts = fc.get("transport_socket")
                if not isinstance(ts, dict):
                    if lhost not in LOOPBACK_HOSTS:
                        findings.append(
                            _make_finding(
                                "ENVOY-001",
                                file_path,
                                _find_line(raw_text, lname),
                                f"Non-loopback listener '{lname}' ({lhost}) serves plaintext without transport_socket TLS",
                            )
                        )
                else:
                    tcfg = ts.get("typed_config")
                    if isinstance(tcfg, dict):
                        req_client = tcfg.get("require_client_certificate")
                        req_true = req_client is True or (
                            isinstance(req_client, dict) and req_client.get("value") is True
                        )
                        common_tls = tcfg.get("common_tls_context")
                        if isinstance(common_tls, dict):
                            _audit_tls_common(common_tls, f"Listener '{lname}'", file_path, raw_text, findings)
                            has_val = bool(
                                common_tls.get("validation_context")
                                or common_tls.get("combined_validation_context")
                                or common_tls.get("validation_context_sds_secret_config")
                            )
                            if not req_true or not has_val:
                                findings.append(
                                    _make_finding(
                                        "ENVOY-004",
                                        file_path,
                                        _find_line(raw_text, lname),
                                        f"Listener '{lname}' lacks downstream mTLS enforcement (require_client_certificate={req_true}, validation_context={has_val})",
                                    )
                                )
                        else:
                            findings.append(
                                _make_finding(
                                    "ENVOY-004",
                                    file_path,
                                    _find_line(raw_text, lname),
                                    f"Listener '{lname}' missing common_tls_context for mTLS verification",
                                )
                            )

                filters = fc.get("filters")
                if isinstance(filters, list):
                    for flt in filters:
                        if not isinstance(flt, dict):
                            continue
                        flt_name = str(flt.get("name", ""))
                        if "http_connection_manager" in flt_name:
                            hcm = flt.get("typed_config")
                            if isinstance(hcm, dict):
                                _audit_http_connection_manager(hcm, lname, file_path, raw_text, findings)

    clusters = static_res.get("clusters")
    if isinstance(clusters, list):
        for cluster in clusters:
            if not isinstance(cluster, dict):
                continue
            cname = str(cluster.get("name", "unnamed_cluster"))
            ctype = str(cluster.get("type", "")).upper()

            # ENVOY-016: ORIGINAL_DST SSRF
            if ctype == "ORIGINAL_DST":
                findings.append(
                    _make_finding(
                        "ENVOY-016",
                        file_path,
                        _find_line(raw_text, "ORIGINAL_DST"),
                        f"Cluster '{cname}' uses ORIGINAL_DST allowing arbitrary destination forwarding",
                    )
                )

            # ENVOY-005: Upstream TLS + certificate validation
            cts = cluster.get("transport_socket")
            if not isinstance(cts, dict):
                findings.append(
                    _make_finding(
                        "ENVOY-005",
                        file_path,
                        _find_line(raw_text, cname),
                        f"Upstream cluster '{cname}' lacks transport_socket UpstreamTlsContext",
                    )
                )
            else:
                ctcfg = cts.get("typed_config")
                common_tls = ctcfg.get("common_tls_context") if isinstance(ctcfg, dict) else None
                if isinstance(common_tls, dict):
                    _audit_tls_common(common_tls, f"Cluster '{cname}'", file_path, raw_text, findings)
                    val_ctx = common_tls.get("validation_context")
                    has_ca = (
                        (isinstance(val_ctx, dict) and bool(val_ctx.get("trusted_ca")))
                        or bool(common_tls.get("combined_validation_context"))
                        or bool(common_tls.get("validation_context_sds_secret_config"))
                    )
                    if not has_ca:
                        findings.append(
                            _make_finding(
                                "ENVOY-005",
                                file_path,
                                _find_line(raw_text, cname),
                                f"Upstream cluster '{cname}' lacks trusted_ca certificate validation",
                            )
                        )

            # ENVOY-013: Circuit breakers
            cb = cluster.get("circuit_breakers")
            thresholds = cb.get("thresholds") if isinstance(cb, dict) else None
            if not isinstance(thresholds, list) or len(thresholds) == 0:
                findings.append(
                    _make_finding(
                        "ENVOY-013",
                        file_path,
                        _find_line(raw_text, cname),
                        f"Upstream cluster '{cname}' missing circuit_breakers.thresholds",
                    )
                )

            # ENVOY-019: Outlier detection / health checks
            if not cluster.get("outlier_detection") and not cluster.get("health_checks"):
                findings.append(
                    _make_finding(
                        "ENVOY-019",
                        file_path,
                        _find_line(raw_text, cname),
                        f"Upstream cluster '{cname}' lacks outlier_detection and active health_checks",
                    )
                )

    return findings


def audit_envoy_text(raw_text: str, file_path: str = "envoy.yaml") -> list[Finding]:
    """Audit Envoy YAML or JSON text."""
    findings: list[Finding] = []
    for doc in parse_envoy_config(raw_text):
        if any(k in doc for k in ("static_resources", "admin", "listeners", "clusters")):
            findings.extend(_audit_envoy_doc(doc, file_path, raw_text))
    return findings


def audit_envoy_path(target_path: str | Path) -> list[Finding]:
    """Audit an Envoy configuration file or directory."""
    path = Path(target_path)
    if path.is_file():
        return audit_envoy_text(path.read_text(encoding="utf-8", errors="replace"), str(path))
    findings: list[Finding] = []
    for candidate in sorted(path.rglob("*")):
        if candidate.is_file() and candidate.suffix.lower() in (".yaml", ".yml", ".json"):
            text = candidate.read_text(encoding="utf-8", errors="replace")
            findings.extend(audit_envoy_text(text, str(candidate)))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency Envoy Proxy Security Auditor (ENVOY-001..ENVOY-020)"
    )
    parser.add_argument("target", help="Path to Envoy YAML/JSON file or directory")
    parser.add_argument("--json", action="store_true", help="Emit findings as JSON")
    args = parser.parse_args(argv)

    findings = audit_envoy_path(args.target)
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} - {f.title} ({f.evidence})")
        print(f"Total Envoy findings: {len(findings)}")
    return 1 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
