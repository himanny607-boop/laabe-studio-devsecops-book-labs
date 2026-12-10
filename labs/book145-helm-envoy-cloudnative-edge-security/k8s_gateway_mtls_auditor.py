#!/usr/bin/env python3
"""
k8s_gateway_mtls_auditor.py - Zero-Dependency Kubernetes Gateway API & Mesh mTLS Auditor
Part of Book145: Helm, Envoy & Cloud-Native Edge Security Playbook
Aligned with Laabe Studio LS-73 / LS-74 Edge Governance Stack

Pure Python 3.11+ standard library implementation.
Audits Kubernetes Gateway API (Gateway, HTTPRoute, ReferenceGrant, BackendTLSPolicy),
Service Mesh policies (PeerAuthentication, AuthorizationPolicy, DestinationRule, EnvoyFilter),
NetworkPolicy, Ingress, and Admission Webhook manifests against 15 rules (EDGE-001..EDGE-015).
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
    "EDGE-001": {
        "title": "Overly Broad Cross-Namespace ReferenceGrant",
        "severity": "HIGH",
        "domain": "Gateway Isolation",
        "remediation": "Restrict ReferenceGrant 'to' entries with an explicit resource 'name' and avoid broad Secret exposure.",
    },
    "EDGE-002": {
        "title": "Service Mesh PeerAuthentication Not Enforcing STRICT mTLS",
        "severity": "CRITICAL",
        "domain": "Zero-Trust Identity",
        "remediation": "Set spec.mtls.mode: STRICT on PeerAuthentication resources across all production namespaces.",
    },
    "EDGE-003": {
        "title": "HTTPRoute Missing Explicit Hostname Constraint",
        "severity": "HIGH",
        "domain": "Routing Integrity",
        "remediation": "Define explicit FQDN spec.hostnames on every HTTPRoute and reject bare wildcards.",
    },
    "EDGE-004": {
        "title": "Gateway or Ingress TLS / SNI Smuggling Risk",
        "severity": "HIGH",
        "domain": "Transport Security",
        "remediation": "Avoid wildcard TLS hostnames, require HTTPS listeners with strict SNI, and redirect HTTP to HTTPS.",
    },
    "EDGE-005": {
        "title": "Missing Security Response Headers on HTTPRoute",
        "severity": "MEDIUM",
        "domain": "Edge Web Security",
        "remediation": "Attach ResponseHeaderModifier filters setting Strict-Transport-Security and X-Content-Type-Options.",
    },
    "EDGE-006": {
        "title": "Unrestricted Egress Traffic in NetworkPolicy",
        "severity": "HIGH",
        "domain": "Network Segmentation",
        "remediation": "Include Egress in policyTypes and replace allow-all egress rules with explicit CIDR/namespace targets.",
    },
    "EDGE-007": {
        "title": "Admission Webhook Configured with Fail-Open Policy",
        "severity": "HIGH",
        "domain": "Admission Governance",
        "remediation": "Set failurePolicy: Fail on ValidatingWebhookConfiguration and MutatingWebhookConfiguration rules.",
    },
    "EDGE-008": {
        "title": "Gateway Listener Allows Routes from All Namespaces",
        "severity": "HIGH",
        "domain": "Gateway Isolation",
        "remediation": "Set allowedRoutes.namespaces.from to Same or Selector instead of All.",
    },
    "EDGE-009": {
        "title": "Overly Permissive Mesh AuthorizationPolicy",
        "severity": "CRITICAL",
        "domain": "Access Control",
        "remediation": "Replace wildcard principals '*' or empty ALLOW rules with explicit service identity principals.",
    },
    "EDGE-010": {
        "title": "DestinationRule Disables or Downgrades Mutual TLS",
        "severity": "HIGH",
        "domain": "Zero-Trust Identity",
        "remediation": "Set trafficPolicy.tls.mode to ISTIO_MUTUAL or MUTUAL with client certificates.",
    },
    "EDGE-011": {
        "title": "Insecure BackendTLSPolicy Missing CA Verification",
        "severity": "MEDIUM",
        "domain": "Transport Security",
        "remediation": "Specify spec.validation.caCertificateRefs and hostname on BackendTLSPolicy without skipping verification.",
    },
    "EDGE-012": {
        "title": "Mesh-Wide or Unbounded EnvoyFilter Patch Detected",
        "severity": "HIGH",
        "domain": "Control Plane Hardening",
        "remediation": "Scope EnvoyFilter with an explicit workloadSelector and avoid unverified inline Lua/Wasm patches.",
    },
    "EDGE-013": {
        "title": "Legacy Ingress Missing TLS or Cross-Namespace Gateway Secret",
        "severity": "MEDIUM",
        "domain": "Transport Security",
        "remediation": "Enforce spec.tls on Ingress resources and keep Gateway TLS certificates within the gateway namespace.",
    },
    "EDGE-014": {
        "title": "HTTPRoute Missing Bounded Request Timeout",
        "severity": "MEDIUM",
        "domain": "Availability & Resilience",
        "remediation": "Configure rule.timeouts.request to a bounded value (<= 60s) on HTTPRoute rules.",
    },
    "EDGE-015": {
        "title": "Overly Broad NetworkPolicy Ingress Selector",
        "severity": "MEDIUM",
        "domain": "Network Segmentation",
        "remediation": "Avoid empty ingress rules [{}] or unrestricted namespaceSelector: {} in NetworkPolicy manifests.",
    },
}

REQUIRED_SEC_HEADERS = {"strict-transport-security", "x-content-type-options"}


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
    layer: str = "edge"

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


def parse_k8s_yaml_documents(text: str) -> list[tuple[int, dict[str, Any]]]:
    """Zero-dependency multi-document Kubernetes YAML/JSON parser."""
    stripped_all = text.strip()
    if not stripped_all:
        return []
    if stripped_all.startswith("{"):
        try:
            obj = json.loads(stripped_all)
            return [(1, obj)] if isinstance(obj, dict) else []
        except json.JSONDecodeError:
            pass

    raw_lines = text.splitlines()
    doc_chunks: list[tuple[int, list[tuple[int, int, str]]]] = []
    current: list[tuple[int, int, str]] = []
    doc_start = 1
    idx = 0
    while idx < len(raw_lines):
        raw_line = raw_lines[idx]
        line_no = idx + 1
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        stripped = cleaned.strip()
        if stripped == "---":
            if current:
                doc_chunks.append((doc_start, current))
                current = []
            doc_start = line_no + 1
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
                if len(nxt) - len(nxt.lstrip(" ")) > indent:
                    block.append(nxt.strip())
                    idx += 1
                else:
                    break
            joined = " ".join(block).replace('"', "'")
            current.append((line_no, indent, f'{key_part}: "{joined}"'))
            continue
        current.append((line_no, indent, stripped))
        idx += 1
    if current:
        doc_chunks.append((doc_start, current))

    parsed: list[tuple[int, dict[str, Any]]] = []
    for start_line, chunk in doc_chunks:
        obj, _ = _parse_block(chunk, 0)
        if isinstance(obj, dict):
            parsed.append((start_line, obj))
    return parsed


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
        layer="edge",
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
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|m|h)", str(value).strip().lower())
    if not m:
        return None
    amt = float(m.group(1))
    unit = m.group(2)
    return amt / 1000.0 if unit == "ms" else amt * (1.0 if unit == "s" else 60.0 if unit == "m" else 3600.0)


def _audit_edge_doc(
    doc: dict[str, Any], file_path: str, raw_text: str, start_line: int
) -> list[Finding]:
    findings: list[Finding] = []
    kind = str(doc.get("kind", "")).strip()
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    res_name = str(meta.get("name", "unnamed"))
    res_ns = str(meta.get("namespace", "default"))
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}

    # EDGE-001: ReferenceGrant
    if kind == "ReferenceGrant":
        to_entries = spec.get("to")
        if isinstance(to_entries, list):
            for entry in to_entries:
                if not isinstance(entry, dict):
                    continue
                target_kind = str(entry.get("kind", ""))
                target_name = entry.get("name")
                if not target_name or target_kind == "Secret":
                    findings.append(
                        _make_finding(
                            "EDGE-001",
                            file_path,
                            _find_line(raw_text, "ReferenceGrant", start_line),
                            f"ReferenceGrant '{res_name}' exposes kind='{target_kind}' name={target_name!r} across namespaces",
                        )
                    )

    # EDGE-002: PeerAuthentication
    if kind == "PeerAuthentication":
        mtls = spec.get("mtls")
        mode = str(mtls.get("mode", "")).upper() if isinstance(mtls, dict) else ""
        if mode != "STRICT":
            findings.append(
                _make_finding(
                    "EDGE-002",
                    file_path,
                    _find_line(raw_text, "PeerAuthentication", start_line),
                    f"PeerAuthentication '{res_name}' uses mTLS mode '{mode or '<unset>'}' instead of STRICT",
                )
            )

    # EDGE-003, EDGE-005, EDGE-014: HTTPRoute
    if kind == "HTTPRoute":
        hostnames = spec.get("hostnames")
        if not isinstance(hostnames, list) or len(hostnames) == 0 or any(
            str(h).strip() in ("*", "*.*") for h in hostnames
        ):
            findings.append(
                _make_finding(
                    "EDGE-003",
                    file_path,
                    _find_line(raw_text, "HTTPRoute", start_line),
                    f"HTTPRoute '{res_name}' lacks explicit hostnames or uses wildcard ({hostnames!r})",
                )
            )

        rules = spec.get("rules")
        if isinstance(rules, list) and rules:
            found_headers: set[str] = set()
            has_redirect_only = True
            missing_timeout = False
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                filters = rule.get("filters") or []
                is_redirect = any(
                    isinstance(f, dict) and str(f.get("type", "")) == "RequestRedirect"
                    for f in filters
                )
                if not is_redirect:
                    has_redirect_only = False
                    timeouts = rule.get("timeouts")
                    req_to = _parse_duration_seconds(
                        timeouts.get("request") if isinstance(timeouts, dict) else None
                    )
                    if req_to is None or req_to > 60.0:
                        missing_timeout = True
                for flt in filters:
                    if not isinstance(flt, dict):
                        continue
                    if str(flt.get("type", "")) == "ResponseHeaderModifier":
                        mod = flt.get("responseHeaderModifier")
                        if isinstance(mod, dict):
                            for op in ("set", "add"):
                                hdrs = mod.get(op)
                                if isinstance(hdrs, list):
                                    for h in hdrs:
                                        if isinstance(h, dict) and h.get("name"):
                                            found_headers.add(str(h["name"]).strip().lower())

            if not has_redirect_only:
                missing_sec = sorted(REQUIRED_SEC_HEADERS - found_headers)
                if missing_sec:
                    findings.append(
                        _make_finding(
                            "EDGE-005",
                            file_path,
                            _find_line(raw_text, "HTTPRoute", start_line),
                            f"HTTPRoute '{res_name}' missing security response headers: {', '.join(missing_sec)}",
                        )
                    )
                if missing_timeout:
                    findings.append(
                        _make_finding(
                            "EDGE-014",
                            file_path,
                            _find_line(raw_text, "HTTPRoute", start_line),
                            f"HTTPRoute '{res_name}' has rule(s) missing bounded timeouts.request (<= 60s)",
                        )
                    )

    # EDGE-004, EDGE-008, EDGE-013: Gateway
    if kind == "Gateway":
        listeners = spec.get("listeners")
        if isinstance(listeners, list):
            for listener in listeners:
                if not isinstance(listener, dict):
                    continue
                lname = str(listener.get("name", "unnamed"))
                proto = str(listener.get("protocol", "")).upper()
                hostname = str(listener.get("hostname", "")).strip()
                tls = listener.get("tls") if isinstance(listener.get("tls"), dict) else {}
                tls_mode = str(tls.get("mode", "")).strip()

                # EDGE-004: SNI smuggling / wildcard TLS / insecure HTTP listener
                if proto == "HTTP":
                    findings.append(
                        _make_finding(
                            "EDGE-004",
                            file_path,
                            _find_line(raw_text, lname, start_line),
                            f"Gateway '{res_name}' listener '{lname}' exposes plaintext HTTP protocol",
                        )
                    )
                elif proto in ("HTTPS", "TLS"):
                    if not hostname or hostname.startswith("*."):
                        findings.append(
                            _make_finding(
                                "EDGE-004",
                                file_path,
                                _find_line(raw_text, lname, start_line),
                                f"Gateway '{res_name}' TLS listener '{lname}' uses wildcard or empty SNI hostname '{hostname or '<empty>'}'",
                            )
                        )
                    if tls_mode == "Passthrough" and (not hostname or "*" in hostname):
                        findings.append(
                            _make_finding(
                                "EDGE-004",
                                file_path,
                                _find_line(raw_text, "Passthrough", start_line),
                                f"Gateway '{res_name}' listener '{lname}' uses TLS Passthrough without strict FQDN SNI",
                            )
                        )

                # EDGE-008: allowedRoutes.namespaces.from: All
                allowed = listener.get("allowedRoutes")
                ns_policy = allowed.get("namespaces") if isinstance(allowed, dict) else None
                if isinstance(ns_policy, dict) and str(ns_policy.get("from", "")) == "All":
                    findings.append(
                        _make_finding(
                            "EDGE-008",
                            file_path,
                            _find_line(raw_text, "All", start_line),
                            f"Gateway '{res_name}' listener '{lname}' permits routes from All namespaces",
                        )
                    )

                # EDGE-013: Cross-namespace certificateRefs
                cert_refs = tls.get("certificateRefs")
                if isinstance(cert_refs, list):
                    for cref in cert_refs:
                        if isinstance(cref, dict):
                            cref_ns = str(cref.get("namespace", "")).strip()
                            if cref_ns and cref_ns != res_ns:
                                findings.append(
                                    _make_finding(
                                        "EDGE-013",
                                        file_path,
                                        _find_line(raw_text, cref_ns, start_line),
                                        f"Gateway '{res_name}' listener '{lname}' references cross-namespace TLS secret in '{cref_ns}'",
                                    )
                                )

    # EDGE-004 & EDGE-013: Legacy Kubernetes Ingress
    if kind == "Ingress":
        tls_list = spec.get("tls")
        if not isinstance(tls_list, list) or len(tls_list) == 0:
            findings.append(
                _make_finding(
                    "EDGE-013",
                    file_path,
                    _find_line(raw_text, "Ingress", start_line),
                    f"Legacy Ingress '{res_name}' does not configure spec.tls",
                )
            )
        rules = spec.get("rules")
        if isinstance(rules, list):
            for r in rules:
                if isinstance(r, dict):
                    host = str(r.get("host", "")).strip()
                    if not host or host.startswith("*."):
                        findings.append(
                            _make_finding(
                                "EDGE-004",
                                file_path,
                                _find_line(raw_text, "Ingress", start_line),
                                f"Ingress '{res_name}' rule uses missing or wildcard host '{host or '<empty>'}'",
                            )
                        )

    # EDGE-006 & EDGE-015: NetworkPolicy
    if kind == "NetworkPolicy":
        policy_types = spec.get("policyTypes") or []
        egress = spec.get("egress")
        if "Egress" not in policy_types:
            findings.append(
                _make_finding(
                    "EDGE-006",
                    file_path,
                    _find_line(raw_text, "NetworkPolicy", start_line),
                    f"NetworkPolicy '{res_name}' omits Egress in policyTypes (unrestricted outbound traffic)",
                )
            )
        elif isinstance(egress, list):
            for erule in egress:
                if erule == {} or (isinstance(erule, dict) and not erule.get("to") and not erule.get("ports")):
                    findings.append(
                        _make_finding(
                            "EDGE-006",
                            file_path,
                            _find_line(raw_text, "egress", start_line),
                            f"NetworkPolicy '{res_name}' contains an allow-all egress rule",
                        )
                    )
                    break

        ingress = spec.get("ingress")
        if isinstance(ingress, list):
            for irule in ingress:
                if irule == {}:
                    findings.append(
                        _make_finding(
                            "EDGE-015",
                            file_path,
                            _find_line(raw_text, "ingress", start_line),
                            f"NetworkPolicy '{res_name}' contains an allow-all empty ingress rule",
                        )
                    )
                    break
                if isinstance(irule, dict):
                    from_list = irule.get("from") or []
                    if isinstance(from_list, list):
                        for src in from_list:
                            if isinstance(src, dict) and src.get("namespaceSelector") == {} and "podSelector" not in src:
                                findings.append(
                                    _make_finding(
                                        "EDGE-015",
                                        file_path,
                                        _find_line(raw_text, "namespaceSelector", start_line),
                                        f"NetworkPolicy '{res_name}' permits ingress from all namespaces (namespaceSelector: {{}})",
                                    )
                                )
                                break

    # EDGE-007: Admission Webhooks
    if kind in ("ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"):
        webhooks = doc.get("webhooks")
        if isinstance(webhooks, list):
            for wh in webhooks:
                if not isinstance(wh, dict):
                    continue
                if str(wh.get("failurePolicy", "")).strip() == "Ignore":
                    wh_name = str(wh.get("name", "unnamed"))
                    findings.append(
                        _make_finding(
                            "EDGE-007",
                            file_path,
                            _find_line(raw_text, "Ignore", start_line),
                            f"{kind} webhook '{wh_name}' sets failurePolicy: Ignore",
                        )
                    )

    # EDGE-009: Mesh AuthorizationPolicy
    if kind == "AuthorizationPolicy":
        action = str(spec.get("action", "ALLOW")).upper()
        rules = spec.get("rules")
        if action == "ALLOW" and isinstance(rules, list):
            for rule in rules:
                if rule == {} or (isinstance(rule, dict) and not rule.get("from") and not rule.get("when")):
                    findings.append(
                        _make_finding(
                            "EDGE-009",
                            file_path,
                            _find_line(raw_text, "AuthorizationPolicy", start_line),
                            f"AuthorizationPolicy '{res_name}' has unrestricted ALLOW rule with no source principal",
                        )
                    )
                    break
                if isinstance(rule, dict):
                    from_list = rule.get("from") or []
                    for f_item in from_list:
                        src = f_item.get("source") if isinstance(f_item, dict) else None
                        if isinstance(src, dict):
                            princs = src.get("principals") or []
                            if isinstance(princs, list) and "*" in princs:
                                findings.append(
                                    _make_finding(
                                        "EDGE-009",
                                        file_path,
                                        _find_line(raw_text, "principals", start_line),
                                        f"AuthorizationPolicy '{res_name}' grants ALLOW to wildcard principal '*'",
                                    )
                                )
                                break

    # EDGE-010: DestinationRule mTLS
    if kind == "DestinationRule":
        tp = spec.get("trafficPolicy")
        tls = tp.get("tls") if isinstance(tp, dict) else None
        mode = str(tls.get("mode", "")).upper() if isinstance(tls, dict) else ""
        if mode in ("", "DISABLE", "SIMPLE"):
            findings.append(
                _make_finding(
                    "EDGE-010",
                    file_path,
                    _find_line(raw_text, "DestinationRule", start_line),
                    f"DestinationRule '{res_name}' uses tls.mode='{mode or '<unset>'}' instead of ISTIO_MUTUAL/MUTUAL",
                )
            )

    # EDGE-011: BackendTLSPolicy
    if kind == "BackendTLSPolicy":
        validation = spec.get("validation")
        if not isinstance(validation, dict):
            validation = spec.get("tls") if isinstance(spec.get("tls"), dict) else {}
        ca_refs = validation.get("caCertificateRefs")
        wk_ca = validation.get("wellKnownCACertificates")
        skip_verify = validation.get("insecureSkipVerify")
        if skip_verify is True or (not ca_refs and not wk_ca):
            findings.append(
                _make_finding(
                    "EDGE-011",
                    file_path,
                    _find_line(raw_text, "BackendTLSPolicy", start_line),
                    f"BackendTLSPolicy '{res_name}' lacks CA validation or enables insecureSkipVerify",
                )
            )

    # EDGE-012: EnvoyFilter
    if kind == "EnvoyFilter":
        if not spec.get("workloadSelector"):
            findings.append(
                _make_finding(
                    "EDGE-012",
                    file_path,
                    _find_line(raw_text, "EnvoyFilter", start_line),
                    f"EnvoyFilter '{res_name}' lacks workloadSelector (applies mesh-wide)",
                )
            )
        else:
            raw_lower = json.dumps(spec).lower()
            if "envoy.filters.http.lua" in raw_lower or "fail_open" in raw_lower:
                findings.append(
                    _make_finding(
                        "EDGE-012",
                        file_path,
                        _find_line(raw_text, "EnvoyFilter", start_line),
                        f"EnvoyFilter '{res_name}' injects unverified Lua or fail_open patch",
                    )
                )

    return findings


def audit_gateway_mtls_text(raw_text: str, file_path: str = "edge.yaml") -> list[Finding]:
    """Audit Gateway API, Service Mesh, NetworkPolicy, and Admission manifests from text."""
    findings: list[Finding] = []
    for start_line, doc in parse_k8s_yaml_documents(raw_text):
        if doc.get("kind"):
            findings.extend(_audit_edge_doc(doc, file_path, raw_text, start_line))
    return findings


def audit_gateway_mtls_path(target_path: str | Path) -> list[Finding]:
    """Audit a file or directory of Gateway API / Mesh manifests."""
    path = Path(target_path)
    if path.is_file():
        return audit_gateway_mtls_text(path.read_text(encoding="utf-8", errors="replace"), str(path))
    findings: list[Finding] = []
    for candidate in sorted(path.rglob("*")):
        if candidate.is_file() and candidate.suffix.lower() in (".yaml", ".yml", ".json"):
            text = candidate.read_text(encoding="utf-8", errors="replace")
            findings.extend(audit_gateway_mtls_text(text, str(candidate)))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency K8s Gateway API & Mesh mTLS Auditor (EDGE-001..EDGE-015)"
    )
    parser.add_argument("target", help="Path to YAML/JSON manifest file or directory")
    parser.add_argument("--json", action="store_true", help="Emit findings as JSON")
    args = parser.parse_args(argv)

    findings = audit_gateway_mtls_path(args.target)
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} {f.file_path}:{f.line} - {f.title} ({f.evidence})")
        print(f"Total Gateway/Mesh findings: {len(findings)}")
    return 1 if any(f.severity in ("CRITICAL", "HIGH") for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
