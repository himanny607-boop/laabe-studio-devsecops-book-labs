#!/usr/bin/env python3
"""Zero-dependency Kong Declarative (decK) Gateway Zero-Trust Auditor.

Evaluates Kong declarative JSON/YAML configurations across Global -> Service -> Route
plugin inheritance, upstream TLS/mTLS verification, SSRF metadata guards, JWT/CORS
hardening, Admin API isolation, and log header redaction.

Aligned with Book154 (LS-80 / tool_150). Requires only Python 3.11+ stdlib.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from openapi_zerotrust_auditor import (
    SEVERITY_ORDER,
    SEVERITY_PENALTY,
    parse_yaml_subset,
)

STRONG_AUTH_PLUGINS: frozenset[str] = frozenset(
    {"mtls-auth", "jwt", "oauth2", "openid-connect"}
)
WEAK_AUTH_PLUGINS: frozenset[str] = frozenset({"key-auth", "basic-auth", "hmac-auth"})
RATE_LIMIT_PLUGINS: frozenset[str] = frozenset(
    {"rate-limiting", "rate-limiting-advanced", "graphql-rate-limiting-advanced"}
)
LOG_PLUGINS: frozenset[str] = frozenset(
    {
        "http-log",
        "file-log",
        "syslog",
        "tcp-log",
        "udp-log",
        "datadog",
        "opentelemetry",
        "loggly",
        "statsd",
    }
)
SECURITY_HEADERS_REQUIRED: tuple[str, ...] = (
    "strict-transport-security",
    "x-content-type-options",
    "content-security-policy",
)
CLOUD_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "fd00:ec2::254",
    }
)
WEAK_SECRETS: frozenset[str] = frozenset(
    {
        "secret",
        "password",
        "changeme",
        "admin",
        "admin123",
        "test",
        "123456",
        "jwt-secret",
        "my-secret-key",
        "default",
    }
)
SENSITIVE_LOG_HEADERS: tuple[str, ...] = (
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "proxy-authorization",
)


@dataclass(slots=True)
class KongFinding:
    """Single Kong zero-trust gateway finding."""

    rule_id: str
    title: str
    severity: str
    resource_type: str
    resource_name: str
    message: str
    remediation: str
    evidence: dict[str, Any] = field(default_factory=dict)
    source: str = "kong"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "resource_type": self.resource_type,
            "resource_name": self.resource_name,
            "message": self.message,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "source": self.source,
        }


@dataclass(slots=True)
class KongAuditReport:
    """Aggregated Kong decK zero-trust audit report."""

    format_version: str
    services_scanned: int
    routes_scanned: int
    upstreams_scanned: int
    consumers_scanned: int
    score: int
    grade: str
    findings: list[KongFinding]
    severity_counts: dict[str, int]
    effective_route_plugins: dict[str, list[str]]
    source_file: str = "<memory>"

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine": "kong_gateway_auditor",
            "source_file": self.source_file,
            "format_version": self.format_version,
            "services_scanned": self.services_scanned,
            "routes_scanned": self.routes_scanned,
            "upstreams_scanned": self.upstreams_scanned,
            "consumers_scanned": self.consumers_scanned,
            "score": self.score,
            "grade": self.grade,
            "severity_counts": self.severity_counts,
            "effective_route_plugins": self.effective_route_plugins,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# Kong Gateway Zero-Trust Audit Report",
            "",
            f"- **Source**: `{self.source_file}` (decK `_format_version`: `{self.format_version}`)",
            f"- **Inventory**: Services=`{self.services_scanned}`, Routes=`{self.routes_scanned}`, "
            f"Upstreams=`{self.upstreams_scanned}`, Consumers=`{self.consumers_scanned}`",
            f"- **Zero-Trust Score**: **{self.score}/100** (Grade **{self.grade}**)",
            f"- **Findings**: CRITICAL={self.severity_counts.get('CRITICAL', 0)}, "
            f"HIGH={self.severity_counts.get('HIGH', 0)}, "
            f"MEDIUM={self.severity_counts.get('MEDIUM', 0)}, "
            f"LOW={self.severity_counts.get('LOW', 0)}",
            "",
        ]
        if not self.findings:
            lines.append("All Kong services, routes, upstreams, and plugins passed zero-trust hardening checks.")
            return "\n".join(lines)
        lines.extend(
            [
                "| Rule | Severity | Resource | Message |",
                "|---|---|---|---|",
            ]
        )
        for item in self.findings:
            msg = item.message.replace("|", "\\|")
            lines.append(
                f"| `{item.rule_id}` | **{item.severity}** | `{item.resource_type}:{item.resource_name}` | {msg} |"
            )
        return "\n".join(lines)


def load_kong_document(raw_text: str) -> dict[str, Any]:
    """Load Kong declarative configuration from JSON or YAML text."""
    stripped = raw_text.lstrip()
    if not stripped:
        raise ValueError("Empty Kong configuration document")
    if stripped.startswith("{"):
        doc = json.loads(raw_text)
    else:
        try:
            doc = json.loads(raw_text)
        except json.JSONDecodeError:
            doc = parse_yaml_subset(raw_text)
    if not isinstance(doc, dict):
        raise ValueError("Kong declarative configuration root must be an object")
    expected_keys = {"_format_version", "services", "routes", "plugins", "upstreams", "consumers"}
    if not (set(doc.keys()) & expected_keys):
        raise ValueError("Document does not contain recognizable Kong decK top-level keys")
    return doc


def load_kong_file(path: str | Path) -> dict[str, Any]:
    """Read and parse a Kong decK JSON/YAML file from disk."""
    return load_kong_document(Path(path).read_text(encoding="utf-8"))


class KongGatewayAuditor:
    """Audits Kong decK configurations with 16 zero-trust hardening rules."""

    def __init__(
        self,
        *,
        max_payload_mb: int = 50,
        require_upstream_mtls: bool = False,
        block_loopback_upstreams: bool = True,
    ) -> None:
        self.max_payload_mb = max_payload_mb
        self.require_upstream_mtls = require_upstream_mtls
        self.block_loopback_upstreams = block_loopback_upstreams

    def audit(
        self,
        config: dict[str, Any],
        *,
        source_file: str = "<memory>",
    ) -> KongAuditReport:
        findings: list[KongFinding] = []
        format_version = str(config.get("_format_version", "unknown"))

        raw_services = config.get("services") if isinstance(config.get("services"), list) else []
        top_routes = config.get("routes") if isinstance(config.get("routes"), list) else []
        top_plugins = config.get("plugins") if isinstance(config.get("plugins"), list) else []
        raw_upstreams = config.get("upstreams") if isinstance(config.get("upstreams"), list) else []
        raw_consumers = config.get("consumers") if isinstance(config.get("consumers"), list) else []

        # Partition top-level plugins into global, service-scoped, and route-scoped
        global_plugins: dict[str, dict[str, Any]] = {}
        svc_scoped_plugins: dict[str, dict[str, dict[str, Any]]] = {}
        route_scoped_plugins: dict[str, dict[str, dict[str, Any]]] = {}

        for plg in top_plugins:
            if not isinstance(plg, dict) or not plg.get("name"):
                continue
            pname = str(plg["name"])
            if plg.get("route"):
                rref = str(plg["route"]["name"] if isinstance(plg["route"], dict) else plg["route"])
                route_scoped_plugins.setdefault(rref, {})[pname] = plg
            elif plg.get("service"):
                sref = str(plg["service"]["name"] if isinstance(plg["service"], dict) else plg["service"])
                svc_scoped_plugins.setdefault(sref, {})[pname] = plg
            else:
                global_plugins[pname] = plg

        # Check global plugins directly (CORS, JWT, mTLS, Logs, etc.)
        self._audit_plugin_configs(global_plugins, "global", "global", findings)

        # Index services and collect routes
        services_by_name: dict[str, dict[str, Any]] = {}
        all_route_entries: list[tuple[dict[str, Any], dict[str, Any] | None]] = []

        for idx, svc in enumerate(raw_services):
            if not isinstance(svc, dict):
                continue
            sname = str(svc.get("name") or f"service-{idx}")
            services_by_name[sname] = svc
            self._audit_service(svc, sname, findings)

            svc_plugins = self._merge_plugins(
                global_plugins,
                svc_scoped_plugins.get(sname, {}),
                self._index_inline_plugins(svc.get("plugins")),
            )
            # Audit service-level plugin overrides specifically
            inline_svc_only = self._merge_plugins(
                {}, svc_scoped_plugins.get(sname, {}), self._index_inline_plugins(svc.get("plugins"))
            )
            self._audit_plugin_configs(inline_svc_only, "service", sname, findings)

            nested_routes = svc.get("routes") if isinstance(svc.get("routes"), list) else []
            for route in nested_routes:
                if isinstance(route, dict):
                    all_route_entries.append((route, svc))

        for route in top_routes:
            if not isinstance(route, dict):
                continue
            sref = route.get("service")
            svc_obj = None
            if isinstance(sref, str):
                svc_obj = services_by_name.get(sref)
            elif isinstance(sref, dict) and sref.get("name"):
                svc_obj = services_by_name.get(str(sref["name"]))
            all_route_entries.append((route, svc_obj))

        effective_route_plugins: dict[str, list[str]] = {}
        for idx, (route, svc) in enumerate(all_route_entries):
            rname = str(route.get("name") or f"route-{idx}")
            sname = str(svc.get("name")) if isinstance(svc, dict) and svc.get("name") else ""

            merged = self._merge_plugins(
                global_plugins,
                svc_scoped_plugins.get(sname, {}) if sname else {},
                self._index_inline_plugins(svc.get("plugins")) if isinstance(svc, dict) else {},
                route_scoped_plugins.get(rname, {}),
                self._index_inline_plugins(route.get("plugins")),
            )
            active_plugins = {
                k: v for k, v in merged.items() if v.get("enabled", True) is not False
            }
            effective_route_plugins[rname] = sorted(active_plugins.keys())

            route_only_plugins = self._merge_plugins(
                {}, route_scoped_plugins.get(rname, {}), self._index_inline_plugins(route.get("plugins"))
            )
            self._audit_plugin_configs(route_only_plugins, "route", rname, findings)
            self._audit_route(route, rname, active_plugins, svc, findings)

        # Audit upstreams & consumers
        for idx, upstream in enumerate(raw_upstreams):
            if isinstance(upstream, dict):
                uname = str(upstream.get("name") or f"upstream-{idx}")
                self._audit_upstream(upstream, uname, findings)

        for idx, consumer in enumerate(raw_consumers):
            if isinstance(consumer, dict):
                cname = str(consumer.get("username") or consumer.get("custom_id") or f"consumer-{idx}")
                self._audit_consumer(consumer, cname, findings)

        score, grade = self._compute_score(findings)
        severity_counts: dict[str, int] = {k: 0 for k in SEVERITY_ORDER}
        for item in findings:
            severity_counts[item.severity] = severity_counts.get(item.severity, 0) + 1

        findings.sort(
            key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.resource_name)
        )

        return KongAuditReport(
            format_version=format_version,
            services_scanned=len(raw_services),
            routes_scanned=len(all_route_entries),
            upstreams_scanned=len(raw_upstreams),
            consumers_scanned=len(raw_consumers),
            score=score,
            grade=grade,
            findings=findings,
            severity_counts=severity_counts,
            effective_route_plugins=effective_route_plugins,
            source_file=source_file,
        )

    @staticmethod
    def _index_inline_plugins(plugins: Any) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        if not isinstance(plugins, list):
            return result
        for plg in plugins:
            if isinstance(plg, dict) and plg.get("name"):
                result[str(plg["name"])] = plg
        return result

    @staticmethod
    def _merge_plugins(*layers: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        merged: dict[str, dict[str, Any]] = {}
        for layer in layers:
            for name, plg in layer.items():
                merged[name] = plg
        return merged

    def _audit_service(
        self, svc: dict[str, Any], sname: str, findings: list[KongFinding]
    ) -> None:
        raw_url = str(svc.get("url") or "").strip()
        protocol = str(svc.get("protocol") or "").lower()
        host = str(svc.get("host") or "").strip()
        port = svc.get("port")

        if raw_url:
            parsed = urlparse(raw_url)
            protocol = (parsed.scheme or protocol).lower()
            host = parsed.hostname or host
            port = parsed.port or port

        # KONG-008: Cloud metadata or unsafe internal loopback SSRF upstream
        self._check_target_ssrf(host, port, "service", sname, findings)

        # KONG-012: Admin API upstream exposure
        if port in {8001, 8444} or "kong-admin" in host.lower():
            findings.append(
                KongFinding(
                    rule_id="KONG-012",
                    title="Kong Admin API Exposed via Proxied Service",
                    severity="CRITICAL",
                    resource_type="service",
                    resource_name=sname,
                    message=f"Service '{sname}' proxies to Kong Admin API target '{host}:{port}'.",
                    remediation="Never proxy the Kong Admin API (8001/8444) through public data-plane routes; isolate it to localhost or mTLS-only management planes.",
                    evidence={"host": host, "port": port},
                )
            )

        # KONG-009: Plaintext upstream protocol
        if protocol in {"http", "ws", "tcp"}:
            findings.append(
                KongFinding(
                    rule_id="KONG-009",
                    title="Cleartext Upstream Service Protocol",
                    severity="HIGH",
                    resource_type="service",
                    resource_name=sname,
                    message=f"Service '{sname}' forwards traffic to upstream '{host}' over cleartext '{protocol}'.",
                    remediation="Enforce end-to-end TLS ('https' or 'grpcs') between Kong and upstream workloads.",
                    evidence={"protocol": protocol, "host": host},
                )
            )

        # KONG-010: Upstream TLS verification & CA pinning
        if protocol in {"https", "grpcs", "tls", "wss"}:
            tls_verify = svc.get("tls_verify")
            ca_certs = svc.get("ca_certificates")
            if tls_verify is not True:
                findings.append(
                    KongFinding(
                        rule_id="KONG-010",
                        title="Upstream TLS Certificate Verification Disabled",
                        severity="HIGH",
                        resource_type="service",
                        resource_name=sname,
                        message=f"HTTPS service '{sname}' has tls_verify={tls_verify!r}; upstream certificates are not verified.",
                        remediation="Set 'tls_verify: true' and bind trusted 'ca_certificates' to prevent upstream MITM.",
                        evidence={"tls_verify": tls_verify},
                    )
                )
            elif not ca_certs:
                findings.append(
                    KongFinding(
                        rule_id="KONG-010",
                        title="Upstream TLS Missing Explicit CA Certificate Bundle",
                        severity="MEDIUM",
                        resource_type="service",
                        resource_name=sname,
                        message=f"Service '{sname}' enables tls_verify without pinning explicit 'ca_certificates'.",
                        remediation="Pin internal/private PKI CA UUIDs in 'ca_certificates' for deterministic zero-trust upstream identity.",
                        evidence={"ca_certificates": ca_certs},
                    )
                )
            if self.require_upstream_mtls and not svc.get("client_certificate"):
                findings.append(
                    KongFinding(
                        rule_id="KONG-010",
                        title="Missing Upstream mTLS Client Certificate",
                        severity="MEDIUM",
                        resource_type="service",
                        resource_name=sname,
                        message=f"Service '{sname}' does not present a 'client_certificate' for upstream mTLS.",
                        remediation="Configure 'client_certificate' on Kong services for mutual authentication with backend microservices.",
                        evidence={"client_certificate": None},
                    )
                )

    def _audit_upstream(
        self, upstream: dict[str, Any], uname: str, findings: list[KongFinding]
    ) -> None:
        targets = upstream.get("targets") if isinstance(upstream.get("targets"), list) else []
        for tgt in targets:
            if not isinstance(tgt, dict):
                continue
            target_str = str(tgt.get("target") or "").strip()
            if not target_str:
                continue
            host, port = self._split_host_port(target_str)
            self._check_target_ssrf(host, port, "upstream", uname, findings)
            if port in {8001, 8444} or "kong-admin" in host.lower():
                findings.append(
                    KongFinding(
                        rule_id="KONG-012",
                        title="Kong Admin API Configured as Upstream Target",
                        severity="CRITICAL",
                        resource_type="upstream",
                        resource_name=uname,
                        message=f"Upstream '{uname}' includes Kong Admin API target '{target_str}'.",
                        remediation="Remove Admin API endpoints from upstream target pools immediately.",
                        evidence={"target": target_str},
                    )
                )

    def _check_target_ssrf(
        self,
        host: str,
        port: int | None,
        resource_type: str,
        resource_name: str,
        findings: list[KongFinding],
    ) -> None:
        lower_host = host.lower().strip("[]")
        if not lower_host:
            return
        if lower_host in CLOUD_METADATA_HOSTS:
            findings.append(
                KongFinding(
                    rule_id="KONG-008",
                    title="Cloud Metadata SSRF Upstream Target Detected",
                    severity="CRITICAL",
                    resource_type=resource_type,
                    resource_name=resource_name,
                    message=f"{resource_type.title()} '{resource_name}' targets cloud metadata host '{host}'.",
                    remediation="Block link-local metadata endpoints (169.254.169.254 / metadata.google.internal) via egress policy and remove this target.",
                    evidence={"host": host, "port": port},
                )
            )
            return
        if self.block_loopback_upstreams:
            if lower_host == "localhost":
                findings.append(
                    KongFinding(
                        rule_id="KONG-008",
                        title="Loopback Host Targeted by Gateway Upstream",
                        severity="HIGH",
                        resource_type=resource_type,
                        resource_name=resource_name,
                        message=f"{resource_type.title()} '{resource_name}' points to loopback host '{host}', risking host/sidecar SSRF.",
                        remediation="Route to explicitly isolated service DNS/VIPs rather than gateway localhost loopback.",
                        evidence={"host": host, "port": port},
                    )
                )
                return
            try:
                ip = ipaddress.ip_address(lower_host)
                if ip.is_link_local or ip.is_loopback:
                    findings.append(
                        KongFinding(
                            rule_id="KONG-008",
                            title="Link-Local or Loopback IP Upstream Target (SSRF Risk)",
                            severity="CRITICAL" if ip.is_link_local else "HIGH",
                            resource_type=resource_type,
                            resource_name=resource_name,
                            message=f"{resource_type.title()} '{resource_name}' targets restricted IP '{host}'.",
                            remediation="Disallow link-local (169.254.0.0/16) and loopback IPs in Kong upstream configurations.",
                            evidence={"host": host, "port": port},
                        )
                    )
            except ValueError:
                pass

    def _audit_route(
        self,
        route: dict[str, Any],
        rname: str,
        active_plugins: dict[str, dict[str, Any]],
        svc: dict[str, Any] | None,
        findings: list[KongFinding],
    ) -> None:
        protocols = route.get("protocols")
        if not isinstance(protocols, list) or not protocols:
            protocols = ["http", "https"]
        lower_protos = [str(p).lower() for p in protocols]
        paths = [str(p) for p in (route.get("paths") or []) if isinstance(p, str)]

        # KONG-012: Admin API path exposed
        for p in paths:
            if re.search(r"/(?:admin-api|kong-admin)(?:/|$)", p, re.IGNORECASE):
                findings.append(
                    KongFinding(
                        rule_id="KONG-012",
                        title="Kong Admin API Path Exposed on Route",
                        severity="CRITICAL",
                        resource_type="route",
                        resource_name=rname,
                        message=f"Route '{rname}' exposes sensitive Admin API path '{p}'.",
                        remediation="Delete public routes fronting the Kong Admin API and restrict Admin API to private management networks.",
                        evidence={"path": p},
                    )
                )

        # KONG-001: Plaintext HTTP allowed on route
        insecure_protos = [p for p in lower_protos if p in {"http", "ws"}]
        if insecure_protos:
            redirect_code = route.get("https_redirect_status_code")
            findings.append(
                KongFinding(
                    rule_id="KONG-001",
                    title="Plaintext HTTP/WS Protocol Enabled on Route",
                    severity="HIGH",
                    resource_type="route",
                    resource_name=rname,
                    message=f"Route '{rname}' permits cleartext protocol(s) {insecure_protos} (https_redirect_status_code={redirect_code}).",
                    remediation="Restrict route 'protocols' exclusively to ['https'] or ['grpcs'] and enforce TLS 1.3 at the listener.",
                    evidence={"protocols": lower_protos},
                )
            )

        # KONG-002: Missing zero-trust authentication plugin
        active_names = set(active_plugins.keys())
        has_strong_auth = bool(active_names & STRONG_AUTH_PLUGINS)
        has_weak_auth = bool(active_names & WEAK_AUTH_PLUGINS)
        if not has_strong_auth and not has_weak_auth:
            findings.append(
                KongFinding(
                    rule_id="KONG-002",
                    title="Route Missing Authentication Plugin",
                    severity="CRITICAL",
                    resource_type="route",
                    resource_name=rname,
                    message=f"Route '{rname}' has no effective authentication plugin (Global/Service/Route inheritance checked).",
                    remediation="Attach 'mtls-auth', 'openid-connect', 'oauth2', or hardened 'jwt' plugin to enforce zero-trust identity.",
                    evidence={"effective_plugins": sorted(active_names)},
                )
            )
        elif not has_strong_auth and has_weak_auth:
            findings.append(
                KongFinding(
                    rule_id="KONG-002",
                    title="Route Relies Only on Static/Weak Authentication Plugin",
                    severity="MEDIUM",
                    resource_type="route",
                    resource_name=rname,
                    message=f"Route '{rname}' uses only {sorted(active_names & WEAK_AUTH_PLUGINS)} without mTLS, OIDC, or JWT.",
                    remediation="Upgrade authentication to short-lived OIDC/JWT tokens or mTLS client certificates.",
                    evidence={"auth_plugins": sorted(active_names & WEAK_AUTH_PLUGINS)},
                )
            )

        # KONG-005: Missing rate limiting
        if not (active_names & RATE_LIMIT_PLUGINS):
            findings.append(
                KongFinding(
                    rule_id="KONG-005",
                    title="Route Missing Rate-Limiting Protection",
                    severity="HIGH",
                    resource_type="route",
                    resource_name=rname,
                    message=f"Route '{rname}' has no 'rate-limiting' or 'rate-limiting-advanced' plugin active.",
                    remediation="Enable 'rate-limiting' with Redis-backed cluster counters and strict per-consumer quotas.",
                    evidence={"effective_plugins": sorted(active_names)},
                )
            )

        # KONG-006: Missing request-size-limiting
        rsl = active_plugins.get("request-size-limiting")
        if rsl is None:
            findings.append(
                KongFinding(
                    rule_id="KONG-006",
                    title="Missing Request Size Limiting Plugin",
                    severity="MEDIUM",
                    resource_type="route",
                    resource_name=rname,
                    message=f"Route '{rname}' does not enforce payload size caps via 'request-size-limiting'.",
                    remediation=f"Enable 'request-size-limiting' with allowed_payload_size <= {self.max_payload_mb} MB and require_content_length: true.",
                    evidence={},
                )
            )
        else:
            cfg = rsl.get("config") if isinstance(rsl.get("config"), dict) else {}
            size = cfg.get("allowed_payload_size")
            if isinstance(size, (int, float)) and size > self.max_payload_mb:
                findings.append(
                    KongFinding(
                        rule_id="KONG-006",
                        title="Excessive Request Payload Size Limit",
                        severity="MEDIUM",
                        resource_type="route",
                        resource_name=rname,
                        message=f"Route '{rname}' permits allowed_payload_size={size} MB (> {self.max_payload_mb} MB).",
                        remediation=f"Lower 'allowed_payload_size' to <= {self.max_payload_mb} MB to prevent memory exhaustion.",
                        evidence={"allowed_payload_size": size},
                    )
                )

        # KONG-007: Bot detection / IP restriction
        if not (active_names & {"bot-detection", "ip-restriction"}):
            findings.append(
                KongFinding(
                    rule_id="KONG-007",
                    title="Missing Edge Abuse Control (Bot Detection / IP Restriction)",
                    severity="LOW",
                    resource_type="route",
                    resource_name=rname,
                    message=f"Route '{rname}' lacks both 'bot-detection' and 'ip-restriction' plugins.",
                    remediation="Enable 'bot-detection' on public routes or 'ip-restriction' allowlists on private partner/admin routes.",
                    evidence={},
                )
            )

        # KONG-011: Security response headers
        rt_plugin = (
            active_plugins.get("response-transformer-advanced")
            or active_plugins.get("response-transformer")
        )
        present_headers = self._extract_added_response_headers(rt_plugin)
        missing_headers = [h for h in SECURITY_HEADERS_REQUIRED if h not in present_headers]
        if missing_headers:
            findings.append(
                KongFinding(
                    rule_id="KONG-011",
                    title="Missing Security Response Headers",
                    severity="HIGH",
                    resource_type="route",
                    resource_name=rname,
                    message=f"Route '{rname}' does not enforce mandatory security response headers: {missing_headers}.",
                    remediation="Configure 'response-transformer' to add Strict-Transport-Security, X-Content-Type-Options: nosniff, and Content-Security-Policy.",
                    evidence={"missing_headers": missing_headers},
                )
            )

        # KONG-014: Catch-all permissive route or unsafe preserve_host
        if ("/" in paths or "~.*" in paths) and not has_strong_auth:
            findings.append(
                KongFinding(
                    rule_id="KONG-014",
                    title="Permissive Catch-All Route Without Strong Authentication",
                    severity="MEDIUM",
                    resource_type="route",
                    resource_name=rname,
                    message=f"Route '{rname}' exposes catch-all path {paths} without mTLS/JWT/OIDC authentication.",
                    remediation="Define explicit versioned API path prefixes instead of wildcard catch-all routing.",
                    evidence={"paths": paths},
                )
            )
        if route.get("preserve_host") is True and isinstance(svc, dict):
            svc_proto = str(svc.get("protocol") or "").lower()
            if svc_proto == "http":
                findings.append(
                    KongFinding(
                        rule_id="KONG-014",
                        title="Host Header Spoofing Risk with preserve_host on Cleartext Upstream",
                        severity="MEDIUM",
                        resource_type="route",
                        resource_name=rname,
                        message=f"Route '{rname}' enables 'preserve_host: true' toward a cleartext upstream service.",
                        remediation="Disable 'preserve_host' unless host allowlisting is enforced at both route and upstream.",
                        evidence={"preserve_host": True},
                    )
                )

    def _audit_plugin_configs(
        self,
        plugins: dict[str, dict[str, Any]],
        scope_type: str,
        scope_name: str,
        findings: list[KongFinding],
    ) -> None:
        for pname, plg in plugins.items():
            if plg.get("enabled", True) is False:
                continue
            cfg = plg.get("config") if isinstance(plg.get("config"), dict) else {}

            # KONG-003: JWT hardening
            if pname == "jwt":
                claims = cfg.get("claims_to_verify")
                if not isinstance(claims, list) or "exp" not in claims:
                    findings.append(
                        KongFinding(
                            rule_id="KONG-003",
                            title="JWT Plugin Does Not Verify Expiration ('exp') Claim",
                            severity="CRITICAL",
                            resource_type=f"{scope_type}:plugin",
                            resource_name=f"{scope_name}/jwt",
                            message="JWT plugin omits 'exp' in 'claims_to_verify', permitting indefinitely valid tokens.",
                            remediation="Set claims_to_verify: ['exp', 'nbf'] and enforce maximum_expiration <= 3600.",
                            evidence={"claims_to_verify": claims},
                        )
                    )
                if cfg.get("anonymous"):
                    findings.append(
                        KongFinding(
                            rule_id="KONG-003",
                            title="JWT Plugin Allows Anonymous Fallback Consumer",
                            severity="HIGH",
                            resource_type=f"{scope_type}:plugin",
                            resource_name=f"{scope_name}/jwt",
                            message="JWT plugin sets 'anonymous' fallback consumer, allowing unauthenticated bypass on invalid tokens.",
                            remediation="Remove 'anonymous' consumer fallback on protected zero-trust routes.",
                            evidence={"anonymous": cfg.get("anonymous")},
                        )
                    )
                alg = str(cfg.get("algorithm") or "").upper()
                if alg in {"NONE", "HS256", "HS384", "HS512"}:
                    findings.append(
                        KongFinding(
                            rule_id="KONG-003",
                            title="Weak or Symmetric JWT Signing Algorithm",
                            severity="CRITICAL" if alg == "NONE" else "HIGH",
                            resource_type=f"{scope_type}:plugin",
                            resource_name=f"{scope_name}/jwt",
                            message=f"JWT plugin uses weak/symmetric algorithm '{alg}'.",
                            remediation="Enforce asymmetric JWT signatures (RS256, ES256, or EdDSA) with JWKS rotation.",
                            evidence={"algorithm": alg},
                        )
                    )

            # KONG-004: CORS wildcard + credentials
            elif pname == "cors":
                origins = cfg.get("origins") if isinstance(cfg.get("origins"), list) else []
                credentials = bool(cfg.get("credentials", False))
                has_wildcard = any(str(o).strip() in {"*", ".*"} for o in origins)
                if has_wildcard and credentials:
                    findings.append(
                        KongFinding(
                            rule_id="KONG-004",
                            title="Critical CORS Misconfiguration: Wildcard Origin with Credentials",
                            severity="CRITICAL",
                            resource_type=f"{scope_type}:plugin",
                            resource_name=f"{scope_name}/cors",
                            message="CORS plugin allows wildcard origin '*' simultaneously with 'credentials: true'.",
                            remediation="Replace wildcard origins with an explicit allowlist of trusted HTTPS origins.",
                            evidence={"origins": origins, "credentials": credentials},
                        )
                    )

            # KONG-015: mTLS Auth hardening
            elif pname == "mtls-auth":
                revocation = str(cfg.get("revocation_check_mode") or "IGNORE_CA_ERROR").upper()
                ca_certs = cfg.get("ca_certificates")
                if not ca_certs:
                    findings.append(
                        KongFinding(
                            rule_id="KONG-015",
                            title="mTLS Plugin Missing Trusted CA Certificates",
                            severity="HIGH",
                            resource_type=f"{scope_type}:plugin",
                            resource_name=f"{scope_name}/mtls-auth",
                            message="mtls-auth plugin does not bind explicit 'ca_certificates'.",
                            remediation="Bind dedicated client-auth CA bundle UUIDs under 'ca_certificates'.",
                            evidence={},
                        )
                    )
                if revocation in {"SKIP", "IGNORE_CA_ERROR"}:
                    findings.append(
                        KongFinding(
                            rule_id="KONG-015",
                            title="mTLS Certificate Revocation Checking Weakened",
                            severity="HIGH",
                            resource_type=f"{scope_type}:plugin",
                            resource_name=f"{scope_name}/mtls-auth",
                            message=f"mtls-auth uses revocation_check_mode='{revocation}', allowing revoked client certs.",
                            remediation="Configure revocation_check_mode: 'STRICT' with CRL/OCSP distribution.",
                            evidence={"revocation_check_mode": revocation},
                        )
                    )

            # KONG-013: Logging redaction of sensitive headers
            elif pname in LOG_PLUGINS:
                cfg_serialized = json.dumps(cfg).lower()
                redacted = bool(
                    cfg.get("custom_fields_by_lua")
                    or cfg.get("redact_headers")
                    or cfg.get("header_redaction")
                    or "redact" in cfg_serialized
                )
                exposes_sensitive = any(h in cfg_serialized for h in SENSITIVE_LOG_HEADERS)
                if exposes_sensitive and not redacted:
                    findings.append(
                        KongFinding(
                            rule_id="KONG-013",
                            title="Sensitive Credentials Logged Without Redaction",
                            severity="HIGH",
                            resource_type=f"{scope_type}:plugin",
                            resource_name=f"{scope_name}/{pname}",
                            message=f"Logging plugin '{pname}' references sensitive headers (Authorization/Cookie/X-Api-Key) without redaction.",
                            remediation="Strip or hash Authorization, Cookie, and API key headers via custom_fields_by_lua before shipping telemetry.",
                            evidence={"plugin": pname},
                        )
                    )
                elif not redacted and cfg.get("include_request_headers") is True:
                    findings.append(
                        KongFinding(
                            rule_id="KONG-013",
                            title="Full Request Headers Exported to Telemetry Without Redaction",
                            severity="HIGH",
                            resource_type=f"{scope_type}:plugin",
                            resource_name=f"{scope_name}/{pname}",
                            message=f"Logging plugin '{pname}' exports raw request headers without header redaction.",
                            remediation="Disable full header logging or explicitly redact Authorization, Cookie, and X-Api-Key.",
                            evidence={"plugin": pname, "include_request_headers": True},
                        )
                    )

    def _audit_consumer(
        self, consumer: dict[str, Any], cname: str, findings: list[KongFinding]
    ) -> None:
        jwt_secrets = consumer.get("jwt_secrets") if isinstance(consumer.get("jwt_secrets"), list) else []
        for cred in jwt_secrets:
            if not isinstance(cred, dict):
                continue
            alg = str(cred.get("algorithm") or "HS256").upper()
            secret = str(cred.get("secret") or "")
            if alg == "NONE":
                findings.append(
                    KongFinding(
                        rule_id="KONG-003",
                        title="Consumer JWT Credential Uses 'none' Algorithm",
                        severity="CRITICAL",
                        resource_type="consumer",
                        resource_name=cname,
                        message=f"Consumer '{cname}' declares JWT credential with algorithm 'none'.",
                        remediation="Use RS256/ES256/EdDSA asymmetric public keys for JWT verification.",
                        evidence={"algorithm": alg},
                    )
                )
            elif alg.startswith("HS") and (len(secret) < 32 or secret.lower() in WEAK_SECRETS):
                findings.append(
                    KongFinding(
                        rule_id="KONG-016",
                        title="Weak Hardcoded HMAC JWT Secret on Consumer",
                        severity="HIGH",
                        resource_type="consumer",
                        resource_name=cname,
                        message=f"Consumer '{cname}' uses weak/short symmetric JWT secret (length={len(secret)}).",
                        remediation="Rotate to asymmetric RS256/ES256 keys stored in a secrets manager rather than Git-committed HMAC secrets.",
                        evidence={"algorithm": alg, "secret_length": len(secret)},
                    )
                )

        if isinstance(consumer.get("basicauth_credentials"), list) and consumer["basicauth_credentials"]:
            findings.append(
                KongFinding(
                    rule_id="KONG-016",
                    title="BasicAuth Credentials Embedded in Declarative Config",
                    severity="HIGH",
                    resource_type="consumer",
                    resource_name=cname,
                    message=f"Consumer '{cname}' contains static 'basicauth_credentials' in decK configuration.",
                    remediation="Eliminate BasicAuth credentials and migrate consumers to OIDC/mTLS.",
                    evidence={"count": len(consumer["basicauth_credentials"])},
                )
            )

        key_creds = consumer.get("keyauth_credentials") if isinstance(consumer.get("keyauth_credentials"), list) else []
        for kcred in key_creds:
            if isinstance(kcred, dict):
                key_val = str(kcred.get("key") or "")
                if key_val.lower() in WEAK_SECRETS or len(key_val) < 16:
                    findings.append(
                        KongFinding(
                            rule_id="KONG-016",
                            title="Weak Hardcoded API Key in Declarative Config",
                            severity="HIGH",
                            resource_type="consumer",
                            resource_name=cname,
                            message=f"Consumer '{cname}' embeds weak/short static key-auth credential in decK.",
                            remediation="Inject high-entropy credentials from Vault/KMS via Kong secret references ({vault://...}).",
                            evidence={"key_length": len(key_val)},
                        )
                    )

    @staticmethod
    def _extract_added_response_headers(plugin: dict[str, Any] | None) -> set[str]:
        headers: set[str] = set()
        if not isinstance(plugin, dict):
            return headers
        cfg = plugin.get("config") if isinstance(plugin.get("config"), dict) else {}
        for action in ("add", "replace", "append"):
            section = cfg.get(action)
            if not isinstance(section, dict):
                continue
            raw_headers = section.get("headers")
            if isinstance(raw_headers, list):
                for entry in raw_headers:
                    if isinstance(entry, str) and ":" in entry:
                        headers.add(entry.split(":", 1)[0].strip().lower())
        return headers

    @staticmethod
    def _split_host_port(target: str) -> tuple[str, int | None]:
        if target.startswith("["):
            match = re.match(r"^\[([^\]]+)\](?::(\d+))?$", target)
            if match:
                return match.group(1), int(match.group(2)) if match.group(2) else None
        if ":" in target and target.count(":") == 1:
            h, p = target.split(":", 1)
            if p.isdigit():
                return h, int(p)
        return target, None

    @staticmethod
    def _compute_score(findings: list[KongFinding]) -> tuple[int, str]:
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


def audit_kong_file(path: str | Path, **kwargs: Any) -> KongAuditReport:
    """Convenience helper to load and audit a Kong decK JSON/YAML file."""
    doc = load_kong_file(path)
    return KongGatewayAuditor(**kwargs).audit(doc, source_file=str(path))
