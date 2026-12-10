#!/usr/bin/env python3
"""
Kubernetes Gateway API & Edge Security Auditor (Pillar III)
===========================================================
Zero-dependency Python 3.11+ static auditor for Book214_EN:
  Cilium eBPF, Istio Service Mesh & Kubernetes Gateway API Security

Product Alignment: LS-126 | tool_271 (Kubernetes Gateway API & ReferenceGrant Security Analyzer)

Implements 15 deterministic rules (GWAP-001 through GWAP-015) across:
  - GatewayClass, Gateway, HTTPRoute, TLSRoute, ReferenceGrant, BackendTLSPolicy
  - Envoy Gateway SecurityPolicy (JWT/OIDC/ExtAuthz/CORS/WAF), BackendTrafficPolicy (RateLimit/Timeouts),
    ClientTrafficPolicy (BufferLimits/XFF Trusted Hops/TLS), and EnvoyProxy (Hardened Daemon/AccessLog)

Zero third-party dependencies. Always run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B gateway_api_edge_auditor.py --target <path>
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from cilium_ebpf_falco_auditor import (
    Finding,
    ParsedDocument,
    RuleMeta,
    SEVERITY_ORDER,
    as_bool,
    as_list,
    collect_manifest_files,
    make_finding,
    parse_manifest_file,
    resource_label,
)

TOOL_NAME = "KubernetesGatewayAPIEdgeAuditor"
TOOL_VERSION = "1.0.0"
PILLAR_NAME = "Pillar III: Kubernetes Gateway API & Edge Security"
PRODUCT_PACK = "LS-126 / tool_271"

RULES: dict[str, RuleMeta] = {
    "GWAP-001": RuleMeta(
        rule_id="GWAP-001",
        title="Gateway Listener Allowing Unencrypted HTTP Without Mandatory HTTPS RequestRedirect (301/308)",
        severity="CRITICAL",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-319",
        compliance=(
            "CIS Kubernetes 5.3.2",
            "NSA/CISA K8s Encryption",
            "NIST SP 800-204A 3.1",
            "SOC 2 CC6.7",
            "ISO 27001:2022 A.8.24",
            "PCI-DSS 4.0 Req 4.2",
        ),
        remediation=(
            "Remove cleartext HTTP listeners or bind every port 80 HTTP listener exclusively to an "
            "HTTPRoute RequestRedirect filter upgrading to scheme: https with statusCode 301 or 308."
        ),
    ),
    "GWAP-002": RuleMeta(
        rule_id="GWAP-002",
        title="Gateway TLS Listener Using Unverified Passthrough, Weak TLS (<1.2), or Missing certificateRefs",
        severity="CRITICAL",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-295",
        compliance=(
            "NSA/CISA K8s Encryption",
            "NIST SP 800-204A 3.2",
            "SOC 2 CC6.7",
            "ISO 27001:2022 A.8.24",
            "PCI-DSS 4.0 Req 4.2.1",
        ),
        remediation=(
            "Enforce TLS 1.2+ with explicit certificateRefs Secrets on Terminate listeners, or pair "
            "Passthrough listeners with verified upstream BackendTLSPolicy / SNI validation."
        ),
    ),
    "GWAP-003": RuleMeta(
        rule_id="GWAP-003",
        title="Gateway allowedRoutes.namespaces.from: All Enabling Cross-Namespace Route Hijacking",
        severity="CRITICAL",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-284",
        compliance=(
            "CIS Kubernetes 5.3.2",
            "NSA/CISA K8s Network Separation",
            "NIST SP 800-204B 3.2",
            "SOC 2 CC6.6",
            "ISO 27001:2022 A.8.22",
            "PCI-DSS 4.0 Req 1.3",
        ),
        remediation=(
            "Restrict Gateway listener allowedRoutes.namespaces.from to 'Same' or 'Selector' with "
            "explicit matchLabels/matchExpressions rather than 'All' or an empty selector {}."
        ),
    ),
    "GWAP-004": RuleMeta(
        rule_id="GWAP-004",
        title="Overly Broad ReferenceGrant Allowing Wildcard Cross-Namespace Access",
        severity="CRITICAL",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-732",
        compliance=(
            "NSA/CISA K8s Authorization",
            "NIST SP 800-204B 3.3",
            "SOC 2 CC6.1",
            "ISO 27001:2022 A.8.3",
            "PCI-DSS 4.0 Req 7.2",
        ),
        remediation=(
            "Scope every ReferenceGrant spec.from to an explicit namespace and every spec.to entry "
            "to a specific non-wildcard resource name (especially for Secret and Service targets)."
        ),
    ),
    "GWAP-005": RuleMeta(
        rule_id="GWAP-005",
        title="Missing or Weakened BackendTLSPolicy Allowing Plaintext Gateway-to-Backend Traffic",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-319",
        compliance=(
            "NSA/CISA K8s Encryption",
            "NIST SP 800-204A 3.1",
            "SOC 2 CC6.7",
            "ISO 27001:2022 A.8.24",
            "PCI-DSS 4.0 Req 4.2",
        ),
        remediation=(
            "Attach a BackendTLSPolicy referencing pinned caCertificateRefs (or wellKnownCACertificates) "
            "and an explicit validation.hostname for every upstream Service targeted by HTTPRoutes."
        ),
    ),
    "GWAP-006": RuleMeta(
        rule_id="GWAP-006",
        title="HTTPRoute Exposing Sensitive Admin/Debug Paths Without AuthN or WAF Policy",
        severity="CRITICAL",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-306",
        compliance=(
            "NSA/CISA K8s Authorization",
            "NIST SP 800-204B 4.1",
            "SOC 2 CC6.1",
            "ISO 27001:2022 A.8.26",
            "PCI-DSS 4.0 Req 6.4",
        ),
        remediation=(
            "Remove public HTTPRoute bindings to /admin, /metrics, /actuator, /graphql, /debug, or /pprof, "
            "or attach mandatory SecurityPolicy AuthN + WAF rules and internal network restrictions."
        ),
    ),
    "GWAP-007": RuleMeta(
        rule_id="GWAP-007",
        title="HTTPRoute/TLSRoute Using Wildcard Hostname or Omitted hostnames",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-290",
        compliance=(
            "NSA/CISA K8s Network Separation",
            "NIST SP 800-204B 3.2",
            "SOC 2 CC6.6",
            "ISO 27001:2022 A.8.22",
            "PCI-DSS 4.0 Req 1.3",
        ),
        remediation=(
            "Pin explicit FQDNs in spec.hostnames on every HTTPRoute and TLSRoute; avoid omitted "
            "hostnames or wildcard prefixes ('*.corp.internal') that invite host-header routing collisions."
        ),
    ),
    "GWAP-008": RuleMeta(
        rule_id="GWAP-008",
        title="Missing or Unbounded Edge Rate-Limiting Policy Exposing APIs to Volumetric DoS/EDoS",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-770",
        compliance=(
            "NIST SP 800-204C 4.1",
            "SOC 2 CC7.1",
            "ISO 27001:2022 A.8.6",
            "PCI-DSS 4.0 Req 6.4.1",
        ),
        remediation=(
            "Attach a BackendTrafficPolicy with local or global Envoy rateLimit rules specifying "
            "bounded per-client token-bucket requests and time units."
        ),
    ),
    "GWAP-009": RuleMeta(
        rule_id="GWAP-009",
        title="Missing Edge JWT/OIDC/ExtAuthz SecurityPolicy on Public API HTTPRoute",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-306",
        compliance=(
            "NSA/CISA K8s Authorization",
            "NIST SP 800-204B 4.1",
            "SOC 2 CC6.1",
            "ISO 27001:2022 A.8.5",
            "PCI-DSS 4.0 Req 8.3",
        ),
        remediation=(
            "Attach a SecurityPolicy enforcing HTTPS-backed JWT validation, OIDC, or fail-closed ExtAuthz "
            "(failOpen: false) on all public API HTTPRoute resources."
        ),
    ),
    "GWAP-010": RuleMeta(
        rule_id="GWAP-010",
        title="Permissive CORS Policy (Wildcard allowOrigins Combined With allowCredentials or Wildcard Methods)",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-942",
        compliance=(
            "SOC 2 CC6.1",
            "ISO 27001:2022 A.8.26",
            "PCI-DSS 4.0 Req 6.4",
            "NIST SP 800-204B 4.2",
        ),
        remediation=(
            "Replace wildcard allowOrigins: ['*'] with explicit trusted HTTPS origins and never combine "
            "wildcard origins with allowCredentials: true."
        ),
    ),
    "GWAP-011": RuleMeta(
        rule_id="GWAP-011",
        title="Missing Mandatory Security Response Headers via ResponseHeaderModifier",
        severity="MEDIUM",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-693",
        compliance=(
            "SOC 2 CC6.6",
            "ISO 27001:2022 A.8.26",
            "PCI-DSS 4.0 Req 6.4",
        ),
        remediation=(
            "Configure HTTPRoute ResponseHeaderModifier filters to set Strict-Transport-Security "
            "(max-age>=31536000), X-Content-Type-Options: nosniff, Content-Security-Policy, and X-Frame-Options."
        ),
    ),
    "GWAP-012": RuleMeta(
        rule_id="GWAP-012",
        title="Unbounded Request Body/Buffer Limits or Missing/Infinite Request Timeout (Slowloris Risk)",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-400",
        compliance=(
            "NIST SP 800-204C 4.1",
            "SOC 2 CC7.1",
            "ISO 27001:2022 A.8.6",
            "PCI-DSS 4.0 Req 6.4.1",
        ),
        remediation=(
            "Configure bounded HTTPRoute timeouts.request (e.g., 15s-30s, never 0s) and cap "
            "ClientTrafficPolicy/BackendTrafficPolicy request body & connection buffer limits (<= 50Mi)."
        ),
    ),
    "GWAP-013": RuleMeta(
        rule_id="GWAP-013",
        title="Missing GatewayClass Controller Hardening or Privileged EnvoyProxy Parameters",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-250",
        compliance=(
            "CIS Kubernetes 5.2.1",
            "NSA/CISA K8s Pod Security",
            "SOC 2 CC6.8",
            "ISO 27001:2022 A.8.2",
            "PCI-DSS 4.0 Req 2.2",
        ),
        remediation=(
            "Bind GatewayClass spec.parametersRef to a hardened EnvoyProxy running runAsNonRoot: true, "
            "allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, hostNetwork: false, and drop ALL caps."
        ),
    ),
    "GWAP-014": RuleMeta(
        rule_id="GWAP-014",
        title="HTTPRoute RequestRedirect or URLRewrite Open-Redirect / SSRF / Cleartext Downgrade",
        severity="CRITICAL",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-601",
        compliance=(
            "NSA/CISA K8s Network Separation",
            "SOC 2 CC6.6",
            "ISO 27001:2022 A.8.26",
            "PCI-DSS 4.0 Req 6.2",
        ),
        remediation=(
            "Prevent cleartext scheme: http redirects and disallow RequestRedirect/URLRewrite hostnames "
            "pointing to wildcards, raw IPs, cloud IMDS (169.254.169.254), or internal admin paths."
        ),
    ),
    "GWAP-015": RuleMeta(
        rule_id="GWAP-015",
        title="Gateway Access Logging/WAF Audit Disabled or Unbounded X-Forwarded-For Trusted Hops",
        severity="MEDIUM",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-778",
        compliance=(
            "NSA/CISA K8s Audit Logging",
            "NIST SP 800-204C 5.1",
            "SOC 2 CC7.2",
            "ISO 27001:2022 A.8.15",
            "PCI-DSS 4.0 Req 10.2",
        ),
        remediation=(
            "Enable structured JSON/OTEL accessLog sinks and WAF audit logging on EnvoyProxy, and bound "
            "ClientTrafficPolicy clientIPDetection.xForwardedFor.numTrustedHops to 1..5."
        ),
    ),
}

_WEAK_TLS_VERSIONS = {"1.0", "1.1", "TLSV1.0", "TLSV1.1", "TLS_1_0", "TLS_1_1", "TLSV1_0", "TLSV1_1"}
_SENSITIVE_PATHS = (
    "/admin",
    "/metrics",
    "/actuator",
    "/graphql",
    "/debug",
    "/pprof",
    "/swagger",
    "/internal",
    "/_cat",
    "/console",
    "/latest/meta-data",
)
_CLEARTEXT_PORTS = {"80", "8080", "8000", "8081", "3000"}
_REQUIRED_SEC_HEADERS = (
    "strict-transport-security",
    "x-content-type-options",
    "content-security-policy",
    "x-frame-options",
)
_DANGEROUS_HOSTS_RE = re.compile(
    r"^(?:\*|169\.254\.169\.254|127\.0\.0\.1|localhost|0\.0\.0\.0|metadata\.google\.internal|10\.[0-9.]+|192\.168\.[0-9.]+)$",
    re.IGNORECASE,
)


def _is_gateway_api_gateway(doc: dict[str, Any]) -> bool:
    if str(doc.get("kind") or "") != "Gateway":
        return False
    api = str(doc.get("apiVersion") or "")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    if "networking.istio.io" in api:
        return False
    return "gateway.networking.k8s.io" in api or "listeners" in spec


def _parse_duration_seconds(val: Any) -> float | None:
    if isinstance(val, (int, float)):
        return float(val)
    if not isinstance(val, str):
        return None
    s = val.strip().lower()
    if not s:
        return None
    matches = re.findall(r"([0-9]+(?:\.[0-9]+)?)\s*(h|m|s|ms)", s)
    if not matches:
        return None
    mult = {"h": 3600.0, "m": 60.0, "s": 1.0, "ms": 0.001}
    total = 0.0
    for num, unit in matches:
        total += float(num) * mult[unit]
    return total


def _parse_size_mib(val: Any) -> float | None:
    if isinstance(val, (int, float)):
        return float(val) / (1024.0 * 1024.0) if val > 1024 else float(val)
    if not isinstance(val, str):
        return None
    s = val.strip()
    if s.lower() in ("unlimited", "infinite", "none"):
        return 1e9
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*(Ki|Mi|Gi|Ti|KB|MB|GB|B)?", s, re.IGNORECASE)
    if not m:
        return None
    num = float(m.group(1))
    unit = (m.group(2) or "B").lower()
    factors = {
        "b": 1.0 / (1024.0 * 1024.0),
        "ki": 1.0 / 1024.0,
        "kb": 1.0 / 1024.0,
        "mi": 1.0,
        "mb": 1.0,
        "gi": 1024.0,
        "gb": 1024.0,
        "ti": 1024.0 * 1024.0,
    }
    return num * factors.get(unit, 1.0)


def _extract_target_names(spec: dict[str, Any]) -> set[tuple[str, str]]:
    """Return {(kind_lower, name)} targeted by a policy via targetRef or targetRefs."""
    targets: set[tuple[str, str]] = set()
    refs = []
    if isinstance(spec.get("targetRef"), dict):
        refs.append(spec["targetRef"])
    refs.extend([r for r in as_list(spec.get("targetRefs")) if isinstance(r, dict)])
    for r in refs:
        k = str(r.get("kind") or "").strip().lower()
        n = str(r.get("name") or "").strip()
        if k and n:
            targets.add((k, n))
    return targets


def _audit_gateway(
    doc: dict[str, Any],
    file_path: str,
    line: int,
    http_redirect_targets: set[tuple[str, str]],
    http_plaintext_forward_targets: set[tuple[str, str]],
    has_backend_tls_policy: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "Gateway")
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    gw_name = str(meta.get("name") or "")
    annotations = meta.get("annotations") if isinstance(meta.get("annotations"), dict) else {}
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}

    for listener in as_list(spec.get("listeners")):
        if not isinstance(listener, dict):
            continue
        lname = str(listener.get("name") or "unnamed")
        proto = str(listener.get("protocol") or "").strip().upper()

        # GWAP-001: Cleartext HTTP listener without mandatory HTTPS 301/308 redirect
        if proto == "HTTP":
            key_exact = (gw_name, lname)
            key_any = (gw_name, "")
            has_redirect = (key_exact in http_redirect_targets) or (key_any in http_redirect_targets)
            has_plaintext_fwd = (key_exact in http_plaintext_forward_targets) or (key_any in http_plaintext_forward_targets)
            if not has_redirect or has_plaintext_fwd:
                findings.append(
                    make_finding(
                        "GWAP-001",
                        f"{res}[listener:{lname}]",
                        file_path,
                        line,
                        f"HTTP listener '{lname}' (port {listener.get('port')}) lacks exclusive HTTPS 301/308 RequestRedirect.",
                        RULES,
                    )
                )

        # GWAP-002: HTTPS/TLS listener validation
        if proto in ("HTTPS", "TLS"):
            tls = listener.get("tls")
            if not isinstance(tls, dict):
                findings.append(
                    make_finding(
                        "GWAP-002",
                        f"{res}[listener:{lname}]",
                        file_path,
                        line,
                        f"{proto} listener '{lname}' omits tls configuration block.",
                        RULES,
                    )
                )
            else:
                mode = str(tls.get("mode") or "Terminate").strip()
                cert_refs = as_list(tls.get("certificateRefs"))
                options = tls.get("options") if isinstance(tls.get("options"), dict) else {}

                if mode.lower() == "terminate" and not cert_refs:
                    findings.append(
                        make_finding(
                            "GWAP-002",
                            f"{res}[listener:{lname}]",
                            file_path,
                            line,
                            f"{proto} Terminate listener '{lname}' is missing certificateRefs Secret binding.",
                            RULES,
                        )
                    )
                elif mode.lower() == "passthrough":
                    verified = (
                        as_bool(options.get("upstreamVerification")) is True
                        or as_bool(annotations.get("security.gateway.io/verified-passthrough")) is True
                        or has_backend_tls_policy
                    )
                    if not verified:
                        findings.append(
                            make_finding(
                                "GWAP-002",
                                f"{res}[listener:{lname}]",
                                file_path,
                                line,
                                f"{proto} listener '{lname}' uses tls.mode=Passthrough without upstream TLS verification.",
                                RULES,
                            )
                        )

                for opt_k, opt_v in options.items():
                    if any(tok in str(opt_k).lower() for tok in ("minversion", "tlsmin", "min-version")):
                        if str(opt_v).strip().upper() in _WEAK_TLS_VERSIONS:
                            findings.append(
                                make_finding(
                                    "GWAP-002",
                                    f"{res}[listener:{lname}]",
                                    file_path,
                                    line,
                                    f"{proto} listener '{lname}' permits weak TLS version {opt_k}='{opt_v}'.",
                                    RULES,
                                )
                            )

        # GWAP-003: allowedRoutes.namespaces.from: All or empty Selector {}
        allowed = listener.get("allowedRoutes") if isinstance(listener.get("allowedRoutes"), dict) else {}
        ns_cfg = allowed.get("namespaces") if isinstance(allowed.get("namespaces"), dict) else {}
        from_mode = str(ns_cfg.get("from") or "Same").strip()
        if from_mode.lower() == "all":
            findings.append(
                make_finding(
                    "GWAP-003",
                    f"{res}[listener:{lname}]",
                    file_path,
                    line,
                    f"Listener '{lname}' sets allowedRoutes.namespaces.from='All', enabling cross-namespace route hijacking.",
                    RULES,
                )
            )
        elif from_mode.lower() == "selector":
            sel = ns_cfg.get("selector")
            if not isinstance(sel, dict) or (not sel.get("matchLabels") and not sel.get("matchExpressions")):
                findings.append(
                    make_finding(
                        "GWAP-003",
                        f"{res}[listener:{lname}]",
                        file_path,
                        line,
                        f"Listener '{lname}' uses allowedRoutes.namespaces.from='Selector' with empty selector {{}}.",
                        RULES,
                    )
                )

    return findings


def _audit_reference_grant(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "ReferenceGrant")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}

    for idx, fitem in enumerate(as_list(spec.get("from"))):
        if not isinstance(fitem, dict):
            continue
        ns = str(fitem.get("namespace") or "").strip()
        if not ns or ns == "*":
            findings.append(
                make_finding(
                    "GWAP-004",
                    res,
                    file_path,
                    line,
                    f"ReferenceGrant spec.from[{idx}] has wildcard or empty namespace='{ns or 'UNSET'}'.",
                    RULES,
                )
            )

    for idx, titem in enumerate(as_list(spec.get("to"))):
        if not isinstance(titem, dict):
            continue
        tkind = str(titem.get("kind") or "Resource")
        tname = str(titem.get("name") or "").strip()
        if not tname or tname == "*":
            findings.append(
                make_finding(
                    "GWAP-004",
                    res,
                    file_path,
                    line,
                    f"ReferenceGrant spec.to[{idx}] ({tkind}) omits specific 'name' or uses wildcard '{tname or 'UNSET'}'.",
                    RULES,
                )
            )
    return findings


def _audit_backend_tls_policy(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "BackendTLSPolicy")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    # Support both Gateway API v1alpha3 spec.validation and spec.tls
    val = spec.get("validation") if isinstance(spec.get("validation"), dict) else {}
    tls = spec.get("tls") if isinstance(spec.get("tls"), dict) else {}
    if not val and isinstance(tls.get("validation"), dict):
        val = tls["validation"]

    if as_bool(spec.get("insecureSkipVerify")) is True or as_bool(val.get("insecureSkipVerify")) is True or as_bool(tls.get("insecureSkipVerify")) is True:
        findings.append(
            make_finding(
                "GWAP-005",
                res,
                file_path,
                line,
                "BackendTLSPolicy sets insecureSkipVerify=true, defeating upstream certificate verification.",
                RULES,
            )
        )
    if str(tls.get("mode") or spec.get("mode") or "").strip().upper() == "DISABLE":
        findings.append(
            make_finding(
                "GWAP-005",
                res,
                file_path,
                line,
                "BackendTLSPolicy sets TLS mode=DISABLE.",
                RULES,
            )
        )

    ca_refs = as_list(val.get("caCertificateRefs"))
    well_known = str(val.get("wellKnownCACertificates") or "").strip()
    hostname = str(val.get("hostname") or "").strip()
    if not ca_refs and not well_known:
        findings.append(
            make_finding(
                "GWAP-005",
                res,
                file_path,
                line,
                "BackendTLSPolicy defines neither caCertificateRefs nor wellKnownCACertificates.",
                RULES,
            )
        )
    if not hostname or hostname == "*" or hostname.startswith("*."):
        findings.append(
            make_finding(
                "GWAP-005",
                res,
                file_path,
                line,
                f"BackendTLSPolicy validation.hostname='{hostname or 'UNSET'}' is missing or wildcard.",
                RULES,
            )
        )
    return findings


def _check_cors_block(cors: dict[str, Any], res: str, file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    raw_origins = as_list(cors.get("allowOrigins"))
    has_wildcard_origin = False
    for o in raw_origins:
        if isinstance(o, str) and o.strip() in ("*", ".*", "http://*", "https://*"):
            has_wildcard_origin = True
        elif isinstance(o, dict):
            ov = str(o.get("value") or "").strip()
            if ov in ("*", ".*", "^.*$"):
                has_wildcard_origin = True

    allow_creds = as_bool(cors.get("allowCredentials"))
    methods = [str(m).strip() for m in as_list(cors.get("allowMethods"))]
    headers = [str(h).strip() for h in as_list(cors.get("allowHeaders"))]

    if has_wildcard_origin and allow_creds is True:
        findings.append(
            make_finding(
                "GWAP-010",
                res,
                file_path,
                line,
                "CORS policy combines wildcard allowOrigins ('*') with allowCredentials=true.",
                RULES,
            )
        )
    elif has_wildcard_origin and ("*" in methods) and ("*" in headers):
        findings.append(
            make_finding(
                "GWAP-010",
                res,
                file_path,
                line,
                "CORS policy permits wildcard origins, methods, and headers simultaneously.",
                RULES,
            )
        )
    return findings


def _audit_http_or_tls_route(
    doc: dict[str, Any],
    file_path: str,
    line: int,
    auth_protected_targets: set[tuple[str, str]],
    backend_tls_targets: set[str],
    has_gateway_in_bundle: bool,
    has_timeout_policy: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    kind = str(doc.get("kind") or "HTTPRoute")
    res = resource_label(doc, kind)
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    route_name = str(meta.get("name") or "")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}

    # GWAP-007: Wildcard or omitted hostnames
    hostnames = [str(h).strip() for h in as_list(spec.get("hostnames"))]
    if not hostnames:
        findings.append(
            make_finding(
                "GWAP-007",
                res,
                file_path,
                line,
                f"{kind} omits spec.hostnames, matching all hostnames on attached Gateways.",
                RULES,
            )
        )
    else:
        for h in hostnames:
            if h == "*" or h.startswith("*."):
                findings.append(
                    make_finding(
                        "GWAP-007",
                        res,
                        file_path,
                        line,
                        f"{kind} uses wildcard hostname='{h}'.",
                        RULES,
                    )
                )

    if kind == "TLSRoute":
        return findings

    parent_gws = {
        str(pr.get("name") or "")
        for pr in as_list(spec.get("parentRefs"))
        if isinstance(pr, dict) and pr.get("name")
    }
    route_has_sec_policy = ("httproute", route_name) in auth_protected_targets or any(
        ("gateway", gw) in auth_protected_targets for gw in parent_gws
    )

    rules = as_list(spec.get("rules"))
    any_backend_forward = False
    has_response_header_modifier = False
    all_injected_headers: dict[str, str] = {}
    exposes_public_api = False

    for ridx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        matches = as_list(rule.get("matches"))
        filters = as_list(rule.get("filters"))
        backend_refs = as_list(rule.get("backendRefs"))
        if backend_refs:
            any_backend_forward = True

        # Check ExtensionRef auth/WAF filter attached directly to this rule
        rule_has_ext_auth = route_has_sec_policy
        for flt in filters:
            if not isinstance(flt, dict):
                continue
            ftype = str(flt.get("type") or "").strip()

            if ftype == "ExtensionRef":
                eref = flt.get("extensionRef") if isinstance(flt.get("extensionRef"), dict) else {}
                ek = str(eref.get("kind") or "").lower()
                if any(tok in ek for tok in ("auth", "waf", "security", "jwt")):
                    rule_has_ext_auth = True

            # GWAP-010: Inline CORS filter
            elif ftype.upper() == "CORS" and isinstance(flt.get("cors"), dict):
                findings.extend(_check_cors_block(flt["cors"], res, file_path, line))

            # GWAP-011: ResponseHeaderModifier
            elif ftype == "ResponseHeaderModifier":
                has_response_header_modifier = True
                rhm = flt.get("responseHeaderModifier") if isinstance(flt.get("responseHeaderModifier"), dict) else {}
                for hlist_key in ("set", "add"):
                    for hitem in as_list(rhm.get(hlist_key)):
                        if isinstance(hitem, dict) and hitem.get("name"):
                            all_injected_headers[str(hitem["name"]).strip().lower()] = str(hitem.get("value") or "")

            # GWAP-014: RequestRedirect / URLRewrite SSRF & Open Redirect
            elif ftype == "RequestRedirect":
                rr = flt.get("requestRedirect") if isinstance(flt.get("requestRedirect"), dict) else {}
                scheme = str(rr.get("scheme") or "").strip().lower()
                rhost = str(rr.get("hostname") or "").strip()
                status_code = rr.get("statusCode")
                if scheme == "http":
                    findings.append(
                        make_finding(
                            "GWAP-014",
                            res,
                            file_path,
                            line,
                            f"HTTPRoute rule[{ridx}] RequestRedirect downgrades traffic to cleartext scheme='http'.",
                            RULES,
                        )
                    )
                if rhost and (_DANGEROUS_HOSTS_RE.match(rhost) or rhost.startswith("*.")):
                    findings.append(
                        make_finding(
                            "GWAP-014",
                            res,
                            file_path,
                            line,
                            f"HTTPRoute rule[{ridx}] RequestRedirect targets untrusted/internal hostname='{rhost}'.",
                            RULES,
                        )
                    )
                if status_code is not None and int(status_code) not in (301, 302, 307, 308):
                    findings.append(
                        make_finding(
                            "GWAP-014",
                            res,
                            file_path,
                            line,
                            f"HTTPRoute rule[{ridx}] RequestRedirect uses invalid redirect statusCode={status_code}.",
                            RULES,
                        )
                    )

            elif ftype == "URLRewrite":
                ur = flt.get("urlRewrite") if isinstance(flt.get("urlRewrite"), dict) else {}
                uhost = str(ur.get("hostname") or "").strip()
                upath_cfg = ur.get("path") if isinstance(ur.get("path"), dict) else {}
                upath = str(
                    upath_cfg.get("replaceFullPath") or upath_cfg.get("replacePrefixMatch") or ""
                ).strip().lower()
                if uhost and (_DANGEROUS_HOSTS_RE.match(uhost) or uhost.endswith(".internal") or uhost.endswith(".svc.cluster.local")):
                    findings.append(
                        make_finding(
                            "GWAP-014",
                            res,
                            file_path,
                            line,
                            f"HTTPRoute rule[{ridx}] URLRewrite modifies hostname to sensitive/internal target '{uhost}' (SSRF risk).",
                            RULES,
                        )
                    )
                if upath and any(upath.startswith(sp) for sp in _SENSITIVE_PATHS):
                    findings.append(
                        make_finding(
                            "GWAP-014",
                            res,
                            file_path,
                            line,
                            f"HTTPRoute rule[{ridx}] URLRewrite rewrites request path to sensitive endpoint '{upath}'.",
                            RULES,
                        )
                    )

        # GWAP-006: Sensitive admin/debug path exposure
        for m in matches:
            if not isinstance(m, dict):
                continue
            path_obj = m.get("path") if isinstance(m.get("path"), dict) else {}
            pval = str(path_obj.get("value") or "").strip().lower()
            if any(pval.startswith(sp) for sp in _SENSITIVE_PATHS):
                if not rule_has_ext_auth:
                    findings.append(
                        make_finding(
                            "GWAP-006",
                            res,
                            file_path,
                            line,
                            f"HTTPRoute exposes sensitive path '{pval}' without attached AuthN/WAF SecurityPolicy.",
                            RULES,
                        )
                    )
            if pval.startswith("/api") or pval.startswith("/v1") or pval.startswith("/v2"):
                exposes_public_api = True

        # GWAP-005: Plaintext backend port without BackendTLSPolicy
        for bref in backend_refs:
            if not isinstance(bref, dict):
                continue
            bname = str(bref.get("name") or "")
            bport = str(bref.get("port") or "")
            if bname and bname not in backend_tls_targets:
                if bport in _CLEARTEXT_PORTS or has_gateway_in_bundle:
                    findings.append(
                        make_finding(
                            "GWAP-005",
                            res,
                            file_path,
                            line,
                            f"HTTPRoute forwards to backend '{bname}:{bport or 'default'}' without a matching BackendTLSPolicy.",
                            RULES,
                        )
                    )

        # GWAP-012: Infinite or excessive timeouts.request
        timeouts = rule.get("timeouts") if isinstance(rule.get("timeouts"), dict) else {}
        if "request" in timeouts:
            secs = _parse_duration_seconds(timeouts.get("request"))
            if secs is not None and (secs <= 0.0 or secs > 300.0):
                findings.append(
                    make_finding(
                        "GWAP-012",
                        res,
                        file_path,
                        line,
                        f"HTTPRoute rule[{ridx}] sets unsafe timeouts.request='{timeouts.get('request')}' (infinite or >300s).",
                        RULES,
                    )
                )
        elif has_gateway_in_bundle and any_backend_forward and not has_timeout_policy:
            findings.append(
                make_finding(
                    "GWAP-012",
                    res,
                    file_path,
                    line,
                    f"HTTPRoute rule[{ridx}] omits timeouts.request and no BackendTrafficPolicy/ClientTrafficPolicy timeout is present.",
                    RULES,
                )
            )

    # GWAP-009: Public API HTTPRoute missing SecurityPolicy in Gateway bundle
    if has_gateway_in_bundle and exposes_public_api and any_backend_forward and not route_has_sec_policy:
        findings.append(
            make_finding(
                "GWAP-009",
                res,
                file_path,
                line,
                f"Public API HTTPRoute '{route_name}' has no attached JWT/OIDC/ExtAuthz SecurityPolicy.",
                RULES,
            )
        )

    # GWAP-011: Security response headers check
    if has_response_header_modifier or (has_gateway_in_bundle and any_backend_forward):
        missing_hdrs = [h for h in _REQUIRED_SEC_HEADERS if h not in all_injected_headers]
        if missing_hdrs:
            findings.append(
                make_finding(
                    "GWAP-011",
                    res,
                    file_path,
                    line,
                    f"HTTPRoute missing required security response headers: {', '.join(missing_hdrs)}.",
                    RULES,
                )
            )
        else:
            hsts_val = all_injected_headers.get("strict-transport-security", "").lower()
            m_age = re.search(r"max-age\s*=\s*([0-9]+)", hsts_val)
            if not m_age or int(m_age.group(1)) < 31536000:
                findings.append(
                    make_finding(
                        "GWAP-011",
                        res,
                        file_path,
                        line,
                        f"Strict-Transport-Security header '{hsts_val}' has max-age < 31536000.",
                        RULES,
                    )
                )

    return findings


def _audit_security_policy(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "SecurityPolicy")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}

    # GWAP-010: CORS checks
    if isinstance(spec.get("cors"), dict):
        findings.extend(_check_cors_block(spec["cors"], res, file_path, line))

    # GWAP-009: JWT / OIDC / ExtAuthz validation
    jwt = spec.get("jwt") if isinstance(spec.get("jwt"), dict) else None
    oidc = spec.get("oidc") if isinstance(spec.get("oidc"), dict) else None
    ext_auth = spec.get("extAuth") if isinstance(spec.get("extAuth"), dict) else None
    basic_auth = spec.get("basicAuth") if isinstance(spec.get("basicAuth"), dict) else None

    if jwt is not None:
        providers = as_list(jwt.get("providers"))
        if not providers:
            findings.append(
                make_finding(
                    "GWAP-009",
                    res,
                    file_path,
                    line,
                    "SecurityPolicy spec.jwt defines empty providers list.",
                    RULES,
                )
            )
        for p in providers:
            if not isinstance(p, dict):
                continue
            rjwks = p.get("remoteJWKS") if isinstance(p.get("remoteJWKS"), dict) else {}
            uri = str(rjwks.get("uri") or p.get("jwksUri") or "").strip()
            if uri.lower().startswith("http://"):
                findings.append(
                    make_finding(
                        "GWAP-009",
                        res,
                        file_path,
                        line,
                        f"SecurityPolicy JWT provider uses cleartext http:// JWKS URI '{uri}'.",
                        RULES,
                    )
                )

    if ext_auth is not None and as_bool(ext_auth.get("failOpen")) is True:
        findings.append(
            make_finding(
                "GWAP-009",
                res,
                file_path,
                line,
                "SecurityPolicy spec.extAuth sets failOpen=true, bypassing authentication on ExtAuthz outage.",
                RULES,
            )
        )

    # SecurityPolicy without any authn block (and not purely a CORS-only policy)
    if not any((jwt, oidc, ext_auth, basic_auth)) and "cors" not in spec:
        findings.append(
            make_finding(
                "GWAP-009",
                res,
                file_path,
                line,
                "SecurityPolicy defines no JWT, OIDC, ExtAuthz, or BasicAuth enforcement.",
                RULES,
            )
        )

    # GWAP-015: WAF auditLog explicitly disabled
    waf = spec.get("waf") if isinstance(spec.get("waf"), dict) else None
    if waf is not None and as_bool(waf.get("auditLog")) is False:
        findings.append(
            make_finding(
                "GWAP-015",
                res,
                file_path,
                line,
                "SecurityPolicy WAF disables auditLog (waf.auditLog=false).",
                RULES,
            )
        )

    return findings


def _audit_backend_traffic_policy(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "BackendTrafficPolicy")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}

    # GWAP-008: Rate limit validation
    rl = spec.get("rateLimit")
    if rl is None:
        if "timeout" not in spec and "connection" not in spec:
            findings.append(
                make_finding(
                    "GWAP-008",
                    res,
                    file_path,
                    line,
                    "BackendTrafficPolicy omits spec.rateLimit configuration.",
                    RULES,
                )
            )
    elif isinstance(rl, dict):
        if as_bool(rl.get("enabled")) is False:
            findings.append(
                make_finding(
                    "GWAP-008",
                    res,
                    file_path,
                    line,
                    "BackendTrafficPolicy disables edge rate limiting (rateLimit.enabled=false).",
                    RULES,
                )
            )
        else:
            rules = []
            for mode_key in ("local", "global"):
                if isinstance(rl.get(mode_key), dict):
                    rules.extend(as_list(rl[mode_key].get("rules")))
            if not rules and "requests" not in rl:
                findings.append(
                    make_finding(
                        "GWAP-008",
                        res,
                        file_path,
                        line,
                        "BackendTrafficPolicy spec.rateLimit defines zero rate-limiting rules.",
                        RULES,
                    )
                )
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                lim = rule.get("limit") if isinstance(rule.get("limit"), dict) else {}
                reqs = lim.get("requests")
                unit = str(lim.get("unit") or "").strip().lower()
                if reqs is not None:
                    try:
                        rnum = int(reqs)
                        if rnum <= 0 or (unit == "second" and rnum > 100000):
                            findings.append(
                                make_finding(
                                    "GWAP-008",
                                    res,
                                    file_path,
                                    line,
                                    f"BackendTrafficPolicy rateLimit.limit.requests={rnum}/{unit or 'unit'} is zero or effectively unbounded.",
                                    RULES,
                                )
                            )
                    except (TypeError, ValueError):
                        pass

    # GWAP-012: Timeout & buffer limits
    timeout = spec.get("timeout") if isinstance(spec.get("timeout"), dict) else {}
    http_to = timeout.get("http") if isinstance(timeout.get("http"), dict) else {}
    if "requestTimeout" in http_to:
        secs = _parse_duration_seconds(http_to.get("requestTimeout"))
        if secs is not None and (secs <= 0.0 or secs > 300.0):
            findings.append(
                make_finding(
                    "GWAP-012",
                    res,
                    file_path,
                    line,
                    f"BackendTrafficPolicy timeout.http.requestTimeout='{http_to.get('requestTimeout')}' is infinite or >300s.",
                    RULES,
                )
            )
    conn = spec.get("connection") if isinstance(spec.get("connection"), dict) else {}
    if "bufferLimit" in conn:
        mib = _parse_size_mib(conn.get("bufferLimit"))
        if mib is not None and (mib <= 0.0 or mib > 50.0):
            findings.append(
                make_finding(
                    "GWAP-012",
                    res,
                    file_path,
                    line,
                    f"BackendTrafficPolicy connection.bufferLimit='{conn.get('bufferLimit')}' is unbounded (>50Mi or 0).",
                    RULES,
                )
            )

    return findings


def _audit_client_traffic_policy(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "ClientTrafficPolicy")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}

    # GWAP-002: ClientTrafficPolicy TLS minVersion
    tls = spec.get("tls") if isinstance(spec.get("tls"), dict) else {}
    min_ver = str(tls.get("minVersion") or "").strip().upper()
    if min_ver in _WEAK_TLS_VERSIONS:
        findings.append(
            make_finding(
                "GWAP-002",
                res,
                file_path,
                line,
                f"ClientTrafficPolicy tls.minVersion='{min_ver}' permits weak TLS protocol.",
                RULES,
            )
        )

    # GWAP-012: Connection bufferLimit / maxRequestBodySize / timeout
    conn = spec.get("connection") if isinstance(spec.get("connection"), dict) else {}
    for size_key in ("bufferLimit", "maxRequestBodySize"):
        raw_sz = conn.get(size_key) if size_key in conn else spec.get(size_key)
        if raw_sz is not None:
            mib = _parse_size_mib(raw_sz)
            if mib is not None and (mib <= 0.0 or mib > 50.0):
                findings.append(
                    make_finding(
                        "GWAP-012",
                        res,
                        file_path,
                        line,
                        f"ClientTrafficPolicy {size_key}='{raw_sz}' exceeds 50Mi safety cap or is zero/unlimited.",
                        RULES,
                    )
                )
    timeout = spec.get("timeout") if isinstance(spec.get("timeout"), dict) else {}
    http_to = timeout.get("http") if isinstance(timeout.get("http"), dict) else {}
    for tkey in ("requestReceivedTimeout", "requestTimeout", "idleTimeout"):
        if tkey in http_to:
            secs = _parse_duration_seconds(http_to.get(tkey))
            if secs is not None and (secs <= 0.0 or secs > 300.0):
                findings.append(
                    make_finding(
                        "GWAP-012",
                        res,
                        file_path,
                        line,
                        f"ClientTrafficPolicy timeout.http.{tkey}='{http_to.get(tkey)}' allows Slowloris stalls.",
                        RULES,
                    )
                )

    # GWAP-015: Client IP preservation & X-Forwarded-For trusted hops
    cid = spec.get("clientIPDetection") if isinstance(spec.get("clientIPDetection"), dict) else None
    if cid is not None:
        xff = cid.get("xForwardedFor") if isinstance(cid.get("xForwardedFor"), dict) else {}
        if "numTrustedHops" in xff:
            try:
                hops = int(xff["numTrustedHops"])
                if hops <= 0 or hops > 5:
                    findings.append(
                        make_finding(
                            "GWAP-015",
                            res,
                            file_path,
                            line,
                            f"ClientTrafficPolicy xForwardedFor.numTrustedHops={hops} is unbounded (expected 1..5).",
                            RULES,
                        )
                    )
            except (TypeError, ValueError):
                findings.append(
                    make_finding(
                        "GWAP-015",
                        res,
                        file_path,
                        line,
                        f"ClientTrafficPolicy xForwardedFor.numTrustedHops='{xff['numTrustedHops']}' is invalid.",
                        RULES,
                    )
                )
        elif not cid.get("customHeader"):
            findings.append(
                make_finding(
                    "GWAP-015",
                    res,
                    file_path,
                    line,
                    "ClientTrafficPolicy clientIPDetection omits xForwardedFor.numTrustedHops.",
                    RULES,
                )
            )
    if as_bool(spec.get("useRemoteAddress")) is False:
        findings.append(
            make_finding(
                "GWAP-015",
                res,
                file_path,
                line,
                "ClientTrafficPolicy useRemoteAddress=false allows spoofed client IP headers.",
                RULES,
            )
        )

    return findings


def _audit_gateway_class_and_proxy(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    kind = str(doc.get("kind") or "")
    res = resource_label(doc, kind)
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}

    if kind == "GatewayClass":
        controller = str(spec.get("controllerName") or "").strip()
        if not controller or controller.startswith("example.com/") or controller == "untrusted":
            findings.append(
                make_finding(
                    "GWAP-013",
                    res,
                    file_path,
                    line,
                    f"GatewayClass uses missing or untrusted controllerName='{controller or 'UNSET'}'.",
                    RULES,
                )
            )
        if not isinstance(spec.get("parametersRef"), dict) or not spec["parametersRef"].get("name"):
            findings.append(
                make_finding(
                    "GWAP-013",
                    res,
                    file_path,
                    line,
                    "GatewayClass omits spec.parametersRef hardened proxy configuration.",
                    RULES,
                )
            )
        return findings

    # EnvoyProxy hardening (GWAP-013) + telemetry accessLog (GWAP-015)
    if kind == "EnvoyProxy":
        provider = spec.get("provider") if isinstance(spec.get("provider"), dict) else {}
        k8s = provider.get("kubernetes") if isinstance(provider.get("kubernetes"), dict) else {}
        deploy = k8s.get("envoyDeployment") if isinstance(k8s.get("envoyDeployment"), dict) else {}
        container = deploy.get("container") if isinstance(deploy.get("container"), dict) else {}
        pod = deploy.get("pod") if isinstance(deploy.get("pod"), dict) else {}

        # Also support direct spec.securityContext / spec.hostNetwork shorthand
        sc = (
            container.get("securityContext")
            if isinstance(container.get("securityContext"), dict)
            else (spec.get("securityContext") if isinstance(spec.get("securityContext"), dict) else {})
        )
        pod_sc = pod.get("securityContext") if isinstance(pod.get("securityContext"), dict) else {}
        host_net = as_bool(pod.get("hostNetwork")) if "hostNetwork" in pod else as_bool(spec.get("hostNetwork"))

        caps = sc.get("capabilities") if isinstance(sc.get("capabilities"), dict) else {}
        added = {str(x).upper() for x in as_list(caps.get("add"))}

        if as_bool(sc.get("privileged")) is True:
            findings.append(
                make_finding(
                    "GWAP-013",
                    res,
                    file_path,
                    line,
                    "EnvoyProxy runs container with securityContext.privileged=true.",
                    RULES,
                )
            )
        if as_bool(sc.get("allowPrivilegeEscalation")) is True:
            findings.append(
                make_finding(
                    "GWAP-013",
                    res,
                    file_path,
                    line,
                    "EnvoyProxy allows privilege escalation (allowPrivilegeEscalation=true).",
                    RULES,
                )
            )
        if sc.get("runAsUser") == 0 or pod_sc.get("runAsUser") == 0:
            findings.append(
                make_finding(
                    "GWAP-013",
                    res,
                    file_path,
                    line,
                    "EnvoyProxy runs as UID 0 (root).",
                    RULES,
                )
            )
        if host_net is True:
            findings.append(
                make_finding(
                    "GWAP-013",
                    res,
                    file_path,
                    line,
                    "EnvoyProxy enables hostNetwork=true.",
                    RULES,
                )
            )
        if added & {"NET_ADMIN", "SYS_ADMIN", "ALL"}:
            findings.append(
                make_finding(
                    "GWAP-013",
                    res,
                    file_path,
                    line,
                    f"EnvoyProxy adds dangerous Linux capabilities: {sorted(added)}.",
                    RULES,
                )
            )

        # GWAP-015: Telemetry access logging
        telem = spec.get("telemetry") if isinstance(spec.get("telemetry"), dict) else {}
        alog = telem.get("accessLog") if isinstance(telem.get("accessLog"), dict) else None
        if alog is not None:
            if as_bool(alog.get("disable")) is True:
                findings.append(
                    make_finding(
                        "GWAP-015",
                        res,
                        file_path,
                        line,
                        "EnvoyProxy disables edge access logging (telemetry.accessLog.disable=true).",
                        RULES,
                    )
                )
            elif "settings" in alog and not as_list(alog.get("settings")):
                findings.append(
                    make_finding(
                        "GWAP-015",
                        res,
                        file_path,
                        line,
                        "EnvoyProxy telemetry.accessLog.settings is empty (no audit log sink configured).",
                        RULES,
                    )
                )
    return findings


def audit_documents(docs: list[ParsedDocument]) -> list[Finding]:
    """Run all 15 Pillar III rules (GWAP-001..GWAP-015) over parsed documents."""
    findings: list[Finding] = []

    # Pre-pass: correlate Gateways, HTTPRoutes, SecurityPolicies, BackendTLSPolicies, BackendTrafficPolicies
    http_redirect_targets: set[tuple[str, str]] = set()
    http_plaintext_forward_targets: set[tuple[str, str]] = set()
    auth_protected_targets: set[tuple[str, str]] = set()
    backend_tls_targets: set[str] = set()
    has_gateway_in_bundle = False
    has_http_route_in_bundle = False
    has_active_rate_limit = False
    has_timeout_policy = False
    gateway_locs: list[tuple[str, str, int]] = []

    for pdoc in docs:
        data = pdoc.data
        if not isinstance(data, dict):
            continue
        kind = str(data.get("kind") or "")
        spec = data.get("spec") if isinstance(data.get("spec"), dict) else {}

        if _is_gateway_api_gateway(data):
            has_gateway_in_bundle = True
            gateway_locs.append((resource_label(data, "Gateway"), pdoc.file_path, pdoc.start_line))

        elif kind == "HTTPRoute":
            has_http_route_in_bundle = True
            parent_refs = [pr for pr in as_list(spec.get("parentRefs")) if isinstance(pr, dict)]
            rules = [r for r in as_list(spec.get("rules")) if isinstance(r, dict)]
            route_redirects_https = False
            route_forwards_backend = False
            for r in rules:
                if r.get("backendRefs"):
                    route_forwards_backend = True
                for flt in as_list(r.get("filters")):
                    if isinstance(flt, dict) and str(flt.get("type") or "") == "RequestRedirect":
                        rr = flt.get("requestRedirect") if isinstance(flt.get("requestRedirect"), dict) else {}
                        sc = rr.get("statusCode", 301)
                        if str(rr.get("scheme") or "").lower() == "https" and int(sc) in (301, 308):
                            route_redirects_https = True
            for pr in parent_refs:
                gw = str(pr.get("name") or "")
                sec = str(pr.get("sectionName") or "")
                if gw:
                    if route_redirects_https and not route_forwards_backend:
                        http_redirect_targets.add((gw, sec))
                    if route_forwards_backend:
                        http_plaintext_forward_targets.add((gw, sec))

        elif kind == "SecurityPolicy":
            if any(spec.get(k) for k in ("jwt", "oidc", "extAuth", "basicAuth", "waf")):
                auth_protected_targets.update(_extract_target_names(spec))

        elif kind == "BackendTLSPolicy":
            for _, tname in _extract_target_names(spec):
                backend_tls_targets.add(tname)

        elif kind in ("BackendTrafficPolicy", "RateLimitPolicy"):
            rl = spec.get("rateLimit")
            if isinstance(rl, dict) and as_bool(rl.get("enabled")) is not False:
                if rl.get("local") or rl.get("global") or rl.get("requests"):
                    has_active_rate_limit = True
            if isinstance(spec.get("timeout"), dict):
                has_timeout_policy = True

        elif kind == "ClientTrafficPolicy":
            if isinstance(spec.get("timeout"), dict):
                has_timeout_policy = True

    # Main pass
    for pdoc in docs:
        data = pdoc.data
        if not isinstance(data, dict):
            continue
        kind = str(data.get("kind") or "")
        fp = pdoc.file_path
        ln = pdoc.start_line

        if _is_gateway_api_gateway(data):
            findings.extend(
                _audit_gateway(
                    data,
                    fp,
                    ln,
                    http_redirect_targets,
                    http_plaintext_forward_targets,
                    bool(backend_tls_targets),
                )
            )
        elif kind == "ReferenceGrant":
            findings.extend(_audit_reference_grant(data, fp, ln))
        elif kind == "BackendTLSPolicy":
            findings.extend(_audit_backend_tls_policy(data, fp, ln))
        elif kind in ("HTTPRoute", "TLSRoute"):
            findings.extend(
                _audit_http_or_tls_route(
                    data,
                    fp,
                    ln,
                    auth_protected_targets,
                    backend_tls_targets,
                    has_gateway_in_bundle,
                    has_timeout_policy,
                )
            )
        elif kind == "SecurityPolicy":
            findings.extend(_audit_security_policy(data, fp, ln))
        elif kind in ("BackendTrafficPolicy", "RateLimitPolicy"):
            findings.extend(_audit_backend_traffic_policy(data, fp, ln))
        elif kind == "ClientTrafficPolicy":
            findings.extend(_audit_client_traffic_policy(data, fp, ln))
        elif kind in ("GatewayClass", "EnvoyProxy"):
            findings.extend(_audit_gateway_class_and_proxy(data, fp, ln))

    # Bundle-level GWAP-008: Gateway + HTTPRoute present with no active rate-limiting policy
    if has_gateway_in_bundle and has_http_route_in_bundle and not has_active_rate_limit:
        gw_res, gfp, gln = gateway_locs[0]
        findings.append(
            make_finding(
                "GWAP-008",
                gw_res,
                gfp,
                gln,
                "Gateway + HTTPRoute deployment lacks any BackendTrafficPolicy/RateLimitPolicy edge rate limiting.",
                RULES,
            )
        )

    return findings


def audit_target(target: Path) -> list[Finding]:
    """Scan a file or directory and return all Pillar III (GWAP-001..GWAP-015) findings."""
    all_docs: list[ParsedDocument] = []
    for path in collect_manifest_files(target):
        all_docs.extend(parse_manifest_file(path))
    return audit_documents(all_docs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar III: Kubernetes Gateway API & Edge Security Auditor (GWAP-001..GWAP-015)"
    )
    parser.add_argument("--target", required=True, help="File or directory of Gateway API manifests")
    parser.add_argument("--json", dest="json_out", help="Write JSON report to path (or '-' for stdout)")
    parser.add_argument("--fail-on", default="HIGH", choices=list(SEVERITY_ORDER.keys()))
    args = parser.parse_args(argv)

    target = Path(args.target)
    if not target.exists():
        print(f"[ERROR] Target path does not exist: {target}", file=sys.stderr)
        return 2

    findings = audit_target(target)
    threshold = SEVERITY_ORDER[args.fail_on]
    breaches = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]

    payload = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "pillar": PILLAR_NAME,
        "pack": PRODUCT_PACK,
        "target": str(target),
        "total_rules": len(RULES),
        "findings_count": len(findings),
        "gate_status": "BLOCKED" if breaches else "PASSED",
        "fail_on": args.fail_on,
        "findings": [asdict(f) for f in findings],
    }

    rendered = json.dumps(payload, indent=2)
    if args.json_out and args.json_out != "-":
        Path(args.json_out).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    return 2 if breaches else 0


if __name__ == "__main__":
    raise SystemExit(main())
