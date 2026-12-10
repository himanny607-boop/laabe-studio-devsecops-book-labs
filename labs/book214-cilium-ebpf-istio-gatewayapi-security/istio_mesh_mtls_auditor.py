#!/usr/bin/env python3
"""
Istio Ambient/Sidecar mTLS & Service Mesh Governance Auditor (Pillar II)
========================================================================
Zero-dependency Python 3.11+ static auditor for Book214_EN:
  Cilium eBPF, Istio Service Mesh & Kubernetes Gateway API Security

Product Alignment: LS-125 ($129) | tool_270 (Istio Ambient & Sidecar mTLS Posture Evaluator)

Implements 15 deterministic rules (ISTM-001 through ISTM-015) across:
  - PeerAuthentication, AuthorizationPolicy, DestinationRule, RequestAuthentication
  - ServiceEntry, Sidecar, EnvoyFilter, Telemetry, Gateway (Waypoint & Istio Ingress)
  - Namespace (Ambient dataplane-mode / Waypoint labels), IstioOperator, istio MeshConfig ConfigMap
  - ztunnel & istio-init / istio-proxy DaemonSets, Deployments, and Pod templates

Zero third-party dependencies. Always run with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B istio_mesh_mtls_auditor.py --target <path>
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
    parse_yaml_documents,
    resource_label,
)

TOOL_NAME = "IstioMeshMTLSAuditor"
TOOL_VERSION = "1.0.0"
PILLAR_NAME = "Pillar II: Istio Ambient/Sidecar mTLS & Service Mesh Governance"
PRODUCT_PACK = "LS-125 ($129) / tool_270"

RULES: dict[str, RuleMeta] = {
    "ISTM-001": RuleMeta(
        rule_id="ISTM-001",
        title="PeerAuthentication Configured in PERMISSIVE or DISABLE Mode Instead of STRICT mTLS",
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
            "Configure mesh-wide and namespace PeerAuthentication with spec.mtls.mode: STRICT "
            "and remove any portLevelMtls overrides set to PERMISSIVE or DISABLE."
        ),
    ),
    "ISTM-002": RuleMeta(
        rule_id="ISTM-002",
        title="Missing Mesh-Wide Default-Deny AuthorizationPolicy (spec: {})",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-284",
        compliance=(
            "NSA/CISA K8s Network Separation",
            "NIST SP 800-204B 3.2",
            "SOC 2 CC6.1",
            "ISO 27001:2022 A.8.22",
            "PCI-DSS 4.0 Req 7.2",
        ),
        remediation=(
            "Deploy a mesh-wide or namespace-scoped default-deny AuthorizationPolicy with an empty "
            "spec: {} (implicit ALLOW with zero rules denies all unmatched requests) before adding allow policies."
        ),
    ),
    "ISTM-003": RuleMeta(
        rule_id="ISTM-003",
        title="Overly Permissive AuthorizationPolicy With Wildcard Principals, Namespaces, or Empty from",
        severity="CRITICAL",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-863",
        compliance=(
            "NSA/CISA K8s Authorization",
            "NIST SP 800-204B 3.3",
            "SOC 2 CC6.1",
            "ISO 27001:2022 A.8.3",
            "PCI-DSS 4.0 Req 7.2",
        ),
        remediation=(
            "Eliminate wildcard principals ('*'), wildcard namespaces ('*'), and omitted 'from' blocks on "
            "ALLOW AuthorizationPolicy rules; bind exact SPIFFE workload identities (cluster.local/ns/<ns>/sa/<sa>)."
        ),
    ),
    "ISTM-004": RuleMeta(
        rule_id="ISTM-004",
        title="DestinationRule Downgrading Outbound TLS to DISABLE or Setting insecureSkipVerify",
        severity="CRITICAL",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-295",
        compliance=(
            "NSA/CISA K8s Encryption",
            "NIST SP 800-204A 3.2",
            "SOC 2 CC6.7",
            "ISO 27001:2022 A.8.24",
            "PCI-DSS 4.0 Req 4.2",
        ),
        remediation=(
            "Set trafficPolicy.tls.mode: ISTIO_MUTUAL for internal mesh destinations (or MUTUAL/SIMPLE with "
            "pinned caCertificates and insecureSkipVerify: false for external services)."
        ),
    ),
    "ISTM-005": RuleMeta(
        rule_id="ISTM-005",
        title="Istio Ambient Namespace Lacking dataplane-mode: ambient or Missing L7 Waypoint Proxy",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-862",
        compliance=(
            "NIST SP 800-204B 3.4",
            "NSA/CISA K8s Network Separation",
            "SOC 2 CC6.6",
            "ISO 27001:2022 A.8.22",
        ),
        remediation=(
            "Label Ambient namespaces with istio.io/dataplane-mode: ambient and deploy an istio-waypoint "
            "Gateway (labeled via istio.io/use-waypoint) whenever L7 HTTP AuthorizationPolicy rules are enforced."
        ),
    ),
    "ISTM-006": RuleMeta(
        rule_id="ISTM-006",
        title="Ambient ztunnel HBONE Encapsulation Weakened or Sidecar Port Redirection Bypassed",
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
            "Keep ztunnel HBONE mTLS encapsulation strictly enabled without PROXY/cleartext fallback, "
            "and remove wildcard or sensitive port bypasses in excludeOutboundPorts/excludeInboundPorts."
        ),
    ),
    "ISTM-007": RuleMeta(
        rule_id="ISTM-007",
        title="RequestAuthentication Allowing Unvalidated JWTs or Insecure HTTP JWKS URI",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-345",
        compliance=(
            "NIST SP 800-204B 4.1",
            "SOC 2 CC6.1",
            "ISO 27001:2022 A.8.5",
            "PCI-DSS 4.0 Req 8.3",
        ),
        remediation=(
            "Use https:// jwksUri endpoints with explicit audiences on RequestAuthentication, and pair "
            "every RequestAuthentication with an AuthorizationPolicy requiring non-wildcard requestPrincipals."
        ),
    ),
    "ISTM-008": RuleMeta(
        rule_id="ISTM-008",
        title="Weak TLS Cipher Suites or Legacy Protocol Versions (TLSv1_0 / TLSv1_1) Allowed",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-327",
        compliance=(
            "NSA/CISA K8s Encryption",
            "NIST SP 800-204A 3.3",
            "SOC 2 CC6.7",
            "ISO 27001:2022 A.8.24",
            "PCI-DSS 4.0 Req 4.2.1",
        ),
        remediation=(
            "Set minProtocolVersion: TLSV1_2 (or TLSV1_3) and restrict cipherSuites to AEAD forward-secret "
            "suites (ECDHE-ECDSA/RSA with AES-GCM or CHACHA20-POLY1305)."
        ),
    ),
    "ISTM-009": RuleMeta(
        rule_id="ISTM-009",
        title="Excessive Workload SVID Certificate Lifetime (>24h) or Missing External SPIRE/Cert-Manager CA",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-298",
        compliance=(
            "NIST SP 800-204A 3.4",
            "SOC 2 CC6.7",
            "ISO 27001:2022 A.8.24",
            "PCI-DSS 4.0 Req 3.6",
        ),
        remediation=(
            "Reduce WORKLOAD_CERT_TTL / DEFAULT_WORKLOAD_CERT_TTL to <= 24h (recommended 1h-12h) "
            "and integrate Istio with an external SPIRE or cert-manager CA rather than self-signed defaults."
        ),
    ),
    "ISTM-010": RuleMeta(
        rule_id="ISTM-010",
        title="Unrestricted External Egress via Wildcard ServiceEntry or outboundTrafficPolicy: ALLOW_ANY",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-284",
        compliance=(
            "NSA/CISA K8s Network Separation",
            "NIST SP 800-204B 3.2",
            "SOC 2 CC6.6",
            "ISO 27001:2022 A.8.20",
            "PCI-DSS 4.0 Req 1.3.2",
        ),
        remediation=(
            "Set meshConfig.outboundTrafficPolicy.mode: REGISTRY_ONLY and replace wildcard ServiceEntry "
            "hosts ('*', '*.com') with exact allowlisted external FQDNs."
        ),
    ),
    "ISTM-011": RuleMeta(
        rule_id="ISTM-011",
        title="Privileged Istio Sidecar/Init Container (NET_ADMIN/NET_RAW) Instead of istio-cni or Ambient",
        severity="CRITICAL",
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
            "Enable istio-cni (components.cni.enabled: true) or migrate to Ambient ztunnel so application "
            "pods never require privileged istio-init containers with CAP_NET_ADMIN / CAP_NET_RAW."
        ),
    ),
    "ISTM-012": RuleMeta(
        rule_id="ISTM-012",
        title="Missing or Wildcard Sidecar Resource Egress Scoping Causing Full-Mesh Exposure",
        severity="MEDIUM",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-200",
        compliance=(
            "NIST SP 800-204B 3.2",
            "SOC 2 CC6.6",
            "ISO 27001:2022 A.8.22",
        ),
        remediation=(
            "Deploy namespace-scoped Sidecar resources with explicit egress.hosts (e.g., ['./*', 'istio-system/*']) "
            "and avoid '*/*' wildcard egress or defaultExportTo: ['*']."
        ),
    ),
    "ISTM-013": RuleMeta(
        rule_id="ISTM-013",
        title="EnvoyFilter Injecting Unreviewed Inline Lua/Unpinned Wasm or Disabling Security Filters",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-94",
        compliance=(
            "NSA/CISA K8s Supply Chain",
            "NIST SP 800-204C 4.2",
            "SOC 2 CC8.1",
            "ISO 27001:2022 A.8.25",
            "PCI-DSS 4.0 Req 6.3",
        ),
        remediation=(
            "Eliminate inline Lua scripts and security filter REMOVE/skip_validation patches in EnvoyFilter; "
            "use SHA-256-pinned OCI/HTTPS WasmPlugin artifacts governed by admission policy."
        ),
    ),
    "ISTM-014": RuleMeta(
        rule_id="ISTM-014",
        title="Mesh Telemetry Access Logging or Distributed Tracing Disabled",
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
            "Enable Istio Telemetry accessLogging (disabled: false) and distributed tracing "
            "(randomSamplingPercentage > 0) across mesh namespaces for east-west forensic visibility."
        ),
    ),
    "ISTM-015": RuleMeta(
        rule_id="ISTM-015",
        title="Cross-Cluster Multi-Mesh Trust Domain Misconfiguration or Wildcard trustDomainAliases",
        severity="HIGH",
        pillar=PILLAR_NAME,
        pack=PRODUCT_PACK,
        cwe="CWE-295",
        compliance=(
            "NIST SP 800-204A 3.5",
            "SOC 2 CC6.1",
            "ISO 27001:2022 A.8.24",
            "PCI-DSS 4.0 Req 4.2",
        ),
        remediation=(
            "Assign distinct per-cluster SPIFFE trustDomains, eliminate wildcard trustDomainAliases, "
            "and enforce explicit SPIFFE trust-bundle federation allowlists across multi-mesh boundaries."
        ),
    ),
}

_WEAK_TLS_PROTOCOLS = {"TLSV1_0", "TLSV1_1", "TLS_AUTO", "1.0", "1.1", "TLSV1.0", "TLSV1.1"}
_WEAK_CIPHER_TOKENS = ("CBC", "RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "ADH", "AECDH")
_SENSITIVE_BYPASS_PORTS = {"*", "80", "443", "5432", "3306", "6379", "6443", "15008", "27017", "9200"}
_BROAD_TLD_WILDCARDS = {
    "*",
    "*.*",
    "*.com",
    "*.net",
    "*.org",
    "*.io",
    "*.co",
    "*.cloud",
    "*.amazonaws.com",
    "*.googleapis.com",
    "*.azure.com",
}
_SECURITY_FILTER_NAMES = ("rbac", "jwt_authn", "ext_authz", "csrf", "cors", "wasm")


def _parse_duration_hours(val: Any) -> float | None:
    """Parse Go/K8s duration strings like '24h', '720h', '7d', '86400s', '1440m' into hours."""
    if isinstance(val, (int, float)):
        return float(val) / 3600.0 if val > 1000 else float(val)
    if not isinstance(val, str):
        return None
    s = val.strip().lower()
    if not s:
        return None
    total_seconds = 0.0
    matches = re.findall(r"([0-9]+(?:\.[0-9]+)?)\s*(d|h|m|s)", s)
    if not matches:
        return None
    multipliers = {"d": 86400.0, "h": 3600.0, "m": 60.0, "s": 1.0}
    for num, unit in matches:
        total_seconds += float(num) * multipliers[unit]
    return total_seconds / 3600.0


def _is_weak_cipher(cipher: str) -> bool:
    up = cipher.upper()
    if any(tok in up for tok in _WEAK_CIPHER_TOKENS):
        return True
    if up.startswith("TLS_RSA_WITH_") or up.startswith("RSA_WITH_"):
        return True
    if up.endswith("_SHA") or up.endswith("-SHA"):
        return True
    return False


def _is_l7_authz_policy(doc: dict[str, Any]) -> bool:
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    for rule in as_list(spec.get("rules")):
        if not isinstance(rule, dict):
            continue
        for to_item in as_list(rule.get("to")):
            op = to_item.get("operation") if isinstance(to_item, dict) and isinstance(to_item.get("operation"), dict) else {}
            if op.get("methods") or op.get("paths") or op.get("hosts") or op.get("notPaths"):
                return True
        for when_item in as_list(rule.get("when")):
            if isinstance(when_item, dict):
                k = str(when_item.get("key") or "")
                if k.startswith("request.headers") or k.startswith("request.auth"):
                    return True
    return False


def _is_default_deny_authz(doc: dict[str, Any]) -> bool:
    if str(doc.get("kind") or "") != "AuthorizationPolicy":
        return False
    spec = doc.get("spec")
    if spec is None or spec == {}:
        return True
    if isinstance(spec, dict):
        action = str(spec.get("action") or "ALLOW").upper()
        rules = spec.get("rules")
        selector = spec.get("selector")
        if action == "ALLOW" and not rules and not selector:
            return True
    return False


def _audit_peer_authentication(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "PeerAuthentication")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    mtls = spec.get("mtls") if isinstance(spec.get("mtls"), dict) else {}
    mode = str(mtls.get("mode") or "").strip().upper()

    if mode != "STRICT":
        findings.append(
            make_finding(
                "ISTM-001",
                res,
                file_path,
                line,
                f"PeerAuthentication spec.mtls.mode='{mode or 'UNSET'}' is not STRICT.",
                RULES,
            )
        )

    port_mtls = spec.get("portLevelMtls")
    if isinstance(port_mtls, dict):
        for port, cfg in port_mtls.items():
            pmode = str(cfg.get("mode") or "").strip().upper() if isinstance(cfg, dict) else ""
            if pmode and pmode != "STRICT":
                findings.append(
                    make_finding(
                        "ISTM-001",
                        res,
                        file_path,
                        line,
                        f"PeerAuthentication portLevelMtls[{port}].mode='{pmode}' downgrades mTLS.",
                        RULES,
                    )
                )
    return findings


def _audit_authorization_policy(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "AuthorizationPolicy")
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name_low = str(meta.get("name") or "").lower()
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    action = str(spec.get("action") or "ALLOW").strip().upper()
    rules = as_list(spec.get("rules"))

    # ISTM-002: Broken default-deny policy semantics
    if any(tok in name_low for tok in ("default-deny", "deny-all")):
        if action == "DENY" and not rules:
            findings.append(
                make_finding(
                    "ISTM-002",
                    res,
                    file_path,
                    line,
                    "AuthorizationPolicy named default-deny uses action=DENY with empty rules (which denies nothing in Istio).",
                    RULES,
                )
            )
        elif action == "ALLOW" and rules:
            findings.append(
                make_finding(
                    "ISTM-002",
                    res,
                    file_path,
                    line,
                    "AuthorizationPolicy named default-deny contains ALLOW rules instead of empty spec: {}.",
                    RULES,
                )
            )

    # ISTM-003: Overly permissive ALLOW rules
    if action == "ALLOW" and rules:
        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict):
                continue
            from_list = as_list(rule.get("from"))
            if not from_list:
                findings.append(
                    make_finding(
                        "ISTM-003",
                        res,
                        file_path,
                        line,
                        f"ALLOW rule[{idx}] omits 'from' source constraints, permitting any caller.",
                        RULES,
                    )
                )
                continue

            for fitem in from_list:
                if not isinstance(fitem, dict):
                    continue
                src = fitem.get("source") if isinstance(fitem.get("source"), dict) else {}
                principals = [str(p).strip() for p in as_list(src.get("principals"))]
                namespaces = [str(n).strip() for n in as_list(src.get("namespaces"))]
                req_principals = [str(r).strip() for r in as_list(src.get("requestPrincipals"))]

                if any(p == "*" or p.endswith("/*") or "/ns/*/" in p for p in principals):
                    findings.append(
                        make_finding(
                            "ISTM-003",
                            res,
                            file_path,
                            line,
                            f"ALLOW rule[{idx}] grants wildcard principals={principals}.",
                            RULES,
                        )
                    )
                if any(n == "*" for n in namespaces):
                    findings.append(
                        make_finding(
                            "ISTM-003",
                            res,
                            file_path,
                            line,
                            f"ALLOW rule[{idx}] grants wildcard namespaces={namespaces}.",
                            RULES,
                        )
                    )
                if any(rp == "*" for rp in req_principals) and not principals and not namespaces:
                    findings.append(
                        make_finding(
                            "ISTM-003",
                            res,
                            file_path,
                            line,
                            f"ALLOW rule[{idx}] uses wildcard requestPrincipals=['*'] without principal/namespace scoping.",
                            RULES,
                        )
                    )

    return findings


def _audit_destination_rule(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "DestinationRule")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    host = str(spec.get("host") or "").strip().lower()
    is_internal = host.endswith(".svc.cluster.local") or host == "*.local" or ("." not in host and bool(host))

    def _check_tls_block(tls: Any, scope: str) -> None:
        if not isinstance(tls, dict):
            return
        mode = str(tls.get("mode") or "").strip().upper()
        skip = as_bool(tls.get("insecureSkipVerify"))
        if mode == "DISABLE":
            findings.append(
                make_finding(
                    "ISTM-004",
                    res,
                    file_path,
                    line,
                    f"DestinationRule {scope} sets tls.mode=DISABLE (plaintext outbound traffic).",
                    RULES,
                )
            )
        elif mode == "SIMPLE" and is_internal:
            findings.append(
                make_finding(
                    "ISTM-004",
                    res,
                    file_path,
                    line,
                    f"DestinationRule {scope} downgrades internal mesh host '{host}' to tls.mode=SIMPLE instead of ISTIO_MUTUAL.",
                    RULES,
                )
            )
        if skip is True:
            findings.append(
                make_finding(
                    "ISTM-004",
                    res,
                    file_path,
                    line,
                    f"DestinationRule {scope} sets tls.insecureSkipVerify=true, disabling server certificate validation.",
                    RULES,
                )
            )
        # ISTM-008: Check TLS protocol/ciphers if defined
        min_proto = str(tls.get("minProtocolVersion") or "").strip().upper()
        if min_proto in _WEAK_TLS_PROTOCOLS:
            findings.append(
                make_finding(
                    "ISTM-008",
                    res,
                    file_path,
                    line,
                    f"DestinationRule {scope} allows legacy minProtocolVersion='{min_proto}'.",
                    RULES,
                )
            )
        for cipher in as_list(tls.get("cipherSuites")):
            if _is_weak_cipher(str(cipher)):
                findings.append(
                    make_finding(
                        "ISTM-008",
                        res,
                        file_path,
                        line,
                        f"DestinationRule {scope} allows weak TLS cipher '{cipher}'.",
                        RULES,
                    )
                )

    tp = spec.get("trafficPolicy") if isinstance(spec.get("trafficPolicy"), dict) else {}
    _check_tls_block(tp.get("tls"), "trafficPolicy")
    for pls in as_list(tp.get("portLevelSettings")):
        if isinstance(pls, dict):
            _check_tls_block(pls.get("tls"), f"portLevelSettings[{pls.get('port')}]")
    for sub in as_list(spec.get("subsets")):
        if isinstance(sub, dict) and isinstance(sub.get("trafficPolicy"), dict):
            _check_tls_block(sub["trafficPolicy"].get("tls"), f"subset[{sub.get('name')}]")

    return findings


def _audit_request_authentication(
    doc: dict[str, Any],
    file_path: str,
    line: int,
    namespaces_with_jwt_authz: set[str],
    has_any_authz: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "RequestAuthentication")
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    ns = str(meta.get("namespace") or "default")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    jwt_rules = as_list(spec.get("jwtRules"))

    if not jwt_rules:
        findings.append(
            make_finding(
                "ISTM-007",
                res,
                file_path,
                line,
                "RequestAuthentication defines empty jwtRules.",
                RULES,
            )
        )
        return findings

    for idx, jr in enumerate(jwt_rules):
        if not isinstance(jr, dict):
            continue
        jwks_uri = str(jr.get("jwksUri") or "").strip()
        jwks_inline = str(jr.get("jwks") or "").strip()
        audiences = as_list(jr.get("audiences"))
        fwd = as_bool(jr.get("forwardOriginalToken"))

        if jwks_uri.lower().startswith("http://"):
            findings.append(
                make_finding(
                    "ISTM-007",
                    res,
                    file_path,
                    line,
                    f"jwtRules[{idx}] uses cleartext http:// jwksUri='{jwks_uri}'.",
                    RULES,
                )
            )
        if not jwks_uri and not jwks_inline:
            findings.append(
                make_finding(
                    "ISTM-007",
                    res,
                    file_path,
                    line,
                    f"jwtRules[{idx}] defines neither jwksUri nor inline jwks.",
                    RULES,
                )
            )
        if not audiences:
            findings.append(
                make_finding(
                    "ISTM-007",
                    res,
                    file_path,
                    line,
                    f"jwtRules[{idx}] omits 'audiences', allowing cross-service JWT replay.",
                    RULES,
                )
            )
        if (fwd is True or has_any_authz) and ns not in namespaces_with_jwt_authz and "istio-system" not in namespaces_with_jwt_authz:
            findings.append(
                make_finding(
                    "ISTM-007",
                    res,
                    file_path,
                    line,
                    f"RequestAuthentication in namespace '{ns}' lacks a paired AuthorizationPolicy enforcing requestPrincipals.",
                    RULES,
                )
            )

    return findings


def _audit_istio_gateway(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    """Audit networking.istio.io Gateway TLS protocol/ciphers (ISTM-008)."""
    findings: list[Finding] = []
    api = str(doc.get("apiVersion") or "")
    if "networking.istio.io" not in api:
        return findings
    res = resource_label(doc, "IstioGateway")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    for srv in as_list(spec.get("servers")):
        if not isinstance(srv, dict):
            continue
        tls = srv.get("tls")
        if not isinstance(tls, dict):
            continue
        min_proto = str(tls.get("minProtocolVersion") or "").strip().upper()
        if min_proto in _WEAK_TLS_PROTOCOLS:
            findings.append(
                make_finding(
                    "ISTM-008",
                    res,
                    file_path,
                    line,
                    f"Istio Gateway server allows weak TLS minProtocolVersion='{min_proto}'.",
                    RULES,
                )
            )
        for cipher in as_list(tls.get("cipherSuites")):
            if _is_weak_cipher(str(cipher)):
                findings.append(
                    make_finding(
                        "ISTM-008",
                        res,
                        file_path,
                        line,
                        f"Istio Gateway server allows weak TLS cipher '{cipher}'.",
                        RULES,
                    )
                )
    return findings


def _audit_service_entry(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "ServiceEntry")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    hosts = [str(h).strip().lower() for h in as_list(spec.get("hosts"))]
    for h in hosts:
        if h in _BROAD_TLD_WILDCARDS or h.startswith("*.") and h.count(".") <= 1:
            findings.append(
                make_finding(
                    "ISTM-010",
                    res,
                    file_path,
                    line,
                    f"ServiceEntry permits overly broad external egress host='{h}'.",
                    RULES,
                )
            )
    addrs = [str(a).strip() for a in as_list(spec.get("addresses"))]
    if any(a in ("0.0.0.0/0", "::/0") for a in addrs):
        findings.append(
            make_finding(
                "ISTM-010",
                res,
                file_path,
                line,
                f"ServiceEntry permits unrestricted external egress addresses={addrs}.",
                RULES,
            )
        )
    return findings


def _audit_sidecar_resource(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "Sidecar")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    egress_list = as_list(spec.get("egress"))
    if not egress_list:
        findings.append(
            make_finding(
                "ISTM-012",
                res,
                file_path,
                line,
                "Sidecar resource defines empty spec.egress, leaving XDS export scoping unconfigured.",
                RULES,
            )
        )
        return findings

    for eg in egress_list:
        if not isinstance(eg, dict):
            continue
        hosts = [str(h).strip() for h in as_list(eg.get("hosts"))]
        if any(h in ("*/*", "*") for h in hosts):
            findings.append(
                make_finding(
                    "ISTM-012",
                    res,
                    file_path,
                    line,
                    f"Sidecar egress.hosts={hosts} exports full-mesh secrets and XDS config across all namespaces.",
                    RULES,
                )
            )
    return findings


def _audit_envoy_filter(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "EnvoyFilter")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    patches = as_list(spec.get("configPatches"))

    for idx, cp in enumerate(patches):
        if not isinstance(cp, dict):
            continue
        match = cp.get("match") if isinstance(cp.get("match"), dict) else {}
        patch = cp.get("patch") if isinstance(cp.get("patch"), dict) else {}
        op = str(patch.get("operation") or "").strip().upper()
        val = patch.get("value")
        val_str = json.dumps(val, sort_keys=True) if isinstance(val, (dict, list)) else str(val or "")
        val_low = val_str.lower()
        match_low = json.dumps(match, sort_keys=True).lower()

        if "envoy.filters.http.lua" in val_low or "inlinecode" in val_low:
            findings.append(
                make_finding(
                    "ISTM-013",
                    res,
                    file_path,
                    line,
                    f"EnvoyFilter configPatches[{idx}] injects unreviewed inline Lua code.",
                    RULES,
                )
            )
        elif "envoy.filters.http.wasm" in val_low or "wasm" in val_low:
            if "httpuri" in val_low and "sha256" not in val_low:
                findings.append(
                    make_finding(
                        "ISTM-013",
                        res,
                        file_path,
                        line,
                        f"EnvoyFilter configPatches[{idx}] loads remote Wasm without SHA-256 digest pinning.",
                        RULES,
                    )
                )

        if op == "REMOVE" and any(sf in match_low for sf in _SECURITY_FILTER_NAMES):
            findings.append(
                make_finding(
                    "ISTM-013",
                    res,
                    file_path,
                    line,
                    f"EnvoyFilter configPatches[{idx}] uses operation=REMOVE to strip security filter.",
                    RULES,
                )
            )

        if any(
            tok in val_low
            for tok in ("skip_validation", "allow_all", "allow_missing_or_failed", "bypass_jwt", "allow_missing\": true")
        ):
            findings.append(
                make_finding(
                    "ISTM-013",
                    res,
                    file_path,
                    line,
                    f"EnvoyFilter configPatches[{idx}] weakens or bypasses Envoy security validation.",
                    RULES,
                )
            )
    return findings


def _audit_telemetry(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    res = resource_label(doc, "Telemetry")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}

    for al in as_list(spec.get("accessLogging")):
        if isinstance(al, dict) and as_bool(al.get("disabled")) is True:
            findings.append(
                make_finding(
                    "ISTM-014",
                    res,
                    file_path,
                    line,
                    "Mesh Telemetry explicitly sets accessLogging.disabled=true.",
                    RULES,
                )
            )
    for tr in as_list(spec.get("tracing")):
        if not isinstance(tr, dict):
            continue
        if as_bool(tr.get("disableSpanReporting")) is True:
            findings.append(
                make_finding(
                    "ISTM-014",
                    res,
                    file_path,
                    line,
                    "Mesh Telemetry disables distributed tracing (disableSpanReporting=true).",
                    RULES,
                )
            )
        elif "randomSamplingPercentage" in tr:
            try:
                pct = float(tr["randomSamplingPercentage"])
                if pct <= 0.0:
                    findings.append(
                        make_finding(
                            "ISTM-014",
                            res,
                            file_path,
                            line,
                            f"Mesh Telemetry sets tracing randomSamplingPercentage={pct}.",
                            RULES,
                        )
                    )
            except (TypeError, ValueError):
                pass
    return findings


def _audit_mesh_config(
    mesh_cfg: dict[str, Any],
    res: str,
    file_path: str,
    line: int,
    values: dict[str, Any] | None = None,
    components: dict[str, Any] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    values = values or {}
    components = components or {}

    # ISTM-008: MeshConfig TLS defaults
    mesh_tls = mesh_cfg.get("meshMTLS") if isinstance(mesh_cfg.get("meshMTLS"), dict) else {}
    tls_defaults = mesh_cfg.get("tlsDefaults") if isinstance(mesh_cfg.get("tlsDefaults"), dict) else {}
    for label, block in (("meshMTLS", mesh_tls), ("tlsDefaults", tls_defaults)):
        min_p = str(block.get("minProtocolVersion") or "").strip().upper()
        if min_p in _WEAK_TLS_PROTOCOLS:
            findings.append(
                make_finding(
                    "ISTM-008",
                    res,
                    file_path,
                    line,
                    f"MeshConfig {label}.minProtocolVersion='{min_p}' permits legacy TLS.",
                    RULES,
                )
            )
        for cipher in as_list(block.get("cipherSuites")):
            if _is_weak_cipher(str(cipher)):
                findings.append(
                    make_finding(
                        "ISTM-008",
                        res,
                        file_path,
                        line,
                        f"MeshConfig {label} permits weak TLS cipher '{cipher}'.",
                        RULES,
                    )
                )

    # ISTM-009: Workload SVID cert TTL & external CA integration
    pilot_env = {}
    if isinstance(values.get("pilot"), dict) and isinstance(values["pilot"].get("env"), dict):
        pilot_env.update(values["pilot"]["env"])
    if isinstance(components.get("pilot"), dict):
        k8s_p = components["pilot"].get("k8s") if isinstance(components["pilot"].get("k8s"), dict) else {}
        for e in as_list(k8s_p.get("env")):
            if isinstance(e, dict) and e.get("name"):
                pilot_env[str(e["name"])] = e.get("value")

    for ttl_key in ("WORKLOAD_CERT_TTL", "DEFAULT_WORKLOAD_CERT_TTL", "MAX_WORKLOAD_CERT_TTL"):
        raw_ttl = pilot_env.get(ttl_key) or mesh_cfg.get(ttl_key)
        if raw_ttl is not None:
            hrs = _parse_duration_hours(raw_ttl)
            if hrs is not None and hrs > 24.0:
                findings.append(
                    make_finding(
                        "ISTM-009",
                        res,
                        file_path,
                        line,
                        f"{ttl_key}='{raw_ttl}' ({hrs:.1f}h) exceeds 24h short-lived SVID maximum.",
                        RULES,
                    )
                )

    cert_provider = str(pilot_env.get("PILOT_CERT_PROVIDER") or mesh_cfg.get("certProvider") or "").strip().lower()
    if cert_provider in ("self-signed", "istiod-self-signed") or as_bool(mesh_cfg.get("selfSignedCA")) is True:
        findings.append(
            make_finding(
                "ISTM-009",
                res,
                file_path,
                line,
                f"Istio CA relies on self-signed provider ('{cert_provider or 'selfSignedCA=true'}') instead of SPIRE/cert-manager.",
                RULES,
            )
        )
    if as_bool(mesh_cfg.get("externalCA")) is False:
        findings.append(
            make_finding(
                "ISTM-009",
                res,
                file_path,
                line,
                "MeshConfig disables external CA integration (externalCA=false).",
                RULES,
            )
        )

    # ISTM-010: outboundTrafficPolicy.mode: ALLOW_ANY
    otp = mesh_cfg.get("outboundTrafficPolicy") if isinstance(mesh_cfg.get("outboundTrafficPolicy"), dict) else {}
    if str(otp.get("mode") or "").strip().upper() == "ALLOW_ANY":
        findings.append(
            make_finding(
                "ISTM-010",
                res,
                file_path,
                line,
                "meshConfig.outboundTrafficPolicy.mode='ALLOW_ANY' allows unrestricted external egress.",
                RULES,
            )
        )

    # ISTM-011: istio-cni disabled or global.proxy.privileged=true
    cni_comp = components.get("cni") if isinstance(components.get("cni"), dict) else {}
    cni_val = values.get("cni") if isinstance(values.get("cni"), dict) else {}
    istio_cni = values.get("istio_cni") if isinstance(values.get("istio_cni"), dict) else {}
    if (
        as_bool(cni_comp.get("enabled")) is False
        or as_bool(cni_val.get("enabled")) is False
        or as_bool(istio_cni.get("enabled")) is False
    ):
        findings.append(
            make_finding(
                "ISTM-011",
                res,
                file_path,
                line,
                "istio-cni is disabled, forcing workloads to run privileged istio-init containers (CAP_NET_ADMIN).",
                RULES,
            )
        )
    gproxy = (
        values.get("global", {}).get("proxy", {})
        if isinstance(values.get("global"), dict) and isinstance(values["global"].get("proxy"), dict)
        else {}
    )
    if as_bool(gproxy.get("privileged")) is True:
        findings.append(
            make_finding(
                "ISTM-011",
                res,
                file_path,
                line,
                "values.global.proxy.privileged=true grants privileged root execution to every Envoy sidecar.",
                RULES,
            )
        )

    # ISTM-012: defaultExportTo: ["*"]
    export_to = as_list(mesh_cfg.get("defaultServiceExportTo") or mesh_cfg.get("exportTo"))
    if any(str(x).strip() == "*" for x in export_to):
        findings.append(
            make_finding(
                "ISTM-012",
                res,
                file_path,
                line,
                f"MeshConfig sets wildcard defaultServiceExportTo={export_to} instead of namespace-scoped '.'.",
                RULES,
            )
        )

    # ISTM-014: accessLogFile blank or enableTracing=false
    if "accessLogFile" in mesh_cfg and str(mesh_cfg.get("accessLogFile") or "").strip() == "":
        findings.append(
            make_finding(
                "ISTM-014",
                res,
                file_path,
                line,
                "MeshConfig sets accessLogFile='' (access logging disabled).",
                RULES,
            )
        )
    if as_bool(mesh_cfg.get("enableTracing")) is False:
        findings.append(
            make_finding(
                "ISTM-014",
                res,
                file_path,
                line,
                "MeshConfig sets enableTracing=false.",
                RULES,
            )
        )

    # ISTM-015: Cross-cluster multi-mesh trust domain misconfiguration
    aliases = [str(a).strip() for a in as_list(mesh_cfg.get("trustDomainAliases"))]
    if any("*" in a or a == "" for a in aliases):
        findings.append(
            make_finding(
                "ISTM-015",
                res,
                file_path,
                line,
                f"MeshConfig trustDomainAliases={aliases} contains wildcard or blank trust domain alias.",
                RULES,
            )
        )

    multi_cluster = (
        values.get("global", {}).get("multiCluster", {})
        if isinstance(values.get("global"), dict) and isinstance(values["global"].get("multiCluster"), dict)
        else {}
    )
    trust_domain = str(mesh_cfg.get("trustDomain") or "").strip()
    if multi_cluster.get("clusterName") and trust_domain == "cluster.local" and not mesh_cfg.get("spiffeFederation"):
        findings.append(
            make_finding(
                "ISTM-015",
                res,
                file_path,
                line,
                "Multi-cluster mesh uses default trustDomain='cluster.local' without distinct SPIFFE trust domain or federation.",
                RULES,
            )
        )
    if as_bool(mesh_cfg.get("sharedRootCA")) is True and not mesh_cfg.get("spiffeFederation"):
        findings.append(
            make_finding(
                "ISTM-015",
                res,
                file_path,
                line,
                "Cross-cluster sharedRootCA=true configured without SPIFFE federation trust-domain allowlist.",
                RULES,
            )
        )

    return findings


def _audit_workload_spec(doc: dict[str, Any], file_path: str, line: int) -> list[Finding]:
    """Audit Deployment/DaemonSet/StatefulSet/Pod for ISTM-006 (ztunnel/bypass), ISTM-009 (istiod TTL), ISTM-011 (privileged init/sidecar)."""
    findings: list[Finding] = []
    res = resource_label(doc, str(doc.get("kind") or "Workload"))
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    name_low = str(meta.get("name") or "").lower()
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}

    pod_meta = meta
    pod_spec = spec
    if isinstance(spec.get("template"), dict):
        tpl = spec["template"]
        if isinstance(tpl.get("metadata"), dict):
            pod_meta = tpl["metadata"]
        if isinstance(tpl.get("spec"), dict):
            pod_spec = tpl["spec"]

    # Check Pod annotations for Ambient/Sidecar bypass (ISTM-006)
    annotations = pod_meta.get("annotations") if isinstance(pod_meta.get("annotations"), dict) else {}
    if str(annotations.get("ambient.istio.io/redirection") or "").strip().lower() == "disabled":
        findings.append(
            make_finding(
                "ISTM-006",
                res,
                file_path,
                line,
                "Pod annotation ambient.istio.io/redirection='disabled' bypasses ztunnel HBONE mTLS.",
                RULES,
            )
        )
    for ann_key in (
        "traffic.sidecar.istio.io/excludeOutboundPorts",
        "traffic.sidecar.istio.io/excludeInboundPorts",
    ):
        raw_ports = str(annotations.get(ann_key) or "").strip()
        if raw_ports:
            port_list = [p.strip() for p in raw_ports.split(",") if p.strip()]
            bad_ports = [p for p in port_list if p in _SENSITIVE_BYPASS_PORTS]
            if bad_ports:
                findings.append(
                    make_finding(
                        "ISTM-006",
                        res,
                        file_path,
                        line,
                        f"Annotation {ann_key}='{raw_ports}' bypasses mesh mTLS on sensitive ports {bad_ports}.",
                        RULES,
                    )
                )
    if str(annotations.get("traffic.sidecar.istio.io/excludeOutboundIPRanges") or "").strip() in ("0.0.0.0/0", "::/0", "*"):
        findings.append(
            make_finding(
                "ISTM-006",
                res,
                file_path,
                line,
                "Annotation traffic.sidecar.istio.io/excludeOutboundIPRanges='0.0.0.0/0' bypasses all mesh outbound mTLS.",
                RULES,
            )
        )

    containers = as_list(pod_spec.get("containers"))
    init_containers = as_list(pod_spec.get("initContainers"))

    for c in containers + init_containers:
        if not isinstance(c, dict):
            continue
        cname = str(c.get("name") or "").lower()
        env_map: dict[str, Any] = {}
        for e in as_list(c.get("env")):
            if isinstance(e, dict) and e.get("name"):
                env_map[str(e["name"])] = e.get("value")

        # ISTM-006: ztunnel HBONE downgrade / plaintext fallback
        if "ztunnel" in name_low or "ztunnel" in cname:
            if as_bool(env_map.get("ENABLE_HBONE")) is False or as_bool(env_map.get("HBONE_ENABLED")) is False:
                findings.append(
                    make_finding(
                        "ISTM-006",
                        res,
                        file_path,
                        line,
                        f"ztunnel container '{cname}' disables HBONE mTLS encapsulation.",
                        RULES,
                    )
                )
            if as_bool(env_map.get("ALLOW_PLAINTEXT_FALLBACK")) is True or str(env_map.get("PROTOCOL") or "").upper() in ("PROXY", "PLAINTEXT"):
                findings.append(
                    make_finding(
                        "ISTM-006",
                        res,
                        file_path,
                        line,
                        f"ztunnel container '{cname}' allows cleartext/PROXY fallback.",
                        RULES,
                    )
                )

        # ISTM-009: istiod / pilot cert TTL
        if "istiod" in name_low or "pilot" in cname or "discovery" in cname:
            for ttl_key in ("WORKLOAD_CERT_TTL", "DEFAULT_WORKLOAD_CERT_TTL", "MAX_WORKLOAD_CERT_TTL"):
                if ttl_key in env_map:
                    hrs = _parse_duration_hours(env_map[ttl_key])
                    if hrs is not None and hrs > 24.0:
                        findings.append(
                            make_finding(
                                "ISTM-009",
                                res,
                                file_path,
                                line,
                                f"istiod env {ttl_key}='{env_map[ttl_key]}' ({hrs:.1f}h) exceeds 24h SVID lifetime limit.",
                                RULES,
                            )
                        )

        # ISTM-011: privileged istio-init / istio-proxy sidecar
        if cname in ("istio-init", "istio-proxy", "istio-validation") or "istio-init" in cname:
            sc = c.get("securityContext") if isinstance(c.get("securityContext"), dict) else {}
            caps = sc.get("capabilities") if isinstance(sc.get("capabilities"), dict) else {}
            added_caps = {str(x).upper() for x in as_list(caps.get("add"))}
            if as_bool(sc.get("privileged")) is True or bool(added_caps & {"NET_ADMIN", "NET_RAW", "ALL"}):
                findings.append(
                    make_finding(
                        "ISTM-011",
                        res,
                        file_path,
                        line,
                        f"Container '{cname}' runs privileged or requests NET_ADMIN/NET_RAW ({sorted(added_caps)}) instead of istio-cni.",
                        RULES,
                    )
                )
            elif sc.get("runAsUser") == 0:
                findings.append(
                    make_finding(
                        "ISTM-011",
                        res,
                        file_path,
                        line,
                        f"Container '{cname}' runs as UID 0 (root) instead of non-root istio-cni profile.",
                        RULES,
                    )
                )

    return findings


def audit_documents(docs: list[ParsedDocument]) -> list[Finding]:
    """Run all 15 Pillar II rules (ISTM-001..ISTM-015) over parsed documents."""
    findings: list[Finding] = []

    # Pre-pass to gather cross-resource mesh context
    default_deny_namespaces: set[str] = set()
    has_mesh_default_deny = False
    namespaces_with_jwt_authz: set[str] = set()
    has_any_authz = False
    ambient_namespaces: dict[str, tuple[str, int, bool]] = {}  # ns -> (file, line, has_use_waypoint_label)
    sidecar_injected_namespaces: dict[str, tuple[str, int]] = {}
    waypoint_namespaces: set[str] = set()
    sidecar_namespaces: set[str] = set()
    l7_authz_by_ns: dict[str, tuple[str, str, int]] = {}

    for pdoc in docs:
        data = pdoc.data
        if not isinstance(data, dict):
            continue
        kind = str(data.get("kind") or "")
        meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
        ns = str(meta.get("namespace") or "default")

        if kind == "AuthorizationPolicy":
            has_any_authz = True
            if _is_default_deny_authz(data):
                default_deny_namespaces.add(ns)
                if ns == "istio-system":
                    has_mesh_default_deny = True
            # Check if this AuthorizationPolicy enforces non-wildcard requestPrincipals
            spec = data.get("spec") if isinstance(data.get("spec"), dict) else {}
            for rule in as_list(spec.get("rules")):
                if not isinstance(rule, dict):
                    continue
                for fitem in as_list(rule.get("from")):
                    src = fitem.get("source") if isinstance(fitem, dict) and isinstance(fitem.get("source"), dict) else {}
                    rps = [str(x).strip() for x in as_list(src.get("requestPrincipals"))]
                    if any(rp and rp != "*" for rp in rps):
                        namespaces_with_jwt_authz.add(ns)
            if _is_l7_authz_policy(data) and ns not in l7_authz_by_ns:
                l7_authz_by_ns[ns] = (resource_label(data, "AuthorizationPolicy"), pdoc.file_path, pdoc.start_line)

        elif kind == "Gateway":
            spec = data.get("spec") if isinstance(data.get("spec"), dict) else {}
            if str(spec.get("gatewayClassName") or "").strip().lower() == "istio-waypoint":
                waypoint_namespaces.add(ns)

        elif kind == "Sidecar":
            sidecar_namespaces.add(ns)

        elif kind == "Namespace":
            ns_name = str(meta.get("name") or "")
            labels = meta.get("labels") if isinstance(meta.get("labels"), dict) else {}
            dp_mode = str(labels.get("istio.io/dataplane-mode") or "").strip().lower()
            use_wp = bool(labels.get("istio.io/use-waypoint"))
            inj = str(labels.get("istio-injection") or "").strip().lower()
            if dp_mode == "ambient":
                ambient_namespaces[ns_name] = (pdoc.file_path, pdoc.start_line, use_wp)
            elif dp_mode == "none" or (use_wp and dp_mode != "ambient"):
                findings.append(
                    make_finding(
                        "ISTM-005",
                        f"Namespace/{ns_name}",
                        pdoc.file_path,
                        pdoc.start_line,
                        f"Namespace '{ns_name}' lacks istio.io/dataplane-mode: ambient (found '{dp_mode or 'unset'}').",
                        RULES,
                    )
                )
            if inj == "enabled":
                sidecar_injected_namespaces[ns_name] = (pdoc.file_path, pdoc.start_line)

    # Main rule pass
    for pdoc in docs:
        data = pdoc.data
        if not isinstance(data, dict):
            continue
        kind = str(data.get("kind") or "")
        fp = pdoc.file_path
        ln = pdoc.start_line
        meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}

        if kind == "PeerAuthentication":
            findings.extend(_audit_peer_authentication(data, fp, ln))
        elif kind == "AuthorizationPolicy":
            findings.extend(_audit_authorization_policy(data, fp, ln))
        elif kind == "DestinationRule":
            findings.extend(_audit_destination_rule(data, fp, ln))
        elif kind == "RequestAuthentication":
            findings.extend(_audit_request_authentication(data, fp, ln, namespaces_with_jwt_authz, has_any_authz))
        elif kind == "Gateway":
            findings.extend(_audit_istio_gateway(data, fp, ln))
        elif kind == "ServiceEntry":
            findings.extend(_audit_service_entry(data, fp, ln))
        elif kind == "Sidecar":
            findings.extend(_audit_sidecar_resource(data, fp, ln))
        elif kind == "EnvoyFilter":
            findings.extend(_audit_envoy_filter(data, fp, ln))
        elif kind == "Telemetry":
            findings.extend(_audit_telemetry(data, fp, ln))
        elif kind == "IstioOperator":
            spec = data.get("spec") if isinstance(data.get("spec"), dict) else {}
            mesh_cfg = spec.get("meshConfig") if isinstance(spec.get("meshConfig"), dict) else {}
            values = spec.get("values") if isinstance(spec.get("values"), dict) else {}
            components = spec.get("components") if isinstance(spec.get("components"), dict) else {}
            findings.extend(
                _audit_mesh_config(mesh_cfg, resource_label(data, "IstioOperator"), fp, ln, values, components)
            )
        elif kind == "ConfigMap":
            cm_name = str(meta.get("name") or "").lower()
            cm_data = data.get("data") if isinstance(data.get("data"), dict) else {}
            if "istio" in cm_name and isinstance(cm_data.get("mesh"), str):
                subdocs = parse_yaml_documents(cm_data["mesh"], file_path=fp)
                if subdocs and isinstance(subdocs[0].data, dict):
                    findings.extend(
                        _audit_mesh_config(subdocs[0].data, resource_label(data, "ConfigMap"), fp, ln)
                    )
            elif "ztunnel" in cm_name:
                if as_bool(cm_data.get("ENABLE_HBONE")) is False or str(cm_data.get("mode") or "").upper() == "PLAINTEXT":
                    findings.append(
                        make_finding(
                            "ISTM-006",
                            resource_label(data, "ConfigMap"),
                            fp,
                            ln,
                            "ztunnel ConfigMap disables HBONE or allows PLAINTEXT overlay.",
                            RULES,
                        )
                    )
        elif kind in ("Deployment", "DaemonSet", "StatefulSet", "Pod"):
            findings.extend(_audit_workload_spec(data, fp, ln))

    # Cross-doc ISTM-002: Mesh-enrolled namespaces missing default-deny AuthorizationPolicy
    if not has_mesh_default_deny:
        enrolled = {ns: (fp, ln) for ns, (fp, ln, _) in ambient_namespaces.items()}
        enrolled.update(sidecar_injected_namespaces)
        for ns_name, (fp, ln) in enrolled.items():
            if ns_name not in default_deny_namespaces:
                findings.append(
                    make_finding(
                        "ISTM-002",
                        f"Namespace/{ns_name}",
                        fp,
                        ln,
                        f"Mesh-enrolled namespace '{ns_name}' has no default-deny AuthorizationPolicy (spec: {{}}).",
                        RULES,
                    )
                )

    # Cross-doc ISTM-005: Ambient namespace with L7 AuthorizationPolicy missing Waypoint proxy
    for ns_name, (fp, ln, has_use_wp) in ambient_namespaces.items():
        if ns_name in l7_authz_by_ns and not has_use_wp and ns_name not in waypoint_namespaces:
            authz_res, afp, aln = l7_authz_by_ns[ns_name]
            findings.append(
                make_finding(
                    "ISTM-005",
                    f"Namespace/{ns_name}",
                    afp,
                    aln,
                    f"Ambient namespace '{ns_name}' defines L7 policy '{authz_res}' without an istio-waypoint Gateway or istio.io/use-waypoint label.",
                    RULES,
                )
            )

    # Cross-doc ISTM-012: Sidecar-injected namespace missing Sidecar egress scoping resource (when Sidecar or multi-doc mesh exists)
    if sidecar_injected_namespaces and "istio-system" not in sidecar_namespaces:
        for ns_name, (fp, ln) in sidecar_injected_namespaces.items():
            if ns_name not in sidecar_namespaces and (has_any_authz or bool(sidecar_namespaces)):
                findings.append(
                    make_finding(
                        "ISTM-012",
                        f"Namespace/{ns_name}",
                        fp,
                        ln,
                        f"Sidecar-injected namespace '{ns_name}' lacks a Sidecar egress-scoping resource.",
                        RULES,
                    )
                )

    return findings


def audit_target(target: Path) -> list[Finding]:
    """Scan a file or directory and return all Pillar II (ISTM-001..ISTM-015) findings."""
    all_docs: list[ParsedDocument] = []
    for path in collect_manifest_files(target):
        all_docs.extend(parse_manifest_file(path))
    return audit_documents(all_docs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar II: Istio Ambient/Sidecar mTLS & Service Mesh Auditor (ISTM-001..ISTM-015)"
    )
    parser.add_argument("--target", required=True, help="File or directory of Istio mesh manifests")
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
