"""Domain 4: Edge WAF, Zero Trust Network Access & API Shield Auditor.

Evaluates rules ENT-EDGE-001 through ENT-EDGE-010 covering TLS Full(Strict) /
TLS 1.3 minimum, HSTS Preload, WAF Managed OWASP Core Rule Set, Edge Rate
Limiting, Outbound Tunnel Origin Cloaking, Zero Trust Access IdP/mTLS JWT
verification, DNSSEC & CAA records, API Shield OpenAPI Schema Validation,
Service Mesh mTLS Strict mode, and Edge Telemetry PII Scrubbing.

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import sys
from typing import Any, Dict, List, Sequence, Tuple

from core_engine import (
    DomainAuditResult,
    Finding,
    RuleSpec,
    extract_section,
    make_finding,
    run_domain_cli,
    summarize_domain,
)

DOMAIN_NAME = "edge_waf_zerotrust"

EDGE_RULES: Tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="ENT-EDGE-001",
        domain=DOMAIN_NAME,
        title="Edge TLS Not Full(Strict) or Permits Legacy TLS 1.0–1.2",
        severity="CRITICAL",
        description=(
            "Edge termination using Flexible/Off SSL or permitting TLS 1.0–1.2 "
            "exposes origin transit to downgrade and MitM interception."
        ),
        remediation=(
            "Enforce SSL/TLS mode 'full_strict' with authenticated origin certificates "
            "and set Minimum TLS Version to 1.3 across all edge zones."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.7",),
            "ISO_27001_2022": ("A.8.24",),
            "HIPAA": ("164.312(e)(2)(ii)",),
            "PCI_DSS_4_0": ("4.2.1",),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-327",
        tool_ref="tool_248",
    ),
    RuleSpec(
        rule_id="ENT-EDGE-002",
        domain=DOMAIN_NAME,
        title="Missing HSTS Preload Header or Sub-Year max-age",
        severity="MEDIUM",
        description=(
            "Public HTTPS domains without HSTS preload, includeSubDomains, and "
            "max-age >= 31536000 remain vulnerable to SSL-stripping on first contact."
        ),
        remediation=(
            "Emit Strict-Transport-Security: max-age=31536000; includeSubDomains; preload "
            "at the global edge."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.7",),
            "ISO_27001_2022": ("A.8.20",),
            "HIPAA": ("164.312(e)(1)",),
            "PCI_DSS_4_0": ("4.2.1",),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-523",
        tool_ref="tool_248",
    ),
    RuleSpec(
        rule_id="ENT-EDGE-003",
        domain=DOMAIN_NAME,
        title="WAF Managed OWASP Core Rule Set Disabled or Log-Only",
        severity="CRITICAL",
        description=(
            "Running Edge WAF without Managed OWASP rules in blocking mode leaves "
            "SQLi, XSS, RCE, and SSRF attack paths exposed to automated exploitation."
        ),
        remediation=(
            "Enable Edge WAF Managed OWASP Core Rule Set in 'block' mode with tuned "
            "paranoia level >= 2 and continuous false-positive telemetry review."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.6",),
            "ISO_27001_2022": ("A.8.20", "A.8.26"),
            "HIPAA": ("164.312(e)(1)",),
            "PCI_DSS_4_0": ("6.4.1", "6.4.2"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-693",
        tool_ref="tool_248",
    ),
    RuleSpec(
        rule_id="ENT-EDGE-004",
        domain=DOMAIN_NAME,
        title="Missing Edge Rate Limiting on Authentication and API Routes",
        severity="HIGH",
        description=(
            "Unthrottled authentication and public API routes invite credential "
            "stuffing, token enumeration, and Layer 7 resource exhaustion."
        ),
        remediation=(
            "Deploy adaptive Edge Rate Limiting rules covering /auth, /oauth, and "
            "critical API endpoints with JA4 fingerprint and ASN-aware mitigations."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.6", "A1.1"),
            "ISO_27001_2022": ("A.8.6", "A.8.20"),
            "HIPAA": ("164.308(a)(5)(ii)(C)",),
            "PCI_DSS_4_0": ("6.4.2", "8.3.4"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-770",
        tool_ref="tool_248",
    ),
    RuleSpec(
        rule_id="ENT-EDGE-005",
        domain=DOMAIN_NAME,
        title="Direct Origin IP Exposed Without Outbound Tunnel Cloaking",
        severity="CRITICAL",
        description=(
            "Origins listening on public IPs allow attackers to bypass Edge WAF, "
            "Rate Limiting, and Zero Trust policies entirely via direct-to-origin scans."
        ),
        remediation=(
            "Remove public ingress security group rules and connect origins exclusively "
            "via authenticated Outbound Edge Tunnels (Zero-Ingress Origin Cloaking)."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.6",),
            "ISO_27001_2022": ("A.8.20", "A.8.22"),
            "HIPAA": ("164.312(e)(1)",),
            "PCI_DSS_4_0": ("1.2.1", "1.3.1"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-284",
        tool_ref="tool_248",
    ),
    RuleSpec(
        rule_id="ENT-EDGE-006",
        domain=DOMAIN_NAME,
        title="Zero Trust Access Missing IdP SSO or mTLS JWT Verification",
        severity="CRITICAL",
        description=(
            "Internal admin portals and APIs behind Zero Trust Access must enforce "
            "hardware-backed IdP SSO and cryptographic JWT/mTLS validation at origin."
        ),
        remediation=(
            "Bind every internal application to Zero Trust Access with IdP MFA, device "
            "posture checks, and mandatory origin JWT signature/audience verification."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.1", "CC6.6"),
            "ISO_27001_2022": ("A.8.5", "A.8.20"),
            "HIPAA": ("164.312(d)",),
            "PCI_DSS_4_0": ("8.3.1", "8.4.2"),
            "EU_AI_Act": ("Art.14", "Art.15"),
        },
        cwe="CWE-287",
        tool_ref="tool_248",
    ),
    RuleSpec(
        rule_id="ENT-EDGE-007",
        domain=DOMAIN_NAME,
        title="DNSSEC Signing or Strict CAA Record Missing",
        severity="MEDIUM",
        description=(
            "Zones without DNSSEC and CAA records are exposed to DNS cache poisoning "
            "and unauthorized TLS certificate issuance by rogue CAs."
        ),
        remediation=(
            "Enable DNSSEC with DS record delegation at the registrar and publish "
            "strict CAA issue/issuewild/iodef DNS records."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.6", "CC6.7"),
            "ISO_27001_2022": ("A.8.20", "A.8.24"),
            "HIPAA": ("164.312(e)(1)",),
            "PCI_DSS_4_0": ("4.2.1",),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-295",
        tool_ref="tool_248",
    ),
    RuleSpec(
        rule_id="ENT-EDGE-008",
        domain=DOMAIN_NAME,
        title="API Shield OpenAPI Schema Validation Disabled",
        severity="HIGH",
        description=(
            "Without positive-model OpenAPI Schema Validation at the edge, shadow "
            "endpoints and malformed JSON payloads bypass negative WAF signatures."
        ),
        remediation=(
            "Upload authoritative OpenAPI 3.1 schemas to Edge API Shield and enforce "
            "'block' action on schema violations and undocumented routes."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.6", "CC8.1"),
            "ISO_27001_2022": ("A.8.26",),
            "HIPAA": ("164.312(c)(1)",),
            "PCI_DSS_4_0": ("6.4.2", "6.5.1"),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-20",
        tool_ref="tool_248",
    ),
    RuleSpec(
        rule_id="ENT-EDGE-009",
        domain=DOMAIN_NAME,
        title="Service Mesh mTLS Operating in Permissive Mode",
        severity="HIGH",
        description=(
            "East-west service mesh policies configured as PERMISSIVE allow plaintext "
            "lateral traffic between workloads, defeating zero-trust identity binding."
        ),
        remediation=(
            "Enforce mesh-wide PeerAuthentication mode STRICT with SPIFFE/SPIRE "
            "short-lived X.509 workload identities."
        ),
        frameworks={
            "SOC2_Type_II": ("CC6.7",),
            "ISO_27001_2022": ("A.8.20", "A.8.24"),
            "HIPAA": ("164.312(e)(2)(ii)",),
            "PCI_DSS_4_0": ("4.2.1",),
            "EU_AI_Act": ("Art.15",),
        },
        cwe="CWE-319",
        tool_ref="tool_248",
    ),
    RuleSpec(
        rule_id="ENT-EDGE-010",
        domain=DOMAIN_NAME,
        title="Edge Telemetry Log Shipping Missing PII Redaction Scrubbing",
        severity="HIGH",
        description=(
            "Exporting raw HTTP headers, cookies, Authorization tokens, or query-string "
            "PII to external SIEM/S3 buckets creates secondary compliance breaches."
        ),
        remediation=(
            "Enable edge logpush PII scrubbing to redact Authorization, Cookie, SSN, "
            "PAN, and email patterns prior to SIEM ingestion."
        ),
        frameworks={
            "SOC2_Type_II": ("C1.1", "CC7.2"),
            "ISO_27001_2022": ("A.8.11", "A.8.15"),
            "HIPAA": ("164.514(b)",),
            "PCI_DSS_4_0": ("3.3.1", "10.3.2"),
            "EU_AI_Act": ("Art.10", "Art.12"),
        },
        cwe="CWE-532",
        tool_ref="tool_248",
    ),
)

_RULE_BY_ID: Dict[str, RuleSpec] = {r.rule_id: r for r in EDGE_RULES}


def audit_edge_waf_zerotrust(config: Dict[str, Any], artifact_uri: str = "edge_waf.json") -> DomainAuditResult:
    """Run all 10 Edge WAF, Zero Trust Access & API Shield rules."""
    data = extract_section(config, ("edge_waf_zerotrust", "edge", "waf", "domain4_edge"))
    findings: List[Finding] = []

    # ENT-EDGE-001: TLS Full(Strict) + TLS 1.3
    tls = data.get("tls", {})
    if isinstance(tls, dict):
        mode = str(tls.get("mode", "")).lower()
        min_ver = str(tls.get("min_version", "1.0")).strip()
        if mode != "full_strict" or min_ver != "1.3":
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-EDGE-001"],
                    resource="edge:tls-config",
                    message=f"Edge TLS mode='{mode or 'unset'}' or min_version='{min_ver}' violates Full(Strict)+TLS 1.3.",
                    artifact_uri=artifact_uri,
                    evidence={"mode": mode, "min_version": min_ver},
                )
            )

    # ENT-EDGE-002: HSTS Preload
    hsts = data.get("hsts", {})
    if isinstance(hsts, dict):
        enabled = bool(hsts.get("enabled", False))
        preload = bool(hsts.get("preload", False))
        include_sub = bool(hsts.get("include_subdomains", False))
        max_age = hsts.get("max_age", 0)
        if not (enabled and preload and include_sub and isinstance(max_age, (int, float)) and max_age >= 31536000):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-EDGE-002"],
                    resource="edge:hsts-policy",
                    message=(
                        f"HSTS Preload non-compliant (enabled={enabled}, preload={preload}, "
                        f"include_subdomains={include_sub}, max_age={max_age})."
                    ),
                    artifact_uri=artifact_uri,
                    evidence={"enabled": enabled, "preload": preload, "include_subdomains": include_sub, "max_age": max_age},
                )
            )

    # ENT-EDGE-003: WAF Managed OWASP blocking
    waf = data.get("waf", {})
    if isinstance(waf, dict):
        owasp_enabled = bool(waf.get("managed_owasp_enabled", False))
        action = str(waf.get("action", "log")).lower()
        if (not owasp_enabled) or action != "block":
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-EDGE-003"],
                    resource="edge:waf-owasp",
                    message=f"Edge WAF Managed OWASP is disabled ({owasp_enabled}) or not blocking (action='{action}').",
                    artifact_uri=artifact_uri,
                    evidence={"managed_owasp_enabled": owasp_enabled, "action": action},
                )
            )

    # ENT-EDGE-004: Edge Rate Limiting
    rl = data.get("rate_limiting", {})
    if isinstance(rl, dict):
        rl_enabled = bool(rl.get("enabled", False))
        auth_covered = bool(rl.get("auth_routes_protected", False))
        api_covered = bool(rl.get("api_routes_protected", False))
        if not (rl_enabled and auth_covered and api_covered):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-EDGE-004"],
                    resource="edge:rate-limiting",
                    message=(
                        f"Edge Rate Limiting incomplete (enabled={rl_enabled}, "
                        f"auth={auth_covered}, api={api_covered})."
                    ),
                    artifact_uri=artifact_uri,
                    evidence={"enabled": rl_enabled, "auth_routes_protected": auth_covered, "api_routes_protected": api_covered},
                )
            )

    # ENT-EDGE-005: Origin IP exposed without Outbound Tunnel Cloaking
    origin = data.get("origin", {})
    if isinstance(origin, dict):
        public_ip = bool(origin.get("public_ip_exposed", True))
        tunnel = bool(origin.get("outbound_tunnel_cloaking", False))
        if public_ip or (not tunnel):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-EDGE-005"],
                    resource="edge:origin-cloaking",
                    message=f"Direct origin IP exposed ({public_ip}) or outbound tunnel cloaking disabled ({tunnel}).",
                    artifact_uri=artifact_uri,
                    evidence={"public_ip_exposed": public_ip, "outbound_tunnel_cloaking": tunnel},
                )
            )

    # ENT-EDGE-006: Zero Trust Access IdP SSO & mTLS JWT
    zta = data.get("zero_trust_access", {})
    if isinstance(zta, dict):
        idp_sso = bool(zta.get("idp_sso_enforced", False))
        jwt_ver = bool(zta.get("origin_jwt_verification", False))
        mtls_dev = bool(zta.get("mtls_or_device_posture", False))
        if not (idp_sso and jwt_ver and mtls_dev):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-EDGE-006"],
                    resource="edge:zero-trust-access",
                    message=(
                        f"Zero Trust Access verification incomplete (idp_sso={idp_sso}, "
                        f"jwt_verification={jwt_ver}, mtls_posture={mtls_dev})."
                    ),
                    artifact_uri=artifact_uri,
                    evidence={"idp_sso_enforced": idp_sso, "origin_jwt_verification": jwt_ver, "mtls_or_device_posture": mtls_dev},
                )
            )

    # ENT-EDGE-007: DNSSEC & CAA
    dns = data.get("dns", {})
    if isinstance(dns, dict):
        dnssec = bool(dns.get("dnssec_enabled", False))
        caa = bool(dns.get("caa_records_present", False))
        if not (dnssec and caa):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-EDGE-007"],
                    resource="edge:dns-integrity",
                    message=f"DNS integrity controls incomplete (dnssec={dnssec}, caa={caa}).",
                    artifact_uri=artifact_uri,
                    evidence={"dnssec_enabled": dnssec, "caa_records_present": caa},
                )
            )

    # ENT-EDGE-008: API Shield Schema Validation
    api_shield = data.get("api_shield", {})
    if isinstance(api_shield, dict):
        schema_val = bool(api_shield.get("schema_validation_enabled", False))
        mode = str(api_shield.get("mode", "log")).lower()
        if (not schema_val) or mode != "block":
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-EDGE-008"],
                    resource="edge:api-shield",
                    message=f"API Shield OpenAPI schema validation disabled ({schema_val}) or mode='{mode}' != 'block'.",
                    artifact_uri=artifact_uri,
                    evidence={"schema_validation_enabled": schema_val, "mode": mode},
                )
            )

    # ENT-EDGE-009: Service Mesh mTLS Strict
    mesh = data.get("service_mesh", {})
    if isinstance(mesh, dict):
        mtls_mode = str(mesh.get("mtls_mode", "PERMISSIVE")).upper()
        if mtls_mode != "STRICT":
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-EDGE-009"],
                    resource="edge:service-mesh-mtls",
                    message=f"Service Mesh mTLS mode is '{mtls_mode}' instead of 'STRICT'.",
                    artifact_uri=artifact_uri,
                    evidence={"mtls_mode": mtls_mode},
                )
            )

    # ENT-EDGE-010: Edge Log Shipping PII Redaction
    logging_cfg = data.get("edge_logging", {})
    if isinstance(logging_cfg, dict):
        pii_scrub = bool(logging_cfg.get("pii_redaction_enabled", False))
        header_scrub = bool(logging_cfg.get("auth_header_scrubbed", False))
        if not (pii_scrub and header_scrub):
            findings.append(
                make_finding(
                    _RULE_BY_ID["ENT-EDGE-010"],
                    resource="edge:logpush-pii-scrub",
                    message=f"Edge log shipping lacks PII redaction ({pii_scrub}) or auth header scrubbing ({header_scrub}).",
                    artifact_uri=artifact_uri,
                    evidence={"pii_redaction_enabled": pii_scrub, "auth_header_scrubbed": header_scrub},
                )
            )

    return summarize_domain(DOMAIN_NAME, EDGE_RULES, findings)


def get_rules() -> Sequence[RuleSpec]:
    return EDGE_RULES


if __name__ == "__main__":
    sys.exit(
        run_domain_cli(
            audit_edge_waf_zerotrust,
            "Domain 4: Edge WAF, Zero Trust & API Shield Auditor (ENT-EDGE-001..010)",
        )
    )
