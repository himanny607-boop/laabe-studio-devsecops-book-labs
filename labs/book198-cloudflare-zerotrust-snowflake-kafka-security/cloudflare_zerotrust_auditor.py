#!/usr/bin/env python3
"""
Cloudflare Zero Trust Edge Security Auditor (LS-112 / CloudflareZeroTrustEdgeGuard Pro / tool_237).

Deterministic, zero-dependency Python 3.11+ static & catalog security auditor
covering 15 Edge Zero Trust rules (CFZT-001 through CFZT-015):
  - CFZT-001: TLS encryption mode Full (Strict) enforcement
  - CFZT-002: Minimum TLS 1.2+ & HSTS preload + Always Use HTTPS
  - CFZT-003: WAF Managed Rulesets (Cloudflare Managed + OWASP Core) active in block mode
  - CFZT-004: Edge Rate-Limiting rule presence, threshold, and mitigation enforcement
  - CFZT-005: Cloudflare Access IdP enforcement, no Everyone-bypass, session TTL bounds
  - CFZT-006: Access JWT (Cf-Access-Jwt-Assertion) JWKS/audience validation & Service Token hygiene
  - CFZT-007: mTLS client certificate enforcement on privileged APIs & Access apps
  - CFZT-008: Cloudflare Tunnel (cloudflared) origin cloaking & TLS verification
  - CFZT-009: Cloudflared replica redundancy, version currency & WARP split-tunnel CIDR scoping
  - CFZT-010: DNSSEC active & restrictive CAA certificate authority records
  - CFZT-011: Cloudflare Workers secret hygiene (no hardcoded/plaintext vars credentials)
  - CFZT-012: Cloudflare R2 bucket public access, CORS wildcard & lifecycle/lock hygiene
  - CFZT-013: API Shield OpenAPI schema validation & shadow API governance
  - CFZT-014: Bot Management / Super Bot Fight Mode & bot-score challenge coverage
  - CFZT-015: Edge Logpush security telemetry & PII field redaction

Supports structured JSON snapshots as well as Terraform HCL (.tf) extracts.
Zero external dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

TOOL_NAME = "CloudflareZeroTrustEdgeGuard Pro"
TOOL_SKU = "LS-112"
TOOL_ID = "tool_237"
TOOL_VERSION = "1.0.0"

SEVERITY_ORDER = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEVERITY_WEIGHTS = {"CRITICAL": 18, "HIGH": 10, "MEDIUM": 5, "LOW": 2}

SENSITIVE_VAR_PATTERNS = re.compile(
    r"(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|"
    r"JWT_KEY|SIGNING_KEY|SNOWFLAKE_|KAFKA_|REDIS_|DB_PASS|AUTH_KEY|CLIENT_SECRET)",
    re.IGNORECASE,
)

HARDCODED_SECRET_VALUE_PATTERNS = re.compile(
    r"(sk_live_[0-9a-zA-Z]{16,}|ghp_[0-9a-zA-Z]{20,}|AKIA[0-9A-Z]{16}|"
    r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,})",
)

MIN_SAFE_CLOUDFLARED_VERSION = (2024, 6, 0)

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "CFZT-001": {
        "id": "CFZT-001",
        "severity": "CRITICAL",
        "title": "TLS Encryption Mode Not Set to Full (Strict)",
        "cwe": "CWE-295",
        "compliance": [
            "SOC2-CC6.7",
            "ISO27001-A.8.24",
            "PCI-DSS-4.0-4.2.1",
            "NIST-SP-800-207-T3",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Set zone TLS/SSL mode to 'strict' (Full Strict) and install a Cloudflare Origin CA "
            "or publicly trusted TLS certificate on every upstream origin server."
        ),
    },
    "CFZT-002": {
        "id": "CFZT-002",
        "severity": "HIGH",
        "title": "Weak Minimum TLS Version, Missing Always-Use-HTTPS, or Weak HSTS",
        "cwe": "CWE-327",
        "compliance": [
            "SOC2-CC6.7",
            "ISO27001-A.8.24",
            "PCI-DSS-4.0-4.2.1",
            "NIST-SP-800-207-T3",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Enforce min_tls_version >= '1.2' (preferably '1.3'), enable always_use_https=true, "
            "and configure HSTS with max_age >= 31536000, include_subdomains=true, and preload=true."
        ),
    },
    "CFZT-003": {
        "id": "CFZT-003",
        "severity": "CRITICAL",
        "title": "WAF Managed Rulesets Missing, Disabled, or Running in Log-Only Mode",
        "cwe": "CWE-693",
        "compliance": [
            "SOC2-CC6.6",
            "ISO27001-A.8.20",
            "PCI-DSS-4.0-6.4.2",
            "NIST-SP-800-207-T6",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Enable both the Cloudflare Managed Ruleset and OWASP Core Ruleset at the zone/account "
            "edge in active 'block' or 'managed_challenge' enforcement mode."
        ),
    },
    "CFZT-004": {
        "id": "CFZT-004",
        "severity": "HIGH",
        "title": "Edge Rate-Limiting Rules Missing, Overly Permissive, or Non-Blocking",
        "cwe": "CWE-770",
        "compliance": [
            "SOC2-CC6.6",
            "ISO27001-A.8.20",
            "PCI-DSS-4.0-6.4.2",
            "NIST-SP-800-207-T5",
        ],
        "remediation": (
            "Configure Cloudflare WAF Rate Limiting rules on authentication, token, and public API "
            "endpoints with threshold <= 600 req/min, mitigation_timeout >= 60s, and action='block' or 'managed_challenge'."
        ),
    },
    "CFZT-005": {
        "id": "CFZT-005",
        "severity": "CRITICAL",
        "title": "Cloudflare Access Application Missing IdP Enforcement, Bypassed, or Excess Session TTL",
        "cwe": "CWE-287",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.5",
            "PCI-DSS-4.0-8.3.1",
            "NIST-SP-800-207-T4",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Require enterprise SSO IdP authentication on every Cloudflare Access application, "
            "remove 'everyone' bypass/allow policies, require MFA/device posture, and bound session_duration <= 24h."
        ),
    },
    "CFZT-006": {
        "id": "CFZT-006",
        "severity": "CRITICAL",
        "title": "Missing Origin Access JWT Verification or Unbounded Service Token Lifecycle",
        "cwe": "CWE-347",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.5",
            "PCI-DSS-4.0-8.6.1",
            "NIST-SP-800-207-T4",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Verify the Cf-Access-Jwt-Assertion header against Cloudflare's JWKS endpoint and application "
            "AUD tag at every origin service, and rotate Service Tokens with duration <= 365 days."
        ),
    },
    "CFZT-007": {
        "id": "CFZT-007",
        "severity": "HIGH",
        "title": "mTLS Client Certificate Authentication Not Enforced on Privileged Endpoints",
        "cwe": "CWE-295",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.24",
            "PCI-DSS-4.0-4.2.1",
            "NIST-SP-800-207-T4",
        ],
        "remediation": (
            "Enable Cloudflare mTLS with a dedicated Private CA and enforce client certificate "
            "verification on admin portals, service-to-service APIs, and Zero Trust Access applications."
        ),
    },
    "CFZT-008": {
        "id": "CFZT-008",
        "severity": "CRITICAL",
        "title": "Cloudflare Tunnel Origin-Cloaking Bypass or Insecure Origin TLS Verification",
        "cwe": "CWE-284",
        "compliance": [
            "SOC2-CC6.6",
            "ISO27001-A.8.20",
            "PCI-DSS-4.0-1.3.1",
            "NIST-SP-800-207-T2",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Eliminate direct public IP exposure (keep DNS records proxied or tunnel-only), block all "
            "non-tunnel inbound origin ports at the host/VPC firewall, disable noTLSVerify, and terminate HTTPS to origins."
        ),
    },
    "CFZT-009": {
        "id": "CFZT-009",
        "severity": "HIGH",
        "title": "Cloudflared Tunnel Redundancy, Version Currency, or Split-Tunnel CIDR Risk",
        "cwe": "CWE-693",
        "compliance": [
            "SOC2-CC7.1",
            "ISO27001-A.8.22",
            "NIST-SP-800-207-T2",
        ],
        "remediation": (
            "Deploy >= 2 HA cloudflared replicas per tunnel running version >= 2024.6.0, "
            "and scope WARP private network routes to specific RFC1918 CIDRs instead of 0.0.0.0/0."
        ),
    },
    "CFZT-010": {
        "id": "CFZT-010",
        "severity": "HIGH",
        "title": "DNSSEC Disabled or Missing Restrictive CAA Records",
        "cwe": "CWE-345",
        "compliance": [
            "SOC2-CC6.6",
            "ISO27001-A.8.20",
            "PCI-DSS-4.0-4.2.1",
            "NIST-SP-800-207-T3",
        ],
        "remediation": (
            "Activate DNSSEC on the Cloudflare zone (and publish the DS record at the registrar) "
            "and publish restrictive CAA 'issue' and 'issuewild' DNS records."
        ),
    },
    "CFZT-011": {
        "id": "CFZT-011",
        "severity": "CRITICAL",
        "title": "Cloudflare Workers Hardcoded Secrets or Plaintext Environment Variable Leakage",
        "cwe": "CWE-798",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.24",
            "PCI-DSS-4.0-3.5.1",
            "NIST-SP-800-207-T4",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Move all API tokens, database/warehouse keys, and signing secrets out of plaintext Worker "
            "vars and source bundles into encrypted Cloudflare Worker Secrets ('secret_text') or Secrets Store."
        ),
    },
    "CFZT-012": {
        "id": "CFZT-012",
        "severity": "CRITICAL",
        "title": "Cloudflare R2 Bucket Public Exposure, Wildcard CORS, or Missing Object Governance",
        "cwe": "CWE-200",
        "compliance": [
            "SOC2-CC6.1",
            "ISO27001-A.8.12",
            "PCI-DSS-4.0-3.5.1",
            "NIST-SP-800-207-T1",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Disable r2.dev public access on sensitive/internal R2 buckets, restrict CORS origins "
            "away from '*' with credentials, and configure lifecycle/retention policies for audit/PII buckets."
        ),
    },
    "CFZT-013": {
        "id": "CFZT-013",
        "severity": "HIGH",
        "title": "API Shield OpenAPI Schema Validation Missing or Shadow Endpoints Unmanaged",
        "cwe": "CWE-20",
        "compliance": [
            "SOC2-CC6.6",
            "ISO27001-A.8.20",
            "PCI-DSS-4.0-6.4.2",
            "NIST-SP-800-207-T6",
        ],
        "remediation": (
            "Upload OpenAPI 3.0 schemas to Cloudflare API Shield, set schema validation mitigation "
            "action to 'block' for sensitive API paths, and reconcile all discovered shadow endpoints."
        ),
    },
    "CFZT-014": {
        "id": "CFZT-014",
        "severity": "MEDIUM",
        "title": "Bot Management Disabled or Automated Credential Stuffing Unmitigated",
        "cwe": "CWE-799",
        "compliance": [
            "SOC2-CC6.6",
            "ISO27001-A.8.20",
            "PCI-DSS-4.0-6.4.2",
            "NIST-SP-800-207-T5",
        ],
        "remediation": (
            "Enable Bot Management or Super Bot Fight Mode, block/challenge 'definitely_automated' "
            "traffic, and attach cf.bot_management.score < 30 rules to login and checkout routes."
        ),
    },
    "CFZT-015": {
        "id": "CFZT-015",
        "severity": "MEDIUM",
        "title": "Edge Security Logpush Telemetry Missing or Unredacted PII Exposure",
        "cwe": "CWE-778",
        "compliance": [
            "SOC2-CC7.2",
            "ISO27001-A.8.15",
            "PCI-DSS-4.0-10.2.1",
            "NIST-SP-800-207-T5",
            "GDPR-Art.32",
        ],
        "remediation": (
            "Enable Cloudflare Logpush for http_requests, firewall_events, and zero_trust datasets "
            "shipping to an immutable SIEM/bucket with sensitive header/cookie PII redaction."
        ),
    },
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    resource: str
    detail: str
    remediation: str
    cwe: str
    compliance: list[str] = field(default_factory=list)
    tool: str = TOOL_NAME
    sku: str = TOOL_SKU
    line: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_duration_hours(val: Any) -> float | None:
    if val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    text = str(val).strip().lower()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(s|m|h|d)?", text)
    if not m:
        return None
    amount = float(m.group(1))
    unit = m.group(2) or "h"
    if unit == "s":
        return amount / 3600.0
    if unit == "m":
        return amount / 60.0
    if unit == "d":
        return amount * 24.0
    return amount


def _parse_version_tuple(version_str: str) -> tuple[int, int, int] | None:
    m = re.search(r"(\d{4})\.(\d{1,2})\.(\d{1,2})", str(version_str))
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def parse_terraform_hcl(hcl_text: str) -> dict[str, Any]:
    """
    Lightweight deterministic parser that extracts key Cloudflare Terraform
    resources into the normalized JSON audit model.
    """
    snapshot: dict[str, Any] = {
        "zone": {"name": "terraform-zone", "ssl_mode": "strict", "min_tls_version": "1.2",
                 "always_use_https": True, "hsts": {"enabled": True, "max_age": 31536000,
                 "include_subdomains": True, "preload": True}, "dnssec_status": "active"},
        "waf": {"managed_rulesets": [], "rate_limiting_rules": []},
        "access": {"applications": [], "origin_jwt_verification": {"enabled": True, "audience_checked": True},
                   "service_tokens": []},
        "mtls": {"enabled": True, "protected_hostnames": [], "private_ca_configured": True},
        "tunnels": [],
        "dns_records": [],
        "workers": [],
        "r2_buckets": [],
        "api_shield": {"enabled": True, "schema_validation_action": "block", "schemas": ["openapi.yaml"],
                       "unmanaged_shadow_endpoints": []},
        "bot_management": {"enabled": True, "definitely_automated": "block", "score_rules_active": True},
        "logpush": {"jobs": [{"dataset": "http_requests", "enabled": True, "pii_redacted": True},
                             {"dataset": "firewall_events", "enabled": True, "pii_redacted": True},
                             {"dataset": "zero_trust_network_session", "enabled": True, "pii_redacted": True}]},
    }

    # Extract zone settings override
    ssl_m = re.search(r'\bssl\s*=\s*"([^"]+)"', hcl_text)
    if ssl_m:
        snapshot["zone"]["ssl_mode"] = ssl_m.group(1).lower()

    tls_m = re.search(r'\bmin_tls_version\s*=\s*"([^"]+)"', hcl_text)
    if tls_m:
        snapshot["zone"]["min_tls_version"] = tls_m.group(1)

    https_m = re.search(r'\balways_use_https\s*=\s*"?([a-zA-Z0-9]+)"?', hcl_text)
    if https_m:
        snapshot["zone"]["always_use_https"] = https_m.group(1).lower() in ("on", "true", "1")

    hsts_enabled_m = re.search(r'security_header\s*\{[^}]*enabled\s*=\s*(true|false)', hcl_text, re.S)
    if hsts_enabled_m:
        snapshot["zone"]["hsts"]["enabled"] = hsts_enabled_m.group(1) == "true"

    max_age_m = re.search(r'\bmax_age\s*=\s*(\d+)', hcl_text)
    if max_age_m:
        snapshot["zone"]["hsts"]["max_age"] = int(max_age_m.group(1))

    dnssec_m = re.search(r'resource\s+"cloudflare_zone_dnssec"[^\{]*\{([^}]*)\}', hcl_text, re.S)
    if dnssec_m:
        st = re.search(r'status\s*=\s*"([^"]+)"', dnssec_m.group(1))
        snapshot["zone"]["dnssec_status"] = st.group(1).lower() if st else "active"
    elif "cloudflare_zone_settings_override" in hcl_text:
        snapshot["zone"]["dnssec_status"] = "disabled"

    # Extract DNS records
    for rec_m in re.finditer(r'resource\s+"cloudflare_record"\s+"([^"]+)"\s*\{([^}]*)\}', hcl_text, re.S):
        body = rec_m.group(2)
        rtype = re.search(r'type\s*=\s*"([^"]+)"', body)
        rname = re.search(r'name\s*=\s*"([^"]+)"', body)
        rval = re.search(r'(?:value|content)\s*=\s*"([^"]+)"', body)
        rprox = re.search(r'proxied\s*=\s*(true|false)', body)
        snapshot["dns_records"].append({
            "name": rname.group(1) if rname else rec_m.group(1),
            "type": rtype.group(1).upper() if rtype else "A",
            "value": rval.group(1) if rval else "",
            "proxied": (rprox.group(1) == "true") if rprox else False,
            "is_origin_host": True,
        })

    # Extract Access policies / apps
    for app_m in re.finditer(r'resource\s+"cloudflare_(?:zero_trust_)?access_application"\s+"([^"]+)"\s*\{([^}]*)\}', hcl_text, re.S):
        body = app_m.group(2)
        name_m = re.search(r'name\s*=\s*"([^"]+)"', body)
        dur_m = re.search(r'session_duration\s*=\s*"([^"]+)"', body)
        idps_m = re.search(r'allowed_idps\s*=\s*\[([^\]]*)\]', body)
        idps = re.findall(r'"([^"]+)"', idps_m.group(1)) if idps_m else []
        snapshot["access"]["applications"].append({
            "name": name_m.group(1) if name_m else app_m.group(1),
            "session_duration": dur_m.group(1) if dur_m else "24h",
            "allowed_idps": idps,
            "policies": [],
            "mtls_required": True,
        })

    for pol_m in re.finditer(r'resource\s+"cloudflare_(?:zero_trust_)?access_policy"\s+"([^"]+)"\s*\{(.*?)\n\}', hcl_text, re.S):
        body = pol_m.group(2)
        dec_m = re.search(r'decision\s*=\s*"([^"]+)"', body)
        everyone = bool(re.search(r'everyone\s*=\s*true', body))
        if snapshot["access"]["applications"]:
            snapshot["access"]["applications"][-1]["policies"].append({
                "name": pol_m.group(1),
                "decision": dec_m.group(1) if dec_m else "allow",
                "include_everyone": everyone,
                "require_mfa": not everyone,
            })

    # Extract Workers plain_text_binding
    for wk_m in re.finditer(r'resource\s+"cloudflare_worker_script"\s+"([^"]+)"\s*\{(.*?)\n\}', hcl_text, re.S):
        body = wk_m.group(2)
        plain_vars: dict[str, str] = {}
        for pb in re.finditer(r'plain_text_binding\s*\{([^}]*)\}', body, re.S):
            nm = re.search(r'name\s*=\s*"([^"]+)"', pb.group(1))
            tx = re.search(r'text\s*=\s*"([^"]+)"', pb.group(1))
            if nm:
                plain_vars[nm.group(1)] = tx.group(1) if tx else ""
        snapshot["workers"].append({
            "name": wk_m.group(1),
            "plain_vars": plain_vars,
            "secret_bindings": [],
            "code_snippet": "",
        })

    # Extract R2 buckets
    for r2_m in re.finditer(r'resource\s+"cloudflare_r2_bucket"\s+"([^"]+)"\s*\{([^}]*)\}', hcl_text, re.S):
        body = r2_m.group(2)
        nm = re.search(r'name\s*=\s*"([^"]+)"', body)
        pub = re.search(r'public_access_enabled\s*=\s*(true|false)', body)
        snapshot["r2_buckets"].append({
            "name": nm.group(1) if nm else r2_m.group(1),
            "classification": "confidential",
            "public_access_enabled": (pub.group(1) == "true") if pub else False,
            "cors_allowed_origins": [],
            "cors_allow_credentials": False,
            "lifecycle_configured": True,
        })

    # Extract WAF rulesets if present
    for rs_m in re.finditer(r'resource\s+"cloudflare_ruleset"\s+"([^"]+)"\s*\{(.*?)\n\}', hcl_text, re.S):
        body = rs_m.group(2)
        phase_m = re.search(r'phase\s*=\s*"([^"]+)"', body)
        action_m = re.search(r'action\s*=\s*"([^"]+)"', body)
        phase = phase_m.group(1) if phase_m else ""
        action = action_m.group(1) if action_m else "log"
        if "managed" in phase or "managed" in rs_m.group(1).lower():
            snapshot["waf"]["managed_rulesets"].append({
                "name": rs_m.group(1),
                "enabled": True,
                "action": action,
            })
        if "ratelimit" in phase or "rate" in rs_m.group(1).lower():
            rpm = re.search(r'requests_per_period\s*=\s*(\d+)', body)
            snapshot["waf"]["rate_limiting_rules"].append({
                "name": rs_m.group(1),
                "enabled": True,
                "action": action,
                "requests_per_minute": int(rpm.group(1)) if rpm else 120,
                "mitigation_timeout": 60,
            })

    return snapshot


class CloudflareZeroTrustAuditor:
    """Deterministic auditor for Cloudflare Edge Zero Trust posture (CFZT-001..CFZT-015)."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.findings: list[Finding] = []

    def _add(self, rule_id: str, resource: str, detail: str, line: int = 1) -> None:
        meta = RULE_CATALOG[rule_id]
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity=meta["severity"],
                title=meta["title"],
                resource=resource,
                detail=detail,
                remediation=meta["remediation"],
                cwe=meta["cwe"],
                compliance=list(meta["compliance"]),
                line=line,
            )
        )

    def audit(self) -> list[Finding]:
        self.findings = []
        self._check_cfzt_001_tls_strict()
        self._check_cfzt_002_min_tls_hsts()
        self._check_cfzt_003_waf_managed()
        self._check_cfzt_004_rate_limiting()
        self._check_cfzt_005_access_idp_policies()
        self._check_cfzt_006_access_jwt_service_tokens()
        self._check_cfzt_007_mtls()
        self._check_cfzt_008_tunnel_origin_cloaking()
        self._check_cfzt_009_tunnel_redundancy_warp()
        self._check_cfzt_010_dnssec_caa()
        self._check_cfzt_011_worker_secrets()
        self._check_cfzt_012_r2_hygiene()
        self._check_cfzt_013_api_shield()
        self._check_cfzt_014_bot_management()
        self._check_cfzt_015_logpush_telemetry()
        return self.findings

    def _zone_name(self) -> str:
        return str(self.config.get("zone", {}).get("name", "unknown-zone"))

    def _check_cfzt_001_tls_strict(self) -> None:
        zone = self.config.get("zone", {})
        mode = str(zone.get("ssl_mode", "off")).strip().lower()
        if mode not in ("strict", "full_strict", "strict_ssl_only_origin_pull"):
            self._add(
                "CFZT-001",
                f"zone:{self._zone_name()}",
                f"Zone TLS/SSL mode is '{mode}' instead of 'strict' (Full Strict), permitting MITM or unverified origin certificates.",
            )

    def _check_cfzt_002_min_tls_hsts(self) -> None:
        zone = self.config.get("zone", {})
        min_tls = str(zone.get("min_tls_version", "1.0")).strip()
        always_https = bool(zone.get("always_use_https", False))
        hsts = zone.get("hsts", {}) or {}
        issues: list[str] = []

        if min_tls not in ("1.2", "1.3"):
            issues.append(f"min_tls_version='{min_tls}' (< 1.2)")
        if not always_https:
            issues.append("always_use_https=false")
        if not hsts.get("enabled", False):
            issues.append("HSTS disabled")
        else:
            max_age = int(hsts.get("max_age", 0))
            if max_age < 31536000:
                issues.append(f"HSTS max_age={max_age}s (< 31536000s)")
            if not hsts.get("include_subdomains", False):
                issues.append("HSTS include_subdomains=false")
            if not hsts.get("preload", False):
                issues.append("HSTS preload=false")

        if issues:
            self._add(
                "CFZT-002",
                f"zone:{self._zone_name()}",
                "Transport hardening gaps detected: " + "; ".join(issues) + ".",
            )

    def _check_cfzt_003_waf_managed(self) -> None:
        waf = self.config.get("waf", {}) or {}
        rulesets = waf.get("managed_rulesets", [])
        if not rulesets:
            self._add(
                "CFZT-003",
                f"waf:{self._zone_name()}",
                "No Cloudflare Managed or OWASP Core WAF rulesets configured on this zone.",
            )
            return

        has_cf_managed = False
        has_owasp = False
        for rs in rulesets:
            name = str(rs.get("name", "unnamed")).lower()
            enabled = bool(rs.get("enabled", False))
            action = str(rs.get("action", "log")).lower()
            if "cloudflare" in name or "managed" in name:
                has_cf_managed = True
            if "owasp" in name:
                has_owasp = True
            if not enabled:
                self._add(
                    "CFZT-003",
                    f"waf_ruleset:{rs.get('name', 'unnamed')}",
                    f"WAF managed ruleset '{rs.get('name')}' is disabled.",
                )
            elif action in ("log", "simulate", "skip", "allow"):
                self._add(
                    "CFZT-003",
                    f"waf_ruleset:{rs.get('name', 'unnamed')}",
                    f"WAF managed ruleset '{rs.get('name')}' is running in non-blocking mode ('{action}').",
                )

        if not (has_cf_managed and has_owasp):
            missing = []
            if not has_cf_managed:
                missing.append("Cloudflare Managed Ruleset")
            if not has_owasp:
                missing.append("OWASP Core Ruleset")
            self._add(
                "CFZT-003",
                f"waf:{self._zone_name()}",
                f"Required managed WAF ruleset coverage incomplete; missing: {', '.join(missing)}.",
            )

    def _check_cfzt_004_rate_limiting(self) -> None:
        waf = self.config.get("waf", {}) or {}
        rules = waf.get("rate_limiting_rules", [])
        active_blocking = 0
        if not rules:
            self._add(
                "CFZT-004",
                f"waf:{self._zone_name()}",
                "No Cloudflare edge rate-limiting rules defined for API or authentication endpoints.",
            )
            return

        for rule in rules:
            name = str(rule.get("name", "unnamed-ratelimit"))
            enabled = bool(rule.get("enabled", False))
            action = str(rule.get("action", "log")).lower()
            rpm = int(rule.get("requests_per_minute", 0))
            timeout = int(rule.get("mitigation_timeout", 0))
            issues: list[str] = []
            if not enabled:
                issues.append("rule is disabled")
            if action not in ("block", "managed_challenge", "js_challenge"):
                issues.append(f"non-mitigating action='{action}'")
            if rpm <= 0 or rpm > 1000:
                issues.append(f"requests_per_minute={rpm} (must be 1..1000)")
            if timeout < 60:
                issues.append(f"mitigation_timeout={timeout}s (< 60s)")
            if issues:
                self._add(
                    "CFZT-004",
                    f"ratelimit:{name}",
                    f"Rate-limiting rule '{name}' misconfigured: " + "; ".join(issues) + ".",
                )
            else:
                active_blocking += 1

        if active_blocking == 0 and not any(f.rule_id == "CFZT-004" for f in self.findings):
            self._add(
                "CFZT-004",
                f"waf:{self._zone_name()}",
                "Zero active blocking edge rate-limiting rules found.",
            )

    def _check_cfzt_005_access_idp_policies(self) -> None:
        access = self.config.get("access", {}) or {}
        apps = access.get("applications", [])
        if not apps:
            self._add(
                "CFZT-005",
                f"access:{self._zone_name()}",
                "No Cloudflare Zero Trust Access applications defined to protect administrative or internal origins.",
            )
            return

        for app in apps:
            app_name = str(app.get("name", "unnamed-app"))
            idps = app.get("allowed_idps", []) or []
            policies = app.get("policies", []) or []
            session_hours = _parse_duration_hours(app.get("session_duration", "24h"))
            issues: list[str] = []

            if not idps:
                issues.append("no enterprise allowed_idps bound")
            if session_hours is None or session_hours > 24.0:
                issues.append(f"session_duration='{app.get('session_duration')}' exceeds 24h limit")
            if not policies:
                issues.append("no explicit Access policies defined")

            for pol in policies:
                decision = str(pol.get("decision", "allow")).lower()
                include_everyone = bool(pol.get("include_everyone", False))
                require_mfa = bool(pol.get("require_mfa", True))
                if include_everyone and decision in ("allow", "bypass"):
                    issues.append(f"policy '{pol.get('name', 'unnamed')}' uses decision='{decision}' for everyone")
                elif decision == "bypass":
                    issues.append(f"policy '{pol.get('name', 'unnamed')}' bypasses Zero Trust authentication")
                if decision == "allow" and not require_mfa:
                    issues.append(f"policy '{pol.get('name', 'unnamed')}' does not require MFA/device posture")

            if issues:
                self._add(
                    "CFZT-005",
                    f"access_app:{app_name}",
                    f"Access application '{app_name}' Zero Trust policy violations: " + "; ".join(issues) + ".",
                )

    def _check_cfzt_006_access_jwt_service_tokens(self) -> None:
        access = self.config.get("access", {}) or {}
        jwt_cfg = access.get("origin_jwt_verification", {}) or {}
        if not jwt_cfg.get("enabled", False) or not jwt_cfg.get("audience_checked", False):
            self._add(
                "CFZT-006",
                f"access_jwt:{self._zone_name()}",
                (
                    f"Origin Cf-Access-Jwt-Assertion validation incomplete "
                    f"(enabled={jwt_cfg.get('enabled', False)}, audience_checked={jwt_cfg.get('audience_checked', False)})."
                ),
            )

        for tok in access.get("service_tokens", []) or []:
            tname = str(tok.get("name", "unnamed-token"))
            duration_days = int(tok.get("duration_days", 0))
            age_days = int(tok.get("age_days", 0))
            issues: list[str] = []
            if duration_days <= 0 or duration_days > 365:
                issues.append(f"duration_days={duration_days} (must be 1..365)")
            if age_days > 365:
                issues.append(f"token age={age_days} days exceeds 365-day rotation ceiling")
            if issues:
                self._add(
                    "CFZT-006",
                    f"service_token:{tname}",
                    f"Access service token '{tname}' lifecycle risk: " + "; ".join(issues) + ".",
                )

    def _check_cfzt_007_mtls(self) -> None:
        mtls = self.config.get("mtls", {}) or {}
        access_apps = (self.config.get("access", {}) or {}).get("applications", []) or []
        if not mtls.get("enabled", False) or not mtls.get("private_ca_configured", False):
            self._add(
                "CFZT-007",
                f"mtls:{self._zone_name()}",
                (
                    f"Cloudflare mTLS not properly enforced "
                    f"(enabled={mtls.get('enabled', False)}, private_ca_configured={mtls.get('private_ca_configured', False)})."
                ),
            )
            return

        for app in access_apps:
            if app.get("privileged", False) and not app.get("mtls_required", False):
                self._add(
                    "CFZT-007",
                    f"access_app:{app.get('name', 'unnamed')}",
                    f"Privileged Access application '{app.get('name')}' does not require mTLS client certificates.",
                )

    def _check_cfzt_008_tunnel_origin_cloaking(self) -> None:
        tunnels = self.config.get("tunnels", []) or []
        dns_records = self.config.get("dns_records", []) or []

        for rec in dns_records:
            rtype = str(rec.get("type", "")).upper()
            if rtype in ("A", "AAAA") and rec.get("is_origin_host", False) and not rec.get("proxied", False):
                self._add(
                    "CFZT-008",
                    f"dns:{rec.get('name', 'unknown')}",
                    f"Origin DNS {rtype} record '{rec.get('name')}' is DNS-only (proxied=false), leaking raw origin IP.",
                )

        if not tunnels:
            self._add(
                "CFZT-008",
                f"tunnels:{self._zone_name()}",
                "No Cloudflare Tunnel (cloudflared) configured for outbound-only origin cloaking.",
            )
            return

        for tun in tunnels:
            tname = str(tun.get("name", "unnamed-tunnel"))
            issues: list[str] = []
            if tun.get("origin_firewall_allows_public_ingress", False):
                issues.append("origin firewall still permits direct public inbound traffic")
            for ing in tun.get("ingress", []) or []:
                service = str(ing.get("service", "")).lower()
                no_tls = bool(ing.get("no_tls_verify", False))
                if no_tls:
                    issues.append(f"ingress '{ing.get('hostname', service)}' sets noTLSVerify=true")
                if service.startswith("http://") and not (
                    "127.0.0.1" in service or "localhost" in service or "::1" in service
                ):
                    issues.append(f"ingress '{ing.get('hostname', service)}' forwards plaintext HTTP across network ({service})")
            if issues:
                self._add(
                    "CFZT-008",
                    f"tunnel:{tname}",
                    f"Cloudflare Tunnel '{tname}' origin-cloaking weakness: " + "; ".join(issues) + ".",
                )

    def _check_cfzt_009_tunnel_redundancy_warp(self) -> None:
        tunnels = self.config.get("tunnels", []) or []
        for tun in tunnels:
            tname = str(tun.get("name", "unnamed-tunnel"))
            replicas = int(tun.get("replicas", 0))
            ver_str = str(tun.get("cloudflared_version", "0.0.0"))
            ver_tuple = _parse_version_tuple(ver_str)
            routes = tun.get("private_routes", []) or []
            issues: list[str] = []

            if replicas < 2:
                issues.append(f"replicas={replicas} (< 2 HA minimum)")
            if ver_tuple is None or ver_tuple < MIN_SAFE_CLOUDFLARED_VERSION:
                issues.append(f"cloudflared_version='{ver_str}' (< 2024.6.0)")
            for cidr in routes:
                if str(cidr).strip() in ("0.0.0.0/0", "::/0"):
                    issues.append(f"overly broad WARP split-tunnel CIDR '{cidr}'")

            if issues:
                self._add(
                    "CFZT-009",
                    f"tunnel:{tname}",
                    f"Cloudflared tunnel '{tname}' operational/segmentation drift: " + "; ".join(issues) + ".",
                )

    def _check_cfzt_010_dnssec_caa(self) -> None:
        zone = self.config.get("zone", {}) or {}
        dnssec = str(zone.get("dnssec_status", "disabled")).lower()
        dns_records = self.config.get("dns_records", []) or []
        caa_records = [r for r in dns_records if str(r.get("type", "")).upper() == "CAA"]
        issues: list[str] = []
        if dnssec != "active":
            issues.append(f"DNSSEC status='{dnssec}' (expected 'active')")
        if not caa_records:
            issues.append("no CAA records configured to restrict certificate authorities")
        if issues:
            self._add(
                "CFZT-010",
                f"dns:{self._zone_name()}",
                "DNS integrity/PKI governance gaps: " + "; ".join(issues) + ".",
            )

    def _check_cfzt_011_worker_secrets(self) -> None:
        workers = self.config.get("workers", []) or []
        for wk in workers:
            wname = str(wk.get("name", "unnamed-worker"))
            plain_vars = wk.get("plain_vars", {}) or {}
            snippet = str(wk.get("code_snippet", ""))
            leaks: list[str] = []

            for k, v in plain_vars.items():
                if SENSITIVE_VAR_PATTERNS.search(str(k)):
                    leaks.append(f"sensitive key '{k}' stored in plaintext vars instead of secret_text")
                elif HARDCODED_SECRET_VALUE_PATTERNS.search(str(v)):
                    leaks.append(f"plaintext var '{k}' contains a hardcoded secret/token value")

            if snippet and HARDCODED_SECRET_VALUE_PATTERNS.search(snippet):
                leaks.append("Worker source bundle contains hardcoded credential/key material")

            if leaks:
                self._add(
                    "CFZT-011",
                    f"worker:{wname}",
                    f"Worker '{wname}' secret hygiene failure: " + "; ".join(leaks) + ".",
                )

    def _check_cfzt_012_r2_hygiene(self) -> None:
        buckets = self.config.get("r2_buckets", []) or []
        for bkt in buckets:
            bname = str(bkt.get("name", "unnamed-bucket"))
            classification = str(bkt.get("classification", "internal")).lower()
            public_on = bool(bkt.get("public_access_enabled", False))
            cors_origins = [str(o).strip() for o in (bkt.get("cors_allowed_origins", []) or [])]
            cors_creds = bool(bkt.get("cors_allow_credentials", False))
            lifecycle = bool(bkt.get("lifecycle_configured", False))
            issues: list[str] = []

            if public_on and classification != "public":
                issues.append(f"public r2.dev access enabled on '{classification}' bucket")
            if "*" in cors_origins and (cors_creds or classification in ("confidential", "pii", "restricted")):
                issues.append("wildcard CORS AllowedOrigins='*' configured on sensitive/credentialed bucket")
            if not lifecycle and classification in ("confidential", "pii", "restricted", "audit"):
                issues.append("missing lifecycle/retention governance on regulated bucket")

            if issues:
                self._add(
                    "CFZT-012",
                    f"r2_bucket:{bname}",
                    f"R2 bucket '{bname}' security exposure: " + "; ".join(issues) + ".",
                )

    def _check_cfzt_013_api_shield(self) -> None:
        shield = self.config.get("api_shield", {}) or {}
        enabled = bool(shield.get("enabled", False))
        action = str(shield.get("schema_validation_action", "none")).lower()
        schemas = shield.get("schemas", []) or []
        shadows = shield.get("unmanaged_shadow_endpoints", []) or []
        issues: list[str] = []

        if not enabled:
            issues.append("API Shield disabled")
        if not schemas:
            issues.append("no OpenAPI schemas uploaded")
        if action != "block":
            issues.append(f"schema_validation_action='{action}' (expected 'block')")
        if shadows:
            issues.append(f"{len(shadows)} unmanaged shadow API endpoint(s) detected: {', '.join(map(str, shadows[:3]))}")

        if issues:
            self._add(
                "CFZT-013",
                f"api_shield:{self._zone_name()}",
                "API Shield governance gaps: " + "; ".join(issues) + ".",
            )

    def _check_cfzt_014_bot_management(self) -> None:
        bot = self.config.get("bot_management", {}) or {}
        enabled = bool(bot.get("enabled", False))
        def_auto = str(bot.get("definitely_automated", "allow")).lower()
        score_rules = bool(bot.get("score_rules_active", False))
        issues: list[str] = []

        if not enabled:
            issues.append("Bot Management / Super Bot Fight Mode disabled")
        if def_auto not in ("block", "managed_challenge"):
            issues.append(f"definitely_automated='{def_auto}' (expected 'block' or 'managed_challenge')")
        if not score_rules:
            issues.append("no cf.bot_management.score < 30 challenge rules active on sensitive routes")

        if issues:
            self._add(
                "CFZT-014",
                f"bot_management:{self._zone_name()}",
                "Automated traffic defense gaps: " + "; ".join(issues) + ".",
            )

    def _check_cfzt_015_logpush_telemetry(self) -> None:
        logpush = self.config.get("logpush", {}) or {}
        jobs = logpush.get("jobs", []) or []
        required = {"http_requests", "firewall_events", "zero_trust_network_session"}
        active_datasets: set[str] = set()
        unredacted: list[str] = []

        for job in jobs:
            ds = str(job.get("dataset", "")).lower()
            if job.get("enabled", False):
                active_datasets.add(ds)
                if not job.get("pii_redacted", False):
                    unredacted.append(ds)

        missing = sorted(required - active_datasets)
        issues: list[str] = []
        if missing:
            issues.append(f"missing active Logpush dataset(s): {', '.join(missing)}")
        if unredacted:
            issues.append(f"PII header/cookie redaction disabled on dataset(s): {', '.join(sorted(unredacted))}")

        if issues:
            self._add(
                "CFZT-015",
                f"logpush:{self._zone_name()}",
                "Edge security telemetry gaps: " + "; ".join(issues) + ".",
            )


def calculate_risk_score(findings: list[Finding]) -> int:
    total = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    return min(100, total)


def audit_config(config: dict[str, Any]) -> dict[str, Any]:
    auditor = CloudflareZeroTrustAuditor(config)
    findings = auditor.audit()
    score = calculate_risk_score(findings)
    counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    return {
        "tool": TOOL_NAME,
        "sku": TOOL_SKU,
        "tool_id": TOOL_ID,
        "version": TOOL_VERSION,
        "risk_score": score,
        "finding_count": len(findings),
        "severity_counts": counts,
        "findings": [f.to_dict() for f in findings],
    }


def audit_file(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".tf":
        cfg = parse_terraform_hcl(raw)
    else:
        cfg = json.loads(raw)
    return audit_config(cfg)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{TOOL_NAME} ({TOOL_SKU} / {TOOL_ID})")
    parser.add_argument("--input", required=True, help="Path to Cloudflare JSON snapshot or Terraform .tf file")
    parser.add_argument("--json-out", help="Optional path to write JSON audit report")
    parser.add_argument(
        "--fail-on",
        default="HIGH",
        choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Minimum severity that causes exit code 2 (default: HIGH)",
    )
    args = parser.parse_args(argv)

    report = audit_file(args.input)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    threshold = SEVERITY_ORDER[args.fail_on]
    if threshold > 0:
        for finding in report["findings"]:
            if SEVERITY_ORDER.get(finding["severity"], 0) >= threshold:
                return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
