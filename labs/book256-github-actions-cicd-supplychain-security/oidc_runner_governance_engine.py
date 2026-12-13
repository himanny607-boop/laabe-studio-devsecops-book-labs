#!/usr/bin/env python3
"""
Book256 Zero-Dependency Lab — Module 3:
GitHub OIDC Trust-Policy Auditor, Runner Egress Firewall & CI/CD FinOps Budget Governor.

Zero external dependencies (Python 3.11+ stdlib only).
"""
from __future__ import annotations

import base64
import fnmatch
import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
DEFAULT_ALLOWED_EGRESS = frozenset(
    {
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "ghcr.io",
        "registry.npmjs.org",
        "pypi.org",
        "files.pythonhosted.org",
    }
)

RUNNER_MINUTE_RATES_USD = {
    "ubuntu-latest": 0.008,
    "ubuntu-4core": 0.016,
    "windows-latest": 0.016,
    "macos-latest": 0.080,
}
STORAGE_GB_MONTH_USD = 0.25


@dataclass(frozen=True)
class OIDCTokenClaims:
    iss: str
    aud: str
    sub: str
    repository: str
    repository_owner: str
    ref: str
    environment: str
    job_workflow_ref: str
    iat: int
    exp: int


@dataclass(frozen=True)
class TrustPolicyRule:
    cloud_provider: str  # aws | gcp | azure
    allowed_audience: str
    subject_pattern: str
    require_environment: bool = True
    max_token_ttl_seconds: int = 900


def audit_oidc_trust_policy(rule: TrustPolicyRule) -> list[dict[str, str]]:
    """Detect over-permissive cloud OIDC trust policies (wildcard org/repo/branch takeover)."""
    findings: list[dict[str, str]] = []
    sub = rule.subject_pattern.strip()

    if sub in ("*", "repo:*", "repo:*/*:*"):
        findings.append({"code": "OIDC_GLOBAL_WILDCARD", "severity": "CRITICAL", "detail": f"Wildcard subject `{sub}` allows any GitHub repository to assume role."})
    elif re.match(r"^repo:[^/:]+/\*(:|$)", sub):
        findings.append({"code": "OIDC_ORG_WIDE_WILDCARD", "severity": "HIGH", "detail": f"Org-wide wildcard `{sub}` lets any repo in the org assume this cloud role."})

    if not sub.startswith("repo:"):
        findings.append({"code": "OIDC_MISSING_REPO_PREFIX", "severity": "HIGH", "detail": "Subject claim must begin with `repo:<owner>/<repo>:`."})

    if re.search(r"repo:[^/:]+/[^/:]+:\*$", sub):
        findings.append({"code": "OIDC_UNRESTRICTED_REF", "severity": "HIGH", "detail": "Trailing `:*` permits pull requests and feature branches to assume production role."})

    if rule.require_environment and ":environment:" not in sub:
        findings.append({"code": "OIDC_MISSING_ENVIRONMENT_PIN", "severity": "MEDIUM", "detail": "Production OIDC trust policy should pin `:environment:<env>`."})

    if rule.max_token_ttl_seconds > 3600:
        findings.append({"code": "OIDC_EXCESSIVE_TTL", "severity": "MEDIUM", "detail": f"Token TTL {rule.max_token_ttl_seconds}s exceeds 3600s ceiling."})

    if not rule.allowed_audience or rule.allowed_audience == "*":
        findings.append({"code": "OIDC_WILDCARD_AUDIENCE", "severity": "CRITICAL", "detail": "Audience (`aud`) must be explicitly pinned (e.g., `sts.amazonaws.com`)."})

    return findings


def verify_oidc_claims(
    claims: OIDCTokenClaims,
    rule: TrustPolicyRule,
    *,
    now_epoch: int,
    allowed_workflow_prefixes: tuple[str, ...] = (),
) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if claims.iss != GITHUB_OIDC_ISSUER:
        errors.append(f"Untrusted OIDC issuer: {claims.iss}")
    if claims.aud != rule.allowed_audience:
        errors.append(f"Audience mismatch: got `{claims.aud}`, expected `{rule.allowed_audience}`")
    if claims.exp <= now_epoch:
        errors.append("OIDC token is expired")
    if claims.iat > now_epoch + 60:
        errors.append("OIDC token issued-at (iat) is in the future")
    ttl = claims.exp - claims.iat
    if ttl <= 0 or ttl > rule.max_token_ttl_seconds:
        errors.append(f"OIDC token TTL {ttl}s violates max {rule.max_token_ttl_seconds}s")
    if not fnmatch.fnmatchcase(claims.sub, rule.subject_pattern):
        errors.append(f"Subject `{claims.sub}` does not match trust policy `{rule.subject_pattern}`")
    if rule.require_environment and not claims.environment:
        errors.append("Missing required GitHub `environment` claim")
    if allowed_workflow_prefixes and not any(claims.job_workflow_ref.startswith(p) for p in allowed_workflow_prefixes):
        errors.append(f"Disallowed job_workflow_ref: `{claims.job_workflow_ref}`")
    return len(errors) == 0, errors


def evaluate_egress_request(
    url: str,
    *,
    allowed_domains: frozenset[str] = DEFAULT_ALLOWED_EGRESS,
    allow_http: bool = False,
) -> dict[str, Any]:
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme not in ("https", "http"):
        return {"allowed": False, "reason": f"Unsupported scheme `{scheme}`", "host": host}
    if scheme == "http" and not allow_http:
        return {"allowed": False, "reason": "Plaintext HTTP egress blocked by zero-trust runner policy", "host": host}
    if not host:
        return {"allowed": False, "reason": "Missing destination hostname", "host": ""}

    # Block raw IP / RFC1918 / metadata IP (169.254.169.254)
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local or ip.is_private or ip.is_loopback or ip.is_multicast:
            return {"allowed": False, "reason": f"Blocked private/metadata IP egress: {host}", "host": host}
        return {"allowed": False, "reason": f"Raw IP egress blocked (DNS allowlist required): {host}", "host": host}
    except ValueError:
        pass

    matched = host in allowed_domains or any(host.endswith("." + d) for d in allowed_domains)
    if not matched:
        return {"allowed": False, "reason": f"Domain `{host}` is not in runner egress allowlist", "host": host}

    # Heuristic check for secret exfiltration in query params or base64 blobs
    query = parsed.query or ""
    if re.search(r"(token|secret|passwd|aws_secret|ghp_|akia)[=:]", query, re.IGNORECASE):
        return {"allowed": False, "reason": "Potential credential exfiltration detected in URL query string", "host": host}

    return {"allowed": True, "reason": "Allowed by runner egress policy", "host": host}


def detect_log_secret_leak(log_text: str, secret_values: list[str]) -> list[dict[str, Any]]:
    """Detect raw, single-base64, double-base64, or hex-encoded secret exfiltration in CI logs."""
    leaks: list[dict[str, Any]] = []
    for idx, secret in enumerate(secret_values):
        if len(secret) < 8:
            continue
        raw_b = secret.encode("utf-8")
        b64_1 = base64.b64encode(raw_b).decode("ascii")
        b64_2 = base64.b64encode(b64_1.encode("ascii")).decode("ascii")
        hex_enc = raw_b.hex()
        checks = [
            ("RAW_SECRET", secret),
            ("BASE64_ENCODED", b64_1),
            ("DOUBLE_BASE64_ENCODED", b64_2),
            ("HEX_ENCODED", hex_enc),
        ]
        for mode, needle in checks:
            if needle in log_text:
                leaks.append({"secret_index": idx, "encoding": mode})
    return leaks


def evaluate_ci_finops_budget(
    *,
    ubuntu_min: float = 0.0,
    ubuntu_4core_min: float = 0.0,
    windows_min: float = 0.0,
    macos_min: float = 0.0,
    storage_gb: float = 0.0,
    included_free_minutes: float = 2000.0,
    monthly_budget_usd: float = 250.0,
) -> dict[str, Any]:
    if monthly_budget_usd <= 0:
        raise ValueError("monthly_budget_usd must be positive")
    if min(ubuntu_min, ubuntu_4core_min, windows_min, macos_min, storage_gb) < 0:
        raise ValueError("Usage quantities cannot be negative")

    # Free minutes offset standard Linux minutes first
    billable_ubuntu = max(0.0, ubuntu_min - included_free_minutes)
    compute_usd = (
        billable_ubuntu * RUNNER_MINUTE_RATES_USD["ubuntu-latest"]
        + ubuntu_4core_min * RUNNER_MINUTE_RATES_USD["ubuntu-4core"]
        + windows_min * RUNNER_MINUTE_RATES_USD["windows-latest"]
        + macos_min * RUNNER_MINUTE_RATES_USD["macos-latest"]
    )
    storage_usd = storage_gb * STORAGE_GB_MONTH_USD
    total_usd = round(compute_usd + storage_usd, 4)
    ratio = total_usd / monthly_budget_usd

    if ratio >= 1.0:
        state = "CIRCUIT_OPEN"
        action = "Block non-release matrix jobs, pause macOS builds, alert platform FinOps."
    elif ratio >= 0.80:
        state = "THROTTLE"
        action = "Enable aggressive concurrency cancellation and trim redundant PR matrix targets."
    else:
        state = "NORMAL"
        action = "All CI/CD security gates and matrix jobs active within budget."

    return {
        "billable_ubuntu_min": round(billable_ubuntu, 2),
        "compute_usd": round(compute_usd, 4),
        "storage_usd": round(storage_usd, 4),
        "total_usd": total_usd,
        "budget_usd": monthly_budget_usd,
        "utilization_pct": round(ratio * 100.0, 2),
        "circuit_state": state,
        "recommended_action": action,
    }
