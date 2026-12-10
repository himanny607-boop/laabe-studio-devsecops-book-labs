#!/usr/bin/env python3
"""Pillar I: SPIFFE/SPIRE Workload Identity, SVID & Federation Auditor.

Zero-dependency Python 3 standard library static auditor and cryptographic/structural
verifier aligned with LS-137 ($129) and tool_301 for Book230_EN:
  SPIFFE/SPIRE, GraphQL Federation & FluxCD GitOps Security.

Rules implemented: SPF-001 through SPF-015 (15 deterministic rules).
Runtime purity: 100% Python 3 stdlib, safe for PYTHONDONTWRITEBYTECODE=1 python3 -B.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import sys
import time
from typing import Any
from urllib.parse import urlparse


PILLAR_NAME = "spiffe-spire-workload-identity"
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
ALLOWED_EXTENSIONS = {
    ".conf",
    ".hcl",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".cfg",
    ".ini",
    ".env",
    ".py",
    ".go",
    ".ts",
    ".js",
    ".sh",
}

RULE_CATALOG: dict[str, dict[str, Any]] = {
    "SPF-001": {
        "rule_id": "SPF-001",
        "name": "ExcessiveSvidTtl",
        "severity": "HIGH",
        "cwe": "CWE-613",
        "frameworks": ["NIST SP 800-207", "SPIFFE-STD", "SOC 2 CC6.1", "DORA Art.9"],
        "short_description": "X.509-SVID TTL exceeds 3600s (1h) or JWT-SVID TTL exceeds 300s (5m).",
        "remediation": "Set default_x509_svid_ttl <= 1h (3600s) and default_jwt_svid_ttl <= 5m (300s) to bound stolen credential blast radius.",
    },
    "SPF-002": {
        "rule_id": "SPF-002",
        "name": "WildcardOrWeakWorkloadSelector",
        "severity": "CRITICAL",
        "cwe": "CWE-285",
        "frameworks": ["NIST SP 800-207", "OWASP API2", "SOC 2 CC6.1"],
        "short_description": "SPIRE registration entry uses wildcard selectors (k8s:ns:*) or lacks service account and image digest selectors.",
        "remediation": "Bind workload entries to exact k8s:ns, k8s:sa, and immutable k8s:pod-image-digest selectors; never use wildcards or unix:uid:0.",
    },
    "SPF-003": {
        "rule_id": "SPF-003",
        "name": "InsecureJoinTokenNodeAttestation",
        "severity": "CRITICAL",
        "cwe": "CWE-287",
        "frameworks": ["NIST SP 800-207", "SLSA v1.0", "SOC 2 CC6.1"],
        "short_description": "Static join_token node attestation enabled in production instead of cryptographic platform attestation.",
        "remediation": "Replace join_token with hardware or platform-backed attestors such as k8s_psat, aws_iid, gcp_iit, azure_msi, or tpm_devid.",
    },
    "SPF-004": {
        "rule_id": "SPF-004",
        "name": "UnhardenedK8sPsatAttestation",
        "severity": "HIGH",
        "cwe": "CWE-345",
        "frameworks": ["NIST SP 800-207", "CIS Kubernetes", "DORA Art.9"],
        "short_description": "k8s_psat attestor disables kubelet verification, omits projected token audience, or uses wildcard service_account_allow_list.",
        "remediation": "Require kubelet verification, bind explicit projected token audience (spire-server), and list exact namespace:serviceaccount pairs.",
    },
    "SPF-005": {
        "rule_id": "SPF-005",
        "name": "WeakSpireCryptographicKeyType",
        "severity": "MEDIUM",
        "cwe": "CWE-326",
        "frameworks": ["NIST SP 800-207", "NIST SP 800-57", "DORA Art.9"],
        "short_description": "SPIRE CA or SVID key type uses legacy rsa-2048/rsa-1024 instead of modern elliptic-curve ec-p256 or ec-p384.",
        "remediation": "Configure ca_key_type = \"ec-p256\" or \"ec-p384\" across SPIRE Server and upstream authorities.",
    },
    "SPF-006": {
        "rule_id": "SPF-006",
        "name": "InsecureFederationBundleEndpoint",
        "severity": "CRITICAL",
        "cwe": "CWE-319",
        "frameworks": ["NIST SP 800-207", "OWASP API8", "DORA Art.9"],
        "short_description": "SPIFFE trust bundle federation endpoint uses plaintext http:// or sets insecure_skip_verify = true.",
        "remediation": "Serve trust bundles exclusively over HTTPS with https_spiffe or WebPKI verification and insecure_skip_verify = false.",
    },
    "SPF-007": {
        "rule_id": "SPF-007",
        "name": "UnscopedTrustDomainFederation",
        "severity": "HIGH",
        "cwe": "CWE-284",
        "frameworks": ["NIST SP 800-207", "SOC 2 CC6.6"],
        "short_description": "Federation configuration uses wildcard federates_with or omits explicit peer trust-domain allowlist scoping.",
        "remediation": "Enumerate explicit peer trust domains in federates_with and enforce strict per-workload federation scoping.",
    },
    "SPF-008": {
        "rule_id": "SPF-008",
        "name": "UnnecessaryAdminOrDownstreamEntry",
        "severity": "CRITICAL",
        "cwe": "CWE-269",
        "frameworks": ["NIST SP 800-207", "SOC 2 CC6.3", "DORA Art.9"],
        "short_description": "SPIRE workload registration entry unnecessarily grants admin = true or downstream = true privileges.",
        "remediation": "Remove admin and downstream flags from standard application workload entries; isolate registration operators in dedicated namespaces.",
    },
    "SPF-009": {
        "rule_id": "SPF-009",
        "name": "WritableHostPathWorkloadApiSocket",
        "severity": "CRITICAL",
        "cwe": "CWE-732",
        "frameworks": ["CIS Kubernetes", "NIST SP 800-207", "SOC 2 CC6.1"],
        "short_description": "Workload mounts SPIRE Workload API socket via hostPath without readOnly: true instead of SPIFFE CSI Driver.",
        "remediation": "Replace hostPath /run/spire/sockets mounts with csi.spiffe.io ephemeral CSI volumes mounted readOnly: true.",
    },
    "SPF-010": {
        "rule_id": "SPF-010",
        "name": "UnencryptedSpireDatastore",
        "severity": "HIGH",
        "cwe": "CWE-311",
        "frameworks": ["NIST SP 800-207", "SOC 2 CC6.7", "DORA Art.9"],
        "short_description": "SPIRE Server datastore uses unencrypted sqlite3 or disables TLS (sslmode=disable / tls=false) on SQL connections.",
        "remediation": "Use PostgreSQL with sslmode=verify-full and KMS-encrypted storage at rest for production SPIRE Servers.",
    },
    "SPF-011": {
        "rule_id": "SPF-011",
        "name": "MissingCaRevocationOrUpstreamRotation",
        "severity": "MEDIUM",
        "cwe": "CWE-299",
        "frameworks": ["NIST SP 800-207", "DORA Art.11", "SOC 2 CC6.1"],
        "short_description": "SPIRE Server relies on static disk UpstreamAuthority or explicitly disables CRL/revocation checks.",
        "remediation": "Integrate dynamic UpstreamAuthority (Vault PKI, AWS PCA, cert-manager) and enforce CRL/revocation checks.",
    },
    "SPF-012": {
        "rule_id": "SPF-012",
        "name": "MissingJwtSvidAudienceValidation",
        "severity": "HIGH",
        "cwe": "CWE-290",
        "frameworks": ["NIST SP 800-207", "OWASP API2", "SOC 2 CC6.1"],
        "short_description": "JWT-SVID verifier omits strict audience (aud) validation, accepts wildcard audience, or skips audience checks.",
        "remediation": "Require exact expected audience matching the receiving service SPIFFE ID or canonical URI on every JWT-SVID validation.",
    },
    "SPF-013": {
        "rule_id": "SPF-013",
        "name": "MisconfiguredCaTtlBounds",
        "severity": "HIGH",
        "cwe": "CWE-613",
        "frameworks": ["NIST SP 800-207", "NIST SP 800-57"],
        "short_description": "SPIRE Server ca_ttl exceeds 72h (259200s) or violates ca_ttl > 2 * default_x509_svid_ttl safety margin.",
        "remediation": "Keep ca_ttl between 12h and 72h and strictly greater than 2x default_x509_svid_ttl (recommended >= 6x).",
    },
    "SPF-014": {
        "rule_id": "SPF-014",
        "name": "InsecureTrustDomainNaming",
        "severity": "HIGH",
        "cwe": "CWE-20",
        "frameworks": ["SPIFFE-STD", "NIST SP 800-207"],
        "short_description": "SPIRE trust_domain uses placeholder/localhost/wildcard values or invalid SPIFFE trust-domain syntax.",
        "remediation": "Use an organization-owned lowercase DNS trust domain (e.g., prod.acme.internal) with no scheme prefix or wildcards.",
    },
    "SPF-015": {
        "rule_id": "SPF-015",
        "name": "MissingSpireAuditLogging",
        "severity": "MEDIUM",
        "cwe": "CWE-778",
        "frameworks": ["NIST SP 800-207", "SOC 2 CC7.2", "DORA Art.10"],
        "short_description": "SPIRE Server or Agent disables audit logging (audit_log_enabled = false) or suppresses security telemetry.",
        "remediation": "Enable audit_log_enabled = true and stream structured JSON logs to an immutable SIEM pipeline.",
    },
}


@dataclass(frozen=True)
class Finding:
    """Normalized deterministic finding emitted by Pillar I."""

    rule_id: str
    pillar: str
    severity: str
    cwe: str
    title: str
    file_path: str
    line: int
    message: str
    remediation: str
    evidence: str = ""
    frameworks: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SpiffeId:
    """RFC-compliant parsed SPIFFE ID representation."""

    raw: str
    trust_domain: str
    path: str


@dataclass(frozen=True)
class SvidVerificationResult:
    """Result returned by X.509-SVID and JWT-SVID claim verifiers."""

    valid: bool
    svid_type: str
    spiffe_id: str | None
    ttl_seconds: int | None
    errors: list[str] = field(default_factory=list)
    claims: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class TrustBundleValidationResult:
    """Result returned by trust-domain federation validator."""

    valid: bool
    local_trust_domain: str
    bundle_endpoint_url: str
    errors: list[str] = field(default_factory=list)


_TRUST_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,253}[a-z0-9])?$")
_PATH_SEG_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_DURATION_RE = re.compile(r"^\s*(\d+)\s*([smhdw]?)\s*$", re.IGNORECASE)


def parse_duration_seconds(value: str | int) -> int | None:
    """Parse HCL/YAML duration strings like '1h', '30m', '3600s', '72h', '2d', or integer seconds."""
    if isinstance(value, int):
        return value
    cleaned = str(value).strip().strip('"').strip("'")
    if not cleaned:
        return None
    # Handle composite durations like 1h30m
    composite = re.findall(r"(\d+)\s*([smhdw])", cleaned, flags=re.IGNORECASE)
    if composite and "".join(f"{n}{u}" for n, u in composite).lower() == re.sub(r"\s+", "", cleaned).lower():
        unit_mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
        return sum(int(n) * unit_mult[u.lower()] for n, u in composite)
    m = _DURATION_RE.match(cleaned)
    if not m:
        return None
    amount = int(m.group(1))
    unit = (m.group(2) or "s").lower()
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
    return amount * mult


def parse_spiffe_id(uri: str) -> SpiffeId:
    """Validate and parse a SPIFFE ID strictly according to the SPIFFE specification.

    Raises ValueError on any structural, character, length, or traversal violation.
    """
    if not isinstance(uri, str) or not uri:
        raise ValueError("SPIFFE ID must be a non-empty string")
    if len(uri.encode("utf-8")) > 2048:
        raise ValueError("SPIFFE ID exceeds maximum length of 2048 bytes")
    if not uri.startswith("spiffe://"):
        raise ValueError("SPIFFE ID must start with exact lowercase scheme 'spiffe://'")
    if "?" in uri or "#" in uri or "@" in uri:
        raise ValueError("SPIFFE ID must not contain userinfo, query, or fragment components")

    remainder = uri[len("spiffe://") :]
    if not remainder:
        raise ValueError("SPIFFE ID is missing trust domain")

    slash_idx = remainder.find("/")
    if slash_idx == -1:
        trust_domain = remainder
        path = ""
    else:
        trust_domain = remainder[:slash_idx]
        path = remainder[slash_idx:]

    if ":" in trust_domain:
        raise ValueError("SPIFFE trust domain must not include a port number")
    if len(trust_domain) > 255 or not _TRUST_DOMAIN_RE.match(trust_domain):
        raise ValueError(f"Invalid SPIFFE trust domain: {trust_domain!r}")

    if path:
        if path.endswith("/"):
            raise ValueError("SPIFFE ID path must not have a trailing slash")
        if "//" in path:
            raise ValueError("SPIFFE ID path must not contain empty segments")
        segments = path.split("/")[1:]
        for seg in segments:
            if seg in (".", ".."):
                raise ValueError("SPIFFE ID path must not contain relative dot segments")
            if not _PATH_SEG_RE.match(seg):
                raise ValueError(f"Invalid SPIFFE ID path segment: {seg!r}")

    return SpiffeId(raw=uri, trust_domain=trust_domain, path=path)


def verify_x509_svid_claims(
    uri: str,
    not_before: int,
    not_after: int,
    now: int | None = None,
    max_ttl_seconds: int = 3600,
    expected_trust_domain: str | None = None,
    key_type: str = "ec-p256",
) -> SvidVerificationResult:
    """Validate X.509-SVID SAN URI, cryptographic key type, validity window, and TTL."""
    now_ts = int(time.time()) if now is None else int(now)
    errors: list[str] = []
    parsed: SpiffeId | None = None

    try:
        parsed = parse_spiffe_id(uri)
    except ValueError as exc:
        errors.append(f"Invalid SPIFFE ID: {exc}")

    if parsed and expected_trust_domain and parsed.trust_domain != expected_trust_domain:
        errors.append(
            f"Trust domain mismatch: got '{parsed.trust_domain}', expected '{expected_trust_domain}'"
        )

    if parsed and not parsed.path:
        errors.append("Workload X.509-SVID must include a non-empty workload path")

    ttl = int(not_after) - int(not_before)
    if ttl <= 0:
        errors.append("X.509-SVID not_after must be strictly greater than not_before")
    elif ttl > max_ttl_seconds:
        errors.append(f"X.509-SVID TTL {ttl}s exceeds maximum policy {max_ttl_seconds}s")

    if now_ts < int(not_before):
        errors.append("X.509-SVID is not yet valid (now < not_before)")
    if now_ts >= int(not_after):
        errors.append("X.509-SVID has expired (now >= not_after)")

    normalized_key = key_type.lower().strip()
    if normalized_key not in {"ec-p256", "ec-p384", "ed25519", "rsa-4096"}:
        errors.append(f"Weak or unsupported X.509-SVID key type: '{key_type}'")

    return SvidVerificationResult(
        valid=len(errors) == 0,
        svid_type="x509-svid",
        spiffe_id=parsed.raw if parsed else None,
        ttl_seconds=ttl if ttl > 0 else None,
        errors=errors,
        claims={
            "san_uri": uri,
            "not_before": not_before,
            "not_after": not_after,
            "key_type": normalized_key,
        },
    )


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def verify_jwt_svid_claims(
    token: str,
    expected_audience: str,
    expected_trust_domain: str | None = None,
    now: int | None = None,
    max_ttl_seconds: int = 300,
) -> SvidVerificationResult:
    """Validate JWT-SVID header, SPIFFE sub URI, strict audience, and short TTL without external deps."""
    now_ts = int(time.time()) if now is None else int(now)
    errors: list[str] = []

    if not expected_audience or expected_audience.strip() in {"*", "any", "all"}:
        errors.append("Verifier expected_audience must be an explicit non-wildcard value")

    parts = token.split(".")
    if len(parts) != 3 or not all(parts):
        return SvidVerificationResult(
            valid=False,
            svid_type="jwt-svid",
            spiffe_id=None,
            ttl_seconds=None,
            errors=errors + ["JWT-SVID must contain exactly 3 non-empty Base64URL segments"],
        )

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception as exc:
        return SvidVerificationResult(
            valid=False,
            svid_type="jwt-svid",
            spiffe_id=None,
            ttl_seconds=None,
            errors=errors + [f"Malformed JWT-SVID Base64URL/JSON encoding: {exc}"],
        )

    alg = str(header.get("alg", "")).upper()
    if alg not in {"ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "EDDSA"}:
        errors.append(f"Disallowed or insecure JWT-SVID algorithm: {alg!r}")
    if not header.get("kid"):
        errors.append("JWT-SVID header missing required key identifier (kid)")

    sub = payload.get("sub", "")
    parsed: SpiffeId | None = None
    try:
        parsed = parse_spiffe_id(sub)
        if not parsed.path:
            errors.append("JWT-SVID sub must include a workload path")
    except ValueError as exc:
        errors.append(f"Invalid JWT-SVID sub SPIFFE ID: {exc}")

    if parsed and expected_trust_domain and parsed.trust_domain != expected_trust_domain:
        errors.append(
            f"JWT-SVID trust domain '{parsed.trust_domain}' does not match '{expected_trust_domain}'"
        )

    aud = payload.get("aud")
    aud_list = [aud] if isinstance(aud, str) else (aud if isinstance(aud, list) else [])
    if not aud_list:
        errors.append("JWT-SVID missing required aud claim")
    elif any(str(a).strip() == "*" for a in aud_list):
        errors.append("JWT-SVID aud claim must not contain wildcard '*'")
    elif expected_audience and expected_audience not in aud_list:
        errors.append(f"JWT-SVID audience {aud_list!r} does not contain expected '{expected_audience}'")

    exp = payload.get("exp")
    iat = payload.get("iat")
    nbf = payload.get("nbf")
    ttl: int | None = None
    if not isinstance(exp, int):
        errors.append("JWT-SVID missing integer exp claim")
    else:
        if now_ts >= exp:
            errors.append("JWT-SVID has expired")
        if isinstance(iat, int):
            ttl = exp - iat
            if ttl <= 0:
                errors.append("JWT-SVID exp must be greater than iat")
            elif ttl > max_ttl_seconds:
                errors.append(f"JWT-SVID TTL {ttl}s exceeds maximum policy {max_ttl_seconds}s")
        else:
            errors.append("JWT-SVID missing integer iat claim for TTL enforcement")

    if isinstance(nbf, int) and now_ts < nbf:
        errors.append("JWT-SVID is not yet valid (now < nbf)")

    return SvidVerificationResult(
        valid=len(errors) == 0,
        svid_type="jwt-svid",
        spiffe_id=parsed.raw if parsed else None,
        ttl_seconds=ttl,
        errors=errors,
        claims=payload,
    )


def validate_trust_bundle_federation(
    local_trust_domain: str,
    bundle_endpoint_url: str,
    federates_with: list[str],
    auth_profile: str = "https_spiffe",
    insecure_skip_verify: bool = False,
) -> TrustBundleValidationResult:
    """Validate SPIFFE trust-domain federation endpoint and peer allowlist policy."""
    errors: list[str] = []
    if not _TRUST_DOMAIN_RE.match(local_trust_domain) or local_trust_domain in {"example.org", "localhost"}:
        errors.append(f"Invalid or placeholder local trust domain: {local_trust_domain!r}")

    parsed_url = urlparse(bundle_endpoint_url)
    if parsed_url.scheme.lower() != "https":
        errors.append("Bundle endpoint URL must use HTTPS")
    if not parsed_url.netloc:
        errors.append("Bundle endpoint URL missing host/authority")

    if auth_profile not in {"https_spiffe", "https_web"}:
        errors.append(f"Unsupported federation authentication profile: {auth_profile!r}")
    if insecure_skip_verify:
        errors.append("insecure_skip_verify must be false on SPIFFE federation endpoints")

    if not federates_with:
        errors.append("federates_with peer allowlist cannot be empty")
    else:
        for peer in federates_with:
            if peer == "*" or "*" in peer:
                errors.append(f"Wildcard peer trust domain disallowed: {peer!r}")
            elif peer == local_trust_domain:
                errors.append(f"Self-federation with local trust domain '{peer}' is invalid")
            elif not _TRUST_DOMAIN_RE.match(peer):
                errors.append(f"Invalid peer trust domain syntax: {peer!r}")

    return TrustBundleValidationResult(
        valid=len(errors) == 0,
        local_trust_domain=local_trust_domain,
        bundle_endpoint_url=bundle_endpoint_url,
        errors=errors,
    )


def _make_finding(rule_id: str, file_path: str, line: int, message: str, evidence: str = "") -> Finding:
    meta = RULE_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        pillar=PILLAR_NAME,
        severity=meta["severity"],
        cwe=meta["cwe"],
        title=meta["name"],
        file_path=file_path,
        line=line,
        message=message,
        remediation=meta["remediation"],
        evidence=evidence.strip()[:220],
        frameworks=list(meta["frameworks"]),
    )


def _find_line(lines: list[str], pattern: re.Pattern[str]) -> tuple[int, str] | None:
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        if pattern.search(line):
            return idx, stripped
    return None


def _strip_comments_preserve_lines(text: str) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#") or stripped.startswith("//"):
            out.append("")
        else:
            out.append(line)
    return out


def audit_text(text: str, file_path: str = "<memory>") -> list[Finding]:
    """Audit SPIRE Server/Agent HCL, Kubernetes SPIRE manifests, or workload config text."""
    findings: list[Finding] = []
    lines = text.splitlines()
    code_lines = _strip_comments_preserve_lines(text)
    code_text = "\n".join(code_lines)

    # Track TTL values for SPF-001 and SPF-013 cross-check
    x509_ttl_sec: int | None = None
    ca_ttl_sec: int | None = None
    ca_ttl_line: int = 1

    # SPF-001: X.509-SVID TTL > 3600s or JWT-SVID TTL > 300s
    x509_re = re.compile(
        r"""\b(?:default_x509_svid_ttl|x509_svid_ttl|default_svid_ttl|svid_ttl)\s*[:=]\s*["']?([0-9smhdwSMHDW]+)["']?"""
    )
    jwt_re = re.compile(
        r"""\b(?:default_jwt_svid_ttl|jwt_svid_ttl)\s*[:=]\s*["']?([0-9smhdwSMHDW]+)["']?"""
    )
    for idx, line in enumerate(code_lines, start=1):
        m_x = x509_re.search(line)
        if m_x:
            secs = parse_duration_seconds(m_x.group(1))
            if secs is not None:
                x509_ttl_sec = secs
                if secs > 3600:
                    findings.append(
                        _make_finding(
                            "SPF-001",
                            file_path,
                            idx,
                            f"X.509-SVID TTL is {secs}s ({m_x.group(1)}), exceeding the 3600s (1h) Zero-Trust maximum.",
                            line,
                        )
                    )
        m_j = jwt_re.search(line)
        if m_j:
            secs = parse_duration_seconds(m_j.group(1))
            if secs is not None and secs > 300:
                findings.append(
                    _make_finding(
                        "SPF-001",
                        file_path,
                        idx,
                        f"JWT-SVID TTL is {secs}s ({m_j.group(1)}), exceeding the 300s (5m) short-lived bearer maximum.",
                        line,
                    )
                )

    # SPF-002: Wildcard or weak workload registration selectors
    wildcard_sel_re = re.compile(
        r"""(?:k8s:(?:ns|sa|pod-name|container-name|pod-label):\*|unix:uid:0\b|selector\s*[:=]\s*["']?\*["']?)"""
    )
    m_sel = _find_line(code_lines, wildcard_sel_re)
    if m_sel:
        findings.append(
            _make_finding(
                "SPF-002",
                file_path,
                m_sel[0],
                "Wildcard or root-UID workload selector grants overbroad SVID issuance across workloads.",
                m_sel[1],
            )
        )
    elif re.search(r"""\bselectors\s*[:=]""", code_text):
        has_ns_only = bool(re.search(r"""k8s:ns:[A-Za-z0-9._-]+""", code_text))
        has_sa = bool(re.search(r"""k8s:sa:[A-Za-z0-9._-]+""", code_text))
        has_digest = bool(re.search(r"""k8s:(?:pod-image-digest|container-image)""", code_text))
        if has_ns_only and (not has_sa or not has_digest):
            loc = _find_line(code_lines, re.compile(r"""\bselectors\s*[:=]"""))
            findings.append(
                _make_finding(
                    "SPF-002",
                    file_path,
                    loc[0] if loc else 1,
                    "Kubernetes workload selectors bind namespace without requiring both k8s:sa and k8s:pod-image-digest.",
                    loc[1] if loc else "selectors",
                )
            )

    # SPF-003: Insecure join_token node attestation
    join_tok_re = re.compile(r"""NodeAttestor\s+["']join_token["']|\bjoin_token\s*[:=]""")
    m_jt = _find_line(code_lines, join_tok_re)
    if m_jt:
        findings.append(
            _make_finding(
                "SPF-003",
                file_path,
                m_jt[0],
                "Static join_token node attestation detected; replace with k8s_psat, aws_iid, gcp_iit, or tpm_devid.",
                m_jt[1],
            )
        )

    # SPF-004: Unhardened k8s_psat attestation
    if re.search(r"""k8s_psat""", code_text):
        skip_kub_re = re.compile(r"""skip_kubelet_verification\s*[:=]\s*true""", re.IGNORECASE)
        wildcard_sa_re = re.compile(
            r"""service_account_allow_list\s*[:=]\s*\[[^\]]*["'](?:\*|\*:\*|[^"']*:\*)["']"""
        )
        m_sk = _find_line(code_lines, skip_kub_re)
        m_wsa = _find_line(code_lines, wildcard_sa_re)
        if m_sk:
            findings.append(
                _make_finding(
                    "SPF-004",
                    file_path,
                    m_sk[0],
                    "k8s_psat disables kubelet verification (skip_kubelet_verification = true).",
                    m_sk[1],
                )
            )
        elif m_wsa:
            findings.append(
                _make_finding(
                    "SPF-004",
                    file_path,
                    m_wsa[0],
                    "k8s_psat service_account_allow_list permits wildcard service accounts.",
                    m_wsa[1],
                )
            )
        elif not re.search(r"""\baudience\s*[:=]""", code_text) and not re.search(
            r"""\btoken_path\s*[:=]""", code_text
        ):
            loc = _find_line(code_lines, re.compile(r"""k8s_psat"""))
            findings.append(
                _make_finding(
                    "SPF-004",
                    file_path,
                    loc[0] if loc else 1,
                    "k8s_psat configuration omits explicit projected token audience or token_path binding.",
                    loc[1] if loc else "k8s_psat",
                )
            )

    # SPF-005: Weak cryptographic key types
    weak_key_re = re.compile(
        r"""\b(?:ca_key_type|key_type)\s*[:=]\s*["']?(?:rsa-1024|rsa-2048|sha1)["']?""",
        re.IGNORECASE,
    )
    m_wk = _find_line(code_lines, weak_key_re)
    if m_wk:
        findings.append(
            _make_finding(
                "SPF-005",
                file_path,
                m_wk[0],
                "Weak CA/SVID key type configured; migrate to ec-p256 or ec-p384.",
                m_wk[1],
            )
        )

    # SPF-006: Plaintext HTTP or insecure_skip_verify on SPIFFE federation bundle endpoint
    insec_bundle_re = re.compile(
        r"""(?:bundle_endpoint_url|bundle_endpoint|federation_url)\s*[:=]\s*["']?http://|\binsecure_skip_verify\s*[:=]\s*true""",
        re.IGNORECASE,
    )
    m_ib = _find_line(code_lines, insec_bundle_re)
    if m_ib:
        findings.append(
            _make_finding(
                "SPF-006",
                file_path,
                m_ib[0],
                "SPIFFE trust bundle federation uses plaintext http:// or insecure_skip_verify = true.",
                m_ib[1],
            )
        )

    # SPF-007: Unscoped or wildcard federates_with
    wild_fed_re = re.compile(
        r"""\bfederates_with\s*[:=]\s*(?:\[\s*["']\*["']\s*\]|["']\*["']|\[\s*\])|\bfederatesWith\s*:\s*(?:\[\s*["']?\*["']?\s*\]|["']?\*["']?)"""
    )
    m_wf = _find_line(code_lines, wild_fed_re)
    if m_wf:
        findings.append(
            _make_finding(
                "SPF-007",
                file_path,
                m_wf[0],
                "Trust-domain federation uses wildcard or empty federates_with scoping.",
                m_wf[1],
            )
        )

    # SPF-008: Unnecessary admin or downstream registration privileges
    admin_entry_re = re.compile(r"""\b(?:admin|downstream)\s*[:=]\s*true\b""", re.IGNORECASE)
    m_adm = _find_line(code_lines, admin_entry_re)
    if m_adm:
        findings.append(
            _make_finding(
                "SPF-008",
                file_path,
                m_adm[0],
                "SPIRE registration entry grants privileged admin=true or downstream=true capability.",
                m_adm[1],
            )
        )

    # SPF-009: Host-path Workload API socket exposure
    if re.search(r"""/run/spire/sockets|/tmp/spire-agent""", code_text):
        has_hostpath = bool(re.search(r"""\bhostPath\s*:""", code_text))
        has_rw = bool(re.search(r"""\breadOnly\s*:\s*false\b""", code_text, re.IGNORECASE))
        has_ro = bool(re.search(r"""\breadOnly\s*:\s*true\b""", code_text, re.IGNORECASE))
        has_csi = bool(re.search(r"""csi\.spiffe\.io""", code_text))
        if (has_hostpath and not has_csi) or has_rw or (not has_ro and not has_csi and "volumeMounts" in code_text):
            loc = _find_line(code_lines, re.compile(r"""/run/spire/sockets|/tmp/spire-agent|hostPath"""))
            findings.append(
                _make_finding(
                    "SPF-009",
                    file_path,
                    loc[0] if loc else 1,
                    "SPIRE Workload API socket mounted via hostPath or writable mount instead of read-only csi.spiffe.io CSI driver.",
                    loc[1] if loc else "/run/spire/sockets",
                )
            )

    # SPF-010: Unencrypted SPIRE datastore
    unenc_ds_re = re.compile(
        r"""\bdatabase_type\s*[:=]\s*["']sqlite3["']|\bsslmode\s*=\s*disable\b|\btls\s*=\s*false\b""",
        re.IGNORECASE,
    )
    m_ds = _find_line(code_lines, unenc_ds_re)
    if m_ds:
        findings.append(
            _make_finding(
                "SPF-010",
                file_path,
                m_ds[0],
                "SPIRE datastore uses unencrypted sqlite3 or disables SQL transport TLS (sslmode=disable/tls=false).",
                m_ds[1],
            )
        )

    # SPF-011: Missing CRL/revocation or static disk upstream CA
    rev_re = re.compile(
        r"""UpstreamAuthority\s+["']disk["']|\b(?:disable_crl|skip_crl_check)\s*[:=]\s*true""",
        re.IGNORECASE,
    )
    m_rev = _find_line(code_lines, rev_re)
    if m_rev:
        findings.append(
            _make_finding(
                "SPF-011",
                file_path,
                m_rev[0],
                "Static disk UpstreamAuthority or disabled CRL/revocation check undermines CA rotation and emergency revocation.",
                m_rev[1],
            )
        )

    # SPF-012: JWT-SVID missing strict audience validation
    jwt_aud_re = re.compile(
        r"""\bskip_audience_check\s*[:=]\s*true|\b(?:jwt_audience|expected_audience|audience)\s*[:=]\s*(?:["']\*["']|["']\s*["']|null\b|None\b)""",
        re.IGNORECASE,
    )
    m_ja = _find_line(code_lines, jwt_aud_re)
    if m_ja:
        findings.append(
            _make_finding(
                "SPF-012",
                file_path,
                m_ja[0],
                "JWT-SVID verification allows empty/wildcard audience or skips audience validation.",
                m_ja[1],
            )
        )
    elif re.search(r"""ValidateJWTSVID\s*\([^)]*\)""", code_text):
        call_loc = _find_line(code_lines, re.compile(r"""ValidateJWTSVID\s*\("""))
        if call_loc and re.search(r"""ValidateJWTSVID\s*\([^)]*["'](?:\*|)["']\s*\)""", call_loc[1]):
            findings.append(
                _make_finding(
                    "SPF-012",
                    file_path,
                    call_loc[0],
                    "ValidateJWTSVID invoked with empty or wildcard audience string.",
                    call_loc[1],
                )
            )

    # SPF-013: Misconfigured ca_ttl bounds
    ca_ttl_re = re.compile(r"""\bca_ttl\s*[:=]\s*["']?([0-9smhdwSMHDW]+)["']?""")
    for idx, line in enumerate(code_lines, start=1):
        m_ca = ca_ttl_re.search(line)
        if m_ca:
            secs = parse_duration_seconds(m_ca.group(1))
            if secs is not None:
                ca_ttl_sec = secs
                ca_ttl_line = idx
                if secs > 259200:  # > 72h
                    findings.append(
                        _make_finding(
                            "SPF-013",
                            file_path,
                            idx,
                            f"SPIRE Server ca_ttl is {secs}s ({m_ca.group(1)}), exceeding the 72h (259200s) upper bound.",
                            line,
                        )
                    )
                elif x509_ttl_sec is not None and secs <= x509_ttl_sec * 2:
                    findings.append(
                        _make_finding(
                            "SPF-013",
                            file_path,
                            idx,
                            f"SPIRE Server ca_ttl ({secs}s) must be strictly greater than 2x default_x509_svid_ttl ({x509_ttl_sec}s).",
                            line,
                        )
                    )
    if (
        ca_ttl_sec is not None
        and x509_ttl_sec is not None
        and ca_ttl_sec <= x509_ttl_sec * 2
        and not any(f.rule_id == "SPF-013" for f in findings)
    ):
        findings.append(
            _make_finding(
                "SPF-013",
                file_path,
                ca_ttl_line,
                f"SPIRE Server ca_ttl ({ca_ttl_sec}s) must be strictly greater than 2x default_x509_svid_ttl ({x509_ttl_sec}s).",
                lines[ca_ttl_line - 1] if ca_ttl_line <= len(lines) else "ca_ttl",
            )
        )

    # SPF-014: Insecure trust_domain naming/wildcards
    td_re = re.compile(r"""\btrust_domain\s*[:=]\s*["']([^"']+)["']""")
    for idx, line in enumerate(code_lines, start=1):
        m_td = td_re.search(line)
        if m_td:
            td_val = m_td.group(1).strip()
            bad_placeholder = td_val.lower() in {"example.org", "example.com", "localhost", "local", "test"}
            bad_syntax = (
                "*" in td_val
                or "spiffe://" in td_val
                or "/" in td_val
                or not _TRUST_DOMAIN_RE.match(td_val)
            )
            if bad_placeholder or bad_syntax:
                findings.append(
                    _make_finding(
                        "SPF-014",
                        file_path,
                        idx,
                        f"Insecure or invalid SPIFFE trust_domain value: {td_val!r}.",
                        line,
                    )
                )

    # SPF-015: Missing SPIRE Server/Agent audit logging
    audit_off_re = re.compile(r"""\baudit_log_enabled\s*[:=]\s*false\b""", re.IGNORECASE)
    m_aoff = _find_line(code_lines, audit_off_re)
    if m_aoff:
        findings.append(
            _make_finding(
                "SPF-015",
                file_path,
                m_aoff[0],
                "SPIRE audit logging explicitly disabled (audit_log_enabled = false).",
                m_aoff[1],
            )
        )
    elif re.search(r"""\bserver\s*\{""", code_text) and re.search(r"""\btrust_domain\s*=""", code_text):
        if not re.search(r"""\baudit_log_enabled\s*=\s*true""", code_text, re.IGNORECASE):
            loc = _find_line(code_lines, re.compile(r"""\bserver\s*\{"""))
            findings.append(
                _make_finding(
                    "SPF-015",
                    file_path,
                    loc[0] if loc else 1,
                    "SPIRE server block omits audit_log_enabled = true.",
                    loc[1] if loc else "server {",
                )
            )

    return findings


def audit_file(path: Path) -> list[Finding]:
    """Audit a single file on disk."""
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    return audit_text(text, file_path=str(path))


def audit_path(target: str | Path) -> list[Finding]:
    """Recursively audit a file or directory for SPIFFE/SPIRE security issues."""
    root = Path(target)
    if root.is_file():
        return audit_file(root)
    if not root.is_dir():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    findings: list[Finding] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if any(part in {".git", "__pycache__", "node_modules", ".venv"} for part in p.parts):
            continue
        if p.suffix.lower() not in ALLOWED_EXTENSIONS and "spire" not in p.name.lower():
            continue
        findings.extend(audit_file(p))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pillar I SPIFFE/SPIRE Workload Identity Auditor (SPF-001..SPF-015 | LS-137 / tool_301)"
    )
    parser.add_argument("target", help="File or directory to audit")
    parser.add_argument(
        "--fail-on",
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default="HIGH",
        help="Minimum severity threshold to fail with exit code 2 (default: HIGH)",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    args = parser.parse_args(argv)

    try:
        findings = audit_path(args.target)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    threshold = SEVERITY_RANK[args.fail_on]
    blocking = [f for f in findings if SEVERITY_RANK[f.severity] >= threshold]

    if args.json:
        payload = {
            "pillar": PILLAR_NAME,
            "target": str(args.target),
            "total_findings": len(findings),
            "blocking_findings": len(blocking),
            "fail_on": args.fail_on,
            "status": "BLOCKED" if blocking else "PASSED",
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity}] {f.rule_id} ({f.cwe}) {f.file_path}:{f.line} - {f.message}")
        print(
            f"Summary: {len(findings)} findings ({len(blocking)} >= {args.fail_on}) -> "
            f"{'BLOCKED' if blocking else 'PASSED'}"
        )

    return 2 if blocking else 0


if __name__ == "__main__":
    raise SystemExit(main())
