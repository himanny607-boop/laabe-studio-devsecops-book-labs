#!/usr/bin/env python3
"""Zero-Dependency JWT/JOSE & JWKS Offline Security Audit Engine (Python 3.11+).

Implements deterministic, offline RFC 7515 / 7517 / 7518 / 7519 / 9068 security
auditing using only the Python standard library.

Exit Codes:
    0: Pass (no findings at or above the configured severity threshold)
    1: Policy failure (one or more findings at or above threshold)
    2: Input, I/O, or CLI invocation error
"""

from __future__ import annotations

import argparse
import base64
import binascii
import dataclasses
import hashlib
import hmac
import ipaddress
import json
import math
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlparse


TOOL_NAME = "ZeroDep-JWT-JOSE-Auditor"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")

STANDARD_JWS_HEADER_PARAMS = frozenset(
    {
        "alg",
        "jku",
        "jwk",
        "kid",
        "x5u",
        "x5c",
        "x5t",
        "x5t#S256",
        "typ",
        "cty",
        "crit",
    }
)

DEFAULT_ALLOWED_ALGS = frozenset({"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"})

HMAC_ALGS: dict[str, tuple[Any, int]] = {
    "HS256": (hashlib.sha256, 32),
    "HS384": (hashlib.sha384, 48),
    "HS512": (hashlib.sha512, 64),
}

ALLOWED_EC_CURVES = frozenset({"P-256", "P-384", "P-521"})
ALLOWED_OKP_CURVES = frozenset({"Ed25519", "Ed448"})
PRIVATE_JWK_FIELDS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})

PEM_PUBLIC_MARKERS = (
    "-----BEGIN PUBLIC KEY-----",
    "-----BEGIN RSA PUBLIC KEY-----",
    "-----BEGIN CERTIFICATE-----",
    "-----BEGIN EC PUBLIC KEY-----",
    "ssh-rsa ",
    "ssh-ed25519 ",
)

WEAK_SECRET_DICTIONARY = frozenset(
    {
        "secret",
        "password",
        "changeme",
        "jwtsecret",
        "jwt_secret",
        "supersecret",
        "mysecretkey",
        "default",
        "test",
        "testing",
        "development",
        "dev-secret",
        "123456",
        "12345678",
        "qwerty",
        "admin",
        "letmein",
        "your-256-bit-secret",
        "shhhhh",
    }
)

SENSITIVE_CLAIM_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "private_key",
        "ssn",
        "social_security_number",
        "credit_card",
        "card_number",
        "cvv",
        "cvc",
        "pin",
        "access_token",
        "refresh_token",
        "db_password",
    }
)

SENSITIVE_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PEM key material", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("US SSN pattern", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("Payment card digits", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
    ("Cloud access key prefix", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)

KID_TRAVERSAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\.\.(?:/|\\)"),
    re.compile(r"%2e%2e", re.IGNORECASE),
    re.compile(r"\x00"),
    re.compile(r"^/(?:etc|var|proc|root|home|tmp|dev|sys)/", re.IGNORECASE),
)

KID_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SQL quote/comment meta-syntax", re.compile(r"(?:'|\x22)\s*(?:or|and|union|select|--|#|;)", re.IGNORECASE)),
    ("SQL UNION/SELECT clause", re.compile(r"\bunion\b.+\bselect\b", re.IGNORECASE)),
    ("SQL tautology clause", re.compile(r"\bor\b\s+\d+\s*=\s*\d+", re.IGNORECASE)),
    ("SQL statement terminator/comment", re.compile(r"(?:--|\*/|/\*|;\s*(?:drop|select|insert|update|delete))", re.IGNORECASE)),
    ("Shell command meta-character", re.compile(r"(?:`|\$\(|\||&&|\r|\n)")),
)


class Severity(str, Enum):
    """Finding severity ordered from highest to lowest impact."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


RULE_CATALOG: dict[str, dict[str, str]] = {
    "JWT-001": {
        "name": "MalformedCompactSerialization",
        "severity": "CRITICAL",
        "short": "Malformed JWS compact serialization or non-object JSON segment.",
        "remediation": "Reject tokens that do not contain exactly three dot-separated segments with UTF-8 JSON object header and payload.",
    },
    "JWT-002": {
        "name": "NonCanonicalBase64Url",
        "severity": "HIGH",
        "short": "Base64URL encoding violates RFC 7515 strict canonical form.",
        "remediation": "Reject padding ('='), non-Base64URL characters, invalid lengths, and non-zero trailing bit patterns before decoding.",
    },
    "JWT-003": {
        "name": "UnsignedOrNoneAlgorithm",
        "severity": "CRITICAL",
        "short": "Token uses 'alg: none' or omits the algorithm header.",
        "remediation": "Unconditionally reject 'none' and empty algorithms; bind verification keys to explicit server-side algorithm policies.",
    },
    "JWT-004": {
        "name": "DisallowedSigningAlgorithm",
        "severity": "HIGH",
        "short": "Token signing algorithm is outside the configured allowlist.",
        "remediation": "Restrict accepted algorithms to an explicit allowlist matching the key type (e.g., ES256, EdDSA, PS256, RS256).",
    },
    "JWT-005": {
        "name": "AlgorithmConfusionRisk",
        "severity": "CRITICAL",
        "short": "Symmetric HMAC algorithm paired with asymmetric key material or policy.",
        "remediation": "Never derive the verification algorithm from the untrusted token header; strictly separate symmetric and asymmetric key stores.",
    },
    "JWT-006": {
        "name": "UntrustedOrInsecureJkuHeader",
        "severity": "CRITICAL",
        "short": "Untrusted, non-HTTPS, or SSRF-prone 'jku' header detected.",
        "remediation": "Disable dynamic 'jku' resolution or restrict it strictly to HTTPS URLs on a pre-configured internal allowlist without redirects.",
    },
    "JWT-007": {
        "name": "UntrustedOrInsecureX5uHeader",
        "severity": "CRITICAL",
        "short": "Untrusted, non-HTTPS, or SSRF-prone 'x5u' header detected.",
        "remediation": "Ignore untrusted 'x5u' certificate URLs or pin strictly to verified HTTPS endpoints with SSRF egress filtering.",
    },
    "JWT-008": {
        "name": "EmbeddedJwkTrustBoundaryViolation",
        "severity": "CRITICAL",
        "short": "Token embeds an inline 'jwk' public key inside the untrusted header.",
        "remediation": "Ignore inline 'jwk' headers for bearer/access tokens; resolve verification keys exclusively from trusted server-side key sets.",
    },
    "JWT-009": {
        "name": "UnpinnedEmbeddedX5cChain",
        "severity": "HIGH",
        "short": "Token embeds an inline 'x5c' certificate chain without explicit trust pinning.",
        "remediation": "Reject inline 'x5c' headers unless validated against a dedicated, pinned root CA bundle with full revocation checking.",
    },
    "JWT-010": {
        "name": "KidPathTraversalPattern",
        "severity": "CRITICAL",
        "short": "Header 'kid' contains filesystem path traversal or absolute path patterns.",
        "remediation": "Treat 'kid' as an opaque map lookup key matching a strict regex (e.g., ^[A-Za-z0-9._-]{1,64}$); never concatenate into paths.",
    },
    "JWT-011": {
        "name": "KidInjectionMetaSyntax",
        "severity": "CRITICAL",
        "short": "Header 'kid' contains SQL or shell injection meta-syntax.",
        "remediation": "Validate 'kid' against a strict identifier allowlist and use parameterized queries or in-memory JWKS dictionaries.",
    },
    "JWT-012": {
        "name": "InvalidOrUnsupportedCritHeader",
        "severity": "HIGH",
        "short": "Header 'crit' is malformed or lists unsupported critical extensions.",
        "remediation": "Per RFC 7515 Section 4.1.11, reject any token containing a 'crit' parameter unless every listed extension is explicitly implemented.",
    },
    "JWT-013": {
        "name": "MissingOrExpiredExpClaim",
        "severity": "HIGH",
        "short": "Token lacks a valid numeric 'exp' claim or is expired.",
        "remediation": "Require numeric 'exp' on all access tokens and enforce strict expiration checks with bounded clock skew (<= 60 seconds).",
    },
    "JWT-014": {
        "name": "ExcessiveTokenLifetime",
        "severity": "MEDIUM",
        "short": "Token lifetime exceeds the configured maximum TTL threshold.",
        "remediation": "Keep access token TTLs short (5-15 minutes) and rely on rotating refresh tokens for long-lived sessions.",
    },
    "JWT-015": {
        "name": "InvalidIatOrNbfWindow",
        "severity": "MEDIUM",
        "short": "Token 'iat' or 'nbf' claim is missing, non-numeric, or temporally inconsistent.",
        "remediation": "Include valid numeric 'iat' and validate 'nbf <= now + skew' and 'nbf < exp'.",
    },
    "JWT-016": {
        "name": "MissingOrMismatchedIssOrAud",
        "severity": "MEDIUM",
        "short": "Token omits or mismatches expected 'iss' or 'aud' trust boundary claims.",
        "remediation": "Enforce exact 'iss' and 'aud' validation to prevent cross-tenant and cross-service token confusion.",
    },
    "JWT-017": {
        "name": "MissingJtiOrUnexpectedTyp",
        "severity": "LOW",
        "short": "Token lacks replay-tracking 'jti' claim or violates expected 'typ' header.",
        "remediation": "Emit unique 'jti' identifiers and enforce explicit typing such as 'typ: at+jwt' (RFC 9068) to block cross-JWT confusion.",
    },
    "JWT-018": {
        "name": "SensitivePayloadDataExposure",
        "severity": "HIGH",
        "short": "Unencrypted JWS payload contains sensitive PII or credential fields.",
        "remediation": "Remember that JWS payloads are only Base64URL-encoded, never encrypted; strip secrets and sensitive PII or use JWE.",
    },
    "JWT-019": {
        "name": "WeakHmacSigningSecret",
        "severity": "CRITICAL",
        "short": "HMAC signing secret fails minimum byte length, entropy, or dictionary checks.",
        "remediation": "Use at least 256/384/512 bits of CSPRNG entropy matching HS256/HS384/HS512, or migrate to asymmetric EdDSA/ES256/PS256.",
    },
    "JWT-020": {
        "name": "InvalidHmacSignature",
        "severity": "CRITICAL",
        "short": "HMAC signature verification failed or signature segment is empty.",
        "remediation": "Verify signatures over exact ASCII signing input using constant-time hmac.compare_digest before trusting any payload claim.",
    },
    "JWT-021": {
        "name": "JwksMetadataOrDuplicateKidError",
        "severity": "HIGH",
        "short": "JWKS structure is invalid, contains duplicate 'kid', or lacks key metadata.",
        "remediation": "Ensure JWKS publishes a valid 'keys' array where every key carries a unique 'kid', explicit 'kty', 'use', and 'alg'.",
    },
    "JWT-022": {
        "name": "JwksWeakCryptographicParameters",
        "severity": "CRITICAL",
        "short": "JWKS contains weak RSA modulus (<2048-bit), weak curve, or symmetric 'oct' key.",
        "remediation": "Enforce RSA >= 2048 bits (e >= 65537), standard NIST/Edwards curves, and never expose symmetric 'oct' keys in public JWKS.",
    },
    "JWT-023": {
        "name": "JwksPrivateKeyMaterialLeak",
        "severity": "CRITICAL",
        "short": "Public JWKS entry exposes private or symmetric secret key parameters.",
        "remediation": "Immediately rotate and revoke the exposed key; filter JWKS serializers to emit public key parameters only.",
    },
    "JWT-024": {
        "name": "JwksRotationHygieneFinding",
        "severity": "MEDIUM",
        "short": "JWKS contains expired/revoked keys or lacks overlap staging for safe rotation.",
        "remediation": "Remove expired/revoked keys past the grace window and stage a standby verification key prior to signing cutover.",
    },
}


@dataclass(frozen=True)
class AuditFinding:
    """Single deterministic security audit finding."""

    rule_id: str
    severity: Severity
    message: str
    target: str = "jwt"
    field_path: str = ""
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "target": self.target,
            "field_path": self.field_path,
            "evidence": self.evidence,
            "remediation": self.remediation or RULE_CATALOG.get(self.rule_id, {}).get("remediation", ""),
        }


@dataclass
class AuditPolicy:
    """Configurable verification and security policy for offline JWT/JWKS audits."""

    allowed_algs: frozenset[str] = DEFAULT_ALLOWED_ALGS
    allow_symmetric: bool = False
    expected_key_type: str = "asymmetric"  # "asymmetric" | "symmetric" | "any"
    trusted_jku_hosts: frozenset[str] = frozenset()
    trusted_x5u_hosts: frozenset[str] = frozenset()
    allow_x5c: bool = False
    supported_crit: frozenset[str] = frozenset()
    expected_iss: str | None = None
    expected_aud: str | None = None
    expected_typ: str | None = None
    require_jti: bool = False
    max_ttl_seconds: int = 900
    clock_skew_seconds: int = 60
    min_rsa_bits: int = 2048
    require_jwks_overlap: bool = False
    now_ts: int | None = None


@dataclass
class DecodedToken:
    """Parsed components of a compact JWS token."""

    raw_header: str
    raw_payload: str
    raw_signature: str
    header: dict[str, Any]
    payload: dict[str, Any]
    signature_bytes: bytes


@dataclass
class AuditReport:
    """Aggregated audit result with multi-format export helpers."""

    target: str
    findings: list[AuditFinding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def exceeds_threshold(self, threshold: Severity) -> bool:
        return any(f.severity.rank >= threshold.rank for f in self.findings)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "target": self.target,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total_findings": len(self.findings),
                "by_severity": self.counts_by_severity(),
            },
            "metadata": self.metadata,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)

    def to_markdown(self) -> str:
        counts = self.counts_by_severity()
        lines = [
            f"# {TOOL_NAME} Security Audit Report",
            "",
            f"- **Target**: `{self.target}`",
            f"- **Total Findings**: `{len(self.findings)}`",
            f"- **Severity Breakdown**: CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}, INFO={counts['INFO']}",
            "",
        ]
        if not self.findings:
            lines.append("No security findings detected under the active policy.")
            return "\n".join(lines) + "\n"

        lines.extend(
            [
                "| Rule ID | Severity | Location | Finding | Remediation |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for finding in self.findings:
            rem = finding.remediation or RULE_CATALOG.get(finding.rule_id, {}).get("remediation", "")
            loc = finding.field_path or finding.target
            msg = finding.message.replace("|", "\\|")
            rem_clean = rem.replace("|", "\\|")
            lines.append(f"| `{finding.rule_id}` | **{finding.severity.value}** | `{loc}` | {msg} | {rem_clean} |")
        return "\n".join(lines) + "\n"

    def to_sarif(self) -> dict[str, Any]:
        rules = []
        seen_rules: set[str] = set()
        for finding in self.findings:
            if finding.rule_id in seen_rules:
                continue
            seen_rules.add(finding.rule_id)
            meta = RULE_CATALOG.get(finding.rule_id, {})
            rules.append(
                {
                    "id": finding.rule_id,
                    "name": meta.get("name", finding.rule_id),
                    "shortDescription": {"text": meta.get("short", finding.message)},
                    "help": {"text": meta.get("remediation", finding.remediation)},
                    "properties": {
                        "security-severity": _sarif_security_severity(finding.severity),
                        "tags": ["security", "jwt", "jose", "jwks"],
                    },
                }
            )

        results = []
        for finding in self.findings:
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": finding.severity.sarif_level,
                    "message": {"text": finding.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.target},
                                "region": {"startLine": 1},
                            },
                            "logicalLocations": [
                                {
                                    "fullyQualifiedName": finding.field_path or finding.target,
                                    "kind": "member",
                                }
                            ],
                        }
                    ],
                    "properties": {
                        "severity": finding.severity.value,
                        "evidence": finding.evidence,
                    },
                }
            )

        return {
            "$schema": SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": TOOL_NAME,
                            "version": TOOL_VERSION,
                            "informationUri": "https://laabe-studio.pages.dev/tools/",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }


def _sarif_security_severity(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "9.5",
        Severity.HIGH: "7.8",
        Severity.MEDIUM: "5.5",
        Severity.LOW: "3.0",
        Severity.INFO: "1.0",
    }[severity]


def b64url_encode(data: bytes) -> str:
    """Encode bytes into unpadded RFC 7515 Base64URL ASCII."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def strict_b64url_decode(segment: str) -> tuple[bytes | None, str | None]:
    """Strictly decode an unpadded Base64URL segment per RFC 7515 Appendix C.

    Rejects:
      - '=' padding characters
      - characters outside [A-Za-z0-9_-]
      - invalid modulus length (len % 4 == 1)
      - non-canonical trailing unused bits in the final sextet
    """
    if "=" in segment:
        return None, "Base64URL segment contains forbidden '=' padding."
    if not B64URL_RE.match(segment):
        return None, "Base64URL segment contains non-alphabet characters."
    rem = len(segment) % 4
    if rem == 1:
        return None, "Base64URL segment has invalid length (mod 4 == 1)."
    if segment == "":
        return b"", None

    padded = segment + ("=" * ((4 - rem) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        return None, f"Base64URL decode failed: {exc}"

    # Verify canonical trailing bits via exact round-trip comparison.
    canonical = b64url_encode(raw)
    if canonical != segment:
        return None, "Base64URL segment contains non-canonical trailing bits."
    return raw, None


def shannon_entropy_bits_per_char(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def sign_hs_jwt(header: Mapping[str, Any], payload: Mapping[str, Any], secret: str | bytes, alg: str = "HS256") -> str:
    """Create an HMAC-signed JWS compact token using only Python stdlib."""
    if alg not in HMAC_ALGS:
        raise ValueError(f"Unsupported HMAC algorithm: {alg}")
    digest_fn, _ = HMAC_ALGS[alg]
    hdr = dict(header)
    hdr["alg"] = alg
    hdr_b64 = b64url_encode(json.dumps(hdr, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    pay_b64 = b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{hdr_b64}.{pay_b64}".encode("ascii")
    key_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    sig = hmac.new(key_bytes, signing_input, digest_fn).digest()
    return f"{hdr_b64}.{pay_b64}.{b64url_encode(sig)}"


def verify_hs_signature(token: str, secret: str | bytes, alg: str) -> bool:
    """Verify an HMAC JWS signature in constant time."""
    if alg not in HMAC_ALGS:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    sig_bytes, err = strict_b64url_decode(parts[2])
    if err is not None or sig_bytes is None or len(sig_bytes) == 0:
        return False
    digest_fn, _ = HMAC_ALGS[alg]
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    key_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    expected = hmac.new(key_bytes, signing_input, digest_fn).digest()
    return hmac.compare_digest(sig_bytes, expected)


def _is_ssrf_or_private_host(hostname: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return True
    if host in {"localhost", "localhost.localdomain", "metadata.google.internal"}:
        return True
    if host.endswith(".local") or host.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def _audit_remote_key_url(
    url_value: Any,
    header_name: str,
    rule_id: str,
    trusted_hosts: frozenset[str],
    target: str,
) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    if not isinstance(url_value, str) or not url_value.strip():
        findings.append(
            AuditFinding(
                rule_id=rule_id,
                severity=Severity.CRITICAL,
                message=f"Header '{header_name}' is present but not a valid non-empty URL string.",
                target=target,
                field_path=f"header.{header_name}",
                evidence=repr(url_value),
            )
        )
        return findings

    parsed = urlparse(url_value)
    reasons: list[str] = []
    if parsed.scheme.lower() != "https":
        reasons.append(f"non-HTTPS scheme '{parsed.scheme or 'missing'}'")
    if parsed.username or parsed.password:
        reasons.append("embedded URL userinfo credentials (potential authority confusion)")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        reasons.append("missing hostname")
    elif _is_ssrf_or_private_host(hostname):
        reasons.append(f"private/loopback/metadata SSRF target host '{hostname}'")
    if not trusted_hosts:
        reasons.append("dynamic remote key URL fetching is not permitted (no trusted host allowlist configured)")
    elif hostname not in {h.lower() for h in trusted_hosts}:
        reasons.append(f"host '{hostname}' is not in trusted allowlist")

    if reasons:
        findings.append(
            AuditFinding(
                rule_id=rule_id,
                severity=Severity.CRITICAL,
                message=f"Insecure '{header_name}' header URL detected: {'; '.join(reasons)}.",
                target=target,
                field_path=f"header.{header_name}",
                evidence=url_value,
            )
        )
    return findings


def _scan_sensitive_claims(obj: Any, path_prefix: str = "payload") -> list[tuple[str, str]]:
    """Recursively scan decoded JWT payload for sensitive keys or secret-like values."""
    hits: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_lower = str(key).lower()
            current_path = f"{path_prefix}.{key}"
            if key_lower in SENSITIVE_CLAIM_KEYS or any(
                tok in key_lower for tok in ("password", "secret", "private_key", "credit_card", "ssn")
            ):
                hits.append((current_path, f"sensitive claim name '{key}'"))
            hits.extend(_scan_sensitive_claims(value, current_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_scan_sensitive_claims(item, f"{path_prefix}[{idx}]"))
    elif isinstance(obj, str):
        for label, pattern in SENSITIVE_VALUE_PATTERNS:
            if pattern.search(obj):
                hits.append((path_prefix, f"value matches {label}"))
    return hits


def _looks_like_public_key_material(secret: str | bytes) -> bool:
    text = secret.decode("utf-8", errors="ignore") if isinstance(secret, bytes) else secret
    return any(marker in text for marker in PEM_PUBLIC_MARKERS)


class JwtJoseAuditor:
    """Offline RFC 7515/7517/7518/7519 JWT, JOSE, and JWKS security auditor."""

    def __init__(self, policy: AuditPolicy | None = None) -> None:
        self.policy = policy or AuditPolicy()

    def audit_token(
        self,
        token: str,
        *,
        hmac_secret: str | bytes | None = None,
        target: str = "token.jwt",
    ) -> AuditReport:
        report = AuditReport(target=target)
        cleaned = token.strip()
        parts = cleaned.split(".")
        if len(parts) != 3:
            detail = (
                "5-segment JWE compact token detected; JWS signature audit requires 3 segments."
                if len(parts) == 5
                else f"Expected 3 dot-separated segments, found {len(parts)}."
            )
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-001",
                    severity=Severity.CRITICAL,
                    message=f"Malformed JWS compact serialization: {detail}",
                    target=target,
                    field_path="token",
                    evidence=f"segments={len(parts)}",
                )
            )
            return report

        raw_header, raw_payload, raw_signature = parts
        header_bytes, hdr_b64_err = strict_b64url_decode(raw_header)
        if hdr_b64_err:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-002",
                    severity=Severity.HIGH,
                    message=f"Header segment violates strict Base64URL: {hdr_b64_err}",
                    target=target,
                    field_path="header",
                    evidence=raw_header[:64],
                )
            )
            header_bytes = _lenient_b64url_fallback(raw_header)

        payload_bytes, pay_b64_err = strict_b64url_decode(raw_payload)
        if pay_b64_err:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-002",
                    severity=Severity.HIGH,
                    message=f"Payload segment violates strict Base64URL: {pay_b64_err}",
                    target=target,
                    field_path="payload",
                    evidence=raw_payload[:64],
                )
            )
            payload_bytes = _lenient_b64url_fallback(raw_payload)

        sig_bytes, sig_b64_err = strict_b64url_decode(raw_signature)
        if sig_b64_err:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-002",
                    severity=Severity.HIGH,
                    message=f"Signature segment violates strict Base64URL: {sig_b64_err}",
                    target=target,
                    field_path="signature",
                    evidence=raw_signature[:64],
                )
            )
            sig_bytes = _lenient_b64url_fallback(raw_signature)

        header = _parse_json_object(header_bytes)
        if header is None:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-001",
                    severity=Severity.CRITICAL,
                    message="Decoded JWS header is not a valid UTF-8 JSON object.",
                    target=target,
                    field_path="header",
                )
            )
            return report

        payload = _parse_json_object(payload_bytes)
        if payload is None:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-001",
                    severity=Severity.CRITICAL,
                    message="Decoded JWS payload is not a valid UTF-8 JSON object.",
                    target=target,
                    field_path="payload",
                )
            )
            return report

        decoded = DecodedToken(
            raw_header=raw_header,
            raw_payload=raw_payload,
            raw_signature=raw_signature,
            header=header,
            payload=payload,
            signature_bytes=sig_bytes or b"",
        )
        report.metadata["header_alg"] = header.get("alg")
        report.metadata["header_kid"] = header.get("kid")
        report.metadata["header_typ"] = header.get("typ")

        self._audit_header(decoded, hmac_secret=hmac_secret, report=report)
        self._audit_payload(decoded, report=report)
        self._audit_crypto(cleaned, decoded, hmac_secret=hmac_secret, report=report)
        return report

    def _audit_header(
        self,
        decoded: DecodedToken,
        *,
        hmac_secret: str | bytes | None,
        report: AuditReport,
    ) -> None:
        header = decoded.header
        target = report.target
        alg = header.get("alg")

        # JWT-003: alg: none or missing
        if not isinstance(alg, str) or not alg.strip() or alg.strip().lower() == "none":
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-003",
                    severity=Severity.CRITICAL,
                    message=f"Token declares forbidden or missing signing algorithm: alg={alg!r}.",
                    target=target,
                    field_path="header.alg",
                    evidence=f"alg={alg!r}",
                )
            )
        else:
            # JWT-005: Algorithm confusion checks
            if alg in HMAC_ALGS:
                if hmac_secret is not None and _looks_like_public_key_material(hmac_secret):
                    report.findings.append(
                        AuditFinding(
                            rule_id="JWT-005",
                            severity=Severity.CRITICAL,
                            message=(
                                f"Algorithm confusion detected: symmetric '{alg}' token evaluated "
                                "with PEM/asymmetric public key material as HMAC secret."
                            ),
                            target=target,
                            field_path="header.alg",
                            evidence=f"alg={alg}, key_format=PEM_PUBLIC",
                        )
                    )
                elif self.policy.expected_key_type == "asymmetric" and not self.policy.allow_symmetric:
                    report.findings.append(
                        AuditFinding(
                            rule_id="JWT-005",
                            severity=Severity.CRITICAL,
                            message=(
                                f"Symmetric algorithm '{alg}' presented against an asymmetric-only "
                                "verification policy (RS256/ES256-to-HS256 confusion risk)."
                            ),
                            target=target,
                            field_path="header.alg",
                            evidence=f"alg={alg}, expected_key_type={self.policy.expected_key_type}",
                        )
                    )

            # JWT-004: Explicit algorithm allowlist
            effective_allowlist = set(self.policy.allowed_algs)
            if self.policy.allow_symmetric:
                effective_allowlist.update(HMAC_ALGS.keys())
            if alg not in effective_allowlist:
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-004",
                        severity=Severity.HIGH,
                        message=f"Signing algorithm '{alg}' is not in the configured allowlist.",
                        target=target,
                        field_path="header.alg",
                        evidence=f"alg={alg}",
                    )
                )

        # JWT-006: jku header
        if "jku" in header:
            report.findings.extend(
                _audit_remote_key_url(
                    header["jku"], "jku", "JWT-006", self.policy.trusted_jku_hosts, target
                )
            )

        # JWT-007: x5u header
        if "x5u" in header:
            report.findings.extend(
                _audit_remote_key_url(
                    header["x5u"], "x5u", "JWT-007", self.policy.trusted_x5u_hosts, target
                )
            )

        # JWT-008: embedded jwk
        if "jwk" in header:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-008",
                    severity=Severity.CRITICAL,
                    message="Token embeds an inline 'jwk' key inside the untrusted JOSE header.",
                    target=target,
                    field_path="header.jwk",
                    evidence=str(type(header["jwk"]).__name__),
                )
            )

        # JWT-009: embedded x5c
        if "x5c" in header and not self.policy.allow_x5c:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-009",
                    severity=Severity.HIGH,
                    message="Token embeds an inline 'x5c' certificate chain without explicit trust pinning.",
                    target=target,
                    field_path="header.x5c",
                    evidence=f"chain_len={len(header['x5c']) if isinstance(header['x5c'], list) else 'invalid'}",
                )
            )

        # JWT-010 & JWT-011: kid traversal and injection
        if "kid" in header:
            kid = header["kid"]
            if not isinstance(kid, str):
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-010",
                        severity=Severity.CRITICAL,
                        message="Header 'kid' must be a string identifier.",
                        target=target,
                        field_path="header.kid",
                        evidence=repr(kid),
                    )
                )
            else:
                for pat in KID_TRAVERSAL_PATTERNS:
                    if pat.search(kid):
                        report.findings.append(
                            AuditFinding(
                                rule_id="JWT-010",
                                severity=Severity.CRITICAL,
                                message="Header 'kid' contains path traversal or filesystem path syntax.",
                                target=target,
                                field_path="header.kid",
                                evidence=kid,
                            )
                        )
                        break

                for label, pat in KID_INJECTION_PATTERNS:
                    if pat.search(kid):
                        report.findings.append(
                            AuditFinding(
                                rule_id="JWT-011",
                                severity=Severity.CRITICAL,
                                message=f"Header 'kid' contains injection risk ({label}).",
                                target=target,
                                field_path="header.kid",
                                evidence=kid,
                            )
                        )
                        break

        # JWT-012: crit header validation (RFC 7515 Section 4.1.11)
        if "crit" in header:
            crit = header["crit"]
            if not isinstance(crit, list) or len(crit) == 0 or not all(isinstance(x, str) and x for x in crit):
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-012",
                        severity=Severity.HIGH,
                        message="Header 'crit' must be a non-empty array of non-empty extension header names.",
                        target=target,
                        field_path="header.crit",
                        evidence=repr(crit),
                    )
                )
            else:
                std_overlap = [c for c in crit if c in STANDARD_JWS_HEADER_PARAMS]
                missing_in_hdr = [c for c in crit if c not in header]
                unsupported = [c for c in crit if c not in self.policy.supported_crit]
                issues: list[str] = []
                if std_overlap:
                    issues.append(f"lists standard JWS params {std_overlap}")
                if missing_in_hdr:
                    issues.append(f"references absent header params {missing_in_hdr}")
                if unsupported:
                    issues.append(f"unrecognized critical extensions {unsupported}")
                if issues:
                    report.findings.append(
                        AuditFinding(
                            rule_id="JWT-012",
                            severity=Severity.HIGH,
                            message=f"Invalid or unsupported 'crit' header: {'; '.join(issues)}.",
                            target=target,
                            field_path="header.crit",
                            evidence=json.dumps(crit),
                        )
                    )

        # JWT-017 (typ portion)
        if self.policy.expected_typ is not None:
            actual_typ = header.get("typ")
            if not isinstance(actual_typ, str) or actual_typ.lower() != self.policy.expected_typ.lower():
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-017",
                        severity=Severity.LOW,
                        message=f"Header 'typ' mismatch: expected '{self.policy.expected_typ}', found {actual_typ!r}.",
                        target=target,
                        field_path="header.typ",
                        evidence=repr(actual_typ),
                    )
                )

    def _audit_payload(self, decoded: DecodedToken, *, report: AuditReport) -> None:
        payload = decoded.payload
        target = report.target
        now = self.policy.now_ts if self.policy.now_ts is not None else int(time.time())
        skew = self.policy.clock_skew_seconds

        # JWT-013: exp claim
        exp = payload.get("exp")
        valid_exp = isinstance(exp, (int, float)) and not isinstance(exp, bool)
        if not valid_exp:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-013",
                    severity=Severity.HIGH,
                    message="Token payload is missing a valid numeric 'exp' expiration claim.",
                    target=target,
                    field_path="payload.exp",
                    evidence=repr(exp),
                )
            )
        elif exp + skew < now:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-013",
                    severity=Severity.HIGH,
                    message=f"Token is expired (exp={int(exp)}, now={now}, skew={skew}s).",
                    target=target,
                    field_path="payload.exp",
                    evidence=f"expired_by={int(now - exp)}s",
                )
            )

        # JWT-015: iat and nbf checks
        iat = payload.get("iat")
        nbf = payload.get("nbf")
        valid_iat = isinstance(iat, (int, float)) and not isinstance(iat, bool)
        if iat is None:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-015",
                    severity=Severity.MEDIUM,
                    message="Token payload omits the 'iat' (Issued At) timestamp claim.",
                    target=target,
                    field_path="payload.iat",
                )
            )
        elif not valid_iat:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-015",
                    severity=Severity.MEDIUM,
                    message="Token payload 'iat' claim is not numeric.",
                    target=target,
                    field_path="payload.iat",
                    evidence=repr(iat),
                )
            )
        elif iat > now + skew:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-015",
                    severity=Severity.MEDIUM,
                    message=f"Token 'iat' is in the future beyond clock skew (iat={int(iat)}, now={now}).",
                    target=target,
                    field_path="payload.iat",
                    evidence=f"iat={int(iat)}",
                )
            )

        if nbf is not None:
            valid_nbf = isinstance(nbf, (int, float)) and not isinstance(nbf, bool)
            if not valid_nbf:
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-015",
                        severity=Severity.MEDIUM,
                        message="Token payload 'nbf' claim is not numeric.",
                        target=target,
                        field_path="payload.nbf",
                        evidence=repr(nbf),
                    )
                )
            else:
                if nbf - skew > now:
                    report.findings.append(
                        AuditFinding(
                            rule_id="JWT-015",
                            severity=Severity.MEDIUM,
                            message=f"Token is not yet valid (nbf={int(nbf)}, now={now}).",
                            target=target,
                            field_path="payload.nbf",
                            evidence=f"nbf={int(nbf)}",
                        )
                    )
                if valid_exp and nbf >= exp:
                    report.findings.append(
                        AuditFinding(
                            rule_id="JWT-015",
                            severity=Severity.MEDIUM,
                            message=f"Token temporal window is inverted (nbf={int(nbf)} >= exp={int(exp)}).",
                            target=target,
                            field_path="payload.nbf",
                            evidence=f"nbf={int(nbf)},exp={int(exp)}",
                        )
                    )

        # JWT-014: Excessive TTL
        if valid_exp:
            ttl = (exp - iat) if valid_iat else (exp - now)
            if ttl > self.policy.max_ttl_seconds:
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-014",
                        severity=Severity.MEDIUM,
                        message=(
                            f"Token TTL ({int(ttl)}s) exceeds maximum allowed lifetime "
                            f"({self.policy.max_ttl_seconds}s)."
                        ),
                        target=target,
                        field_path="payload.exp",
                        evidence=f"ttl={int(ttl)}s",
                    )
                )

        # JWT-016: iss / aud checks
        iss = payload.get("iss")
        if self.policy.expected_iss is not None:
            if iss != self.policy.expected_iss:
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-016",
                        severity=Severity.MEDIUM,
                        message=f"Issuer 'iss' mismatch: expected '{self.policy.expected_iss}', got {iss!r}.",
                        target=target,
                        field_path="payload.iss",
                        evidence=repr(iss),
                    )
                )
        elif not isinstance(iss, str) or not iss.strip():
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-016",
                    severity=Severity.MEDIUM,
                    message="Token omits 'iss' (Issuer) claim.",
                    target=target,
                    field_path="payload.iss",
                )
            )

        aud = payload.get("aud")
        aud_list = [aud] if isinstance(aud, str) else (aud if isinstance(aud, list) else [])
        if self.policy.expected_aud is not None:
            if self.policy.expected_aud not in aud_list:
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-016",
                        severity=Severity.MEDIUM,
                        message=f"Audience 'aud' does not include expected target '{self.policy.expected_aud}'.",
                        target=target,
                        field_path="payload.aud",
                        evidence=repr(aud),
                    )
                )
        elif not aud_list:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-016",
                    severity=Severity.MEDIUM,
                    message="Token omits 'aud' (Audience) claim.",
                    target=target,
                    field_path="payload.aud",
                )
            )

        # JWT-017 (jti portion)
        if self.policy.require_jti:
            jti = payload.get("jti")
            if not isinstance(jti, str) or len(jti.strip()) < 8:
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-017",
                        severity=Severity.LOW,
                        message="Token omits a sufficiently unique 'jti' replay-tracking identifier.",
                        target=target,
                        field_path="payload.jti",
                        evidence=repr(jti),
                    )
                )

        # JWT-018: Sensitive PII / secrets inside unencrypted payload
        sensitive_hits = _scan_sensitive_claims(payload)
        for path, reason in sensitive_hits:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-018",
                    severity=Severity.HIGH,
                    message=f"Sensitive data exposed in unencrypted JWS payload at '{path}': {reason}.",
                    target=target,
                    field_path=path,
                    evidence=reason,
                )
            )

    def _audit_crypto(
        self,
        raw_token: str,
        decoded: DecodedToken,
        *,
        hmac_secret: str | bytes | None,
        report: AuditReport,
    ) -> None:
        alg = decoded.header.get("alg")
        target = report.target

        if len(decoded.signature_bytes) == 0:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-020",
                    severity=Severity.CRITICAL,
                    message="Token signature segment is empty.",
                    target=target,
                    field_path="signature",
                )
            )
            return

        if isinstance(alg, str) and alg in HMAC_ALGS and hmac_secret is not None:
            _, min_bytes = HMAC_ALGS[alg]
            secret_bytes = hmac_secret.encode("utf-8") if isinstance(hmac_secret, str) else hmac_secret
            secret_text = hmac_secret if isinstance(hmac_secret, str) else secret_bytes.decode("utf-8", errors="ignore")

            # JWT-019: Weak secret assessment (skip if already flagged as PEM confusion, still check length/entropy)
            weak_reasons: list[str] = []
            if len(secret_bytes) < min_bytes:
                weak_reasons.append(f"length {len(secret_bytes)} bytes < required {min_bytes} bytes for {alg}")
            if secret_text.strip().lower() in WEAK_SECRET_DICTIONARY:
                weak_reasons.append("matches common dictionary/placeholder secret")
            entropy = shannon_entropy_bits_per_char(secret_text)
            if entropy < 3.5:
                weak_reasons.append(f"low Shannon entropy ({entropy:.2f} bits/char < 3.50)")

            if weak_reasons and not _looks_like_public_key_material(hmac_secret):
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-019",
                        severity=Severity.CRITICAL,
                        message=f"Weak HMAC signing secret for {alg}: {'; '.join(weak_reasons)}.",
                        target=target,
                        field_path="crypto.hmac_secret",
                        evidence=f"len={len(secret_bytes)},entropy={entropy:.2f}",
                    )
                )

            # JWT-020: Constant-time HMAC verification
            if not verify_hs_signature(raw_token, hmac_secret, alg):
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-020",
                        severity=Severity.CRITICAL,
                        message=f"HMAC ({alg}) signature verification failed.",
                        target=target,
                        field_path="signature",
                    )
                )

    def audit_jwks(self, jwks: Mapping[str, Any], *, target: str = "jwks.json") -> AuditReport:
        """Audit a JWK Set (RFC 7517) for structural, cryptographic, and rotation health."""
        report = AuditReport(target=target)
        now = self.policy.now_ts if self.policy.now_ts is not None else int(time.time())

        if not isinstance(jwks, Mapping) or not isinstance(jwks.get("keys"), list):
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-021",
                    severity=Severity.HIGH,
                    message="JWKS document must be a JSON object containing a 'keys' array.",
                    target=target,
                    field_path="keys",
                )
            )
            return report

        keys = jwks["keys"]
        if len(keys) == 0:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-021",
                    severity=Severity.HIGH,
                    message="JWKS 'keys' array is empty; verifiers cannot validate tokens.",
                    target=target,
                    field_path="keys",
                )
            )
            return report

        seen_kids: set[str] = set()
        active_sig_keys = 0

        for idx, entry in enumerate(keys):
            prefix = f"keys[{idx}]"
            if not isinstance(entry, Mapping):
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-021",
                        severity=Severity.HIGH,
                        message=f"JWKS entry at index {idx} is not a JSON object.",
                        target=target,
                        field_path=prefix,
                    )
                )
                continue

            kid = entry.get("kid")
            kty = entry.get("kty")
            use = entry.get("use")
            alg = entry.get("alg")

            # JWT-021: Metadata & duplicate kid
            if not isinstance(kid, str) or not kid.strip():
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-021",
                        severity=Severity.HIGH,
                        message=f"JWKS entry {prefix} is missing a non-empty 'kid' identifier.",
                        target=target,
                        field_path=f"{prefix}.kid",
                    )
                )
            else:
                if kid in seen_kids:
                    report.findings.append(
                        AuditFinding(
                            rule_id="JWT-021",
                            severity=Severity.HIGH,
                            message=f"Duplicate 'kid' value '{kid}' detected in JWKS.",
                            target=target,
                            field_path=f"{prefix}.kid",
                            evidence=kid,
                        )
                    )
                seen_kids.add(kid)

            if not isinstance(use, str) or use not in {"sig", "enc"}:
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-021",
                        severity=Severity.HIGH,
                        message=f"JWKS entry {prefix} (kid={kid!r}) is missing valid 'use' ('sig' or 'enc').",
                        target=target,
                        field_path=f"{prefix}.use",
                        evidence=repr(use),
                    )
                )

            if not isinstance(alg, str) or not alg.strip():
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-021",
                        severity=Severity.HIGH,
                        message=f"JWKS entry {prefix} (kid={kid!r}) omits explicit 'alg' pinning.",
                        target=target,
                        field_path=f"{prefix}.alg",
                    )
                )

            # JWT-023: Private key material leakage
            leaked_fields = sorted(PRIVATE_JWK_FIELDS.intersection(entry.keys()))
            if leaked_fields:
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-023",
                        severity=Severity.CRITICAL,
                        message=(
                            f"Public JWKS entry {prefix} (kid={kid!r}) leaks private/secret key "
                            f"parameters: {', '.join(leaked_fields)}."
                        ),
                        target=target,
                        field_path=prefix,
                        evidence=",".join(leaked_fields),
                    )
                )

            # JWT-022: Cryptographic strength
            if kty == "oct":
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-022",
                        severity=Severity.CRITICAL,
                        message=f"Symmetric key type 'oct' published in JWKS at {prefix} (kid={kid!r}).",
                        target=target,
                        field_path=f"{prefix}.kty",
                    )
                )
            elif kty == "RSA":
                n_val = entry.get("n")
                e_val = entry.get("e")
                n_bytes, n_err = strict_b64url_decode(n_val) if isinstance(n_val, str) else (None, "missing modulus 'n'")
                if n_err or not n_bytes:
                    report.findings.append(
                        AuditFinding(
                            rule_id="JWT-022",
                            severity=Severity.CRITICAL,
                            message=f"RSA JWK {prefix} has invalid modulus 'n': {n_err}.",
                            target=target,
                            field_path=f"{prefix}.n",
                        )
                    )
                else:
                    modulus_int = int.from_bytes(n_bytes, "big")
                    bit_len = modulus_int.bit_length()
                    if bit_len < self.policy.min_rsa_bits:
                        report.findings.append(
                            AuditFinding(
                                rule_id="JWT-022",
                                severity=Severity.CRITICAL,
                                message=(
                                    f"RSA JWK {prefix} (kid={kid!r}) modulus is {bit_len} bits "
                                    f"(< required {self.policy.min_rsa_bits} bits)."
                                ),
                                target=target,
                                field_path=f"{prefix}.n",
                                evidence=f"rsa_bits={bit_len}",
                            )
                        )
                e_bytes, e_err = strict_b64url_decode(e_val) if isinstance(e_val, str) else (None, "missing exponent 'e'")
                if e_err or not e_bytes:
                    report.findings.append(
                        AuditFinding(
                            rule_id="JWT-022",
                            severity=Severity.CRITICAL,
                            message=f"RSA JWK {prefix} has invalid public exponent 'e': {e_err}.",
                            target=target,
                            field_path=f"{prefix}.e",
                        )
                    )
                else:
                    exp_int = int.from_bytes(e_bytes, "big")
                    if exp_int < 65537 or exp_int % 2 == 0:
                        report.findings.append(
                            AuditFinding(
                                rule_id="JWT-022",
                                severity=Severity.CRITICAL,
                                message=f"RSA JWK {prefix} (kid={kid!r}) uses weak public exponent e={exp_int}.",
                                target=target,
                                field_path=f"{prefix}.e",
                                evidence=f"e={exp_int}",
                            )
                        )
            elif kty == "EC":
                crv = entry.get("crv")
                if crv not in ALLOWED_EC_CURVES:
                    report.findings.append(
                        AuditFinding(
                            rule_id="JWT-022",
                            severity=Severity.CRITICAL,
                            message=f"EC JWK {prefix} (kid={kid!r}) uses unsupported or weak curve '{crv}'.",
                            target=target,
                            field_path=f"{prefix}.crv",
                            evidence=repr(crv),
                        )
                    )
            elif kty == "OKP":
                crv = entry.get("crv")
                if crv not in ALLOWED_OKP_CURVES:
                    report.findings.append(
                        AuditFinding(
                            rule_id="JWT-022",
                            severity=Severity.CRITICAL,
                            message=f"OKP JWK {prefix} (kid={kid!r}) uses unsupported curve '{crv}'.",
                            target=target,
                            field_path=f"{prefix}.crv",
                            evidence=repr(crv),
                        )
                    )
            else:
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-021",
                        severity=Severity.HIGH,
                        message=f"JWKS entry {prefix} has missing or unrecognized 'kty': {kty!r}.",
                        target=target,
                        field_path=f"{prefix}.kty",
                    )
                )

            # JWT-024: Rotation, expiration, and revocation lifecycle
            key_expired = False
            key_exp = entry.get("exp")
            if isinstance(key_exp, (int, float)) and not isinstance(key_exp, bool) and key_exp < now:
                key_expired = True
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-024",
                        severity=Severity.MEDIUM,
                        message=f"JWKS entry {prefix} (kid={kid!r}) is expired (exp={int(key_exp)} < now={now}) and still published.",
                        target=target,
                        field_path=f"{prefix}.exp",
                        evidence=f"exp={int(key_exp)}",
                    )
                )

            status = str(entry.get("status", "")).lower()
            if status in {"revoked", "compromised", "retired"} or entry.get("revoked") is True:
                key_expired = True
                report.findings.append(
                    AuditFinding(
                        rule_id="JWT-024",
                        severity=Severity.MEDIUM,
                        message=f"JWKS entry {prefix} (kid={kid!r}) is marked revoked/retired but remains published.",
                        target=target,
                        field_path=f"{prefix}.status",
                        evidence=status or "revoked=true",
                    )
                )

            if use == "sig" and not key_expired:
                active_sig_keys += 1

        if self.policy.require_jwks_overlap and active_sig_keys < 2:
            report.findings.append(
                AuditFinding(
                    rule_id="JWT-024",
                    severity=Severity.MEDIUM,
                    message=(
                        f"JWKS publishes only {active_sig_keys} active signing key(s); "
                        "zero-downtime rotation requires at least 2 overlapping keys."
                    ),
                    target=target,
                    field_path="keys",
                    evidence=f"active_sig_keys={active_sig_keys}",
                )
            )

        report.metadata["total_keys"] = len(keys)
        report.metadata["active_sig_keys"] = active_sig_keys
        return report


def _lenient_b64url_fallback(segment: str) -> bytes | None:
    """Decode malformed Base64URL best-effort so downstream header/payload rules still run."""
    cleaned = segment.replace("=", "")
    if not cleaned:
        return b""
    rem = len(cleaned) % 4
    if rem == 1:
        return None
    padded = cleaned + ("=" * ((4 - rem) % 4))
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (binascii.Error, ValueError):
        return None


def _parse_json_object(raw: bytes | None) -> dict[str, Any] | None:
    if raw is None:
        return None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jwt_jose_auditor",
        description="Zero-Dependency JWT/JOSE & JWKS Offline Security Audit Engine (Python 3.11+).",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--token", help="Compact JWT string to audit.")
    mode.add_argument("--token-file", help="Path to file containing a compact JWT string.")
    mode.add_argument("--jwks-file", help="Path to a JWKS JSON file to audit.")

    parser.add_argument("--hmac-secret", help="HMAC verification secret (for HS256/HS384/HS512 tokens).")
    parser.add_argument("--allow-symmetric", action="store_true", help="Permit HS256/HS384/HS512 algorithms.")
    parser.add_argument("--allowed-algs", help="Comma-separated list of allowed JWS algorithms.")
    parser.add_argument("--trusted-jku-hosts", help="Comma-separated allowlist of trusted jku hostnames.")
    parser.add_argument("--trusted-x5u-hosts", help="Comma-separated allowlist of trusted x5u hostnames.")
    parser.add_argument("--expected-iss", help="Expected token issuer ('iss').")
    parser.add_argument("--expected-aud", help="Expected token audience ('aud').")
    parser.add_argument("--expected-typ", help="Expected JOSE 'typ' header (e.g., at+jwt).")
    parser.add_argument("--require-jti", action="store_true", help="Require 'jti' replay tracking claim.")
    parser.add_argument("--require-jwks-overlap", action="store_true", help="Require >=2 active JWKS signing keys.")
    parser.add_argument("--max-ttl", type=int, default=900, help="Max token TTL in seconds (default: 900).")
    parser.add_argument("--now-ts", type=int, help="Override Unix epoch timestamp for deterministic evaluation.")
    parser.add_argument(
        "--format",
        choices=("json", "markdown", "sarif"),
        default="json",
        help="Output report format (default: json).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"),
        default="HIGH",
        help="Minimum severity triggering exit code 1 (default: HIGH).",
    )
    parser.add_argument("--output", help="Optional path to write the rendered report.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_cli_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2

    allowed_algs = (
        frozenset(a.strip() for a in args.allowed_algs.split(",") if a.strip())
        if args.allowed_algs
        else DEFAULT_ALLOWED_ALGS
    )
    trusted_jku = (
        frozenset(h.strip().lower() for h in args.trusted_jku_hosts.split(",") if h.strip())
        if args.trusted_jku_hosts
        else frozenset()
    )
    trusted_x5u = (
        frozenset(h.strip().lower() for h in args.trusted_x5u_hosts.split(",") if h.strip())
        if args.trusted_x5u_hosts
        else frozenset()
    )

    policy = AuditPolicy(
        allowed_algs=allowed_algs,
        allow_symmetric=args.allow_symmetric,
        expected_key_type="symmetric" if args.allow_symmetric else "asymmetric",
        trusted_jku_hosts=trusted_jku,
        trusted_x5u_hosts=trusted_x5u,
        expected_iss=args.expected_iss,
        expected_aud=args.expected_aud,
        expected_typ=args.expected_typ,
        require_jti=args.require_jti,
        max_ttl_seconds=args.max_ttl,
        require_jwks_overlap=args.require_jwks_overlap,
        now_ts=args.now_ts,
    )
    auditor = JwtJoseAuditor(policy=policy)

    try:
        if args.token is not None:
            report = auditor.audit_token(args.token, hmac_secret=args.hmac_secret, target="inline.jwt")
        elif args.token_file is not None:
            token_path = Path(args.token_file)
            token_text = token_path.read_text(encoding="utf-8").strip()
            report = auditor.audit_token(token_text, hmac_secret=args.hmac_secret, target=token_path.name)
        else:
            jwks_path = Path(args.jwks_file)
            jwks_doc = json.loads(jwks_path.read_text(encoding="utf-8"))
            report = auditor.audit_jwks(jwks_doc, target=jwks_path.name)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: Failed to read input: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = report.to_json()
    elif args.format == "markdown":
        rendered = report.to_markdown()
    else:
        rendered = json.dumps(report.to_sarif(), indent=2)

    if args.output:
        try:
            Path(args.output).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"ERROR: Failed to write output: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    threshold = Severity[args.fail_on]
    return 1 if report.exceeds_threshold(threshold) else 0


if __name__ == "__main__":
    raise SystemExit(main())
